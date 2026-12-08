"""Halvane consensus: blockDAG storage, block validation, virtual state and block templates.

Validation happens in two stages:

* Blocks are checked when they arrive: structure, proof of work, Merkle commitments, every
  included-key signature, parent rules, GHOSTDAG mergeset bound, ASERT difficulty and timestamps.
  A block that fails any check is rejected outright.
* Transactions are accepted later, in GHOSTDAG consensus order, when a block on the virtual
  selected chain merges the block that contains them. A transaction that conflicts with an
  earlier one (reused nonce, insufficient balance, unknown key) is skipped without touching
  state. Parallel blocks never invalidate each other.

Rewards: a merged block that is blue receives its subsidy plus the fees of its accepted
transactions. A red block receives nothing, and its fees go to the block that merged it.
State is kept for the virtual block, with an undo log per selected-chain block for reorgs.
"""
from . import crypto, params
from .block import Block, build_header, genesis_block, merkle_root
from .difficulty import asert_bits, bits_to_target, block_work
from .ghostdag import GhostdagManager, MergesetTooLarge
from .tx import KEY_INCLUDED, TxError

VIRTUAL = b"virtual"


class BlockError(ValueError):
    pass


class MissingParents(Exception):
    def __init__(self, missing):
        super().__init__(f"missing {len(missing)} parent block(s)")
        self.missing = missing


_ABSENT = object()


class Diff:
    """Undo log: records the previous value of every state entry it changes."""
    __slots__ = ("changes",)

    def __init__(self):
        self.changes = []

    def set(self, table: dict, key, value):
        self.changes.append((table, key, table.get(key, _ABSENT)))
        table[key] = value

    def undo(self):
        for table, key, old in reversed(self.changes):
            if old is _ABSENT:
                table.pop(key, None)
            else:
                table[key] = old
        self.changes.clear()


class State:
    def __init__(self):
        self.balances = {}      # address payload -> vanes
        self.nonces = {}        # address payload -> next nonce
        self.keys = {}          # address payload -> (scheme_id, public key), set on first spend
        self.accepted = {}      # txid -> hash of the block that accepted it (or VIRTUAL)
        self.merged_by = {}     # block hash -> (merging block hash or VIRTUAL, is_blue)
        self.meta = {"supply": 0}


def subsidy(daa_score: int) -> int:
    halvings = daa_score // params.HALVING_INTERVAL
    return 0 if halvings >= 64 else params.INITIAL_SUBSIDY >> halvings


class Dag:
    def __init__(self):
        g = genesis_block()
        self.genesis = g.hash
        self.blocks = {self.genesis: g}
        self.children = {self.genesis: []}
        self.height = {self.genesis: 0}
        self.daa = {self.genesis: 0}
        self.order = [self.genesis]            # arrival order (always topological)
        self.tips = {self.genesis}
        self._parents = {self.genesis: ()}
        self._work = {self.genesis: block_work(g.header.bits)}
        self.manager = GhostdagManager(params.GHOSTDAG_K, self)
        self._gd = {self.genesis: self.manager.genesis_data()}
        self.sig_cache = {}
        self._ancestor_cache = {}
        self.state = State()
        self.chain = [self.genesis]            # virtual selected chain, genesis first
        self.chain_pos = {self.genesis: 0}
        self._undo = [Diff()]
        self._virtual_diff = Diff()
        self.virtual_parents = (self.genesis,)
        self.virtual_gd = None
        self.listeners = []                    # called after every virtual change
        self._update_virtual()

    # ------------------------------------------------------------ GHOSTDAG store protocol
    def parents(self, h):
        return self._parents[h]

    def data(self, h):
        return self._gd[h]

    def work(self, h):
        return self._work[h]

    def is_dag_ancestor_of(self, a: bytes, b: bytes) -> bool:
        """True if a == b or a is in the past of b. Depth-first search pruned by height."""
        if a == b:
            return True
        ha = self.height[a]
        if self.height[b] <= ha:
            return False
        key = (a, b)
        hit = self._ancestor_cache.get(key)
        if hit is not None:
            return hit
        found, stack, seen = False, [b], {b}
        while stack and not found:
            for p in self._parents[stack.pop()]:
                if p == a:
                    found = True
                    break
                if p not in seen and self.height[p] > ha:
                    seen.add(p)
                    stack.append(p)
        if len(self._ancestor_cache) > 500_000:
            self._ancestor_cache.clear()
        self._ancestor_cache[key] = found
        return found

    # ------------------------------------------------------------ signatures
    def sig_valid(self, tx, scheme_id: int, pubkey: bytes) -> bool:
        """Cached by wtxid. Safe because an address commits to exactly one (scheme, key)."""
        result = self.sig_cache.get(tx.wtxid)
        if result is None:
            result = tx.verify_signature(scheme_id, pubkey)
            if len(self.sig_cache) > 200_000:
                self.sig_cache.clear()
            self.sig_cache[tx.wtxid] = result
        return result

    # ------------------------------------------------------------ block intake
    def add_block(self, block: Block, now_ms: int = None) -> bytes:
        h = block.hash
        if h in self.blocks:
            return h
        self._check_stateless(block)
        missing = [p for p in block.header.parents if p not in self.blocks]
        if missing:
            raise MissingParents(missing)
        gd, daa = self._check_contextual(block, now_ms)
        hdr = block.header
        self.blocks[h] = block
        self._parents[h] = hdr.parents
        self.children[h] = []
        for p in hdr.parents:
            self.children[p].append(h)
        self.height[h] = 1 + max(self.height[p] for p in hdr.parents)
        self._gd[h] = gd
        self.daa[h] = daa
        self._work[h] = block_work(hdr.bits)
        self.tips.difference_update(hdr.parents)
        self.tips.add(h)
        self.order.append(h)
        self._update_virtual()
        return h

    def _check_stateless(self, block: Block):
        hdr = block.header
        if not 1 <= len(hdr.parents) <= params.MAX_BLOCK_PARENTS:
            raise BlockError("a block needs 1 to %d parents" % params.MAX_BLOCK_PARENTS)
        if any(hdr.parents[i] >= hdr.parents[i + 1] for i in range(len(hdr.parents) - 1)):
            raise BlockError("parents must be unique and sorted")
        if not crypto.is_address_payload(hdr.miner):
            raise BlockError("bad miner address")
        try:
            target = bits_to_target(hdr.bits)
        except ValueError as e:
            raise BlockError(f"bad difficulty bits: {e}") from None
        if int.from_bytes(block.hash, "big") > target:
            raise BlockError("insufficient proof of work")
        if block.size > params.MAX_BLOCK_BYTES or len(block.txs) > params.MAX_BLOCK_TXS:
            raise BlockError("block too large")
        txids = [t.txid for t in block.txs]
        if len(set(txids)) != len(txids):
            raise BlockError("duplicate transaction")
        if hdr.tx_root != merkle_root(txids) or hdr.witness_root != merkle_root([t.wtxid for t in block.txs]):
            raise BlockError("Merkle root mismatch")
        for tx in block.txs:
            try:
                tx.check_form()
            except TxError as e:
                raise BlockError(f"invalid transaction: {e}") from None
            if tx.key_mode == KEY_INCLUDED and not self.sig_valid(tx, tx.scheme_id, tx.pubkey):
                raise BlockError("invalid transaction signature")

    def _check_contextual(self, block: Block, now_ms):
        hdr = block.header
        ps = hdr.parents
        for a in ps:
            for b in ps:
                if a != b and self.is_dag_ancestor_of(a, b):
                    raise BlockError("a parent is an ancestor of another parent")
        try:
            gd = self.manager.ghostdag(list(ps), params.MERGESET_SIZE_LIMIT)
        except MergesetTooLarge:
            raise BlockError("mergeset exceeds limit") from None
        sp = gd.selected_parent
        daa = self.daa[sp] + gd.mergeset_size
        if hdr.bits != asert_bits(self.blocks[sp].header.timestamp_ms, daa):
            raise BlockError("wrong difficulty")
        if hdr.timestamp_ms <= self.median_time_past(sp):
            raise BlockError("timestamp not after median time past")
        if now_ms is not None and hdr.timestamp_ms > now_ms + params.MAX_FUTURE_MS:
            raise BlockError("timestamp too far in the future")
        return gd, daa

    def median_time_past(self, h: bytes) -> int:
        stamps = []
        while h is not None and len(stamps) < params.MTP_WINDOW:
            stamps.append(self.blocks[h].header.timestamp_ms)
            h = self._gd[h].selected_parent
        stamps.sort()
        return stamps[(len(stamps) - 1) // 2]

    # ------------------------------------------------------------ virtual state
    def _choose_virtual(self):
        tips = sorted(self.tips, key=lambda t: (self._gd[t].blue_work, t), reverse=True)
        parents = tips[:params.MAX_BLOCK_PARENTS]
        while True:
            try:
                return tuple(sorted(parents)), self.manager.ghostdag(sorted(parents), params.MERGESET_SIZE_LIMIT)
            except MergesetTooLarge:
                parents = parents[:-1]          # drop the lightest tip and retry

    def _update_virtual(self):
        parents, vgd = self._choose_virtual()
        self._virtual_diff.undo()
        path, b = [], vgd.selected_parent
        while b not in self.chain_pos:          # walk back to where the new chain meets the old one
            path.append(b)
            b = self._gd[b].selected_parent
        fork = self.chain_pos[b]
        while len(self.chain) - 1 > fork:       # unwind the old chain past the fork point
            del self.chain_pos[self.chain.pop()]
            self._undo.pop().undo()
        for c in reversed(path):
            diff = Diff()
            self._accept(self._gd[c], self.blocks[c].header.miner, c, diff)
            self.chain_pos[c] = len(self.chain)
            self.chain.append(c)
            self._undo.append(diff)
        self._accept(vgd, None, VIRTUAL, self._virtual_diff)
        self.virtual_parents, self.virtual_gd = parents, vgd
        for listener in self.listeners:
            listener()

    def _accept(self, gd, merging_miner, merging_hash, diff: Diff):
        st = self.state
        blues = set(gd.mergeset_blues)
        for bh in self.manager.consensus_order(gd):
            is_blue = bh in blues
            diff.set(st.merged_by, bh, (merging_hash, is_blue))
            if bh == self.genesis:
                continue
            blk = self.blocks[bh]
            fees = sum(tx.fee for tx in blk.txs if self._apply_tx(tx, merging_hash, diff))
            if is_blue:
                supply = st.meta["supply"]
                reward = min(subsidy(self.daa[bh]), params.MAX_SUPPLY - supply)
                if reward:
                    diff.set(st.meta, "supply", supply + reward)
                self._credit(blk.header.miner, reward + fees, diff)
            elif merging_miner is not None:
                self._credit(merging_miner, fees, diff)

    def _credit(self, address: bytes, amount: int, diff: Diff):
        if amount:
            diff.set(self.state.balances, address, self.state.balances.get(address, 0) + amount)

    def _apply_tx(self, tx, merging_hash, diff: Diff) -> bool:
        st, sender = self.state, tx.sender
        registered = st.keys.get(sender)
        if tx.key_mode != KEY_INCLUDED:         # included keys were verified when the block arrived
            if registered is None or not self.sig_valid(tx, *registered):
                return False
        if tx.nonce != st.nonces.get(sender, 0):
            return False
        balance = st.balances.get(sender, 0)
        if balance < tx.amount + tx.fee:
            return False
        if tx.key_mode == KEY_INCLUDED and registered is None:
            diff.set(st.keys, sender, (tx.scheme_id, tx.pubkey))
        diff.set(st.balances, sender, balance - tx.amount - tx.fee)
        diff.set(st.balances, tx.recipient, st.balances.get(tx.recipient, 0) + tx.amount)
        diff.set(st.nonces, sender, tx.nonce + 1)
        diff.set(st.accepted, tx.txid, merging_hash)
        return True

    # ------------------------------------------------------------ templates
    def prepare_block(self, miner: bytes, txs=(), timestamp_ms: int = None, parents=None) -> Block:
        """Unmined block on the given parents (default: the virtual block's parents)."""
        if parents is None:
            parents, gd = self.virtual_parents, self.virtual_gd
        else:
            parents = tuple(sorted(parents))
            gd = self.manager.ghostdag(list(parents), params.MERGESET_SIZE_LIMIT)
        sp = gd.selected_parent
        daa = self.daa[sp] + gd.mergeset_size
        floor = self.median_time_past(sp) + 1
        ts = floor if timestamp_ms is None else max(timestamp_ms, floor)
        bits = asert_bits(self.blocks[sp].header.timestamp_ms, daa)
        return Block(build_header(parents, ts, bits, list(txs), miner), list(txs))

    # ------------------------------------------------------------ queries
    @property
    def virtual_daa_score(self) -> int:
        return self.daa[self.virtual_gd.selected_parent] + self.virtual_gd.mergeset_size

    @property
    def supply(self) -> int:
        return self.state.meta["supply"]

    def balance(self, address: bytes) -> int:
        return self.state.balances.get(address, 0)

    def next_nonce(self, address: bytes) -> int:
        return self.state.nonces.get(address, 0)

    def block_info(self, h: bytes) -> dict:
        blk, gd = self.blocks[h], self._gd[h]
        merged = self.state.merged_by.get(h)
        return {
            "hash": h.hex(), "parents": [p.hex() for p in blk.header.parents],
            "children": [c.hex() for c in self.children[h]], "timestamp_ms": blk.header.timestamp_ms,
            "bits": blk.header.bits, "daa_score": self.daa[h], "blue_score": gd.blue_score,
            "blue_work": hex(gd.blue_work),
            "selected_parent": gd.selected_parent.hex() if gd.selected_parent else None,
            "mergeset_blues": len(gd.mergeset_blues), "mergeset_reds": len(gd.mergeset_reds),
            "color": None if merged is None else ("blue" if merged[1] else "red"),
            "merged_by": None if merged is None else ("virtual" if merged[0] == VIRTUAL else merged[0].hex()),
            "chain": h in self.chain_pos,
            "confirmations": max(0, self.virtual_gd.blue_score - gd.blue_score),
            "miner": None if h == self.genesis else crypto.encode_address(blk.header.miner),
            "size": blk.size, "tx_count": len(blk.txs),
        }
