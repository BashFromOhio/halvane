"""Mempool policy: fee-rate ordering, per-sender nonce chains, replace-by-fee and eviction.

Policy only. Consensus accepts any valid transaction, whatever this node prefers to relay.
"""
import heapq

from . import params
from .tx import KEY_INCLUDED, TxError

BLOCK_OVERHEAD = 512        # room reserved for the header and transaction count


class MempoolError(ValueError):
    pass


def _rate(tx) -> int:
    return tx.fee * 1_000_000 // tx.size


class Mempool:
    def __init__(self, dag):
        self.dag = dag
        self.txs = {}               # txid -> tx
        self.by_sender = {}         # sender -> {nonce: tx}, contiguous from the sender's state nonce
        dag.listeners.append(self.revalidate)

    def __len__(self):
        return len(self.txs)

    def __contains__(self, txid):
        return txid in self.txs

    def add(self, tx) -> bytes:
        try:
            tx.check_form()
        except TxError as e:
            raise MempoolError(str(e)) from None
        if tx.txid in self.txs:
            return tx.txid
        min_fee = params.MIN_FEE_RATE * tx.size
        if tx.fee < min_fee:
            raise MempoolError(f"fee too low: this transaction needs at least {min_fee} vanes")
        st, sender = self.dag.state, tx.sender
        base = st.nonces.get(sender, 0)
        if tx.nonce < base:
            raise MempoolError("nonce already used")
        pending = self.by_sender.get(sender, {})
        replacing = pending.get(tx.nonce)
        key = self._key_for(tx, pending)
        if not self.dag.sig_valid(tx, *key):
            raise MempoolError("invalid signature")
        if replacing is None:
            if tx.nonce != base + len(pending):
                raise MempoolError(f"nonce gap: expected nonce {base + len(pending)}")
            if len(pending) >= params.MAX_PENDING_PER_SENDER:
                raise MempoolError("too many pending transactions from this sender")
        else:
            if tx.fee <= replacing.fee or _rate(tx) <= _rate(replacing):
                raise MempoolError("replacement must pay a higher fee and fee rate")
            if replacing.key_mode == KEY_INCLUDED and tx.key_mode != KEY_INCLUDED and sender not in st.keys:
                raise MempoolError("replacement must keep the public key until it is registered")
        cost = sum(p.amount + p.fee for n, p in pending.items() if n != tx.nonce) + tx.amount + tx.fee
        if cost > st.balances.get(sender, 0):
            raise MempoolError("insufficient balance")
        if replacing is None and len(self.txs) >= params.MEMPOOL_MAX_TXS and not self._evict_cheaper_than(tx):
            raise MempoolError("mempool full")
        if replacing is not None:
            del self.txs[replacing.txid]
        pending[tx.nonce] = tx
        self.by_sender[sender] = pending
        self.txs[tx.txid] = tx
        return tx.txid

    def _key_for(self, tx, pending):
        if tx.key_mode == KEY_INCLUDED:
            return tx.scheme_id, tx.pubkey
        key = self.dag.state.keys.get(tx.sender)
        if key is None:     # the key may arrive in an earlier pending transaction
            key = next(((p.scheme_id, p.pubkey) for n, p in sorted(pending.items())
                        if n < tx.nonce and p.key_mode == KEY_INCLUDED), None)
        if key is None:
            raise MempoolError("this account's public key is not registered yet; include it")
        return key

    def _evict_cheaper_than(self, tx) -> bool:
        """Drop the lowest fee-rate transaction that ends a sender's chain, if it pays less."""
        worst = None
        for pending in self.by_sender.values():
            last = pending[max(pending)]
            if worst is None or _rate(last) < _rate(worst):
                worst = last
        if worst is None or _rate(worst) >= _rate(tx):
            return False
        self._remove(worst)
        return True

    def _remove(self, tx):
        self.txs.pop(tx.txid, None)
        pending = self.by_sender.get(tx.sender, {})
        pending.pop(tx.nonce, None)
        if not pending:
            self.by_sender.pop(tx.sender, None)

    def revalidate(self):
        """After the virtual state changes: drop used nonces and anything no longer affordable."""
        st = self.dag.state
        for sender in list(self.by_sender):
            pending = self.by_sender[sender]
            base, balance, keep = st.nonces.get(sender, 0), st.balances.get(sender, 0), {}
            n = base
            while n in pending and pending[n].amount + pending[n].fee <= balance:
                balance -= pending[n].amount + pending[n].fee
                keep[n] = pending[n]
                n += 1
            for tx in pending.values():
                if tx.nonce not in keep:
                    self.txs.pop(tx.txid, None)
            if keep:
                self.by_sender[sender] = keep
            else:
                del self.by_sender[sender]

    def select(self, max_bytes: int = params.MAX_BLOCK_BYTES - BLOCK_OVERHEAD,
               max_count: int = params.MAX_BLOCK_TXS):
        """Highest fee rate first, never breaking a sender's nonce order."""
        st, heap = self.dag.state, []
        for sender, pending in self.by_sender.items():
            n = st.nonces.get(sender, 0)
            if n in pending:
                heapq.heappush(heap, (-_rate(pending[n]), pending[n].txid, sender, n))
        chosen, used = [], 0
        while heap and len(chosen) < max_count:
            _, _, sender, n = heapq.heappop(heap)
            tx = self.by_sender[sender][n]
            size = tx.size + 3
            if used + size > max_bytes:
                continue
            chosen.append(tx)
            used += size
            nxt = self.by_sender[sender].get(n + 1)
            if nxt is not None:
                heapq.heappush(heap, (-_rate(nxt), nxt.txid, sender, n + 1))
        return chosen
