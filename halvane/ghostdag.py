"""GHOSTDAG: ordering a proof-of-work blockDAG (Sompolinsky, Wyborski, Zohar).

Blocks may reference several parents, so blocks mined at the same time are merged instead of
orphaned. GHOSTDAG colors each block's mergeset blue (well connected, honest) or red (likely
withheld) under the k-cluster rule. Blue work then defines a selected-parent chain and a
deterministic total order of all transactions.

This is a direct port of the rusty-kaspa implementation (consensus/src/processes/ghostdag)
and is tested against Kaspa's published test vectors.
"""


class MergesetTooLarge(Exception):
    pass


class GhostdagData:
    __slots__ = ("selected_parent", "mergeset_blues", "mergeset_reds", "blues_anticone_sizes",
                 "blue_score", "blue_work")

    def __init__(self, selected_parent, mergeset_blues=None, mergeset_reds=None, blues_anticone_sizes=None,
                 blue_score=0, blue_work=0):
        self.selected_parent = selected_parent
        self.mergeset_blues = mergeset_blues if mergeset_blues is not None else []
        self.mergeset_reds = mergeset_reds if mergeset_reds is not None else []
        self.blues_anticone_sizes = blues_anticone_sizes if blues_anticone_sizes is not None else {}
        self.blue_score = blue_score
        self.blue_work = blue_work

    @property
    def mergeset_size(self) -> int:
        return len(self.mergeset_blues) + len(self.mergeset_reds)


class GhostdagManager:
    """`store` must provide: parents(h), data(h) -> GhostdagData, work(h) -> int and
    is_dag_ancestor_of(a, b) -> bool (inclusive: a block is its own ancestor)."""

    def __init__(self, k: int, store):
        self.k = k
        self.store = store

    @staticmethod
    def genesis_data() -> GhostdagData:
        return GhostdagData(None)

    def _sort_key(self, h):
        return (self.store.data(h).blue_work, h)

    def find_selected_parent(self, parents):
        return max(parents, key=self._sort_key)

    def unordered_mergeset(self, selected_parent, parents, limit=None) -> set:
        queue = [p for p in parents if p != selected_parent]
        mergeset = set(queue)
        past = set()
        while queue:
            current = queue.pop(0)
            for parent in self.store.parents(current):
                if parent in mergeset or parent in past:
                    continue
                if self.store.is_dag_ancestor_of(parent, selected_parent):
                    past.add(parent)
                    continue
                mergeset.add(parent)
                if limit is not None and len(mergeset) + 1 > limit:
                    raise MergesetTooLarge()
                queue.append(parent)
        if limit is not None and len(mergeset) + 1 > limit:
            raise MergesetTooLarge()
        return mergeset

    def ghostdag(self, parents, mergeset_limit=None) -> GhostdagData:
        if not parents:
            raise ValueError("genesis is created with genesis_data()")
        selected_parent = self.find_selected_parent(parents)
        new = GhostdagData(selected_parent, [selected_parent], [], {selected_parent: 0})
        ordered = sorted(self.unordered_mergeset(selected_parent, parents, mergeset_limit), key=self._sort_key)
        for candidate in ordered:
            blue, anticone_size, sizes = self._check_blue_candidate(new, candidate)
            if blue:
                new.mergeset_blues.append(candidate)
                new.blues_anticone_sizes[candidate] = anticone_size
                for peer, size in sizes.items():
                    new.blues_anticone_sizes[peer] = size + 1
            else:
                new.mergeset_reds.append(candidate)
        sp = self.store.data(selected_parent)
        new.blue_score = sp.blue_score + len(new.mergeset_blues)
        new.blue_work = sp.blue_work + sum(self.store.work(b) for b in new.mergeset_blues)
        return new

    def _check_blue_candidate(self, new: GhostdagData, candidate):
        if len(new.mergeset_blues) == self.k + 1:
            return False, 0, None
        sizes = {}
        anticone_size = 0
        chain_hash, chain_data = None, new          # chain_hash None marks the new block itself
        while True:
            if chain_hash is not None and self.store.is_dag_ancestor_of(chain_hash, candidate):
                return True, anticone_size, sizes   # everything further back is in the candidate's past
            for peer in chain_data.mergeset_blues:
                if self.store.is_dag_ancestor_of(peer, candidate):
                    continue
                peer_size = self._blue_anticone_size(peer, new)
                sizes[peer] = peer_size
                anticone_size += 1
                if anticone_size > self.k or peer_size == self.k:
                    return False, 0, None
                assert peer_size <= self.k, "blue anticone larger than k"
            chain_hash = chain_data.selected_parent
            chain_data = self.store.data(chain_hash)

    def _blue_anticone_size(self, block, context: GhostdagData) -> int:
        current = context
        while True:
            size = current.blues_anticone_sizes.get(block)
            if size is not None:
                return size
            if current.selected_parent is None:
                raise AssertionError("block is not in the blue set of the given context")
            current = self.store.data(current.selected_parent)

    def consensus_order(self, data: GhostdagData):
        """Selected parent first, then the rest of the mergeset (blue and red) by ascending blue
        work. Transactions are accepted in exactly this order."""
        if data.selected_parent is None:
            return []
        rest = sorted(data.mergeset_blues[1:] + data.mergeset_reds, key=self._sort_key)
        return [data.selected_parent] + rest
