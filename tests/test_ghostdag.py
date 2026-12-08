"""GHOSTDAG must reproduce Kaspa's reference results exactly (vectors from rusty-kaspa)."""
import json
import pathlib

import pytest

from halvane.ghostdag import GhostdagManager, MergesetTooLarge

VECTORS = sorted((pathlib.Path(__file__).parent / "vectors").glob("dag*.json"))


def to_hash(name: str) -> bytes:
    # Same mapping as rusty-kaspa's test harness: UTF-8 bytes, zero-padded to 32.
    return name.encode().ljust(32, b"\x00")


class Store:
    def __init__(self):
        self._parents, self._data, self._past = {}, {}, {}

    def parents(self, h):
        return self._parents[h]

    def data(self, h):
        return self._data[h]

    def work(self, h):
        return 1

    def is_dag_ancestor_of(self, a, b):
        return a == b or a in self._past[b]

    def add(self, h, parents, data):
        self._parents[h] = tuple(parents)
        self._data[h] = data
        past = set()
        for p in parents:
            past.add(p)
            past |= self._past[p]
        self._past[h] = past


def run_vector(path):
    spec = json.loads(path.read_text())
    store = Store()
    gm = GhostdagManager(spec["K"], store)
    genesis = to_hash(spec["GenesisID"])
    store.add(genesis, [], gm.genesis_data())
    for blk in spec["Blocks"]:
        parents = [to_hash(p) for p in blk["Parents"]]
        store.add(to_hash(blk["ID"]), parents, gm.ghostdag(parents))
    return spec, store


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_kaspa_vectors(path):
    spec, store = run_vector(path)
    for blk in spec["Blocks"]:
        data = store.data(to_hash(blk["ID"]))
        assert data.selected_parent == to_hash(blk["ExpectedSelectedParent"]), blk["ID"]
        assert data.mergeset_blues == [to_hash(x) for x in blk["ExpectedBlues"]], blk["ID"]
        assert data.mergeset_reds == [to_hash(x) for x in blk["ExpectedReds"]], blk["ID"]
        assert data.blue_score == blk["ExpectedScore"], blk["ID"]


def test_vectors_present():
    assert len(VECTORS) == 6


def test_chain_is_all_blue():
    store = Store()
    gm = GhostdagManager(3, store)
    store.add(b"g", [], gm.genesis_data())
    prev = b"g"
    for i in range(20):
        h = bytes([i + 1])
        store.add(h, [prev], gm.ghostdag([prev]))
        prev = h
    assert store.data(prev).blue_score == 20 and store.data(prev).mergeset_reds == []


def test_withheld_chain_longer_than_k_is_red():
    """An attacker who mines k+1 blocks in private cannot get them colored blue."""
    k = 3
    store = Store()
    gm = GhostdagManager(k, store)
    store.add(b"g", [], gm.genesis_data())
    honest = attacker = b"g"
    for i in range(10):
        h = b"h%d" % i
        store.add(h, [honest], gm.ghostdag([honest]))
        honest = h
    for i in range(k + 2):
        a = b"a%d" % i
        store.add(a, [attacker], gm.ghostdag([attacker]))
        attacker = a
    merge = gm.ghostdag([honest, attacker])
    assert merge.selected_parent == honest
    assert all(r.startswith(b"a") for r in merge.mergeset_reds) and len(merge.mergeset_reds) == k + 2


def test_mergeset_limit():
    store = Store()
    gm = GhostdagManager(3, store)
    store.add(b"g", [], gm.genesis_data())
    side = [b"s%d" % i for i in range(5)]
    for s in side:
        store.add(s, [b"g"], gm.ghostdag([b"g"]))
    with pytest.raises(MergesetTooLarge):
        gm.ghostdag(side, mergeset_limit=4)
    assert gm.ghostdag(side, mergeset_limit=5).mergeset_size == 5
