import random

import pytest

from halvane import params
from halvane.block import Block, Header, mine
from halvane.dag import VIRTUAL, BlockError, Dag, MissingParents, subsidy
from halvane.mempool import Mempool, MempoolError
from helpers import make_block, mine_on, schedule_time, wallet

ALICE, BOB, CAROL, MINER = wallet(0), wallet(1), wallet(2), wallet(3)


def funded_dag(blocks=3):
    dag = Dag()
    mine_on(dag, ALICE, blocks)
    return dag


def state_snapshot(dag):
    st = dag.state
    return (dict(st.balances), dict(st.nonces), dict(st.keys), dict(st.accepted), dag.supply, tuple(dag.chain))


# ---------------------------------------------------------------- rewards and transfers
def test_blue_blocks_earn_subsidy():
    dag = funded_dag(5)
    assert dag.balance(ALICE.address_payload) == sum(subsidy(dag.daa[h]) for h in dag.order[1:])
    assert dag.supply == dag.balance(ALICE.address_payload)
    assert len(dag.chain) == 6 and dag.virtual_gd.blue_score == 6      # chain includes genesis


def test_transfer_registers_key_then_saves_space():
    dag = funded_dag()
    pool = Mempool(dag)
    first = ALICE.build_tx(BOB.address_payload, 10**6, 0)
    pool.add(first)
    mine_on(dag, MINER, 1, pool.select())
    assert dag.balance(BOB.address_payload) == 10**6
    assert dag.state.keys[ALICE.address_payload][1] == ALICE.public_key
    assert len(pool) == 0
    second = ALICE.build_tx(BOB.address_payload, 10**6, 1, include_key=False)
    pool.add(second)
    mine_on(dag, MINER, 1, pool.select())
    assert dag.balance(BOB.address_payload) == 2 * 10**6
    assert second.size < first.size - 1300


def test_registered_key_with_wrong_scheme_is_skipped():
    dag = funded_dag()
    pool = Mempool(dag)
    pool.add(ALICE.build_tx(BOB.address_payload, 10**6, 0))
    mine_on(dag, MINER, 1, pool.select())
    bad = ALICE.build_tx(BOB.address_payload, 10**6, 1, include_key=False)
    bad.scheme_id = 2                                    # claims ML-DSA-65 for an ML-DSA-44 account
    bad.signature = bytes(3309)
    bad._cache.clear()
    mine_on(dag, MINER, 1, [bad])
    assert bad.txid not in dag.state.accepted and dag.next_nonce(ALICE.address_payload) == 1


def test_unregistered_key_is_rejected_by_mempool_and_skipped_by_consensus():
    dag = funded_dag()
    tx = ALICE.build_tx(BOB.address_payload, 10**6, 0, include_key=False)
    with pytest.raises(MempoolError, match="not registered"):
        Mempool(dag).add(tx)
    mine_on(dag, MINER, 1, [tx])                    # a miner may include it anyway
    assert dag.balance(BOB.address_payload) == 0 and tx.txid not in dag.state.accepted


def test_fees_go_to_the_blue_block_that_included_them():
    dag = funded_dag()
    before = dag.balance(MINER.address_payload)
    tx = ALICE.build_tx(BOB.address_payload, 10**6, 0, fee=50_000)
    blk = mine_on(dag, MINER, 1, [tx])[0]
    assert dag.balance(MINER.address_payload) - before == subsidy(dag.daa[blk.hash]) + 50_000


# ---------------------------------------------------------------- parallel blocks
def test_parallel_blocks_are_both_merged_and_rewarded():
    dag = funded_dag(2)
    tip = list(dag.tips)
    x = make_block(dag, BOB, parents=tip)
    y = make_block(dag, CAROL, parents=tip)
    dag.add_block(x)
    dag.add_block(y)
    assert dag.tips == {x.hash, y.hash}
    merge = mine_on(dag, MINER)[0]
    gd = dag.data(merge.hash)
    assert set(gd.mergeset_blues) == {x.hash, y.hash} and not gd.mergeset_reds
    assert dag.balance(BOB.address_payload) > 0 and dag.balance(CAROL.address_payload) > 0
    assert dag.daa[merge.hash] == dag.daa[x.hash] + 2


def test_double_spend_in_parallel_blocks_accepts_exactly_one():
    dag = funded_dag()
    start = dag.balance(ALICE.address_payload)
    to_bob = ALICE.build_tx(BOB.address_payload, 10**7, 0)
    to_carol = ALICE.build_tx(CAROL.address_payload, 10**7, 0)
    tip = list(dag.tips)
    dag.add_block(make_block(dag, MINER, [to_bob], parents=tip))
    dag.add_block(make_block(dag, MINER, [to_carol], parents=tip))
    mine_on(dag, MINER)
    paid = [dag.balance(BOB.address_payload), dag.balance(CAROL.address_payload)]
    assert sorted(paid) == [0, 10**7]
    assert dag.next_nonce(ALICE.address_payload) == 1
    winner = to_bob if paid[0] else to_carol
    assert dag.balance(ALICE.address_payload) == start - 10**7 - winner.fee
    assert (to_bob.txid in dag.state.accepted) != (to_carol.txid in dag.state.accepted)


def test_withheld_attack_chain_is_red_and_unrewarded():
    private = Dag()
    attacker = mine_on(private, BOB, params.GHOSTDAG_K + 2)      # mined in private from genesis
    honest = Dag()
    mine_on(honest, ALICE, params.GHOSTDAG_K + 6)
    for blk in attacker:
        honest.add_block(blk)
    merge = mine_on(honest, ALICE)[0]
    gd = honest.data(merge.hash)
    assert {b.hash for b in attacker} <= set(gd.mergeset_reds)
    assert honest.balance(BOB.address_payload) == 0
    assert all(honest.state.merged_by[b.hash][1] is False for b in attacker)


# ---------------------------------------------------------------- determinism and reorgs
def build_random_dag(seed, n=40):
    rng = random.Random(seed)
    dag, blocks = Dag(), []
    pool = Mempool(dag)
    mine_on(dag, ALICE, 2)
    blocks.extend(dag.blocks[h] for h in dag.order[1:])
    nonce = 0
    for i in range(n):
        tips = sorted(dag.tips)
        parents = rng.sample(tips, rng.randint(1, min(3, len(tips))))
        txs = []
        if i % 4 == 0 and dag.balance(ALICE.address_payload) > 10**6:
            tx = ALICE.build_tx(rng.choice([BOB, CAROL]).address_payload, 1000 + i, nonce, include_key=(nonce == 0))
            try:
                pool.add(tx)
                txs, nonce = [tx], nonce + 1
            except MempoolError:
                pass
        blk = make_block(dag, rng.choice([ALICE, BOB, MINER]), txs, parents=parents)
        dag.add_block(blk)
        blocks.append(blk)
    return dag, blocks


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_state_is_independent_of_arrival_order(seed):
    dag, blocks = build_random_dag(seed, n=60)
    rng = random.Random(seed + 100)
    pending, replay = list(blocks), Dag()
    while pending:                                    # random topological order
        ready = [b for b in pending if all(p in replay.blocks for p in b.header.parents)]
        blk = rng.choice(ready)
        replay.add_block(blk)
        pending.remove(blk)
    assert state_snapshot(replay) == state_snapshot(dag)
    assert len(dag.state.accepted) > 0


def test_reorg_matches_fresh_replay():
    dag = Dag()
    mine_on(dag, ALICE, 4)
    side = Dag()
    mine_on(side, BOB, 7)                             # heavier branch from genesis
    for h in side.order[1:]:
        dag.add_block(side.blocks[h])
    merge = mine_on(dag, MINER)[0]
    fresh = Dag()
    for h in dag.order[1:]:
        fresh.add_block(dag.blocks[h])
    assert state_snapshot(fresh) == state_snapshot(dag)
    assert dag.data(merge.hash).selected_parent in side.blocks


def test_virtual_layer_undo_restores_state():
    dag = funded_dag()
    snap = state_snapshot(dag)
    dag._virtual_diff.undo()
    dag._accept(dag.virtual_gd, None, VIRTUAL, dag._virtual_diff)
    assert state_snapshot(dag) == snap


# ---------------------------------------------------------------- block validation
def resign(blk):
    blk._raw = None
    blk.header._hash = None
    assert mine(blk.header, max_iters=1_000_000)
    return blk


def test_rejects_wrong_difficulty():
    dag = funded_dag(1)
    blk = make_block(dag, MINER)
    blk.header.bits -= 1
    with pytest.raises(BlockError, match="difficulty"):
        dag.add_block(resign(blk))


def test_rejects_insufficient_pow():
    dag = funded_dag(1)
    blk = make_block(dag, MINER)
    for nonce in range(10_000):
        blk.header.set_nonce(nonce)
        if int.from_bytes(blk.header.hash, "big") > (1 << 254):
            break
    blk._raw = None
    with pytest.raises(BlockError, match="proof of work"):
        dag.add_block(blk)


def test_rejects_bad_merkle_root():
    dag = funded_dag(1)
    blk = make_block(dag, MINER, [ALICE.build_tx(BOB.address_payload, 1000, 0)])
    blk.txs = []
    with pytest.raises(BlockError, match="Merkle"):
        dag.add_block(resign(blk))


def test_rejects_invalid_included_signature():
    dag = funded_dag(1)
    tx = ALICE.build_tx(BOB.address_payload, 1000, 0)
    tx.signature = bytes(len(tx.signature))
    tx._cache.clear()
    with pytest.raises(BlockError, match="signature"):
        dag.add_block(make_block(dag, MINER, [tx]))


def test_rejects_timestamp_rules():
    dag = funded_dag(3)
    early = make_block(dag, MINER, timestamp_ms=0)            # bumped to the minimum by prepare_block
    early.header.timestamp_ms = dag.median_time_past(dag.virtual_gd.selected_parent)
    with pytest.raises(BlockError, match="median time"):
        dag.add_block(resign(early))
    future = make_block(dag, MINER, timestamp_ms=params.GENESIS_TIME_MS + 10**9)
    with pytest.raises(BlockError, match="future"):
        dag.add_block(future, now_ms=params.GENESIS_TIME_MS)


def test_rejects_parent_rules():
    dag = funded_dag(2)
    chain = dag.chain
    with pytest.raises(BlockError, match="ancestor"):
        dag.add_block(make_block(dag, MINER, parents=[chain[-1], chain[-2]]))
    blk = make_block(dag, MINER)
    blk.header.parents = blk.header.parents * 2
    with pytest.raises(BlockError, match="unique"):
        dag.add_block(resign(blk))


def test_missing_parents_reported():
    dag, other = Dag(), Dag()
    a, b = mine_on(other, MINER, 2)
    with pytest.raises(MissingParents) as e:
        dag.add_block(b)
    assert e.value.missing == [a.hash]


def test_rejects_oversized_mergeset(monkeypatch):
    dag = Dag()
    side = [make_block(dag, wallet(10 + i), parents=[dag.genesis]) for i in range(4)]
    for blk in side:
        dag.add_block(blk)
    monkeypatch.setattr(params, "MERGESET_SIZE_LIMIT", 3)
    blk = Block(Header(sorted(b.hash for b in side), schedule_time(dag) , 0, bytes(32), bytes(32),
                       MINER.address_payload), [])
    with pytest.raises(BlockError, match="mergeset"):
        dag._check_contextual(blk, None)
    assert len(dag.virtual_parents) == 4         # unchanged until the next update


def test_virtual_respects_mergeset_limit(monkeypatch):
    monkeypatch.setattr(params, "MERGESET_SIZE_LIMIT", 3)
    dag = Dag()
    for i in range(4):
        dag.add_block(make_block(dag, wallet(10 + i), parents=[dag.genesis]))
    assert len(dag.virtual_parents) <= 3


# ---------------------------------------------------------------- mempool policy
def test_mempool_orders_by_fee_rate_and_nonce():
    dag = Dag()
    mine_on(dag, ALICE, 2)
    mine_on(dag, BOB, 2)
    pool = Mempool(dag)
    cheap = ALICE.build_tx(CAROL.address_payload, 1000, 0)
    rich = BOB.build_tx(CAROL.address_payload, 1000, 0, fee=100_000)
    pool.add(cheap)
    pool.add(rich)
    assert [t.txid for t in pool.select()] == [rich.txid, cheap.txid]
    with pytest.raises(MempoolError, match="gap"):
        pool.add(ALICE.build_tx(CAROL.address_payload, 1000, 5))
    with pytest.raises(MempoolError, match="fee too low"):
        pool.add(ALICE.build_tx(CAROL.address_payload, 1000, 1, fee=1))


def test_replace_by_fee():
    dag = funded_dag()
    pool = Mempool(dag)
    low = ALICE.build_tx(BOB.address_payload, 1000, 0)
    pool.add(low)
    with pytest.raises(MempoolError, match="higher fee"):
        pool.add(ALICE.build_tx(CAROL.address_payload, 1000, 0, fee=low.fee))
    high = ALICE.build_tx(CAROL.address_payload, 1000, 0, fee=low.fee * 2)
    pool.add(high)
    assert low.txid not in pool and high.txid in pool


def test_mempool_drops_transactions_confirmed_elsewhere():
    dag = funded_dag()
    pool = Mempool(dag)
    tx = ALICE.build_tx(BOB.address_payload, 1000, 0)
    pool.add(tx)
    rival = ALICE.build_tx(CAROL.address_payload, 1000, 0, fee=tx.fee + 10)
    mine_on(dag, MINER, 1, [rival])
    assert len(pool) == 0


def test_template_respects_block_size():
    dag = Dag()
    mine_on(dag, ALICE, 1)
    pool = Mempool(dag)
    for i in range(12):
        pool.add(ALICE.build_tx(BOB.address_payload, 1000, i, include_key=(i == 0)))
    chosen = pool.select(max_bytes=12_000)
    assert 0 < len(chosen) < 12 and sum(t.size + 3 for t in chosen) <= 12_000
    assert [t.nonce for t in chosen] == list(range(len(chosen)))
