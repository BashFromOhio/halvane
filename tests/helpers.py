from halvane import params
from halvane.block import mine
from halvane.wallet import Wallet

PHRASE = ("abandon " * 23 + "art").strip()      # BIP-39 test vector
_wallets = {}


def wallet(account: int, scheme_id: int = 1) -> Wallet:
    key = (account, scheme_id)
    if key not in _wallets:
        _wallets[key] = Wallet(PHRASE, account=account, scheme_id=scheme_id)
    return _wallets[key]


def schedule_time(dag, parents=None) -> int:
    """Timestamp that keeps the block exactly on the ASERT schedule."""
    gd = dag.virtual_gd if parents is None else dag.manager.ghostdag(sorted(parents))
    return params.GENESIS_TIME_MS + (dag.daa[gd.selected_parent] + gd.mergeset_size) * params.TARGET_BLOCK_MS


def make_block(dag, miner, txs=(), parents=None, timestamp_ms=None):
    ts = schedule_time(dag, parents) if timestamp_ms is None else timestamp_ms
    blk = dag.prepare_block(miner.address_payload if hasattr(miner, "address_payload") else miner,
                            txs, ts, parents)
    assert mine(blk.header, max_iters=1_000_000)
    return blk


def mine_on(dag, miner, n=1, txs=()):
    out = []
    for _ in range(n):
        blk = make_block(dag, miner, txs)
        dag.add_block(blk)
        out.append(blk)
        txs = ()
    return out
