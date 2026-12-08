"""Consensus and policy parameters.

Consensus values must be identical on every node. Policy values (marked) only affect what a
node relays or mines and may differ between nodes.

Setting HALVANE_GENESIS_TIME_MS or HALVANE_GENESIS_TARGET_LOG2 creates a private devnet with
its own genesis block and chain ID, so devnet transactions can never be replayed on testnet.
"""
import os

_env = os.environ.get

NETWORK = "testnet"
GENESIS_TIME_MS = 1_796_256_000_000           # 2026-12-03 00:00:00 UTC
GENESIS_TARGET_LOG2 = 238                     # ~2^18 hashes per block at launch
if _env("HALVANE_GENESIS_TIME_MS") or _env("HALVANE_GENESIS_TARGET_LOG2"):
    NETWORK = "devnet"
    GENESIS_TIME_MS = int(_env("HALVANE_GENESIS_TIME_MS", GENESIS_TIME_MS))
    GENESIS_TARGET_LOG2 = int(_env("HALVANE_GENESIS_TARGET_LOG2", GENESIS_TARGET_LOG2))

CHAIN_ID = (b"halvane-testnet-v3" if NETWORK == "testnet"
            else f"halvane-devnet-v3:{GENESIS_TIME_MS}:{GENESIS_TARGET_LOG2}".encode())
HRP = "thlv"                                  # Bech32m prefix ("hlv" reserved for mainnet)
GENESIS_MESSAGE = b"Same rules. New lock. Halvane testnet, 2026-12-03."

# ---------------------------------------------------------------- money
COIN = 100_000_000                            # vanes per HLVN
MAX_SUPPLY = 21_000_000 * COIN
HALVING_INTERVAL = 126_230_400                # DAA score: ~4 years at one block per second
INITIAL_SUBSIDY = 8_318_123                   # vanes per blue block (0.08318123 HLVN)

# ---------------------------------------------------------------- blockDAG (GHOSTDAG)
TARGET_BLOCK_MS = 1_000                       # one block per second
GHOSTDAG_K = 18                               # anticone bound for honest blocks at 1 bps
MAX_BLOCK_PARENTS = 10
MERGESET_SIZE_LIMIT = 180                     # max blocks a single block may merge

# ---------------------------------------------------------------- difficulty (ASERT, aserti3-2d)
POW_LIMIT = (1 << 255) - 1
ASERT_HALFLIFE_MS = 3_600_000                 # difficulty doubles/halves per hour off schedule
MTP_WINDOW = 11                               # median-time-past window (selected chain)
MAX_FUTURE_MS = 120_000

# ---------------------------------------------------------------- sizes
MAX_BLOCK_BYTES = 125_000
MAX_TX_BYTES = 16_000
MAX_MEMO_BYTES = 80
MAX_BLOCK_TXS = 2_000

# ---------------------------------------------------------------- policy (not consensus)
MIN_FEE_RATE = 1                              # vanes per byte
MEMPOOL_MAX_TXS = 20_000
MAX_PENDING_PER_SENDER = 64
ORPHAN_POOL_MAX = 1_000
