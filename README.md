<p><img src="assets/halvane-lockup-dark.svg" alt="Halvane" width="360"></p>

# Halvane (HLVN)

**A post-quantum proof-of-work blockDAG.** It keeps Bitcoin's rules: 21 million coins, halvings every four years and a fair launch. It uses NIST post-quantum signatures from the first block, and it orders parallel blocks with GHOSTDAG instead of throwing them away.

> ⚠️ **Public testnet only.** The code has not been audited. Testnet HLVN has no value and is not for sale. There is no premine, presale or insider allocation.

## What's in v0.3

| | Halvane v0.3 | Why |
|---|---|---|
| Signatures | **ML-DSA-44** (FIPS 204) by default. ML-DSA-65/87 and **SLH-DSA-SHAKE-128s** (FIPS 205, hash-based) are optional | ML-DSA-44 has the smallest finalized lattice key plus signature (3,732 B). SLH-DSA relies only on hash functions, as a hedge |
| Crypto agility | One-byte scheme ID per key; addresses commit to (scheme, key); FN-DSA IDs reserved | New schemes can be activated without moving coins |
| Key registration | The first spend publishes the key; later spends omit it | Saves 1,312 bytes per transaction |
| Encoding | Canonical binary, strict decoding, witness-segregated txid | Transactions are 4.3x smaller than v0.2's JSON (2,499 B vs 10,664 B), and txids can't be changed by altering signatures |
| Consensus | **GHOSTDAG blockDAG**, 1 block/second, k = 18 | Parallel blocks are merged, not orphaned. Tested against Kaspa's reference vectors |
| Difficulty | **ASERT** (aserti3-2d), 1-hour half-life | Absolutely scheduled, no oscillation. In production on Bitcoin Cash since 2020 |
| Hashing / PoW | SHA3-256 (FIPS 202), domain-separated | Grover gives at most a square-root speedup |
| Addresses | Bech32m (BIP-350) | Error-detecting checksum catches typos |
| Wallets | BIP-39, 24 words → per-scheme deterministic keys; scrypt + AES-256-GCM keystore | One phrase restores every scheme and account |

Run `halvane bench` to reproduce the size and speed numbers on your machine.

## Rust node (in progress)

A Rust port lives in [`rust/`](rust/README.md). It is checked byte for byte against vectors from this Python reference.

## Quick start

```bash
git clone https://github.com/BashFromOhio/halvane
cd halvane
pip install -e .
halvane new-wallet                              # 24-word phrase; add --scheme SLH-DSA-SHAKE-128s for a hash-based vault
halvane node --mine-to $(halvane address) -v    # run a node and mine
halvane balance
halvane send thlv1... 2.5 --memo "hello"
halvane --node <faucet-node> faucet             # free testnet coins
```

The block explorer, with a live DAG view, is at **http://127.0.0.1:8545/**. To join another node, run `halvane node --peer http://<host>:8545`.

For a private devnet with its own genesis, set `HALVANE_GENESIS_TIME_MS` (and optionally `HALVANE_GENESIS_TARGET_LOG2`).

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md): consensus rules, encodings, key derivation
- [`docs/DESIGN.md`](docs/DESIGN.md): design decisions and the research behind them
- [`docs/LAUNCH.md`](docs/LAUNCH.md): fair-launch plan
- [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md)

## Tests

```bash
pip install -e ".[dev]"
pytest -q && ruff check .
```

The 75 tests cover:
- Kaspa's six GHOSTDAG reference DAGs.
- Agreement between two independent ML-DSA implementations.
- Every signature scheme.
- Canonical encoding.
- Malleability and chain-ID binding.
- ASERT exactness.
- State independence from block arrival order (fuzzed).
- Reorgs.
- Double spends across parallel blocks.
- Withheld attack chains being colored red.
- Every block-validation rule.
- Mempool policy.
- Multi-node relay, sync, orphan resolution and storage replay over HTTP.

## Known limitations before mainnet

- Signing and verification run on `pqcrypto` (Rust), which isn't independently audited. Mainnet needs an audited, constant-time library.
- The P2P layer is HTTP. Mainnet needs a gossip protocol, headers-first sync, DoS scoring and pruning.
- Validation is not contextual. Blocks are checked statelessly, and conflicting transactions are skipped at acceptance. Kaspa-style "disqualified from chain" checks are planned.
- There is no finality window or coinbase maturity yet.
- An independent security audit is required.

## License

MIT. GHOSTDAG test vectors are © Kaspa developers (ISC); see `tests/vectors/NOTICE.md`.
