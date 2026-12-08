# Halvane in Rust

The Rust node is being ported from the Python reference implementation (`halvane/`) one
layer at a time. Python stays the reference: every Rust value is checked byte for byte
against vectors generated from it.

```bash
python tools/gen_vectors.py          # regenerate rust/vectors/core.json (signatures are randomized, so hex changes each run)
cd rust && cargo test                # Rust must reproduce every vector
cargo run --release --example bench  # signature-verification speed
```

## Progress

| Layer | Status |
|---|---|
| Canonical encoding (varints, strict decoding) | Done |
| Tagged SHA3 hashing, parameters, devnet override | Done |
| Signatures: ML-DSA-44/65/87, SLH-DSA-SHAKE-128s, same deterministic keys as the Python wallet | Done |
| Bech32m addresses | Done |
| Transactions (encode, txid/wtxid, sighash, stateless checks, sign/verify) | Done |
| Merkle roots, headers, blocks, genesis, mining | Done |
| Difficulty: compact bits, block work, ASERT | Done |
| GHOSTDAG (Kaspa reference DAGs) | Next |
| DAG state, acceptance order, reorgs | Planned |
| Mempool | Planned |
| Wallet and keystore | Planned |
| P2P/HTTP node and CLI | Planned |

Signature backends are the pure-Rust `fips204` and `fips205` crates. The crate forbids `unsafe`.
