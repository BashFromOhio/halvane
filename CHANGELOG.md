# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-03

### Changed
- **Consensus is now a GHOSTDAG blockDAG** at 1 block per second (k = 18, up to 10 parents, mergeset limit 180). Parallel blocks are merged instead of orphaned. The implementation reproduces Kaspa's six reference test DAGs.
- **Default signature scheme is ML-DSA-44** (was ML-DSA-65). It's a final NIST standard with the smallest lattice key plus signature (3,732 bytes).
- **Difficulty uses ASERT (aserti3-2d)** with full compact targets. It replaces the ±1-bit retarget.
- **Compact canonical binary encoding** replaces JSON. A typical transaction is 2,499 bytes instead of 10,664.
- **Emission keeps 21M and four-year halvings:** 0.08318123 HLVN per blue block, halving every 126,230,400 blocks.
- Signing and verification run on a Rust FIPS 204/205 backend, 57x faster to verify than v0.2's pure-Python code.

### Added
- Crypto agility: scheme IDs with ML-DSA-44/65/87 and SLH-DSA-SHAKE-128s active and FN-DSA-512/1024 reserved. Addresses commit to (scheme, key).
- Public-key registration on first spend. Later transactions omit the key (−1,312 bytes).
- Witness-segregated txids (non-malleable), with a witness Merkle root in the header.
- Deterministic SLH-DSA key derivation from the recovery phrase (FIPS 205 keygen_internal).
- Fee-rate mempool with nonce chains, replace-by-fee and eviction.
- Orphan-block resolution, paged sync, append-only block storage.
- Explorer with a live DAG view, plus `halvane schemes` and `halvane bench`.
- 75 tests, including fuzzed arrival-order determinism, reorg replay and a multi-node HTTP network.

## [0.2.0] - 2026-12-03

### Added
- Bech32m (BIP-350) addresses over the full 32-byte SHA3-256 public-key hash, with typo detection
- BIP-39 24-word recovery phrases and deterministic ML-DSA-65 keys (FIPS 204 seed-based key generation)
- Encrypted keystore (scrypt + AES-256-GCM, file mode 0600)
- `restore-wallet` and `faucet` commands, plus an optional testnet faucet on nodes (one claim per address and per IP)
- Mempool size and transaction size limits
- CI, linting, security policy, contributing guide, protocol spec and launch plan

### Changed
- Project renamed to Halvane (HLVN). The chain ID is now `halvane-testnet-1`.
- Nodes bind to 127.0.0.1 by default, and `/mine` only answers local requests.

## [0.1.0] - 2026-12-03

### Added
- First prototype: ML-DSA-65 signatures, SHA3-256 proof of work, node, CLI and explorer
