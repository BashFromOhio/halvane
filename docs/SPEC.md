# Halvane Protocol Specification (testnet v0.3)

Status: draft. Parameters may change before mainnet. After mainnet, any change requires a public proposal. Values are in `halvane/params.py`.

## 1. Primitives

| Purpose | Algorithm | Reference |
|---|---|---|
| Signatures (default) | ML-DSA-44 | NIST FIPS 204 |
| Signatures (optional) | ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128s | FIPS 204, FIPS 205 |
| Reserved | FN-DSA-512 (0x21), FN-DSA-1024 (0x22) | FIPS 206, once published |
| Hashing, PoW, Merkle | SHA3-256 with domain tags | FIPS 202 |
| Addresses | Bech32m | BIP-350 |
| Recovery phrase | BIP-39, 256-bit entropy | BIP-39 |

**Tagged hash:** `H_tag(x) = SHA3-256(len(tag) ‖ tag ‖ x)`. Every hash in the protocol uses a distinct tag (`HLV/txid`, `HLV/block`, ...).

**Signature context:** every signature is made under the FIPS 204/205 context string `HLV/tx/v1` over `H_HLV/sighash(chain_id ‖ body)`.

## 2. Encoding

Integers are fixed little-endian or unsigned LEB128 varints. Decoding rejects non-minimal varints, truncation and trailing bytes.

**Transaction (v1)**
```
body    : u8 version=1 | sender[33] | recipient[33] | varint amount | varint fee | varint nonce | bytes memo (≤80)
witness : u8 key_mode (0 registered, 1 included) | u8 scheme_id | pubkey (if included, scheme length) | bytes signature
txid = H_HLV/txid(body)        wtxid = H_HLV/wtxid(body ‖ witness)
```

**Header (v1)**
```
u8 version=1 | u8 n | parents[32]·n (strictly ascending, 1 ≤ n ≤ 10) | u64 timestamp_ms | u32 bits |
tx_root[32] | witness_root[32] | miner[33] | u64 nonce
block hash = PoW hash = H_HLV/block(chain_id ‖ header)
```

**Merkle root:** leaves are `H_merkle-leaf(id)` and nodes are `H_merkle-node(l ‖ r)`. An unpaired node is promoted unchanged. The root is `H_merkle-root(varint(count) ‖ top)`.

## 3. Addresses and keys

```
payload  = 0x01 ‖ H_HLV/key(scheme_id ‖ public_key)        (33 bytes, version 1)
address  = bech32m("thlv" testnet | "hlv" mainnet, payload) lowercase only
seed32   = HMAC-SHA3-256("Halvane key seed v2", BIP39_seed(mnemonic, passphrase) ‖ scheme_id ‖ uint32_be(account))
ML-DSA   : (pk, sk) = KeyGen_internal(seed32)                FIPS 204 §6.1
SLH-DSA  : m = SHAKE256("HLV/slh-dsa-seed" ‖ seed32, 48); keygen_internal(m[0:16], m[16:32], m[32:48])   FIPS 205
```

## 4. Money

- 1 HLVN = 10⁸ vanes. The hard cap is 21,000,000 HLVN.
- Subsidy for a **blue** block = `8,318,123 >> (daa_score // 126,230,400)` vanes. That's 0.08318123 HLVN, halving about every 4 years at 1 block per second. Total issuance comes to 20,999,979.67 HLVN.
- Red blocks receive no subsidy, and their fees go to the merging block.
- Genesis has no transactions. There is no premine.

## 5. BlockDAG consensus (GHOSTDAG)

- k = 18, target 1 block per second, max 10 parents, mergeset ≤ 180 blocks (including the selected parent).
- The selected parent is the parent with the highest blue work (ties broken by hash). Coloring follows the k-cluster rule, exactly as in rusty-kaspa (`tests/vectors`).
- `daa_score(B) = daa_score(SP) + |mergeset(B)|`, the number of blocks in B's past.
- Parents must be pairwise non-ancestors.
- **Acceptance order:** for each block C on the virtual selected chain, its selected parent comes first, then its other mergeset blocks by ascending blue work. Each transaction in each of those blocks is applied if its key is valid (included and matching the address, or registered), its nonce equals the account nonce and the balance covers amount plus fee. Otherwise it is skipped.
- **Virtual block:** its parents are the tips with the most blue work, up to 10, trimmed to respect the mergeset limit. Account state is the state after the virtual block's acceptance.

## 6. Difficulty (ASERT)

```
time_delta = ts(SP) − GENESIS_TIME + 1000
exponent   = trunc((time_delta − 1000·daa_score(B)) · 65536 / 3,600,000)
target     = aserti3-2d(anchor = genesis target, exponent)   clamped to [1, 2^255 − 1]
```

## 7. Block validity

The following are checked when a block arrives:
- Version and parents rules.
- Proof of work against `bits`.
- Size ≤ 125,000 bytes and at most 2,000 transactions.
- No duplicate txids.
- Both Merkle roots.
- Every transaction is well-formed.
- Every included-key signature is valid.
- Parents form an antichain.
- Mergeset ≤ 180.
- `bits` equals ASERT.
- Timestamp > median of the last 11 selected-chain timestamps, and ≤ now + 120 s.

## 8. Policy (not consensus)

- Minimum fee: 1 vane per byte.
- Mempool holds up to 20,000 transactions and 64 pending per sender.
- Replace-by-fee requires a higher fee and a higher fee rate.
- Templates are filled by fee rate, respecting each sender's nonce order.
