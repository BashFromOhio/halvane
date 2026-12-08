# Design decisions (v0.3)

Each decision lists the alternatives considered and the evidence. All measurements come from `halvane bench` on the reference machine.

## 1. Default signature: ML-DSA-44

| Scheme | Key + signature | Verify (measured) | Status |
|---|---|---|---|
| ML-DSA-44 | 3,732 B | 174 µs | NIST FIPS 204, final |
| ML-DSA-65 (v0.2) | 5,261 B | 210 µs | final |
| ML-DSA-87 | 7,219 B | 367 µs | final |
| SLH-DSA-SHAKE-128s | 7,888 B | 1,596 µs | NIST FIPS 205, final |
| Falcon-512 / FN-DSA-512 | 1,563 B | n/a | FIPS 206 draft, expected late 2026 / early 2027 |

- **Why ML-DSA-44:** it's the smallest finalized option. It uses integer-only arithmetic, so constant-time implementations are straightforward. It also has interoperable implementations: two independent ones agree in our tests.
- **Why not Falcon yet:** its standard isn't final, and FN-DSA is not compatible with round-3 Falcon. Signing also needs floating-point arithmetic, which makes side-channel protection harder. IDs 0x21/0x22 are reserved so it can be activated once FIPS 206 is published.
- **Why offer SLH-DSA:** its security rests only on hash functions. That's the conservative choice Bitcoin researchers favour (Blockstream's SHRINCS work; Heilman's algorithm-agility proposal pairing a fast scheme with SLH-DSA as a hedge) and that Ethereum's lean consensus uses (leanXMSS). Halvane users can keep long-term savings in an SLH-DSA "vault" address. If lattice cryptanalysis ever advances, those coins are unaffected.

## 2. Crypto agility

Addresses commit to `(scheme_id, public_key)` and every transaction names its scheme. Activating a new scheme is a soft change, and no existing coin has to move. That's a lesson from Bitcoin, where adding post-quantum signatures requires new output types and a coordinated migration (BIP-360).

## 3. Size reductions

| Step | Typical transaction |
|---|---|
| v0.2: JSON + hex, ML-DSA-65 | 10,664 B |
| Binary canonical encoding | 5,340 B |
| ML-DSA-44 | 3,811 B |
| Key registration (key omitted after first spend) | **2,499 B** |

**Not yet:** lattice signature aggregation (LaBRADOR, roughly 74 KB for 10,000 Falcon signatures) and SNARK aggregation (Ethereum's leanVM) are promising but still research. Witness-segregated txids and a separate witness root keep the door open to pruning or aggregating signatures later without changing transaction IDs.

## 4. Consensus: GHOSTDAG blockDAG

Bitcoin keeps blocks 10 minutes apart to avoid orphans, which caps throughput at about 7 transactions per second. GHOSTDAG merges parallel blocks instead and orders them by blue work. Kaspa has run it in production since 2021, and at 10 blocks per second since the May 2025 Crescendo hard fork, with peaks above 5,000 transactions per second.

Halvane starts at 1 block per second with k = 18 (Kaspa's original parameters), because the reference node is Python with HTTP relay. With 125 KB blocks that gives about 49 ML-DSA-44 transactions per second. A production node at Kaspa's 10 blocks per second would give about 490.

**Next:** DAGKNIGHT (parameterless, adapts to real latency) once Kaspa's deployment proves it out.

## 5. Difficulty: ASERT

ASERT was chosen over window-based retargeting (Bitcoin's 2016-block rule, or v0.2's ±1-bit rule). The target is a closed-form function of how far the network is ahead of or behind an absolute schedule, so it doesn't oscillate. It has been battle-tested on Bitcoin Cash since November 2020. In the DAG the "height" is the DAA score, which counts every block, blue or red.

## 6. Account model with registered keys

The account model keeps registration simple, because the key is stored once per address. A nonce provides replay protection, and the chain ID is bound into every signature. In a DAG, conflicting transactions in parallel blocks are resolved by consensus order. The first valid one wins and later ones are skipped, which the tests verify.

## Sources

- NIST FIPS 204 / 205; FIPS 206 status: NIST PQC forum and CSRC presentation (2025)
- Blockstream Research, "Hash-based Signature Schemes for Bitcoin" (ePrint 2025/2203) and OP_CHECKSHRINCS
- Heilman, "Algorithm Agility for Bitcoin" (bitcoin-dev, Feb 2026)
- Ethereum Foundation, leanSig (ePrint 2025/1332), pq.ethereum.org
- Aardal et al., "Aggregating Falcon Signatures with LaBRADOR" (ePrint 2024/311); ethresear.ch benchmarks
- Sompolinsky, Wyborski, Zohar, "PHANTOM GHOSTDAG" (ePrint 2018/104); rusty-kaspa
- Bitcoin Cash Node, "ASERT Difficulty Adjustment Algorithm (aserti3-2d)" (2020)
- "Evaluating Post-Quantum and Hybrid Signatures for Blockchains" (arXiv 2611.34229)
