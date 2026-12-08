//! Halvane consensus primitives in Rust.
//!
//! This crate ports the Python reference node (`halvane/`) one layer at a time. Every value it
//! produces is checked byte for byte against vectors generated from the Python code
//! (`tools/gen_vectors.py` → `rust/vectors/core.json`).
//!
//! Implemented: canonical encoding, tagged hashing, parameters, signature schemes (ML-DSA,
//! SLH-DSA), Bech32m addresses, transactions, Merkle roots, headers, blocks, genesis and
//! difficulty (compact bits, block work, ASERT). Next: GHOSTDAG, DAG state, mempool, node.

#![forbid(unsafe_code)]

pub mod address;
pub mod block;
pub mod difficulty;
pub mod encoding;
pub mod hash;
pub mod params;
pub mod sig;
pub mod tx;
