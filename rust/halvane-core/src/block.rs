//! Block headers, blocks, Merkle commitments and proof of work. Mirrors `halvane/block.py`.
//!
//! ```text
//! u8 version | u8 n_parents | parents[32]*n | u64 timestamp_ms | u32 bits |
//! tx_root[32] | witness_root[32] | miner[33] | u64 nonce
//! ```
//! Block hash = SHA3("HLV/block" | chain ID | header).

use crate::address::{Payload, ADDRESS_PAYLOAD_LEN};
use crate::difficulty::{bits_to_target, genesis_bits, U256};
use crate::encoding::{varint, DecodeError, Reader, Writer};
use crate::hash::{tagged_hash, Hash, TaggedHasher};
use crate::params::{params, GENESIS_MESSAGE, MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_TX_BYTES};
use crate::tx::Transaction;

pub const BLOCK_VERSION: u8 = 1;
pub const NULL_MINER: Payload = [0u8; ADDRESS_PAYLOAD_LEN];

/// Domain-separated leaves and nodes, an unpaired node promoted unchanged (no duplication,
/// avoiding CVE-2012-2459), and the leaf count bound into the root.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    let mut layer: Vec<Hash> = leaves
        .iter()
        .map(|x| tagged_hash("HLV/merkle-leaf", &[x]))
        .collect();
    let count = layer.len() as u64;
    while layer.len() > 1 {
        let mut next: Vec<Hash> = layer
            .chunks_exact(2)
            .map(|p| tagged_hash("HLV/merkle-node", &[&p[0], &p[1]]))
            .collect();
        if layer.len() % 2 == 1 {
            next.push(*layer.last().unwrap());
        }
        layer = next;
    }
    let top = layer.first().copied().unwrap_or([0u8; 32]);
    tagged_hash("HLV/merkle-root", &[&varint(count), &top])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub parents: Vec<Hash>,
    pub timestamp_ms: u64,
    pub bits: u32,
    pub tx_root: Hash,
    pub witness_root: Hash,
    pub miner: Payload,
    pub nonce: u64,
}

impl Header {
    /// Everything except the nonce.
    pub fn prefix(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.version).u8(self.parents.len() as u8);
        for p in &self.parents {
            w.raw(p);
        }
        w.u64(self.timestamp_ms)
            .u32(self.bits)
            .raw(&self.tx_root)
            .raw(&self.witness_root)
            .raw(&self.miner);
        w.finish()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.prefix();
        b.extend_from_slice(&self.nonce.to_le_bytes());
        b
    }

    pub fn hash(&self) -> Hash {
        tagged_hash("HLV/block", &[&params().chain_id_prefix, &self.encode()])
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != BLOCK_VERSION {
            return Err(DecodeError::Invalid("unsupported block version"));
        }
        let n = r.u8()?;
        let parents = (0..n).map(|_| r.array::<32>()).collect::<Result<_, _>>()?;
        Ok(Self {
            version,
            parents,
            timestamp_ms: r.u64()?,
            bits: r.u32()?,
            tx_root: r.array()?,
            witness_root: r.array()?,
            miner: r.array()?,
            nonce: r.u64()?,
        })
    }

    pub fn meets_target(&self) -> bool {
        match bits_to_target(self.bits) {
            Ok(t) => U256::from_big_endian(&self.hash()) <= t,
            Err(_) => false,
        }
    }

    /// Search nonces `start..start+max_iters`. The hasher is pre-loaded with everything but the
    /// nonce. Returns true and sets the nonce on success.
    pub fn mine(&mut self, start_nonce: u64, max_iters: u64) -> bool {
        let Ok(target) = bits_to_target(self.bits) else {
            return false;
        };
        let mut base = TaggedHasher::new("HLV/block");
        base.update(&params().chain_id_prefix)
            .update(&self.prefix());
        let end = start_nonce.saturating_add(max_iters);
        let mut nonce = start_nonce;
        while nonce < end {
            let mut h = base.clone();
            h.update(&nonce.to_le_bytes());
            if U256::from_big_endian(&h.finish()) <= target {
                self.nonce = nonce;
                return true;
            }
            nonce += 1;
        }
        self.nonce = nonce;
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub txs: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.header.encode()).varint(self.txs.len() as u64);
        for tx in &self.txs {
            w.var_bytes(&tx.encode());
        }
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if data.len() > MAX_BLOCK_BYTES {
            return Err(DecodeError::Invalid("block too large"));
        }
        let mut r = Reader::new(data);
        let header = Header::read(&mut r)?;
        let n = r.varint()?;
        if n > MAX_BLOCK_TXS {
            return Err(DecodeError::Invalid("too many transactions"));
        }
        let txs = (0..n)
            .map(|_| Transaction::decode(r.var_bytes(MAX_TX_BYTES)?))
            .collect::<Result<_, _>>()?;
        r.done()?;
        Ok(Self { header, txs })
    }
}

pub fn build_header(
    parents: &[Hash],
    timestamp_ms: u64,
    bits: u32,
    txs: &[Transaction],
    miner: Payload,
) -> Header {
    let mut parents = parents.to_vec();
    parents.sort();
    let txids: Vec<Hash> = txs.iter().map(Transaction::txid).collect();
    let wtxids: Vec<Hash> = txs.iter().map(Transaction::wtxid).collect();
    Header {
        version: BLOCK_VERSION,
        parents,
        timestamp_ms,
        bits,
        tx_root: merkle_root(&txids),
        witness_root: merkle_root(&wtxids),
        miner,
        nonce: 0,
    }
}

/// Hard-coded, never mined. tx_root commits to the genesis message instead of transactions.
pub fn genesis_block() -> Block {
    Block {
        header: Header {
            version: BLOCK_VERSION,
            parents: vec![],
            timestamp_ms: params().genesis_time_ms,
            bits: genesis_bits(),
            tx_root: tagged_hash("HLV/genesis", &[GENESIS_MESSAGE]),
            witness_root: merkle_root(&[]),
            miner: NULL_MINER,
            nonce: 0,
        },
        txs: vec![],
    }
}
