//! Consensus and policy parameters. Mirrors `halvane/params.py`.
//!
//! Setting `HALVANE_GENESIS_TIME_MS` or `HALVANE_GENESIS_TARGET_LOG2` selects a private devnet
//! with its own genesis block and chain ID, exactly as the Python node does.

use crate::encoding::varint;
use std::sync::OnceLock;

pub const HRP: &str = "thlv";
pub const GENESIS_MESSAGE: &[u8] = b"Same rules. New lock. Halvane testnet, 2026-12-03.";

// money
pub const COIN: u64 = 100_000_000;
pub const MAX_SUPPLY: u64 = 21_000_000 * COIN;
pub const HALVING_INTERVAL: u64 = 126_230_400;
pub const INITIAL_SUBSIDY: u64 = 8_318_123;

// blockDAG (GHOSTDAG)
pub const TARGET_BLOCK_MS: i64 = 1_000;
pub const GHOSTDAG_K: u64 = 18;
pub const MAX_BLOCK_PARENTS: usize = 10;
pub const MERGESET_SIZE_LIMIT: usize = 180;

// difficulty (ASERT, aserti3-2d)
pub const ASERT_HALFLIFE_MS: i64 = 3_600_000;
pub const MTP_WINDOW: usize = 11;
pub const MAX_FUTURE_MS: u64 = 120_000;

// sizes
pub const MAX_BLOCK_BYTES: usize = 125_000;
pub const MAX_TX_BYTES: usize = 16_000;
pub const MAX_MEMO_BYTES: usize = 80;
pub const MAX_BLOCK_TXS: u64 = 2_000;

// policy (not consensus)
pub const MIN_FEE_RATE: u64 = 1;
pub const MEMPOOL_MAX_TXS: usize = 20_000;
pub const MAX_PENDING_PER_SENDER: usize = 64;
pub const ORPHAN_POOL_MAX: usize = 1_000;

const TESTNET_GENESIS_TIME_MS: u64 = 1_796_256_000_000; // 2026-12-03 00:00:00 UTC
const TESTNET_GENESIS_TARGET_LOG2: u32 = 238;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    Testnet,
    Devnet,
}

#[derive(Debug, Clone)]
pub struct Params {
    pub network: Network,
    pub genesis_time_ms: u64,
    pub genesis_target_log2: u32,
    pub chain_id: Vec<u8>,
    /// varint(len(chain_id)) || chain_id, prefixed to every block hash and sighash.
    pub chain_id_prefix: Vec<u8>,
}

impl Params {
    pub fn testnet() -> Self {
        Self::build(
            Network::Testnet,
            TESTNET_GENESIS_TIME_MS,
            TESTNET_GENESIS_TARGET_LOG2,
        )
    }

    pub fn devnet(genesis_time_ms: u64, genesis_target_log2: u32) -> Self {
        Self::build(Network::Devnet, genesis_time_ms, genesis_target_log2)
    }

    fn build(network: Network, genesis_time_ms: u64, genesis_target_log2: u32) -> Self {
        let chain_id = match network {
            Network::Testnet => b"halvane-testnet-v3".to_vec(),
            Network::Devnet => {
                format!("halvane-devnet-v3:{genesis_time_ms}:{genesis_target_log2}").into_bytes()
            }
        };
        let mut chain_id_prefix = varint(chain_id.len() as u64);
        chain_id_prefix.extend_from_slice(&chain_id);
        Self {
            network,
            genesis_time_ms,
            genesis_target_log2,
            chain_id,
            chain_id_prefix,
        }
    }

    fn from_env() -> Self {
        let t = std::env::var("HALVANE_GENESIS_TIME_MS")
            .ok()
            .filter(|s| !s.is_empty());
        let l = std::env::var("HALVANE_GENESIS_TARGET_LOG2")
            .ok()
            .filter(|s| !s.is_empty());
        if t.is_none() && l.is_none() {
            return Self::testnet();
        }
        let time = t.map_or(TESTNET_GENESIS_TIME_MS, |s| {
            s.parse().expect("HALVANE_GENESIS_TIME_MS")
        });
        let log2 = l.map_or(TESTNET_GENESIS_TARGET_LOG2, |s| {
            s.parse().expect("HALVANE_GENESIS_TARGET_LOG2")
        });
        Self::devnet(time, log2)
    }
}

/// Process-wide parameters, read from the environment once.
pub fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(Params::from_env)
}
