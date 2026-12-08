//! Compact targets, block work and ASERT (aserti3-2d). Mirrors `halvane/difficulty.py`.

use crate::params::{params, ASERT_HALFLIFE_MS, TARGET_BLOCK_MS};
pub use primitive_types::{U256, U512};

/// 2^255 - 1, the easiest allowed target.
pub fn pow_limit() -> U256 {
    U256::MAX >> 1
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitsError {
    Negative,
    OutOfRange,
}

pub fn bits_to_target(bits: u32) -> Result<U256, BitsError> {
    let exponent = bits >> 24;
    let mantissa = bits & 0x007F_FFFF;
    if bits & 0x0080_0000 != 0 {
        return Err(BitsError::Negative);
    }
    let m = U512::from(mantissa);
    let target = if exponent <= 3 {
        m >> (8 * (3 - exponent))
    } else {
        let shift = 8 * (exponent - 3);
        if shift >= 512 - 24 {
            return Err(BitsError::OutOfRange);
        }
        m << shift
    };
    if target.is_zero() || target > U512::from(pow_limit()) {
        return Err(BitsError::OutOfRange);
    }
    Ok(U256::try_from(target).expect("checked against pow limit"))
}

pub fn target_to_bits(target: U256) -> u32 {
    let mut size = target.bits().div_ceil(8) as u32;
    let mut mantissa = if size <= 3 {
        (target << (8 * (3 - size))).low_u32()
    } else {
        (target >> (8 * (size - 3))).low_u32()
    };
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        size += 1;
    }
    (size << 24) | mantissa
}

/// Expected number of hashes needed to find a block at this target: 2^256 / (target + 1).
pub fn block_work(bits: u32) -> Result<U256, BitsError> {
    let t = U512::from(bits_to_target(bits)?) + U512::one();
    Ok(U256::try_from((U512::one() << 256) / t).expect("work < 2^256 since target >= 1"))
}

pub fn genesis_bits() -> u32 {
    let log2 = params().genesis_target_log2;
    let t = if log2 >= 255 {
        pow_limit()
    } else {
        U256::one() << log2
    };
    target_to_bits(t.min(pow_limit()))
}

pub fn anchor_target() -> U256 {
    bits_to_target(genesis_bits()).expect("genesis bits are valid")
}

/// Truncating division, like the aserti3-2d reference (Python's `_trunc_div`).
fn trunc_div(a: i128, b: i128) -> i128 {
    a / b // Rust integer division already truncates toward zero
}

/// Target for a block with this DAA score whose selected parent has this timestamp.
pub fn asert_target(selected_parent_time_ms: u64, daa_score: u64) -> U256 {
    let ideal = i128::from(TARGET_BLOCK_MS);
    let time_delta = selected_parent_time_ms as i128 - params().genesis_time_ms as i128 + ideal;
    let exponent = trunc_div(
        (time_delta - ideal * daa_score as i128) * 65536,
        i128::from(ASERT_HALFLIFE_MS),
    );
    let mut shifts = exponent >> 16; // arithmetic shift = floor, as in Python
    let frac = (exponent & 0xFFFF) as u128;
    let poly = (195_766_423_245_049u128 * frac
        + 971_821_376u128 * frac * frac
        + 5_127u128 * frac * frac * frac
        + (1u128 << 47))
        >> 48;
    let factor = 65_536u128 + poly;
    let mut target = U512::from(anchor_target()) * U512::from(factor);
    shifts -= 16;
    let limit = U512::from(pow_limit());
    if shifts > 0 {
        if target.bits() as i128 + shifts > 511 {
            return pow_limit(); // Python's unbounded int would exceed the limit and be clamped
        }
        target <<= shifts as usize;
    } else if -shifts >= 512 {
        target = U512::zero();
    } else {
        target >>= (-shifts) as usize;
    }
    let target = target.min(limit).max(U512::one());
    U256::try_from(target).expect("clamped to pow limit")
}

pub fn asert_bits(selected_parent_time_ms: u64, daa_score: u64) -> u32 {
    target_to_bits(asert_target(selected_parent_time_ms, daa_score))
}
