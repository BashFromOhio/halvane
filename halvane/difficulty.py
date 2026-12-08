"""Difficulty: compact targets, block work and ASERT (aserti3-2d).

ASERT ("absolutely scheduled exponentially rising targets") has run on Bitcoin Cash since 2020.
Each block's target depends only on how far the network is ahead of or behind an absolute
schedule anchored at genesis. Targets double or halve for every half-life of drift. That
removes the oscillations of window-based algorithms and responds within minutes.

In the blockDAG, "height" is the DAA score: the number of blocks in a block's past. It counts
every block, blue or red, so the schedule tracks the network's total block rate.
"""
from . import params


def bits_to_target(bits: int) -> int:
    exponent, mantissa = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("negative target")
    target = mantissa >> (8 * (3 - exponent)) if exponent <= 3 else mantissa << (8 * (exponent - 3))
    if not 0 < target <= params.POW_LIMIT:
        raise ValueError("target out of range")
    return target


def target_to_bits(target: int) -> int:
    size = (target.bit_length() + 7) // 8
    mantissa = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if mantissa & 0x00800000:
        mantissa >>= 8
        size += 1
    return (size << 24) | mantissa


def block_work(bits: int) -> int:
    """Expected number of hashes needed to find a block at this target."""
    return (1 << 256) // (bits_to_target(bits) + 1)


GENESIS_BITS = target_to_bits(min(1 << params.GENESIS_TARGET_LOG2, params.POW_LIMIT))
ANCHOR_TARGET = bits_to_target(GENESIS_BITS)


def _trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def asert_target(selected_parent_time_ms: int, daa_score: int) -> int:
    """Target for a block with this DAA score whose selected parent has this timestamp.

    Integer arithmetic identical to the aserti3-2d reference: a 16.16 fixed-point exponent and
    a cubic approximation of 2^x on the fractional part.
    """
    ideal = params.TARGET_BLOCK_MS
    time_delta = selected_parent_time_ms - params.GENESIS_TIME_MS + ideal   # anchor's parent time = genesis - ideal
    exponent = _trunc_div((time_delta - ideal * daa_score) * 65536, params.ASERT_HALFLIFE_MS)
    shifts = exponent >> 16
    frac = exponent & 0xFFFF
    factor = 65536 + ((195766423245049 * frac + 971821376 * frac * frac
                       + 5127 * frac * frac * frac + (1 << 47)) >> 48)
    target = ANCHOR_TARGET * factor
    shifts -= 16
    target = target << shifts if shifts > 0 else target >> -shifts
    return max(1, min(target, params.POW_LIMIT))


def asert_bits(selected_parent_time_ms: int, daa_score: int) -> int:
    return target_to_bits(asert_target(selected_parent_time_ms, daa_score))
