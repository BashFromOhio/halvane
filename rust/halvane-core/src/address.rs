//! Bech32m (BIP-350) addresses. Mirrors the address code in `halvane/crypto.py`.
//!
//! v1 payload (33 bytes) = 0x01 || tagged_hash("HLV/key", scheme_id || public_key).

use crate::hash::tagged_hash;
use crate::params::HRP;

pub const ADDRESS_VERSION: u8 = 1;
pub const ADDRESS_PAYLOAD_LEN: usize = 33;
pub type Payload = [u8; ADDRESS_PAYLOAD_LEN];

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2BC8_30A3;

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3B6A_57B2,
        0x2650_8E6D,
        0x1EA1_19FA,
        0x3D42_33DD,
        0x2A14_62B3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01FF_FFFF) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let b = hrp.as_bytes();
    let mut v: Vec<u8> = b.iter().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(b.iter().map(|c| c & 31));
    v
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::new();
    for &b in data {
        acc = (acc << from) | u32::from(b);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
        acc &= (1 << bits) - 1; // keep only unread bits (Python's int is unbounded)
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

pub fn bech32m_encode(hrp: &str, payload: &[u8]) -> String {
    let data = convert_bits(payload, 8, 5, true).expect("padding never fails");
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let pm = polymod(values) ^ BECH32M_CONST;
    let mut s = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    s.push_str(hrp);
    s.push('1');
    for d in &data {
        s.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

/// `(hrp, payload)`, or None. Only the canonical lowercase spelling is accepted.
pub fn bech32m_decode(addr: &str) -> Option<(String, Vec<u8>)> {
    if addr.len() > 120 || !addr.is_ascii() || addr != addr.to_ascii_lowercase() {
        return None;
    }
    let pos = addr.rfind('1')?;
    if pos < 1 || pos + 7 > addr.len() {
        return None;
    }
    let (hrp, rest) = (&addr[..pos], &addr[pos + 1..]);
    let data: Vec<u8> = rest
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    if polymod(values) != BECH32M_CONST {
        return None;
    }
    let payload = convert_bits(&data[..data.len() - 6], 5, 8, false)?;
    Some((hrp.to_string(), payload))
}

pub fn address_payload(scheme_id: u8, public_key: &[u8]) -> Payload {
    let mut out = [0u8; ADDRESS_PAYLOAD_LEN];
    out[0] = ADDRESS_VERSION;
    out[1..].copy_from_slice(&tagged_hash("HLV/key", &[&[scheme_id], public_key]));
    out
}

pub fn is_address_payload(p: &[u8]) -> bool {
    p.len() == ADDRESS_PAYLOAD_LEN && p[0] == ADDRESS_VERSION
}

pub fn encode_address(payload: &[u8]) -> String {
    bech32m_encode(HRP, payload)
}

pub fn decode_address(addr: &str) -> Option<Payload> {
    let (hrp, payload) = bech32m_decode(addr)?;
    if hrp != HRP || !is_address_payload(&payload) {
        return None;
    }
    payload.try_into().ok()
}
