//! Canonical binary encoding for everything that is hashed, signed or relayed.
//!
//! Integers are fixed-width little-endian or unsigned LEB128 varints. Decoding is strict:
//! non-minimal varints, truncated data and trailing bytes are all rejected, so every object
//! has exactly one valid encoding. Mirrors `halvane/encoding.py`.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    UnexpectedEnd,
    NonMinimalVarint,
    VarintOverflow,
    VarintTooLong,
    FieldTooLong,
    TrailingBytes,
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd => f.write_str("unexpected end of data"),
            Self::NonMinimalVarint => f.write_str("non-minimal varint"),
            Self::VarintOverflow => f.write_str("varint overflow"),
            Self::VarintTooLong => f.write_str("varint too long"),
            Self::FieldTooLong => f.write_str("field too long"),
            Self::TrailingBytes => f.write_str("trailing bytes"),
            Self::Invalid(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Unsigned LEB128 encoding of `n`.
pub fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let byte = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            return out;
        }
    }
}

#[derive(Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn varint(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&varint(v));
        self
    }
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }
    pub fn var_bytes(&mut self, b: &[u8]) -> &mut Self {
        self.varint(b.len() as u64);
        self.raw(b)
    }
    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::UnexpectedEnd)?;
        if end > self.data.len() {
            return Err(DecodeError::UnexpectedEnd);
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub fn varint(&mut self) -> Result<u64, DecodeError> {
        let mut result: u128 = 0;
        let mut shift = 0u32;
        for i in 0..10 {
            let byte = self.u8()?;
            result |= u128::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && i > 0 {
                    return Err(DecodeError::NonMinimalVarint);
                }
                return u64::try_from(result).map_err(|_| DecodeError::VarintOverflow);
            }
            shift += 7;
        }
        Err(DecodeError::VarintTooLong)
    }

    pub fn var_bytes(&mut self, max_len: usize) -> Result<&'a [u8], DecodeError> {
        let n = self.varint()?;
        if n > max_len as u64 {
            return Err(DecodeError::FieldTooLong);
        }
        self.take(n as usize)
    }

    pub fn done(&self) -> Result<(), DecodeError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}
