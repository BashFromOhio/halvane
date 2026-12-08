//! Transactions: compact canonical encoding, identifiers and stateless checks.
//! Mirrors `halvane/tx.py`.
//!
//! ```text
//! body     u8 version | sender[33] | recipient[33] | varint amount | varint fee | varint nonce | bytes memo
//! witness  u8 key_mode | u8 scheme_id | [public key, only if key_mode = INCLUDED] | bytes signature
//! ```
//! txid excludes the witness (no malleability); wtxid covers everything.

use crate::address::{address_payload, is_address_payload, Payload, ADDRESS_PAYLOAD_LEN};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{tagged_hash, Hash};
use crate::params::{params, MAX_MEMO_BYTES, MAX_SUPPLY, MAX_TX_BYTES};
use crate::sig::{self, get_scheme};
use std::fmt;

pub const TX_VERSION: u8 = 1;
pub const KEY_REGISTERED: u8 = 0;
pub const KEY_INCLUDED: u8 = 1;
pub const MAX_NONCE: u64 = (1 << 63) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxError(pub &'static str);

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for TxError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: u8,
    pub sender: Payload,
    pub recipient: Payload,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
    pub memo: Vec<u8>,
    pub key_mode: u8,
    pub scheme_id: u8,
    pub pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Transaction {
    pub fn body(&self) -> Vec<u8> {
        Writer::new()
            .u8(self.version)
            .raw(&self.sender)
            .raw(&self.recipient)
            .varint(self.amount)
            .varint(self.fee)
            .varint(self.nonce)
            .var_bytes(&self.memo)
            .finish()
    }

    pub fn witness(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.key_mode).u8(self.scheme_id);
        if self.key_mode == KEY_INCLUDED {
            w.raw(&self.pubkey);
        }
        w.var_bytes(&self.signature).finish()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.body();
        b.extend_from_slice(&self.witness());
        b
    }

    pub fn size(&self) -> usize {
        self.encode().len()
    }

    pub fn txid(&self) -> Hash {
        tagged_hash("HLV/txid", &[&self.body()])
    }

    pub fn wtxid(&self) -> Hash {
        tagged_hash("HLV/wtxid", &[&self.body(), &self.witness()])
    }

    pub fn sighash(&self) -> Hash {
        tagged_hash("HLV/sighash", &[&params().chain_id_prefix, &self.body()])
    }

    pub fn sign(&mut self, secret_key: &[u8]) -> Result<(), sig::SigError> {
        self.signature = sig::sign(self.scheme_id, secret_key, &self.sighash())?;
        Ok(())
    }

    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(data);
        let tx = Self::read(&mut r)?;
        r.done()?;
        Ok(tx)
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != TX_VERSION {
            return Err(DecodeError::Invalid("unsupported transaction version"));
        }
        let sender: Payload = r.array::<ADDRESS_PAYLOAD_LEN>()?;
        let recipient: Payload = r.array::<ADDRESS_PAYLOAD_LEN>()?;
        let (amount, fee, nonce) = (r.varint()?, r.varint()?, r.varint()?);
        let memo = r.var_bytes(MAX_MEMO_BYTES)?.to_vec();
        let (key_mode, scheme_id) = (r.u8()?, r.u8()?);
        let scheme = get_scheme(scheme_id)
            .ok_or(DecodeError::Invalid("unknown or inactive signature scheme"))?;
        let pubkey = match key_mode {
            KEY_INCLUDED => r.take(scheme.pk_len)?.to_vec(),
            KEY_REGISTERED => Vec::new(),
            _ => return Err(DecodeError::Invalid("invalid key mode")),
        };
        let signature = r.var_bytes(scheme.sig_len)?.to_vec();
        Ok(Self {
            version,
            sender,
            recipient,
            amount,
            fee,
            nonce,
            memo,
            key_mode,
            scheme_id,
            pubkey,
            signature,
        })
    }

    /// Stateless structure checks (no signature verification).
    pub fn check_form(&self) -> Result<(), TxError> {
        if self.version != TX_VERSION {
            return Err(TxError("unsupported version"));
        }
        if !(is_address_payload(&self.sender) && is_address_payload(&self.recipient)) {
            return Err(TxError("bad address"));
        }
        if !(0 < self.amount && self.amount <= MAX_SUPPLY) {
            return Err(TxError("amount out of range"));
        }
        if self.fee > MAX_SUPPLY {
            return Err(TxError("fee out of range"));
        }
        if self.nonce > MAX_NONCE {
            return Err(TxError("nonce out of range"));
        }
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(TxError("memo too long"));
        }
        let scheme =
            get_scheme(self.scheme_id).ok_or(TxError("unknown or inactive signature scheme"))?;
        match self.key_mode {
            KEY_INCLUDED => {
                if self.pubkey.len() != scheme.pk_len {
                    return Err(TxError("bad public key length"));
                }
                if address_payload(self.scheme_id, &self.pubkey) != self.sender {
                    return Err(TxError("public key does not match sender address"));
                }
            }
            KEY_REGISTERED => {
                if !self.pubkey.is_empty() {
                    return Err(TxError("registered-key transaction must not carry a key"));
                }
            }
            _ => return Err(TxError("invalid key mode")),
        }
        if self.signature.len() != scheme.sig_len {
            return Err(TxError("bad signature length"));
        }
        if self.size() > MAX_TX_BYTES {
            return Err(TxError("transaction too large"));
        }
        Ok(())
    }

    pub fn verify_signature(&self, scheme_id: u8, pubkey: &[u8]) -> bool {
        scheme_id == self.scheme_id
            && sig::verify(scheme_id, pubkey, &self.sighash(), &self.signature)
    }
}
