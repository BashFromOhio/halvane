//! Signature-scheme registry (crypto agility). Mirrors the scheme table in `halvane/crypto.py`.
//!
//! Every key carries a one-byte scheme ID. Backends: `fips204` (ML-DSA, FIPS 204) and `fips205`
//! (SLH-DSA, FIPS 205), both pure Rust. All signatures use the FIPS context string `HLV/tx/v1`.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub const SIG_CONTEXT: &[u8] = b"HLV/tx/v1";

pub const ML_DSA_44: u8 = 0x01;
pub const ML_DSA_65: u8 = 0x02;
pub const ML_DSA_87: u8 = 0x03;
pub const SLH_DSA_SHAKE_128S: u8 = 0x11;
pub const FN_DSA_512: u8 = 0x21; // reserved until NIST publishes FIPS 206
pub const FN_DSA_1024: u8 = 0x22;
pub const DEFAULT_SCHEME: u8 = ML_DSA_44;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Lattice,
    Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    pub id: u8,
    pub name: &'static str,
    pub family: Family,
    pub nist_category: u8,
    pub pk_len: usize,
    pub sig_len: usize,
    pub active: bool,
}

pub const SCHEMES: [Scheme; 6] = [
    Scheme {
        id: ML_DSA_44,
        name: "ML-DSA-44",
        family: Family::Lattice,
        nist_category: 2,
        pk_len: 1312,
        sig_len: 2420,
        active: true,
    },
    Scheme {
        id: ML_DSA_65,
        name: "ML-DSA-65",
        family: Family::Lattice,
        nist_category: 3,
        pk_len: 1952,
        sig_len: 3309,
        active: true,
    },
    Scheme {
        id: ML_DSA_87,
        name: "ML-DSA-87",
        family: Family::Lattice,
        nist_category: 5,
        pk_len: 2592,
        sig_len: 4627,
        active: true,
    },
    Scheme {
        id: SLH_DSA_SHAKE_128S,
        name: "SLH-DSA-SHAKE-128s",
        family: Family::Hash,
        nist_category: 1,
        pk_len: 32,
        sig_len: 7856,
        active: true,
    },
    Scheme {
        id: FN_DSA_512,
        name: "FN-DSA-512",
        family: Family::Lattice,
        nist_category: 1,
        pk_len: 897,
        sig_len: 666,
        active: false,
    },
    Scheme {
        id: FN_DSA_1024,
        name: "FN-DSA-1024",
        family: Family::Lattice,
        nist_category: 5,
        pk_len: 1793,
        sig_len: 1280,
        active: false,
    },
];

/// The scheme with this ID, if it exists and is active.
pub fn get_scheme(id: u8) -> Option<&'static Scheme> {
    SCHEMES.iter().find(|s| s.id == id && s.active)
}

pub fn scheme_by_name(name: &str) -> Option<&'static Scheme> {
    SCHEMES
        .iter()
        .find(|s| s.active && s.name.eq_ignore_ascii_case(name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigError {
    UnknownScheme,
    BadKey,
    Backend(&'static str),
}

macro_rules! ml_dsa {
    ($m:ident) => {
        pub mod $m {
            use super::{SigError, SIG_CONTEXT};
            use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

            pub fn keygen(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
                let (pk, sk) = fips204::$m::KG::keygen_from_seed(seed);
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, SigError> {
                let arr = sk.try_into().map_err(|_| SigError::BadKey)?;
                let sk =
                    fips204::$m::PrivateKey::try_from_bytes(arr).map_err(|_| SigError::BadKey)?;
                Ok(sk
                    .try_sign(msg, SIG_CONTEXT)
                    .map_err(SigError::Backend)?
                    .to_vec())
            }
            pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
                    return false;
                };
                match fips204::$m::PublicKey::try_from_bytes(pk) {
                    Ok(pk) => pk.verify(msg, &sig, SIG_CONTEXT),
                    Err(_) => false,
                }
            }
        }
    };
}

ml_dsa!(ml_dsa_44);
ml_dsa!(ml_dsa_65);
ml_dsa!(ml_dsa_87);

pub mod slh_dsa_shake_128s {
    use super::{SigError, SIG_CONTEXT};
    use fips205::traits::{KeyGen, SerDes, Signer, Verifier};

    pub fn keygen(material: &[u8; 48]) -> (Vec<u8>, Vec<u8>) {
        let part = |i: usize| -> [u8; 16] { material[16 * i..16 * (i + 1)].try_into().unwrap() };
        let (pk, sk) =
            fips205::slh_dsa_shake_128s::KG::keygen_from_seed(&part(0), &part(1), &part(2));
        (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
    }
    pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, SigError> {
        let arr = sk.try_into().map_err(|_| SigError::BadKey)?;
        let sk = fips205::slh_dsa_shake_128s::PrivateKey::try_from_bytes(arr)
            .map_err(|_| SigError::BadKey)?;
        Ok(sk
            .try_sign(msg, SIG_CONTEXT, true)
            .map_err(SigError::Backend)?
            .to_vec())
    }
    pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
            return false;
        };
        match fips205::slh_dsa_shake_128s::PublicKey::try_from_bytes(pk) {
            Ok(pk) => pk.verify(msg, &sig, SIG_CONTEXT),
            Err(_) => false,
        }
    }
}

/// Deterministic key pair `(public_key, secret_key)` from a 32-byte seed, identical to the
/// Python wallet's derivation.
pub fn keygen(scheme_id: u8, seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), SigError> {
    match scheme_id {
        ML_DSA_44 => Ok(ml_dsa_44::keygen(seed)),
        ML_DSA_65 => Ok(ml_dsa_65::keygen(seed)),
        ML_DSA_87 => Ok(ml_dsa_87::keygen(seed)),
        SLH_DSA_SHAKE_128S => {
            let mut x = Shake256::default();
            x.update(b"HLV/slh-dsa-seed");
            x.update(seed);
            let mut material = [0u8; 48];
            x.finalize_xof().read(&mut material);
            Ok(slh_dsa_shake_128s::keygen(&material))
        }
        _ => Err(SigError::UnknownScheme),
    }
}

pub fn sign(scheme_id: u8, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, SigError> {
    match scheme_id {
        ML_DSA_44 => ml_dsa_44::sign(secret_key, message),
        ML_DSA_65 => ml_dsa_65::sign(secret_key, message),
        ML_DSA_87 => ml_dsa_87::sign(secret_key, message),
        SLH_DSA_SHAKE_128S => slh_dsa_shake_128s::sign(secret_key, message),
        _ => Err(SigError::UnknownScheme),
    }
}

/// False for inactive schemes, wrong lengths and invalid signatures. Never panics.
pub fn verify(scheme_id: u8, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some(s) = get_scheme(scheme_id) else {
        return false;
    };
    if public_key.len() != s.pk_len || signature.len() != s.sig_len {
        return false;
    }
    match scheme_id {
        ML_DSA_44 => ml_dsa_44::verify(public_key, message, signature),
        ML_DSA_65 => ml_dsa_65::verify(public_key, message, signature),
        ML_DSA_87 => ml_dsa_87::verify(public_key, message, signature),
        SLH_DSA_SHAKE_128S => slh_dsa_shake_128s::verify(public_key, message, signature),
        _ => false,
    }
}
