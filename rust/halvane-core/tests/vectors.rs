//! Byte-for-byte agreement with the Python reference node (rust/vectors/core.json).

use halvane_core::address::{address_payload, decode_address, encode_address};
use halvane_core::block::{merkle_root, Block, Header};
use halvane_core::difficulty::{
    asert_bits, bits_to_target, block_work, genesis_bits, target_to_bits, U256,
};
use halvane_core::encoding::{varint, Reader};
use halvane_core::hash::{sha3, tagged_hash, Hash};
use halvane_core::params::params;
use halvane_core::sig;
use halvane_core::tx::Transaction;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/core.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Value) -> Hash {
    unhex(v).try_into().unwrap()
}

fn u256(v: &Value) -> U256 {
    U256::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

#[test]
fn chain_id() {
    let v = vectors();
    assert_eq!(
        params().chain_id,
        v["chain_id"].as_str().unwrap().as_bytes()
    );
}

#[test]
fn varints() {
    let v = vectors();
    for c in v["varint"].as_array().unwrap() {
        let n = c["n"].as_u64().unwrap();
        let enc = unhex(&c["hex"]);
        assert_eq!(varint(n), enc, "encode {n}");
        let mut r = Reader::new(&enc);
        assert_eq!(r.varint().unwrap(), n);
        r.done().unwrap();
    }
    for bad in v["varint_invalid"].as_array().unwrap() {
        let b = unhex(bad);
        let mut r = Reader::new(&b);
        assert!(r.varint().is_err() || r.done().is_err(), "accepted {bad}");
    }
}

#[test]
fn tagged_hashes() {
    for c in vectors()["tagged_hash"].as_array().unwrap() {
        let parts: Vec<Vec<u8>> = c["parts"].as_array().unwrap().iter().map(unhex).collect();
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        assert_eq!(
            tagged_hash(c["tag"].as_str().unwrap(), &refs),
            h32(&c["hash"])
        );
    }
}

#[test]
fn deterministic_keys_and_addresses() {
    for c in vectors()["keys"].as_array().unwrap() {
        let id = c["scheme_id"].as_u64().unwrap() as u8;
        let seed: [u8; 32] = unhex(&c["seed"]).try_into().unwrap();
        let (pk, _sk) = sig::keygen(id, &seed).unwrap();
        let name = c["name"].as_str().unwrap();
        assert_eq!(pk.len() as u64, c["pk_len"].as_u64().unwrap(), "{name}");
        assert_eq!(
            sha3(&pk),
            h32(&c["pk_sha3"]),
            "{name}: public key differs from Python"
        );
        let payload = address_payload(id, &pk);
        assert_eq!(payload.to_vec(), unhex(&c["payload"]));
        let addr = encode_address(&payload);
        assert_eq!(addr, c["address"].as_str().unwrap());
        assert_eq!(decode_address(&addr), Some(payload));
    }
}

#[test]
fn invalid_addresses_rejected() {
    for a in vectors()["address_invalid"].as_array().unwrap() {
        assert_eq!(decode_address(a.as_str().unwrap()), None, "accepted {a}");
    }
}

#[test]
fn python_signed_transactions() {
    let v = vectors();
    let keys = v["keys"].as_array().unwrap();
    for c in v["txs"].as_array().unwrap() {
        let raw = unhex(&c["hex"]);
        let tx = Transaction::decode(&raw).unwrap();
        assert_eq!(tx.encode(), raw, "re-encoding");
        assert_eq!(tx.size() as u64, c["size"].as_u64().unwrap());
        assert_eq!(tx.txid(), h32(&c["txid"]));
        assert_eq!(tx.wtxid(), h32(&c["wtxid"]));
        assert_eq!(tx.sighash(), h32(&c["sighash"]));
        tx.check_form().unwrap();

        let signer = c["signer_scheme"].as_u64().unwrap() as u8;
        let k = keys
            .iter()
            .find(|k| k["scheme_id"].as_u64().unwrap() as u8 == signer)
            .unwrap();
        let (pk, _) = sig::keygen(signer, &unhex(&k["seed"]).try_into().unwrap()).unwrap();
        assert!(
            tx.verify_signature(signer, &pk),
            "Python signature rejected by Rust"
        );

        let mut tampered = tx.clone();
        tampered.amount += 1;
        assert!(!tampered.verify_signature(signer, &pk));
        let mut bad = raw.clone();
        bad.push(0);
        assert!(Transaction::decode(&bad).is_err(), "trailing byte accepted");
    }
}

#[test]
fn rust_signatures_verify() {
    for id in [
        sig::ML_DSA_44,
        sig::ML_DSA_65,
        sig::ML_DSA_87,
        sig::SLH_DSA_SHAKE_128S,
    ] {
        let (pk, sk) = sig::keygen(id, &[7u8; 32]).unwrap();
        let s = sig::sign(id, &sk, b"msg").unwrap();
        assert!(sig::verify(id, &pk, b"msg", &s));
        assert!(!sig::verify(id, &pk, b"msh", &s));
        assert!(
            !sig::verify(sig::FN_DSA_512, &pk, b"msg", &s),
            "inactive scheme must not verify"
        );
    }
}

#[test]
fn merkle_roots() {
    let v = vectors();
    let leaves: Vec<Hash> = v["merkle_leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(h32)
        .collect();
    for c in v["merkle"].as_array().unwrap() {
        let n = c["n"].as_u64().unwrap() as usize;
        assert_eq!(merkle_root(&leaves[..n]), h32(&c["root"]), "n = {n}");
    }
}

#[test]
fn compact_bits_and_work() {
    let v = vectors();
    for c in v["bits"].as_array().unwrap() {
        let bits = c["bits"].as_u64().unwrap() as u32;
        assert_eq!(target_to_bits(u256(&c["target"])), bits);
        assert_eq!(bits_to_target(bits).unwrap(), u256(&c["target_back"]));
        assert_eq!(block_work(bits).unwrap(), u256(&c["work"]));
    }
    assert_eq!(genesis_bits() as u64, v["genesis_bits"].as_u64().unwrap());
    assert!(bits_to_target(0x0480_0000).is_err(), "negative");
    assert!(bits_to_target(0xFF7F_FFFF).is_err(), "too large");
}

#[test]
fn asert() {
    for c in vectors()["asert"].as_array().unwrap() {
        let t = c["parent_time_ms"].as_u64().unwrap();
        let d = c["daa_score"].as_u64().unwrap();
        assert_eq!(
            asert_bits(t, d) as u64,
            c["bits"].as_u64().unwrap(),
            "t={t} daa={d}"
        );
    }
}

#[test]
fn genesis_and_block() {
    let v = vectors();
    let g = halvane_core::block::genesis_block();
    assert_eq!(g.header.encode(), unhex(&v["genesis"]["header_hex"]));
    assert_eq!(g.hash(), h32(&v["genesis"]["hash"]));
    assert_eq!(g.encode(), unhex(&v["genesis"]["block_hex"]));

    let raw = unhex(&v["block"]["block_hex"]);
    let b = Block::decode(&raw).unwrap();
    assert_eq!(b.encode(), raw);
    assert_eq!(b.hash(), h32(&v["block"]["hash"]));
    assert_eq!(b.header.tx_root, h32(&v["block"]["tx_root"]));
    let rebuilt = halvane_core::block::build_header(
        &b.header.parents,
        b.header.timestamp_ms,
        b.header.bits,
        &b.txs,
        b.header.miner,
    );
    assert_eq!(rebuilt.tx_root, b.header.tx_root);
    assert_eq!(rebuilt.witness_root, b.header.witness_root);
    let mut r = Reader::new(&raw);
    assert_eq!(
        Header::read(&mut r).unwrap().encode(),
        unhex(&v["block"]["header_hex"])
    );
}

#[test]
fn mining_finds_valid_nonce() {
    let mut h = halvane_core::block::genesis_block().header;
    h.bits = target_to_bits(U256::MAX >> 4); // 1 in 16 hashes succeeds
    assert!(h.mine(0, 10_000));
    assert!(h.meets_target());
}
