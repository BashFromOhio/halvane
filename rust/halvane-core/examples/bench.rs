//! cargo run --release --example bench
use halvane_core::{sig, tx::Transaction};
use std::time::Instant;

fn main() {
    let (pk, sk) = sig::keygen(sig::ML_DSA_44, &[1u8; 32]).unwrap();
    let a = halvane_core::address::address_payload(sig::ML_DSA_44, &pk);
    let mut tx = Transaction {
        version: 1,
        sender: a,
        recipient: a,
        amount: 1,
        fee: 2_500,
        nonce: 1,
        memo: vec![],
        key_mode: halvane_core::tx::KEY_REGISTERED,
        scheme_id: sig::ML_DSA_44,
        pubkey: vec![],
        signature: vec![],
    };
    tx.sign(&sk).unwrap();
    let n = 2_000;
    let t = Instant::now();
    for _ in 0..n {
        assert!(tx.verify_signature(sig::ML_DSA_44, &pk));
    }
    let per = t.elapsed().as_secs_f64() / n as f64;
    println!(
        "ML-DSA-44 tx: {} bytes, verify {:.1} us ({:.0} verifies/s per core)",
        tx.size(),
        per * 1e6,
        1.0 / per
    );
}
