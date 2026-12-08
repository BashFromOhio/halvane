//! Domain-separated SHA3-256. Mirrors `crypto.tagged_hash` / `crypto.tagged_hasher`.

use sha3::{Digest, Sha3_256};

pub type Hash = [u8; 32];

pub fn sha3(data: &[u8]) -> Hash {
    Sha3_256::digest(data).into()
}

/// SHA3-256 pre-loaded with `len(tag) || tag`.
#[derive(Clone)]
pub struct TaggedHasher(Sha3_256);

impl TaggedHasher {
    pub fn new(tag: &str) -> Self {
        let t = tag.as_bytes();
        assert!(t.len() < 256, "tag too long");
        let mut h = Sha3_256::new();
        h.update([t.len() as u8]);
        h.update(t);
        Self(h)
    }
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }
    pub fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}

/// Callers pass parts that are fixed-size or self-delimiting.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> Hash {
    let mut h = TaggedHasher::new(tag);
    for p in parts {
        h.update(p);
    }
    h.finish()
}
