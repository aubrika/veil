//! SHA-384 and HKDF-SHA384, with Veil's labels.
//!
//! Every derivation's `info` starts with a label of the form `veil/<use>/v1`
//! followed by the suite byte, so no two uses can produce the same key.

use crate::codec::Writer;
use crate::suite::HASH_LEN;
use hkdf::Hkdf;
use sha2::{Digest, Sha384};

/// SHA-384 of the concatenation of `parts`.
pub fn sha384(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut h = Sha384::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HKDF-SHA384 (RFC 5869). `salt = None` means the RFC's default salt.
pub fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha384>::new(salt, ikm).expand(info, out).expect("HKDF output length within limit");
}

/// HKDF-SHA384 with a 32-byte output.
pub fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    hkdf(salt, ikm, info, &mut o);
    o
}

/// `info` for a derivation: the label (length-prefixed), the suite byte, then
/// the given context fields, each length-prefixed.
pub fn info(label: &str, suite: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::tagged(label);
    w.u8(suite);
    for f in fields {
        w.bytes(f);
    }
    w.finish()
}

pub mod label {
    pub const SEAL: &str = "veil/seal/v1";
    pub const AAD: &str = "veil/aad/v1";
    pub const LOCK: &str = "veil/lock/v1";
    pub const PAIR: &str = "veil/pair/v1";
    pub const MATCHED: &str = "veil/matched/v1";
    pub const DELIVERY_KEY: &str = "veil/delivery-key/v1";
    pub const DELIVERY_RKEY: &str = "veil/delivery-rkey/v1";
    pub const GRANT: &str = "veil/grant/v1";
    pub const ADDRESS_CHECKSUM: &str = "veil/address/v1";
    pub const LINK_POINTER: &str = "veil/link-pointer/v1";
    /// ML-DSA context strings (FIPS 204 `ctx`), one per signed object.
    pub const SIG_KEY_RECORD: &str = "veil/key/v1";
    pub const SIG_SUCCESSION: &str = "veil/succession/v1";
    pub const SIG_HEAD: &str = "veil/head/v1";
}
