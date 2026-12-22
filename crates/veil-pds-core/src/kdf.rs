//! Hashing and key derivation, with Veil's labels.
//!
//! Every derivation's `info` starts with a label of the form `veil/<use>/v1`
//! followed by the suite byte, so no two uses can produce the same key, and
//! no two suites can either.
//!
//! The algorithms are the suite's: see [`crate::suite::fusebox`].

use crate::codec::Writer;
use crate::suite::{HASH_LEN, HashAlg, KEY_LEN, KdfAlg, Suite, SuiteId, fusebox, with_suite};

/// The suite's hash of the concatenation of `parts`.
pub fn hash(suite: SuiteId, parts: &[&[u8]]) -> [u8; HASH_LEN] {
    with_suite!(suite, S => hash_with::<<S as Suite>::Hash>(parts))
}

/// The hash of the formats that carry no suite byte (see
/// [`fusebox::FormatHash`]).
pub fn format_hash(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    hash_with::<fusebox::FormatHash>(parts)
}

fn hash_with<H: HashAlg>(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN];
    // The fusebox checks at compile time that every hash it names gives
    // exactly `HASH_LEN` bytes, so this never panics.
    out.copy_from_slice(H::hash(parts).as_ref());
    out
}

/// The suite's key derivation function. `salt = None` means its default salt.
pub fn kdf(suite: SuiteId, salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) {
    with_suite!(suite, S => <<S as Suite>::Kdf as KdfAlg>::derive(salt, ikm, info, out))
}

/// [`kdf`] with a 32-byte output: one symmetric key.
pub fn kdf_key(suite: SuiteId, salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; KEY_LEN] {
    let mut o = [0u8; KEY_LEN];
    kdf(suite, salt, ikm, info, &mut o);
    o
}

/// `info` for a derivation: the label (length-prefixed), the suite byte, then
/// the given context fields, each length-prefixed.
pub fn info(label: &str, suite: SuiteId, fields: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::tagged(label);
    w.u8(suite.byte());
    for f in fields {
        w.bytes(f);
    }
    w.finish()
}

/// Domain separation labels: the tag at the start of each derivation's
/// `info`, each checksum's input and each signature's context.
pub mod label {
    /// The key, nonce and commitment of a sealed box.
    pub const SEAL: &str = "veil/seal/v1";
    /// The associated data of a sealed box.
    pub const AAD: &str = "veil/aad/v1";
    /// A lock, from the keys that open it.
    pub const LOCK: &str = "veil/lock/v1";
    /// A granted pair key.
    pub const PAIR: &str = "veil/pair/v1";
    /// A matched pair key.
    pub const MATCHED: &str = "veil/matched/v1";
    /// The key a delivery is sealed under.
    pub const DELIVERY_KEY: &str = "veil/delivery-key/v1";
    /// The record key of a delivery.
    pub const DELIVERY_RKEY: &str = "veil/delivery-rkey/v1";
    /// The HPKE `info` of a grant entry.
    pub const GRANT: &str = "veil/grant/v1";
    /// The checksum in a written address.
    pub const ADDRESS_CHECKSUM: &str = "veil/address/v1";
    /// The pointer of a private link.
    pub const LINK_POINTER: &str = "veil/link-pointer/v1";
    /// The record key of a public link's acknowledgement.
    pub const LINK_ACK_RKEY: &str = "veil/link-ack-rkey/v1";
    /// The checksum in a written recovery key.
    pub const RECOVERY_CHECKSUM: &str = "veil/recovery/v1";
    /// Context strings for signatures, one per signed object.
    pub const SIG_KEY_RECORD: &str = "veil/key/v1";
    /// The signature context of a key's statement of its successor.
    pub const SIG_SUCCESSION: &str = "veil/succession/v1";
    /// The signature context of a head.
    pub const SIG_HEAD: &str = "veil/head/v1";
}
