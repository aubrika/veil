//! Suite 1: the CNSA 2.0 algorithm set. Every record begins with a suite byte.

use crate::{Error, Result};

pub const SUITE_1: u8 = 0x01;

/// ML-KEM-1024 encapsulation (public) key.
pub const KEM_PUBLIC_KEY_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext, which is HPKE's `enc`.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;
/// ML-KEM decapsulation key, stored as the 64-byte (d, z) seed of FIPS 203.
pub const KEM_SEED_LEN: usize = 64;
/// ML-DSA-87 verification key.
pub const VERIFICATION_KEY_LEN: usize = 2592;
/// ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// ML-DSA-87 key generation seed (xi in FIPS 204).
pub const SIGNING_SEED_LEN: usize = 32;
/// SHA-384 output.
pub const HASH_LEN: usize = 48;
/// Symmetric keys: audience keys, pair keys, locks, pair root, keyring key.
pub const KEY_LEN: usize = 32;
/// AES-GCM tag.
pub const TAG_LEN: usize = 16;
/// The random salt stored beside each ciphertext.
pub const SALT_LEN: usize = 32;
/// The key commitment stored beside each ciphertext.
pub const COMMITMENT_LEN: usize = 32;
/// A grant entry: ML-KEM ciphertext plus the AEAD-sealed 32-byte pair key.
pub const GRANT_ENTRY_LEN: usize = KEM_CIPHERTEXT_LEN + KEY_LEN + TAG_LEN; // 1616
/// Entries in one grant record. Unused entries are random bytes.
pub const GRANT_ENTRIES_PER_PAGE: usize = 16;

/// HPKE identifiers (draft-ietf-hpke-pq, RFC 9180).
pub const HPKE_KEM_ML_KEM_1024: u16 = 0x0042;
pub const HPKE_KDF_HKDF_SHA384: u16 = 0x0002;
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;

/// Returns `Err(UnsupportedSuite)` unless `suite` is one this crate implements.
pub fn check(suite: u8) -> Result<()> {
    if suite == SUITE_1 { Ok(()) } else { Err(Error::UnsupportedSuite(suite)) }
}
