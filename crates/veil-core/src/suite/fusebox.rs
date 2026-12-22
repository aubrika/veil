//! The fusebox: the one file that decides which algorithms Veil uses.
//!
//! - To change an algorithm in a suite, change its line in that suite's
//!   `impl Suite`. Its lengths follow by themselves.
//! - To change the suite this build writes, change [`Active`].
//! - To add a suite, write an `impl Suite` for it and add it to the three
//!   places marked `TABLE`.
//!
//! Nothing outside `suite/` names an algorithm, so nothing else has to change.
//! A suite that does not fit the record formats (see `assert_fits`) fails to
//! compile here.

use super::backends::hpke_rs::HpkeRs;
use super::backends::libcrux::{MlDsa87, MlKem1024};
use super::traits::{HashAlg, HpkeAlg, KemAlg, SigAlg, Suite};
use super::{HASH_LEN, KEY_LEN, SuiteId, assert_fits};
use hpke_rs::libcrux::HpkeLibcrux;

// ------------------------------------------------------------------ suites

/// Suite 1: the CNSA 2.0 algorithms.
#[derive(Clone, Copy, Debug)]
pub struct Cnsa2;

impl Suite for Cnsa2 {
    const ID: u8 = 0x01;
    type Hash = sha2::Sha384;
    type Kdf = hkdf::Hkdf<sha2::Sha384>;
    type Aead = aes_gcm::Aes256Gcm;
    type Sig = MlDsa87;
    type Kem = MlKem1024;
    // HPKE code points: ML-KEM-1024 (draft-ietf-hpke-pq), HKDF-SHA384,
    // AES-256-GCM.
    type Hpke = HpkeRs<HpkeLibcrux, MlKem1024, 0x0042, 0x0002, 0x0002>;
}

/// A suite that exists to test swapping: another hash, another HMAC
/// construction, and an AEAD with a longer nonce. It is compiled only with
/// the `swap-test` feature, and its byte is in the range kept for tests. It
/// is not a proposal for suite 2.
#[cfg(feature = "swap-test")]
#[derive(Clone, Copy, Debug)]
pub struct SwapTest;

#[cfg(feature = "swap-test")]
impl Suite for SwapTest {
    const ID: u8 = super::FIRST_TEST_SUITE + 1;
    type Hash = sha3::Sha3_384;
    type Kdf = hkdf::SimpleHkdf<sha3::Sha3_384>;
    type Aead = chacha20poly1305::XChaCha20Poly1305;
    type Sig = MlDsa87;
    type Kem = MlKem1024;
    type Hpke = HpkeRs<HpkeLibcrux, MlKem1024, 0x0042, 0x0002, 0x0002>;
}

// TABLE (1 of 3): every suite is checked against the record formats.
const _: () = assert_fits::<Cnsa2>();
#[cfg(feature = "swap-test")]
const _: () = assert_fits::<SwapTest>();

/// TABLE (2 of 3): returns whether this build has the suite with this byte.
pub(crate) fn has(byte: u8) -> bool {
    match byte {
        Cnsa2::ID => true,
        #[cfg(feature = "swap-test")]
        SwapTest::ID => true,
        _ => false,
    }
}

/// TABLE (3 of 3): binds `$S` to the suite with byte `$byte` and runs `$body`.
/// Use [`with_suite!`](super::with_suite), which takes a `SuiteId`.
macro_rules! dispatch {
    ($byte:expr, $S:ident => $body:expr) => {
        match $byte {
            <$crate::suite::fusebox::Cnsa2 as $crate::suite::Suite>::ID => {
                type $S = $crate::suite::fusebox::Cnsa2;
                $body
            }
            #[cfg(feature = "swap-test")]
            <$crate::suite::fusebox::SwapTest as $crate::suite::Suite>::ID => {
                type $S = $crate::suite::fusebox::SwapTest;
                $body
            }
            // A `SuiteId` is made only by `SuiteId::new`, which asks `has`,
            // and by the constants in this file. A test tries all 256 bytes.
            _ => unreachable!("a SuiteId names a suite in the fusebox"),
        }
    };
}
pub(crate) use dispatch;

// --------------------------------------------------------------- the switch

/// The suite this build writes: new keys, new records, new signatures.
#[cfg(not(feature = "swap-test-active"))]
pub type Active = Cnsa2;
/// With the `swap-test-active` feature, the whole client runs on the test
/// suite. The flow tests are run this way to show that the line above is the
/// only one a swap changes.
#[cfg(feature = "swap-test-active")]
pub type Active = SwapTest;

/// The hash of the version 1 formats that carry no suite byte: the checksum in
/// an address and in a recovery key, the record key of a public link
/// acknowledgement, and a private link pointer. A suite does not select it. To
/// change it, those formats need a new version.
pub type FormatHash = sha2::Sha384;
const _: () = assert!(<FormatHash as HashAlg>::LEN == HASH_LEN);

// ------------------------------------------------------------------ aliases
//
// What the rest of the workspace uses in place of an algorithm's name.

/// The suite byte this build writes.
pub const SUITE: SuiteId = SuiteId::of::<Active>();
/// Suite 1, whichever suite is active. The test vectors are suite 1.
pub const SUITE_1: SuiteId = SuiteId::of::<Cnsa2>();

/// The active suite's hash.
pub type Hash = <Active as Suite>::Hash;
/// The active suite's KDF.
pub type Kdf = <Active as Suite>::Kdf;
/// The active suite's AEAD.
pub type Aead = <Active as Suite>::Aead;
/// The active suite's signature scheme.
pub type Sig = <Active as Suite>::Sig;
/// The active suite's KEM.
pub type Kem = <Active as Suite>::Kem;
/// The active suite's HPKE.
pub type Hpke = <Active as Suite>::Hpke;

// The lengths of the active suite's keys. A holder's own keys are held in
// arrays of these lengths, so a swap to a suite with other lengths is checked
// by the compiler wherever a key is stored.

/// The seed a signing key is generated from.
pub const SIGNING_SEED_LEN: usize = <Sig as SigAlg>::SEED_LEN;
/// The length of a verification key.
pub const VERIFICATION_KEY_LEN: usize = <Sig as SigAlg>::VK_LEN;
/// The length of a signature.
pub const SIGNATURE_LEN: usize = <Sig as SigAlg>::SIG_LEN;
/// The seed a decryption key is generated from.
pub const KEM_SEED_LEN: usize = <Kem as KemAlg>::SEED_LEN;
/// An encryption (encapsulation) key.
pub const KEM_PUBLIC_KEY_LEN: usize = <Kem as KemAlg>::EK_LEN;
/// A KEM ciphertext, which is HPKE's `enc`.
pub const KEM_CIPHERTEXT_LEN: usize = <Kem as KemAlg>::CT_LEN;
/// A grant entry: the KEM ciphertext, then the AEAD-sealed 32-byte pair key.
pub const GRANT_ENTRY_LEN: usize = <Hpke as HpkeAlg>::OVERHEAD + KEY_LEN;

#[cfg(test)]
mod tests {
    use super::*;

    /// `has` and `dispatch!` are two lists of the same suites. This checks
    /// that they agree for every byte, so a `SuiteId` always dispatches.
    #[test]
    fn every_suite_id_dispatches() {
        let mut found = Vec::new();
        for byte in 0..=u8::MAX {
            if let Ok(id) = SuiteId::new(byte) {
                assert_eq!(with_suite!(id, S => <S as Suite>::ID), byte);
                found.push(byte);
            }
        }
        assert!(found.contains(&SUITE.byte()) && found.contains(&SUITE_1.byte()));
        assert_eq!(SUITE_1.byte(), 0x01);
        // No release writes a test suite.
        #[cfg(not(feature = "swap-test-active"))]
        assert!(SUITE.byte() < crate::suite::FIRST_TEST_SUITE);
    }
}
