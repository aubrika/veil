//! Algorithm suites.
//!
//! Every record begins with a suite byte, and a suite is six algorithms: a
//! hash, a key derivation function, an AEAD, a signature scheme, a KEM and an
//! HPKE configuration. This directory is the only place in the workspace that
//! names an algorithm or imports a crate that implements one:
//!
//! - [`traits`] says what Veil asks of each of the six.
//! - [`backends`] adapts the crates that implement them.
//! - [`fusebox`] wires them into suites, and picks the suite this build
//!   writes. To change an algorithm, change a line there.
//!
//! The rest of the crate is written against `S: Suite`. Code that writes uses
//! the active suite through the aliases in [`fusebox`]. Code that reads is
//! handed a [`SuiteId`], the suite byte of the record in front of it, and
//! `with_suite!` turns that byte into the suite's types: one comparison per
//! operation, and then calls the compiler has resolved.

/// Runs `$body` with the type `$S` bound to the suite `$id` names.
///
/// `$body` usually calls a function that is generic over `S: Suite`, as in
/// `with_suite!(suite, S => seal_in::<S>(key, plaintext))`. The suites it can
/// name are the table in [`fusebox`]; a [`SuiteId`] exists only for a suite in
/// that table, which is why there is no arm for "none of them".
macro_rules! with_suite {
    ($id:expr, $S:ident => $body:expr) => {
        $crate::suite::fusebox::dispatch!($crate::suite::SuiteId::byte($id), $S => $body)
    };
}
pub(crate) use with_suite;

pub mod backends;
pub mod fusebox;
pub mod traits;

pub use fusebox::{
    GRANT_ENTRY_LEN, KEM_CIPHERTEXT_LEN, KEM_PUBLIC_KEY_LEN, KEM_SEED_LEN, SIGNATURE_LEN, SIGNING_SEED_LEN, SUITE,
    SUITE_1, VERIFICATION_KEY_LEN,
};
pub use traits::{AeadAlg, HashAlg, HpkeAlg, KdfAlg, KemAlg, SigAlg, Suite};

use crate::{Error, Result};

// ------------------------------------------------------- format constants
//
// These lengths belong to the record formats, not to a suite. Fields of these
// lengths have no length prefix, so every suite has to fit them, and
// `assert_fits` checks each one when the crate is compiled.

/// A hash: identities, index entries and private link pointers.
pub const HASH_LEN: usize = 48;
/// Symmetric keys: audience keys, pair keys, locks, pair root, keyring key.
pub const KEY_LEN: usize = 32;
/// An AEAD tag. Padded sizes and grant entries are computed from it.
pub const TAG_LEN: usize = 16;
/// The random salt stored beside each ciphertext.
pub const SALT_LEN: usize = 32;
/// The key commitment stored beside each ciphertext.
pub const COMMITMENT_LEN: usize = 32;
/// Entries in one grant record. Unused entries are random bytes.
pub const GRANT_ENTRIES_PER_PAGE: usize = 16;
/// The longest AEAD key a suite may use.
pub const MAX_AEAD_KEY_LEN: usize = 32;
/// The longest AEAD nonce a suite may use.
pub const MAX_AEAD_NONCE_LEN: usize = 24;

/// Suite bytes from here up are for tests. No release writes one.
pub const FIRST_TEST_SUITE: u8 = 0xF0;

/// Fails to compile unless suite `S` fits the record formats.
pub(crate) const fn assert_fits<S: Suite>() {
    assert!(<S::Hash as HashAlg>::LEN == HASH_LEN, "a suite's hash must be 48 bytes long");
    assert!(<S::Aead as AeadAlg>::TAG_LEN == TAG_LEN, "a suite's AEAD must have a 16-byte tag");
    assert!(<S::Aead as AeadAlg>::KEY_LEN <= MAX_AEAD_KEY_LEN, "AEAD key too long");
    assert!(<S::Aead as AeadAlg>::NONCE_LEN <= MAX_AEAD_NONCE_LEN, "AEAD nonce too long");
    assert!(
        <S::Hpke as HpkeAlg>::OVERHEAD == <S::Kem as KemAlg>::CT_LEN + TAG_LEN,
        "a suite's HPKE must use the suite's KEM and a 16-byte tag"
    );
}

// ------------------------------------------------------------- suite ids

/// The suite byte of a suite this build has. A value of this type has been
/// checked against the table in [`fusebox`], so anything that takes one
/// cannot be asked for a suite that is not there.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SuiteId(u8);

impl SuiteId {
    /// Fails with `UnsupportedSuite` unless this build has the suite.
    pub fn new(byte: u8) -> Result<Self> {
        if fusebox::has(byte) { Ok(SuiteId(byte)) } else { Err(Error::UnsupportedSuite(byte)) }
    }

    /// The suite byte, as records carry it.
    pub const fn byte(self) -> u8 {
        self.0
    }

    /// The id of a suite. Only [`fusebox`] calls this, for suites in its table.
    pub(crate) const fn of<S: Suite>() -> Self {
        SuiteId(S::ID)
    }

    /// The lengths that differ from one suite to the next.
    pub fn sizes(self) -> Sizes {
        with_suite!(self, S => Sizes::of::<S>())
    }
}

/// The lengths of a suite's public values. Unlike the format constants above,
/// these vary by suite, so code that reads a record takes them from the
/// record's suite and not from the active one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sizes {
    /// A verification key.
    pub verification_key: usize,
    /// A signature.
    pub signature: usize,
    /// An encryption key.
    pub encryption_key: usize,
    /// One grant entry: the HPKE overhead and the 32-byte pair key.
    pub grant_entry: usize,
}

impl Sizes {
    pub(crate) const fn of<S: Suite>() -> Self {
        Sizes {
            verification_key: <S::Sig as SigAlg>::VK_LEN,
            signature: <S::Sig as SigAlg>::SIG_LEN,
            encryption_key: <S::Kem as KemAlg>::EK_LEN,
            grant_entry: <S::Hpke as HpkeAlg>::OVERHEAD + KEY_LEN,
        }
    }
}
