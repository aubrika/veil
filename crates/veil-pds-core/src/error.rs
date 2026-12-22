//! The crate's error type.

use thiserror::Error;

/// Every failure in veil-pds-core. Decryption failures are deliberately not
/// distinguished from each other: a reader learns only that a key did not open
/// a ciphertext.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input that is not in the format it should be. The text says what.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A suite byte this build has no algorithms for.
    #[error("unsupported suite {0}")]
    UnsupportedSuite(u8),
    /// A signature that does not verify.
    #[error("signature does not verify")]
    BadSignature,
    /// A key record that neither is the expected identity's nor leads from it.
    #[error("verification key does not hash to the pinned identity")]
    IdentityMismatch,
    /// The key with the expected identity is of another suite than expected.
    /// The suite byte is hashed into an identity, so the same identity under
    /// another suite can only be a forgery made with that suite's hash.
    #[error("the key with this identity is of suite {found}, not suite {expected}")]
    SuiteMismatch {
        /// The suite the identity was expected to be of.
        expected: u8,
        /// The suite of the key that has the identity.
        found: u8,
    },
    /// Two key records name different successors of one identity. One of
    /// them was made by someone who stole a key.
    #[error("two different successors claim the same identity")]
    SuccessionConflict,
    /// A ciphertext that does not open with the key and associated data
    /// given: the wrong key, the wrong place, or changed bytes.
    #[error("decryption failed")]
    Decrypt,
    /// Content longer than its record, blob or slot can hold.
    #[error("content too large: {0} bytes")]
    TooLarge(usize),
    /// A lock asked for from no keys, more than three, or one key twice.
    #[error("a lock needs 1 to 3 distinct keys")]
    BadLock,
    /// A head or key record older than one already seen.
    #[error("rollback: counter {got} is lower than {seen}, already seen")]
    Rollback {
        /// The counter served.
        got: u64,
        /// The highest counter seen before.
        seen: u64,
    },
    /// Index bytes that do not hash to what the head signed.
    #[error("index hash does not match the head")]
    IndexMismatch,
    /// A record the signed head does not cover, as `collection/rkey`.
    #[error("record not covered by the signed head: {0}")]
    NotInIndex(String),
    /// A failure inside an algorithm library.
    #[error("crypto library error: {0}")]
    Crypto(String),
    /// A keyring that does not decode.
    #[error("keyring: {0}")]
    Keyring(String),
    /// A value that is well formed and cannot be used as asked.
    #[error("{0}")]
    Invalid(String),
}

/// A result with this crate's [`enum@Error`].
pub type Result<T> = std::result::Result<T, Error>;
