use thiserror::Error;

/// Every failure in veil-core. Decryption failures are deliberately not
/// distinguished from each other: a reader learns only that a key did not open
/// a ciphertext.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("unsupported suite {0}")]
    UnsupportedSuite(u8),
    #[error("signature does not verify")]
    BadSignature,
    #[error("verification key does not hash to the pinned identity")]
    IdentityMismatch,
    /// The key with the expected identity is of another suite than expected.
    /// The suite byte is hashed into an identity, so the same identity under
    /// another suite can only be a forgery made with that suite's hash.
    #[error("the key with this identity is of suite {found}, not suite {expected}")]
    SuiteMismatch { expected: u8, found: u8 },
    #[error("two different successors claim the same identity")]
    SuccessionConflict,
    #[error("decryption failed")]
    Decrypt,
    #[error("content too large: {0} bytes")]
    TooLarge(usize),
    #[error("a lock needs 1 to 3 distinct keys")]
    BadLock,
    #[error("rollback: counter {got} is lower than {seen}, already seen")]
    Rollback { got: u64, seen: u64 },
    #[error("index hash does not match the head")]
    IndexMismatch,
    #[error("record not covered by the signed head: {0}")]
    NotInIndex(String),
    #[error("crypto library error: {0}")]
    Crypto(String),
    #[error("keyring: {0}")]
    Keyring(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;
