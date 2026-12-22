//! The crate's error type.

use thiserror::Error;

/// Every failure in veil-pds-client.
#[derive(Debug, Error)]
pub enum ClientError {
    /// A record or key failed a check, or could not be sealed or opened.
    #[error(transparent)]
    Core(#[from] veil_pds_core::Error),
    /// The host could not be reached, or refused or failed a request.
    #[error("host: {0}")]
    Host(String),
    /// A record, blob or keyring entry that was asked for does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// The repository has a commit this client did not make: another device
    /// wrote since it was read.
    #[error("the repository changed since it was read (another device wrote); reload and retry")]
    Conflict,
    /// The key record served neither is the expected identity's nor leads
    /// from it by signed successions.
    #[error("the host served a key record that does not belong to the pinned identity")]
    WrongVeil,
    /// The keyring given to `Owner::load` was saved before the Veil's current
    /// head, and no newer keyring could be read. Its member lists and
    /// audience keys may be out of date.
    #[error(
        "the keyring is older than the Veil (it wrote head {keyring}, the Veil is at {head}); \
         load the newer keyring, or use `Owner::load_stale` and `finish_restore`"
    )]
    StaleKeyring {
        /// The counter of the last head this keyring wrote.
        keyring: u64,
        /// The counter of the head in the repository.
        head: u64,
    },
    /// The Veil was restored or loaded from a keyring that may be old, and
    /// `finish_restore` has not run yet.
    #[error("confirm the audiences and call `finish_restore` before writing to this Veil")]
    RestorePending,
    /// The caller asked for something this Veil's state does not allow, or
    /// stored data does not have the expected shape.
    #[error("{0}")]
    Invalid(String),
}

/// A result with this crate's [`ClientError`].
pub type Result<T> = std::result::Result<T, ClientError>;
