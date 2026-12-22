use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    /// A record or key failed a check, or could not be sealed or opened.
    #[error(transparent)]
    Core(#[from] veil_core::Error),
    /// The host could not be reached, or refused or failed a request.
    #[error("host: {0}")]
    Host(String),
    /// A record, blob or keyring entry that was asked for does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    #[error("the repository changed since it was read (another device wrote); reload and retry")]
    Conflict,
    #[error("the host served a key record that does not belong to the pinned identity")]
    WrongVeil,
    /// The caller asked for something this Veil's state does not allow, or
    /// stored data does not have the expected shape.
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;
