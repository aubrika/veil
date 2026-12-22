use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error(transparent)]
    Core(#[from] veil_core::Error),
    #[error("host: {0}")]
    Host(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("the repository changed since it was read (another device wrote); reload and retry")]
    Conflict,
    #[error("the host served a key record that does not belong to the pinned identity")]
    WrongVeil,
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;
