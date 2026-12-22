//! Argon2id v1.3, which turns a recovery passphrase into the keyring key.
//!
//! This is not one of a suite's six algorithms. A keyring record names its
//! own password hash and parameters, so that they can change without a new
//! suite. The call lives here so that this directory is still the only one
//! that imports an algorithm.

use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// The name a keyring record gives this algorithm.
pub const ARGON2ID: &str = "argon2id";

/// Returns 32 bytes derived from `passphrase`.
pub fn argon2id(
    mem_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(mem_kib, iterations, parallelism, Some(32)).map_err(|e| Error::Keyring(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut out[..])
        .map_err(|e| Error::Keyring(e.to_string()))?;
    Ok(out)
}
