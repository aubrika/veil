//! Identities and addresses.
//!
//! A Veil's identity is the suite's hash of (suite byte || verification key).
//! An address is that identity plus an optional locator (the DID of the
//! repository that currently hosts it). A reader addressed by a bare
//! encryption key, with no Veil, is identified by the suite's hash of that key.

use crate::kdf::{format_hash, hash, label};
use crate::suite::{HASH_LEN, SuiteId};
use crate::{Error, Result};
use data_encoding::BASE32_NOPAD;
use std::fmt;

/// The 48-byte hash that names a Veil (or a bare-key reader; see [`ReaderId`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity(pub [u8; HASH_LEN]);

impl Identity {
    /// The suite's hash of (suite byte || verification key).
    pub fn of_verification_key(suite: SuiteId, vk: &[u8]) -> Self {
        Identity(hash(suite, &[&[suite.byte()], vk]))
    }
    /// The identity's 48 bytes.
    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }
    /// The identity as 96 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
    /// Parses 96 hex characters.
    pub fn from_hex(s: &str) -> Result<Self> {
        let v = hex::decode(s).map_err(|_| Error::Malformed("identity"))?;
        Ok(Identity(v.try_into().map_err(|_| Error::Malformed("identity"))?))
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({}…)", &self.to_hex()[..12])
    }
}

/// Whom a grant or pair key is addressed to: a Veil identity, or the hash of a
/// bare encryption key. Both are 48 bytes and are used identically in
/// derivations; the two cannot collide because the hashed inputs differ in
/// length (in suite 1, 1 + 2592 bytes against 1568 bytes).
pub type ReaderId = Identity;

/// The reader id of a reader addressed by a bare encryption key of `suite`:
/// the suite's hash of that key.
pub fn reader_id_of_bare_key(suite: SuiteId, kem_public_key: &[u8]) -> ReaderId {
    Identity(hash(suite, &[kem_public_key]))
}

/// A Veil's identity, the suite that identity belongs to, and optionally the
/// DID of the repository that hosts it.
///
/// Written as `veil:` + base32(suite || identity || checksum), lowercase, no
/// padding, optionally followed by `@` and the locator DID. The checksum is
/// the first 4 bytes of the format hash of (label || suite || identity), so a
/// mistyped address is rejected instead of naming a different Veil.
///
/// The suite is in the address so that whoever is given one knows which
/// algorithms the identity was made with, and accepts a key record for it
/// under no others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// The suite the identity belongs to.
    pub suite: SuiteId,
    /// The Veil's identity.
    pub identity: Identity,
    /// The DID of a repository that hosts the Veil, if the address gives one.
    pub locator: Option<String>,
}

/// What every written address starts with.
pub const ADDRESS_PREFIX: &str = "veil:";

const CHECKSUM_LEN: usize = 4;

fn checksum(suite: u8, id: &Identity) -> [u8; CHECKSUM_LEN] {
    let hash = format_hash(&[label::ADDRESS_CHECKSUM.as_bytes(), &[suite], &id.0]);
    let mut c = [0u8; CHECKSUM_LEN];
    c.copy_from_slice(&hash[..CHECKSUM_LEN]);
    c
}

impl Address {
    /// The address of `identity`, which is an identity of `suite`.
    pub fn new(suite: SuiteId, identity: Identity, locator: Option<String>) -> Self {
        Address { suite, identity, locator }
    }

    /// Parses the written form. Fails if the prefix, base32, length or
    /// checksum is wrong, if the locator is not a DID, or (with
    /// `UnsupportedSuite`) if the address is of a suite this build lacks.
    pub fn parse(s: &str) -> Result<Self> {
        let rest = s.strip_prefix(ADDRESS_PREFIX).ok_or(Error::Malformed("address prefix"))?;
        let (body, locator) = match rest.split_once('@') {
            Some((b, l)) => {
                if !l.starts_with("did:") {
                    return Err(Error::Malformed("address locator"));
                }
                (b, Some(l.to_string()))
            }
            None => (rest, None),
        };
        let raw = BASE32_NOPAD
            .decode(body.to_ascii_uppercase().as_bytes())
            .map_err(|_| Error::Malformed("address base32"))?;
        if raw.len() != 1 + HASH_LEN + CHECKSUM_LEN {
            return Err(Error::Malformed("address length"));
        }
        let (id_bytes, check) = raw[1..].split_at(HASH_LEN);
        // unwrap(): `id_bytes` is exactly HASH_LEN bytes, checked above.
        let identity = Identity(id_bytes.try_into().unwrap());
        // The checksum first: a mistyped address should be reported as that,
        // whatever its first byte came out as.
        if check != checksum(raw[0], &identity) {
            return Err(Error::Malformed("address checksum"));
        }
        Ok(Address { suite: SuiteId::new(raw[0])?, identity, locator })
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut raw = vec![self.suite.byte()];
        raw.extend_from_slice(&self.identity.0);
        raw.extend_from_slice(&checksum(self.suite.byte(), &self.identity));
        write!(f, "{ADDRESS_PREFIX}{}", BASE32_NOPAD.encode(&raw).to_ascii_lowercase())?;
        if let Some(l) = &self.locator {
            write!(f, "@{l}")?;
        }
        Ok(())
    }
}

/// A random 16-byte record key, written as 26 lowercase base32 characters.
/// Veil never uses atproto's time-based record keys.
pub fn random_rkey(rng: &mut impl crate::Rng) -> String {
    rkey_from_bytes(&rng.array::<16>())
}

/// Writes 16 bytes as a record key, the same way [`random_rkey`] does.
pub fn rkey_from_bytes(b: &[u8; 16]) -> String {
    BASE32_NOPAD.encode(b).to_ascii_lowercase()
}
