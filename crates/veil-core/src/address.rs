//! Identities and addresses.
//!
//! A Veil's identity is SHA-384(suite || ML-DSA verification key). An address
//! is that identity plus an optional locator (the DID of the repository that
//! currently hosts it). A reader addressed by a bare ML-KEM key, with no Veil,
//! is identified by SHA-384 of that key.

use crate::kdf::{label, sha384};
use crate::{Error, Result};
use data_encoding::BASE32_NOPAD;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity(pub [u8; 48]);

impl Identity {
    pub fn of_verification_key(suite: u8, vk: &[u8]) -> Self {
        Identity(sha384(&[&[suite], vk]))
    }
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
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
/// bare ML-KEM-1024 key. Both are 48 bytes and are used identically in
/// derivations; the two cannot collide because the hashed inputs differ in
/// length (1 + 2592 bytes against 1568 bytes).
pub type ReaderId = Identity;

pub fn reader_id_of_bare_key(kem_public_key: &[u8]) -> ReaderId {
    Identity(sha384(&[kem_public_key]))
}

/// Written form: `veil:` + base32(identity || checksum), lowercase, no padding,
/// optionally followed by `@` and the locator DID. The checksum is the first 4
/// bytes of SHA-384(label || identity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub identity: Identity,
    pub locator: Option<String>,
}

pub const ADDRESS_PREFIX: &str = "veil:";

fn checksum(id: &Identity) -> [u8; 4] {
    let mut c = [0u8; 4];
    c.copy_from_slice(&sha384(&[label::ADDRESS_CHECKSUM.as_bytes(), &id.0])[..4]);
    c
}

impl Address {
    pub fn new(identity: Identity, locator: Option<String>) -> Self {
        Address { identity, locator }
    }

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
        if raw.len() != 52 {
            return Err(Error::Malformed("address length"));
        }
        let identity = Identity(raw[..48].try_into().unwrap());
        if raw[48..] != checksum(&identity) {
            return Err(Error::Malformed("address checksum"));
        }
        Ok(Address { identity, locator })
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut raw = self.identity.0.to_vec();
        raw.extend_from_slice(&checksum(&self.identity));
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

pub fn rkey_from_bytes(b: &[u8; 16]) -> String {
    BASE32_NOPAD.encode(b).to_ascii_lowercase()
}
