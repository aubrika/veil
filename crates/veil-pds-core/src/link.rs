//! Links from another atproto account to a Veil.
//!
//! The pointer lives in the other account's repository; the acknowledgement
//! lives in the Veil and is covered by the head. Without the acknowledgement a
//! pointer is an unverified claim.

use crate::codec::{Reader, Writer};
use crate::kdf::{format_hash, label};
use crate::{Identity, Result, Rng};

/// A `<ns>.link` record. Exactly one field is set:
/// `veil` (a public pointer: the Veil address), `pointer` (a private pointer:
/// SHA-384 of the identity and a random value), or `account` (a public
/// acknowledgement inside the Veil: the other account's DID).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkRecord {
    /// In another account's repository, for anyone to read: that account's
    /// Veil.
    PublicPointer {
        /// The Veil's address, as written.
        veil: String,
    },
    /// In another account's repository: a pointer that only readers of the
    /// Veil's private acknowledgement can tell is to that Veil.
    PrivatePointer {
        /// See [`private_pointer`].
        pointer: [u8; 48],
    },
    /// In the Veil: the account a public pointer is in, which confirms it.
    Acknowledgement {
        /// The other account's DID.
        account: String,
    },
}

impl LinkRecord {
    /// The canonical bytes hashed into the index.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer::tagged("veil/link/v1");
        match self {
            LinkRecord::PublicPointer { veil } => w.u8(1).str(veil),
            LinkRecord::PrivatePointer { pointer } => w.u8(2).raw(pointer),
            LinkRecord::Acknowledgement { account } => w.u8(3).str(account),
        };
        w.finish()
    }
}

/// The value of a private pointer: SHA-384 of the Veil's identity and the
/// random value kept in the matching [`PrivateAck`].
pub fn private_pointer(identity: &Identity, nonce: &[u8; 32]) -> [u8; 48] {
    format_hash(&[label::LINK_POINTER.as_bytes(), &identity.0, nonce])
}

/// Plaintext of a private acknowledgement: a sealed record, under a circle's
/// lock, holding the other account's DID and the random value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateAck {
    /// The other account's DID.
    pub account: String,
    /// The random value hashed into the pointer.
    pub nonce: [u8; 32],
}

impl PrivateAck {
    /// An acknowledgement of `account`, with a new random value.
    pub fn new(account: &str, rng: &mut impl Rng) -> Self {
        PrivateAck { account: account.to_string(), nonce: rng.array() }
    }
    /// The plaintext to seal.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::tagged("veil/link-ack/v1");
        w.str(&self.account).raw(&self.nonce);
        w.finish()
    }
    /// Parses the plaintext of a sealed record.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b, "private link acknowledgement");
        r.expect_tag("veil/link-ack/v1")?;
        let account = r.string()?;
        let nonce = r.array()?;
        r.end()?;
        Ok(PrivateAck { account, nonce })
    }
    /// Does a private pointer in `account`'s repository refer to this Veil?
    pub fn confirms(&self, identity: &Identity, pointer: &[u8; 48]) -> bool {
        private_pointer(identity, &self.nonce) == *pointer
    }
}
