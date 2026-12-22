//! Delivery records: the audience keys one reader may hold.
//!
//! One `<ns>.delivery` record per reader, at a record key derived from the
//! pair key, sealed under a key derived from the pair key. The plaintext is a
//! version byte and 32 slots of (kind byte, 32-byte key), zero-padded so the
//! sealed box is exactly 2,048 bytes. Unused slots have kind 0 and random key
//! bytes. A delivery is authoritative: a reader replaces the keys it holds
//! from this owner with the keys in the current delivery.

use crate::pair::{delivery_key, delivery_rkey};
use crate::seal::{Part, Position, SealedBox};
use crate::suite::SuiteId;
use crate::{Error, Identity, Namespace, Result, Rng};

/// How many keys a delivery holds. Every delivery has this many slots, used
/// or not, so its size says nothing about how many keys are in it.
pub const DELIVERY_SLOTS: usize = 32;
/// One slot: a kind byte, then a 32-byte key.
pub const SLOT_LEN: usize = 33;
/// The first byte of a delivery's plaintext.
pub const DELIVERY_VERSION: u8 = 1;

/// Offset of slot `s` in the plaintext, which starts with the version byte.
fn slot_offset(s: usize) -> usize {
    1 + s * SLOT_LEN
}
/// salt (32) + commitment (32) + ciphertext (1,968 + 16) = 2,048.
pub const DELIVERY_PLAINTEXT_LEN: usize = 1968;

/// Audience key kinds. The kind is only a label; Veil treats every kind alike.
pub mod kind {
    /// An unused slot. No key has this kind.
    pub const UNUSED: u8 = 0;
    /// A circle: readers the owner chose.
    pub const CIRCLE: u8 = 1;
    /// An audience an application defines, such as its members.
    pub const APP: u8 = 2;
    /// A group.
    pub const GROUP: u8 = 3;
}

/// The audience keys one owner delivers to one reader.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Delivery {
    /// The keys, at most [`DELIVERY_SLOTS`] of them.
    pub keys: Vec<KeyEntry>,
}

/// One key in a delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    /// What the key is for: one of the [`kind`] constants other than `UNUSED`.
    pub kind: u8,
    /// The audience key.
    pub key: [u8; 32],
}

/// A `<ns>.delivery` record: a [`Delivery`], sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    /// The suite the delivery is sealed under.
    pub suite: SuiteId,
    /// The sealed slots.
    pub sealed: SealedBox,
}

impl Delivery {
    /// The record key of the delivery to the reader who holds `pair_key`. It is
    /// derived from the pair key, so only the owner and that reader can tell
    /// whose delivery a record is.
    pub fn rkey(suite: SuiteId, pair_key: &[u8; 32], owner: &Identity) -> String {
        delivery_rkey(suite, pair_key, owner)
    }

    /// Seals this delivery for the reader who holds `pair_key`, to be written
    /// to the delivery collection of namespace `ns`. Returns the record key
    /// to write it at, and the record.
    pub fn seal(
        &self,
        ns: &Namespace,
        suite: SuiteId,
        pair_key: &[u8; 32],
        owner: &Identity,
        rng: &mut impl Rng,
    ) -> Result<(String, DeliveryRecord)> {
        if self.keys.len() > DELIVERY_SLOTS {
            return Err(Error::Invalid(format!(
                "{} keys do not fit the {DELIVERY_SLOTS} slots of a delivery",
                self.keys.len()
            )));
        }
        let mut pt = zeroize::Zeroizing::new(vec![0u8; DELIVERY_PLAINTEXT_LEN]);
        pt[0] = DELIVERY_VERSION;
        for s in 0..DELIVERY_SLOTS {
            let off = slot_offset(s);
            match self.keys.get(s) {
                Some(entry) => {
                    if entry.kind == kind::UNUSED {
                        return Err(Error::Invalid("kind 0 is reserved for unused slots".into()));
                    }
                    pt[off] = entry.kind;
                    pt[off + 1..off + SLOT_LEN].copy_from_slice(&entry.key);
                }
                // An unused slot keeps kind 0 and gets random key bytes.
                None => rng.fill(&mut pt[off + 1..off + SLOT_LEN]),
            }
        }
        let rkey = delivery_rkey(suite, pair_key, owner);
        let coll = ns.delivery();
        let pos = Position { suite, author: owner, collection: &coll, rkey: &rkey, part: Part::Record };
        let key = delivery_key(suite, pair_key, owner);
        let sealed = SealedBox::seal(suite, &key, &pos.aad(), &pt, rng);
        Ok((rkey, DeliveryRecord { suite, sealed }))
    }

    /// Opens a delivery record found at `rkey` in the delivery collection of
    /// namespace `ns`.
    pub fn open(
        ns: &Namespace,
        rec: &DeliveryRecord,
        pair_key: &[u8; 32],
        owner: &Identity,
        rkey: &str,
    ) -> Result<Delivery> {
        let coll = ns.delivery();
        let pos = Position { suite: rec.suite, author: owner, collection: &coll, rkey, part: Part::Record };
        let pt = rec.sealed.open(rec.suite, &delivery_key(rec.suite, pair_key, owner), &pos.aad())?;
        if pt.len() != DELIVERY_PLAINTEXT_LEN || pt[0] != DELIVERY_VERSION {
            return Err(Error::Malformed("delivery plaintext"));
        }
        let mut keys = Vec::new();
        for s in 0..DELIVERY_SLOTS {
            let off = slot_offset(s);
            let key_kind = pt[off];
            if key_kind != kind::UNUSED {
                // unwrap(): the range is SLOT_LEN - 1 = 32 bytes.
                let key = pt[off + 1..off + SLOT_LEN].try_into().unwrap();
                keys.push(KeyEntry { kind: key_kind, key });
            }
        }
        Ok(Delivery { keys })
    }
}
