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
use crate::{Error, Identity, Result, Rng};

pub const DELIVERY_SLOTS: usize = 32;
pub const SLOT_LEN: usize = 33;
pub const DELIVERY_VERSION: u8 = 1;
/// salt (32) + commitment (32) + ciphertext (1,968 + 16) = 2,048.
pub const DELIVERY_PLAINTEXT_LEN: usize = 1968;

/// Audience key kinds. The kind is only a label; Veil treats every kind alike.
pub mod kind {
    pub const UNUSED: u8 = 0;
    pub const CIRCLE: u8 = 1;
    pub const APP: u8 = 2;
    pub const GROUP: u8 = 3;
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Delivery {
    pub keys: Vec<(u8, [u8; 32])>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub suite: u8,
    pub sealed: SealedBox,
}

impl Delivery {
    pub fn rkey(suite: u8, pair_key: &[u8; 32], owner: &Identity) -> String {
        delivery_rkey(suite, pair_key, owner)
    }

    pub fn seal(&self, suite: u8, pair_key: &[u8; 32], owner: &Identity, rng: &mut impl Rng) -> Result<(String, DeliveryRecord)> {
        if self.keys.len() > DELIVERY_SLOTS {
            return Err(Error::TooLarge(self.keys.len()));
        }
        let mut pt = zeroize::Zeroizing::new(vec![0u8; DELIVERY_PLAINTEXT_LEN]);
        pt[0] = DELIVERY_VERSION;
        for s in 0..DELIVERY_SLOTS {
            let off = 1 + s * SLOT_LEN;
            match self.keys.get(s) {
                Some((k, key)) => {
                    if *k == kind::UNUSED {
                        return Err(Error::Invalid("kind 0 is reserved for unused slots".into()));
                    }
                    pt[off] = *k;
                    pt[off + 1..off + SLOT_LEN].copy_from_slice(key);
                }
                None => rng.fill(&mut pt[off + 1..off + SLOT_LEN]),
            }
        }
        let rkey = delivery_rkey(suite, pair_key, owner);
        let coll = crate::nsid::delivery();
        let pos = Position { suite, author: owner, collection: &coll, rkey: &rkey, part: Part::Record };
        let key = delivery_key(suite, pair_key, owner);
        let sealed = SealedBox::seal(suite, &key, &pos.aad(), &pt, rng);
        Ok((rkey.clone(), DeliveryRecord { suite, sealed }))
    }

    pub fn open(rec: &DeliveryRecord, pair_key: &[u8; 32], owner: &Identity, rkey: &str) -> Result<Delivery> {
        crate::suite::check(rec.suite)?;
        let coll = crate::nsid::delivery();
        let pos = Position { suite: rec.suite, author: owner, collection: &coll, rkey, part: Part::Record };
        let pt = rec.sealed.open(rec.suite, &delivery_key(rec.suite, pair_key, owner), &pos.aad())?;
        if pt.len() != DELIVERY_PLAINTEXT_LEN || pt[0] != DELIVERY_VERSION {
            return Err(Error::Malformed("delivery plaintext"));
        }
        let mut keys = Vec::new();
        for s in 0..DELIVERY_SLOTS {
            let off = 1 + s * SLOT_LEN;
            if pt[off] != kind::UNUSED {
                keys.push((pt[off], pt[off + 1..off + SLOT_LEN].try_into().unwrap()));
            }
        }
        Ok(Delivery { keys })
    }
}
