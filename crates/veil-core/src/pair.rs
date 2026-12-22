//! Pair keys: what one owner addresses to one reader.
//!
//! A granted pair key is derived from the owner's pair root, so the owner keeps
//! no secret per reader. Raising the epoch replaces one reader's key. Pair keys
//! are directional: A's key for B differs from B's key for A.

use crate::address::rkey_from_bytes;
use crate::kdf::{hkdf, hkdf32, info, label};
use crate::{Identity, ReaderId};
use zeroize::Zeroizing;

pub type Key = [u8; 32];

/// Random bytes in a record key (see [`crate::address::random_rkey`]).
const RKEY_BYTES: usize = 16;

/// The pair key `owner` grants to `reader` at `epoch`, derived from the owner's
/// pair root.
pub fn granted_pair_key(suite: u8, pair_root: &Key, owner: &Identity, reader: &ReaderId, epoch: u32) -> Zeroizing<Key> {
    Zeroizing::new(hkdf32(
        None,
        pair_root,
        &info(label::PAIR, suite, &[&owner.0, &reader.0, &epoch.to_be_bytes()]),
    ))
}

/// From the 32-byte key a matching protocol (such as Hershel) leaves both
/// members holding, the key `author` uses for records addressed to `reader`.
/// Each member computes both directions.
pub fn matched_pair_key(suite: u8, shared: &Key, author: &Identity, reader: &Identity) -> Zeroizing<Key> {
    Zeroizing::new(hkdf32(None, shared, &info(label::MATCHED, suite, &[&author.0, &reader.0])))
}

/// The key that seals the reader's delivery record. Kept separate from the
/// pair key itself so a lock of the pair key alone never equals it.
pub fn delivery_key(suite: u8, pair_key: &Key, owner: &Identity) -> Zeroizing<Key> {
    Zeroizing::new(hkdf32(None, pair_key, &info(label::DELIVERY_KEY, suite, &[&owner.0])))
}

/// The record key of the reader's delivery record. Only holders of the pair key
/// can compute it or link the record to the reader.
pub fn delivery_rkey(suite: u8, pair_key: &Key, owner: &Identity) -> String {
    let mut b = [0u8; RKEY_BYTES];
    hkdf(None, pair_key, &info(label::DELIVERY_RKEY, suite, &[&owner.0]), &mut b);
    rkey_from_bytes(&b)
}
