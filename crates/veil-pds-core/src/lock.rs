//! Locks: one, two or three audience keys hashed together.
//!
//! lock = KDF(ikm = keys in ascending byte order, concatenated,
//!            info = "veil/lock/v1" || suite || count)
//! A reader who holds every key in a lock can rebuild it. A reader who holds
//! only some cannot, and cannot tell which keys it needs.

use crate::kdf::{info, kdf_key, label};
use crate::suite::{KEY_LEN, SuiteId};
use crate::{Error, Result};
use zeroize::Zeroizing;

/// The most keys one lock can require.
pub const MAX_KEYS_PER_LOCK: usize = 3;

/// A 32-byte symmetric key.
pub type Key = [u8; KEY_LEN];

/// Builds the lock for `keys`, in any order. Fails with `BadLock` unless there
/// are 1 to 3 keys and no two are equal.
pub fn lock(suite: SuiteId, keys: &[&Key]) -> Result<Zeroizing<Key>> {
    if keys.is_empty() || keys.len() > MAX_KEYS_PER_LOCK {
        return Err(Error::BadLock);
    }
    let mut sorted: Vec<&Key> = keys.to_vec();
    sorted.sort();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::BadLock);
    }
    let mut ikm = Zeroizing::new(Vec::with_capacity(KEY_LEN * sorted.len()));
    for k in &sorted {
        ikm.extend_from_slice(&k[..]);
    }
    let count = sorted.len() as u8;
    let info = info(label::LOCK, suite, &[&[count]]);
    Ok(Zeroizing::new(kdf_key(suite, None, &ikm, &info)))
}

/// A lock that some subset of a reader's keys could have built.
pub struct CandidateLock {
    /// Indices into the `keys` passed to [`candidate_locks`] of the keys
    /// this lock was built from.
    pub key_indices: Vec<usize>,
    /// The lock.
    pub lock: Zeroizing<Key>,
}

/// Every lock buildable from `keys`: all subsets of size 1 to 3. For n keys
/// that is n + C(n,2) + C(n,3); 5,488 for n = 32.
pub fn candidate_locks(suite: SuiteId, keys: &[Key]) -> Vec<CandidateLock> {
    let n = keys.len();
    let mut out = Vec::new();
    for i in 0..n {
        push(&mut out, suite, keys, vec![i]);
        for j in i + 1..n {
            push(&mut out, suite, keys, vec![i, j]);
            for k in j + 1..n {
                push(&mut out, suite, keys, vec![i, j, k]);
            }
        }
    }
    out
}

/// Adds the lock built from `keys[idx]` to `out`. A subset containing two
/// equal keys has no lock, so it is skipped.
fn push(out: &mut Vec<CandidateLock>, suite: SuiteId, keys: &[Key], idx: Vec<usize>) {
    let refs: Vec<&Key> = idx.iter().map(|&i| &keys[i]).collect();
    if let Ok(l) = lock(suite, &refs) {
        out.push(CandidateLock { key_indices: idx, lock: l });
    }
}
