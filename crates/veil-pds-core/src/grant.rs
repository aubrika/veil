//! Grants: a public-key encryption of a pair key to a reader's encryption key.
//!
//! HPKE base mode, with the suite's KEM, KDF and AEAD. `info` binds the suite,
//! the owner's identity and the reader's identity. An entry is the KEM
//! ciphertext followed by the sealed pair key: 1,568 + 48 = 1,616 bytes in
//! suite 1. Sixteen entries make a page, in random order, with unused entries
//! filled with random bytes. Readers find theirs by trial decryption.
//!
//! A page's suite is the suite of the keys its entries are sealed to.

use crate::kdf::{info, label};
use crate::keys::{DecryptionKey, EncryptionKey};
use crate::suite::{GRANT_ENTRIES_PER_PAGE, HpkeAlg, KEY_LEN, Suite, SuiteId, with_suite};
use crate::{Error, Identity, ReaderId, Result, Rng};
use zeroize::Zeroizing;

/// HPKE `info` for a grant entry: binds the suite, owner and reader.
pub fn grant_info(suite: SuiteId, owner: &Identity, reader: &ReaderId) -> Vec<u8> {
    info(label::GRANT, suite, &[&owner.0, &reader.0])
}

/// Seals `pair_key` to the reader. The entry is `suite.sizes().grant_entry`
/// bytes long. HPKE's encapsulation randomness comes from the library's own
/// generator, so grant entries are never deterministic.
pub fn seal_entry(
    suite: SuiteId,
    to: &EncryptionKey,
    owner: &Identity,
    reader: &ReaderId,
    pair_key: &[u8; KEY_LEN],
) -> Result<Vec<u8>> {
    let info = grant_info(suite, owner, reader);
    with_suite!(suite, S => <<S as Suite>::Hpke as HpkeAlg>::seal(&to.0, &info, pair_key))
}

/// Tries one entry. An entry for anyone else fails authentication, and so
/// does any entry of a suite other than the decryption key's.
pub fn open_entry(
    suite: SuiteId,
    entry: &[u8],
    dk: &DecryptionKey,
    owner: &Identity,
    reader: &ReaderId,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if entry.len() != suite.sizes().grant_entry {
        return Err(Error::Malformed("grant entry length"));
    }
    if suite != dk.suite() {
        return Err(Error::Decrypt);
    }
    let info = grant_info(suite, owner, reader);
    let pt = Zeroizing::new(with_suite!(suite, S => <<S as Suite>::Hpke as HpkeAlg>::open(dk.seed(), &info, entry))?);
    Ok(Zeroizing::new(pt.as_slice().try_into().map_err(|_| Error::Decrypt)?))
}

/// One `<ns>.grant` record: [`GRANT_ENTRIES_PER_PAGE`] entries of the suite's
/// grant entry length, concatenated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantPage {
    /// The suite of the keys the entries are sealed to.
    pub suite: SuiteId,
    /// The entries, one after another.
    pub entries: Vec<u8>,
}

impl GrantPage {
    /// A page whose entries are all random bytes.
    pub fn random(suite: SuiteId, rng: &mut impl Rng) -> Self {
        GrantPage { suite, entries: rng.vec(suite.sizes().grant_entry * GRANT_ENTRIES_PER_PAGE) }
    }
    /// Fails unless the page is exactly [`GRANT_ENTRIES_PER_PAGE`] entries
    /// of its suite's entry length. A page read from JSON has passed this.
    pub fn validate(&self) -> Result<()> {
        if self.entries.len() != self.suite.sizes().grant_entry * GRANT_ENTRIES_PER_PAGE {
            return Err(Error::Malformed("grant page length"));
        }
        Ok(())
    }
    /// The byte range of entry `i` within [`entries`](Self::entries), or
    /// `None` if the page has no entry `i`.
    fn entry_range(&self, i: usize) -> Option<std::ops::Range<usize>> {
        let len = self.suite.sizes().grant_entry;
        let start = i.checked_mul(len)?;
        let end = start.checked_add(len)?;
        (i < GRANT_ENTRIES_PER_PAGE && end <= self.entries.len()).then_some(start..end)
    }
    /// Entry `i`, or `None` if the page has no entry `i`.
    pub fn entry(&self, i: usize) -> Option<&[u8]> {
        self.entry_range(i).map(|range| &self.entries[range])
    }
    /// Puts `entry` in slot `i`. Fails if it is not one entry of this page's
    /// suite, or the page has no slot `i`.
    pub fn set_entry(&mut self, i: usize, entry: &[u8]) -> Result<()> {
        if entry.len() != self.suite.sizes().grant_entry {
            return Err(Error::Malformed("grant entry length"));
        }
        let range = self.entry_range(i).ok_or(Error::Malformed("grant entry index"))?;
        self.entries[range].copy_from_slice(entry);
        Ok(())
    }
    /// Overwrites entry `i` with random bytes, so it looks like any other
    /// unused entry. Fails if the page has no entry `i`.
    pub fn clear_entry(&mut self, i: usize, rng: &mut impl Rng) -> Result<()> {
        let range = self.entry_range(i).ok_or(Error::Malformed("grant entry index"))?;
        rng.fill(&mut self.entries[range]);
        Ok(())
    }
    /// Tries every entry with `dk`. Returns the index of the first entry that
    /// opens and the pair key inside it, or `None` if no entry is for this reader.
    pub fn find(
        &self,
        dk: &DecryptionKey,
        owner: &Identity,
        reader: &ReaderId,
    ) -> Option<(usize, Zeroizing<[u8; KEY_LEN]>)> {
        (0..GRANT_ENTRIES_PER_PAGE).find_map(|i| {
            let pair_key = open_entry(self.suite, self.entry(i)?, dk, owner, reader).ok()?;
            Some((i, pair_key))
        })
    }
}
