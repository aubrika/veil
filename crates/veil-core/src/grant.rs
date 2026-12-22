//! Grants: an HPKE encryption of a pair key to a reader's ML-KEM-1024 key.
//!
//! HPKE base mode, KEM ML-KEM-1024 (0x0042, draft-ietf-hpke-pq), KDF
//! HKDF-SHA384, AEAD AES-256-GCM. `info` binds the suite, the owner's identity
//! and the reader's identity. An entry is enc (1,568) || sealed pair key (48):
//! 1,616 bytes. Sixteen entries make a page, in random order, with unused
//! entries filled with random bytes. Readers find theirs by trial decryption.

use crate::kdf::{info, label};
use crate::keys::{DecryptionKey, EncryptionKey};
use crate::suite::*;
use crate::{Error, Identity, ReaderId, Result, Rng};
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use zeroize::Zeroizing;

fn hpke() -> Hpke<HpkeLibcrux> {
    Hpke::new(Mode::Base, KemAlgorithm::MlKem1024, KdfAlgorithm::HkdfSha384, AeadAlgorithm::Aes256Gcm)
}

/// HPKE `info` for a grant entry: binds the suite, owner and reader.
pub fn grant_info(suite: u8, owner: &Identity, reader: &ReaderId) -> Vec<u8> {
    info(label::GRANT, suite, &[&owner.0, &reader.0])
}

/// Seals `pair_key` to the reader. HPKE's encapsulation randomness comes from
/// the library's own generator, so grant entries are never deterministic.
pub fn seal_entry(
    suite: u8,
    to: &EncryptionKey,
    owner: &Identity,
    reader: &ReaderId,
    pair_key: &[u8; 32],
) -> Result<[u8; GRANT_ENTRY_LEN]> {
    check(suite)?;
    let public_key = HpkePublicKey::new(to.0.clone());
    let info = grant_info(suite, owner, reader);
    let (enc, ct) = hpke()
        .seal(&public_key, &info, &[], pair_key, None, None, None)
        .map_err(|e| Error::Crypto(format!("HPKE seal failed: {e:?}")))?;
    if enc.len() != KEM_CIPHERTEXT_LEN || ct.len() != KEY_LEN + TAG_LEN {
        return Err(Error::Crypto(format!(
            "HPKE seal returned {} + {} bytes; expected {KEM_CIPHERTEXT_LEN} + {}",
            enc.len(),
            ct.len(),
            KEY_LEN + TAG_LEN
        )));
    }
    let mut out = [0u8; GRANT_ENTRY_LEN];
    out[..KEM_CIPHERTEXT_LEN].copy_from_slice(&enc);
    out[KEM_CIPHERTEXT_LEN..].copy_from_slice(&ct);
    Ok(out)
}

/// Tries one entry. An entry for anyone else fails authentication.
pub fn open_entry(
    suite: u8,
    entry: &[u8],
    dk: &DecryptionKey,
    owner: &Identity,
    reader: &ReaderId,
) -> Result<Zeroizing<[u8; 32]>> {
    check(suite)?;
    if entry.len() != GRANT_ENTRY_LEN {
        return Err(Error::Malformed("grant entry length"));
    }
    let (enc, ct) = entry.split_at(KEM_CIPHERTEXT_LEN);
    let private_key = HpkePrivateKey::new(dk.seed().to_vec());
    let info = grant_info(suite, owner, reader);
    let pt = hpke().open(enc, &private_key, &info, &[], ct, None, None, None).map_err(|_| Error::Decrypt)?;
    let pt = Zeroizing::new(pt);
    Ok(Zeroizing::new(pt.as_slice().try_into().map_err(|_| Error::Decrypt)?))
}

/// One `<ns>.grant` record: [`GRANT_ENTRIES_PER_PAGE`] entries of
/// [`GRANT_ENTRY_LEN`] bytes each, concatenated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantPage {
    pub suite: u8,
    pub entries: Vec<u8>,
}

/// The byte range of entry `i` within [`GrantPage::entries`].
fn entry_range(i: usize) -> std::ops::Range<usize> {
    i * GRANT_ENTRY_LEN..(i + 1) * GRANT_ENTRY_LEN
}

impl GrantPage {
    /// A page whose entries are all random bytes.
    pub fn random(suite: u8, rng: &mut impl Rng) -> Self {
        GrantPage { suite, entries: rng.vec(GRANT_ENTRY_LEN * GRANT_ENTRIES_PER_PAGE) }
    }
    pub fn validate(&self) -> Result<()> {
        check(self.suite)?;
        if self.entries.len() != GRANT_ENTRY_LEN * GRANT_ENTRIES_PER_PAGE {
            return Err(Error::Malformed("grant page length"));
        }
        Ok(())
    }
    pub fn entry(&self, i: usize) -> &[u8] {
        &self.entries[entry_range(i)]
    }
    pub fn set_entry(&mut self, i: usize, e: &[u8; GRANT_ENTRY_LEN]) {
        self.entries[entry_range(i)].copy_from_slice(e);
    }
    /// Overwrites entry `i` with random bytes, so it looks like any other unused entry.
    pub fn clear_entry(&mut self, i: usize, rng: &mut impl Rng) {
        rng.fill(&mut self.entries[entry_range(i)]);
    }
    /// Tries every entry with `dk`. Returns the index of the first entry that
    /// opens and the pair key inside it, or `None` if no entry is for this reader.
    pub fn find(
        &self,
        dk: &DecryptionKey,
        owner: &Identity,
        reader: &ReaderId,
    ) -> Option<(usize, Zeroizing<[u8; 32]>)> {
        for i in 0..GRANT_ENTRIES_PER_PAGE {
            if let Ok(pair_key) = open_entry(self.suite, self.entry(i), dk, owner, reader) {
                return Some((i, pair_key));
            }
        }
        None
    }
}
