//! Sealed records: app content under a lock.
//!
//! The ciphertext is padded to exactly 1, 4, 16 or 64 KiB. Blobs are sealed
//! under the same lock with their own salt (so each has its own derived key),
//! padded to 64 KiB, 256 KiB, 1 MiB or 4 MiB, and uploaded as
//! application/octet-stream. Each blob's salt and commitment sit in the clear
//! beside its reference, because the host must see the reference to keep the
//! blob.

use crate::seal::{pad, unpad, Part, Position, SealedBox, LENGTH_PREFIX_LEN};
use crate::suite::*;
use crate::{Error, Result, Rng};
use zeroize::Zeroizing;

/// Ciphertext lengths (tag included) a sealed record may have.
pub const RECORD_SIZES: [usize; 4] = [1 << 10, 1 << 12, 1 << 14, 1 << 16];
/// Blob ciphertext lengths.
pub const BLOB_SIZES: [usize; 4] = [1 << 16, 1 << 18, 1 << 20, 1 << 22];

/// Largest content that fits a size class, after the tag and length prefix.
pub fn capacity(size: usize) -> usize {
    size - TAG_LEN - LENGTH_PREFIX_LEN
}

/// The smallest of `sizes` that fits `content_len` bytes of content.
pub fn size_class(sizes: &[usize], content_len: usize) -> Result<usize> {
    sizes.iter().copied().find(|&s| capacity(s) >= content_len).ok_or(Error::TooLarge(content_len))
}

/// An atproto blob reference. Veil blobs are always application/octet-stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobRef {
    pub cid: String,
    pub size: u64,
}

/// A blob reference in a sealed record, with the salt and commitment needed
/// to open the blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlobRef {
    pub blob: BlobRef,
    pub salt: [u8; SALT_LEN],
    pub commitment: [u8; COMMITMENT_LEN],
}

/// A `<ns>.sealed` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRecord {
    pub suite: u8,
    pub sealed: SealedBox,
    pub blobs: Vec<SealedBlobRef>,
}

/// Seals record content under `lock` at `pos` (whose part must be `Record`).
pub fn seal_content(lock: &[u8; 32], pos: &Position, content: &[u8], rng: &mut impl Rng) -> Result<SealedBox> {
    let size = size_class(&RECORD_SIZES, content.len())?;
    let pt = pad(content, size - TAG_LEN)?;
    Ok(SealedBox::seal(pos.suite, lock, &pos.with_part(Part::Record).aad(), &pt, rng))
}

/// Opens record content sealed by [`seal_content`].
pub fn open_content(lock: &[u8; 32], pos: &Position, sealed: &SealedBox) -> Result<Zeroizing<Vec<u8>>> {
    if !RECORD_SIZES.contains(&sealed.ciphertext.len()) {
        return Err(Error::Malformed("sealed record size"));
    }
    unpad(&sealed.open(pos.suite, lock, &pos.with_part(Part::Record).aad())?)
}

/// Seals blob number `index` of a record. Returns the bytes to upload and the
/// salt and commitment to store beside the reference.
pub fn seal_blob(lock: &[u8; 32], pos: &Position, index: u32, content: &[u8], rng: &mut impl Rng) -> Result<(Vec<u8>, [u8; 32], [u8; 32])> {
    let size = size_class(&BLOB_SIZES, content.len())?;
    let pt = pad(content, size - TAG_LEN)?;
    let b = SealedBox::seal(pos.suite, lock, &pos.with_part(Part::Blob(index)).aad(), &pt, rng);
    Ok((b.ciphertext, b.salt, b.commitment))
}

/// Opens blob number `index`, given its reference and the downloaded bytes.
pub fn open_blob(lock: &[u8; 32], pos: &Position, index: u32, r: &SealedBlobRef, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !BLOB_SIZES.contains(&bytes.len()) {
        return Err(Error::Malformed("blob size"));
    }
    let b = SealedBox { salt: r.salt, commitment: r.commitment, ciphertext: bytes.to_vec() };
    unpad(&b.open(pos.suite, lock, &pos.with_part(Part::Blob(index)).aad())?)
}

/// Nested slots: a fixed number of equally sized sealed boxes inside a sealed
/// record's plaintext, so the number of restricted parts is hidden. Unused
/// slots are random bytes of the same length. `slot_size` is the ciphertext
/// length of every slot.
pub fn seal_slots(
    pos: &Position,
    slot_size: usize,
    slots: &[Option<(&[u8; 32], &[u8])>],
    rng: &mut impl Rng,
) -> Result<Vec<Vec<u8>>> {
    slots
        .iter()
        .enumerate()
        .map(|(i, s)| match s {
            Some((lock, content)) => {
                let pt = pad(content, slot_size - TAG_LEN)?;
                Ok(SealedBox::seal(pos.suite, lock, &pos.with_part(Part::Slot(i as u32)).aad(), &pt, rng).to_bytes())
            }
            None => Ok(rng.vec(SALT_LEN + COMMITMENT_LEN + slot_size)),
        })
        .collect()
}

/// Opens whichever slots any of `locks` opens. Returns (slot index, lock index, content).
pub fn open_slots(pos: &Position, slots: &[Vec<u8>], locks: &[[u8; 32]]) -> Vec<(usize, usize, Zeroizing<Vec<u8>>)> {
    let mut out = Vec::new();
    for (i, s) in slots.iter().enumerate() {
        // A slot that doesn't parse or that no lock matches is unused or not
        // for this reader. Either way, skip it.
        let Ok(b) = SealedBox::from_bytes(s) else { continue };
        let Some(li) = locks.iter().position(|l| b.matches(pos.suite, l)) else { continue };
        let aad = pos.with_part(Part::Slot(i as u32)).aad();
        let Ok(padded) = b.open(pos.suite, &locks[li], &aad) else { continue };
        let Ok(content) = unpad(&padded) else { continue };
        out.push((i, li, content));
    }
    out
}
