//! Sealed records: app content under a lock, with or without nested slots
//! under other locks.
//!
//! The ciphertext is padded to exactly 1, 4, 16 or 64 KiB. Blobs are sealed
//! under the same lock with their own salt (so each has its own derived key),
//! padded to 64 KiB, 256 KiB, 1 MiB or 4 MiB, and uploaded as
//! application/octet-stream. Each blob's salt and commitment sit in the clear
//! beside its reference, because the host must see the reference to keep the
//! blob.

use crate::codec::Reader;
use crate::seal::{LENGTH_PREFIX_LEN, Part, Position, SealedBox, pad, unpad};
use crate::suite::{COMMITMENT_LEN, SALT_LEN, SuiteId, TAG_LEN};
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
    /// The blob's CID.
    pub cid: String,
    /// Its length in bytes.
    pub size: u64,
}

/// A blob reference in a sealed record, with the salt and commitment needed
/// to open the blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlobRef {
    /// Where the sealed blob is.
    pub blob: BlobRef,
    /// The sealed blob's salt.
    pub salt: [u8; SALT_LEN],
    /// The sealed blob's commitment.
    pub commitment: [u8; COMMITMENT_LEN],
}

/// A `<ns>.sealed` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRecord {
    /// The suite the record and its blobs are sealed under.
    pub suite: SuiteId,
    /// The sealed content.
    pub sealed: SealedBox,
    /// The record's blobs, in order.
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

/// A sealed blob, before upload.
pub struct SealedBlob {
    /// The bytes to upload.
    pub ciphertext: Vec<u8>,
    /// Stored beside the blob's reference, in [`SealedBlobRef`].
    pub salt: [u8; SALT_LEN],
    /// Stored beside the blob's reference, in [`SealedBlobRef`].
    pub commitment: [u8; COMMITMENT_LEN],
}

/// Seals blob number `index` of a record.
pub fn seal_blob(
    lock: &[u8; 32],
    pos: &Position,
    index: u32,
    content: &[u8],
    rng: &mut impl Rng,
) -> Result<SealedBlob> {
    let size = size_class(&BLOB_SIZES, content.len())?;
    let pt = pad(content, size - TAG_LEN)?;
    let b = SealedBox::seal(pos.suite, lock, &pos.with_part(Part::Blob(index)).aad(), &pt, rng);
    Ok(SealedBlob { ciphertext: b.ciphertext, salt: b.salt, commitment: b.commitment })
}

/// Opens blob number `index`, given its reference and the downloaded bytes.
pub fn open_blob(
    lock: &[u8; 32],
    pos: &Position,
    index: u32,
    r: &SealedBlobRef,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if !BLOB_SIZES.contains(&bytes.len()) {
        return Err(Error::Malformed("blob size"));
    }
    let b = SealedBox { salt: r.salt, commitment: r.commitment, ciphertext: bytes.to_vec() };
    unpad(&b.open(pos.suite, lock, &pos.with_part(Part::Blob(index)).aad())?)
}

// ------------------------------------------------------------ nested slots
//
// A sealed record can hold parts under other locks than its own. Its plaintext
// then carries a fixed number of equally sized slots, each a sealed box under
// its own lock, beside the record's main content:
//
//   body      = u8(count) ‖ u32(slot_size) ‖ count × slot ‖ content
//   slot      = salt(32) ‖ commitment(32) ‖ ciphertext(slot_size)
//   plaintext = pad(body), sealed with part `Slotted`
//
// An unused slot is random bytes of the same length. Whoever cannot open the
// record sees one padded ciphertext, like any other sealed record. Whoever can
// sees how many slots there are and how long, and cannot tell a used slot
// from an unused one, or what locks any of them.
//
// A slot is inside the record, so its readers must hold the record's lock as
// well as the slot's.

/// Ciphertext lengths (tag included) a nested slot may have.
pub const SLOT_SIZES: [usize; 4] = [1 << 8, 1 << 10, 1 << 12, 1 << 14];
/// The most slots one record may have.
pub const MAX_SLOTS: usize = 16;

/// The bytes one slot takes in a record's plaintext.
pub fn slot_len(slot_size: usize) -> usize {
    SALT_LEN + COMMITMENT_LEN + slot_size
}

/// Fails unless a record may have `count` slots of `slot_size`.
fn check_slot_shape(count: usize, slot_size: usize) -> Result<()> {
    if count == 0 || count > MAX_SLOTS {
        return Err(Error::Invalid(format!("a record has 1 to {MAX_SLOTS} slots, not {count}")));
    }
    if !SLOT_SIZES.contains(&slot_size) {
        return Err(Error::Invalid(format!("{slot_size} is not a slot size")));
    }
    Ok(())
}

/// Seals the slots of a record: one sealed box per `Some`, random bytes per
/// `None`, every one [`slot_len`] bytes long. `slot_size` is the ciphertext
/// length of every slot.
pub fn seal_slots(
    pos: &Position,
    slot_size: usize,
    slots: &[Option<(&[u8; 32], &[u8])>],
    rng: &mut impl Rng,
) -> Result<Vec<Vec<u8>>> {
    check_slot_shape(slots.len(), slot_size)?;
    slots
        .iter()
        .enumerate()
        .map(|(i, s)| match s {
            Some((lock, content)) => {
                let pt = pad(content, slot_size - TAG_LEN)?;
                Ok(SealedBox::seal(pos.suite, lock, &pos.with_part(Part::Slot(i as u32)).aad(), &pt, rng).to_bytes())
            }
            None => Ok(rng.vec(slot_len(slot_size))),
        })
        .collect()
}

/// Seals record content together with nested slots, under `lock` at `pos`.
/// `slots` has one entry for every slot of the record: the slot's lock and
/// content, or `None` for an unused slot.
pub fn seal_slotted(
    lock: &[u8; 32],
    pos: &Position,
    content: &[u8],
    slot_size: usize,
    slots: &[Option<(&[u8; 32], &[u8])>],
    rng: &mut impl Rng,
) -> Result<SealedBox> {
    let sealed_slots = seal_slots(pos, slot_size, slots, rng)?;
    let mut body = Zeroizing::new(Vec::with_capacity(5 + slots.len() * slot_len(slot_size) + content.len()));
    body.push(slots.len() as u8);
    body.extend_from_slice(&(slot_size as u32).to_be_bytes());
    for slot in &sealed_slots {
        body.extend_from_slice(slot);
    }
    body.extend_from_slice(content);
    let size = size_class(&RECORD_SIZES, body.len())?;
    let pt = pad(&body, size - TAG_LEN)?;
    Ok(SealedBox::seal(pos.suite, lock, &pos.with_part(Part::Slotted).aad(), &pt, rng))
}

/// A record with nested slots, opened with the record's own lock.
pub struct Slotted {
    /// The record's main content.
    pub content: Zeroizing<Vec<u8>>,
    /// The ciphertext length of every slot.
    pub slot_size: usize,
    /// Every slot, used or not, as stored. Open them with [`open_slot`] or
    /// [`open_slots`].
    pub slots: Vec<Vec<u8>>,
}

/// Opens a record sealed by [`seal_slotted`]. Fails with `Decrypt` for a
/// record sealed by [`seal_content`], and the other way round.
pub fn open_slotted(lock: &[u8; 32], pos: &Position, sealed: &SealedBox) -> Result<Slotted> {
    if !RECORD_SIZES.contains(&sealed.ciphertext.len()) {
        return Err(Error::Malformed("sealed record size"));
    }
    let body = unpad(&sealed.open(pos.suite, lock, &pos.with_part(Part::Slotted).aad())?)?;
    let mut r = Reader::new(&body, "slotted record");
    let count = r.u8()? as usize;
    let slot_size = r.u32()? as usize;
    check_slot_shape(count, slot_size).map_err(|_| Error::Malformed("slot count or size"))?;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        slots.push(r.raw(slot_len(slot_size))?.to_vec());
    }
    Ok(Slotted { content: Zeroizing::new(r.rest().to_vec()), slot_size, slots })
}

/// A sealed record's plaintext, in whichever of the two layouts it has.
pub enum Content {
    /// Content alone.
    Plain(Zeroizing<Vec<u8>>),
    /// Content with nested slots.
    Slotted(Slotted),
}

/// Opens a sealed record of either layout. The layout is bound into the
/// associated data, so exactly one of the two opens.
pub fn open_record(lock: &[u8; 32], pos: &Position, sealed: &SealedBox) -> Result<Content> {
    match open_content(lock, pos, sealed) {
        Err(Error::Decrypt) => open_slotted(lock, pos, sealed).map(Content::Slotted),
        other => other.map(Content::Plain),
    }
}

/// Opens slot number `index` of a record with `lock`. Fails with `Decrypt` if
/// the slot is unused or under another lock.
pub fn open_slot(pos: &Position, index: usize, slot: &[u8], lock: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let b = SealedBox::from_bytes(slot)?;
    unpad(&b.open(pos.suite, lock, &pos.with_part(Part::Slot(index as u32)).aad())?)
}

/// A nested slot that one of the given locks opened.
pub struct OpenedSlot {
    /// The slot's index in the record.
    pub slot: usize,
    /// The index, in the `locks` passed to [`open_slots`], of the lock that opened it.
    pub lock: usize,
    /// The slot's content.
    pub content: Zeroizing<Vec<u8>>,
}

/// Opens whichever slots any of `locks` opens.
pub fn open_slots(pos: &Position, slots: &[Vec<u8>], locks: &[&[u8; 32]]) -> Vec<OpenedSlot> {
    let mut out = Vec::new();
    for (i, s) in slots.iter().enumerate() {
        // A slot that doesn't parse or that no lock matches is unused or not
        // for this reader. Either way, skip it.
        let Ok(b) = SealedBox::from_bytes(s) else { continue };
        let Some(li) = locks.iter().position(|l| b.matches(pos.suite, l)) else { continue };
        let Ok(content) = open_slot(pos, i, s, locks[li]) else { continue };
        out.push(OpenedSlot { slot: i, lock: li, content });
    }
    out
}
