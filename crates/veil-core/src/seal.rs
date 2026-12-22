//! One key, one ciphertext.
//!
//! An AEAD's nonce is short, and most AEADs are not key-committing. Veil never
//! encrypts twice under the same key: for every ciphertext, the suite's KDF
//! takes the protecting key and a fresh 32-byte salt and derives an encryption
//! key, a nonce and a 32-byte commitment. Salt and commitment are stored in
//! the clear. A reader compares the commitment before decrypting, which also
//! tells the reader which of their keys opens a record.

use crate::codec::Writer;
use crate::kdf::{info, label};
use crate::suite::{
    AeadAlg, COMMITMENT_LEN, KEY_LEN, KdfAlg, MAX_AEAD_KEY_LEN, MAX_AEAD_NONCE_LEN, SALT_LEN, Suite, SuiteId, TAG_LEN,
    with_suite,
};
use crate::{Error, Identity, Result, Rng};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The length prefix [`pad`] writes before the content.
pub const LENGTH_PREFIX_LEN: usize = size_of::<u32>();

/// Everything derived from one protecting key and one salt: one KDF output,
/// split in this order: key, nonce, commitment.
struct Derived {
    /// Sized for the longest key and nonce a suite may have (the fusebox
    /// checks each suite against these limits), so nothing is allocated.
    okm: Zeroizing<[u8; MAX_AEAD_KEY_LEN + MAX_AEAD_NONCE_LEN + COMMITMENT_LEN]>,
    key_len: usize,
    nonce_len: usize,
}

impl Derived {
    fn key(&self) -> &[u8] {
        &self.okm[..self.key_len]
    }
    fn nonce(&self) -> &[u8] {
        &self.okm[self.key_len..self.key_len + self.nonce_len]
    }
    fn commitment(&self) -> [u8; COMMITMENT_LEN] {
        let start = self.key_len + self.nonce_len;
        // unwrap(): the range is exactly COMMITMENT_LEN bytes.
        self.okm[start..start + COMMITMENT_LEN].try_into().unwrap()
    }
}

fn derive<S: Suite>(protecting_key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN]) -> Derived {
    let (key_len, nonce_len) = (S::Aead::KEY_LEN, S::Aead::NONCE_LEN);
    let mut okm = Zeroizing::new([0u8; MAX_AEAD_KEY_LEN + MAX_AEAD_NONCE_LEN + COMMITMENT_LEN]);
    let info = info(label::SEAL, SuiteId::of::<S>(), &[]);
    S::Kdf::derive(Some(salt), protecting_key, &info, &mut okm[..key_len + nonce_len + COMMITMENT_LEN]);
    Derived { okm, key_len, nonce_len }
}

fn seal_in<S: Suite>(key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN], aad: &[u8], plaintext: &[u8]) -> SealedBox {
    let d = derive::<S>(key, salt);
    let ciphertext = S::Aead::seal(d.key(), d.nonce(), aad, plaintext);
    SealedBox { salt: *salt, commitment: d.commitment(), ciphertext }
}

fn open_in<S: Suite>(sealed: &SealedBox, key: &[u8; KEY_LEN], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = derive::<S>(key, &sealed.salt);
    if !bool::from(d.commitment().ct_eq(&sealed.commitment)) {
        return Err(Error::Decrypt);
    }
    S::Aead::open(d.key(), d.nonce(), aad, &sealed.ciphertext).map(Zeroizing::new)
}

/// The commitment a key would produce for a salt. Readers use it to pick the
/// key that opens a ciphertext, without attempting decryption.
pub fn commitment(suite: SuiteId, key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN]) -> [u8; COMMITMENT_LEN] {
    with_suite!(suite, S => derive::<S>(key, salt).commitment())
}

/// Salt, commitment and ciphertext (with tag): one sealed object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBox {
    /// Random. With the key it gives the AEAD key, the nonce and the commitment.
    pub salt: [u8; SALT_LEN],
    /// Lets a holder of the key tell that it is the key, without decrypting.
    pub commitment: [u8; COMMITMENT_LEN],
    /// The ciphertext, with its tag.
    pub ciphertext: Vec<u8>,
}

impl SealedBox {
    /// Seals `plaintext` under `key` with a fresh random salt.
    pub fn seal(suite: SuiteId, key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8], rng: &mut impl Rng) -> Self {
        let salt = rng.array();
        Self::seal_with_salt(suite, key, &salt, aad, plaintext)
    }

    /// Deterministic given the salt; exposed for test vectors. The salt must be
    /// fresh and random in real use.
    pub fn seal_with_salt(
        suite: SuiteId,
        key: &[u8; KEY_LEN],
        salt: &[u8; SALT_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Self {
        with_suite!(suite, S => seal_in::<S>(key, salt, aad, plaintext))
    }

    /// True if `key` is the key this box was sealed under (constant time).
    pub fn matches(&self, suite: SuiteId, key: &[u8; KEY_LEN]) -> bool {
        bool::from(commitment(suite, key, &self.salt).ct_eq(&self.commitment))
    }

    /// Compares the commitment first and decrypts only on a match.
    pub fn open(&self, suite: SuiteId, key: &[u8; KEY_LEN], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        with_suite!(suite, S => open_in::<S>(self, key, aad))
    }

    /// salt || commitment || ciphertext, for boxes nested inside plaintext.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SALT_LEN + COMMITMENT_LEN + self.ciphertext.len());
        v.extend_from_slice(&self.salt);
        v.extend_from_slice(&self.commitment);
        v.extend_from_slice(&self.ciphertext);
        v
    }

    /// Reads the [`to_bytes`](Self::to_bytes) form.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < SALT_LEN + COMMITMENT_LEN + TAG_LEN {
            return Err(Error::Malformed("sealed box"));
        }
        let (salt, rest) = b.split_at(SALT_LEN);
        let (commitment, ciphertext) = rest.split_at(COMMITMENT_LEN);
        // unwrap(): `split_at` gave slices of exactly these lengths.
        Ok(SealedBox {
            salt: salt.try_into().unwrap(),
            commitment: commitment.try_into().unwrap(),
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// Where a ciphertext sits. Binding it as associated data means a ciphertext
/// cannot be moved to another Veil, record type, record or slot.
#[derive(Clone, Debug)]
pub struct Position<'a> {
    /// The suite the ciphertext is sealed under.
    pub suite: SuiteId,
    /// The root identity of the Veil it is in.
    pub author: &'a Identity,
    /// The full name of its record's collection.
    pub collection: &'a str,
    /// Its record's key.
    pub rkey: &'a str,
    /// Which ciphertext of the record this is.
    pub part: Part,
}

/// Which of a record's ciphertexts one is.
#[derive(Clone, Copy, Debug)]
pub enum Part {
    /// The record's own ciphertext.
    Record,
    /// The blob at this index in the record's blob list.
    Blob(u32),
    /// The nested slot at this index inside the record's plaintext.
    Slot(u32),
    /// The record's own ciphertext, when its plaintext holds nested slots.
    /// A different value from `Record`, so that neither layout can be read
    /// as the other.
    Slotted,
}

impl Position<'_> {
    /// The associated data for a ciphertext at this position.
    pub fn aad(&self) -> Vec<u8> {
        let mut w = Writer::tagged(label::AAD);
        w.u8(self.suite.byte()).raw(&self.author.0).str(self.collection).str(self.rkey);
        match self.part {
            Part::Record => w.u8(0).u32(0),
            Part::Blob(i) => w.u8(1).u32(i),
            Part::Slot(i) => w.u8(2).u32(i),
            Part::Slotted => w.u8(3).u32(0),
        };
        w.finish()
    }
    /// The same record, a different part of it.
    pub fn with_part(&self, part: Part) -> Self {
        Position { part, ..self.clone() }
    }
}

/// Pads `content` into exactly `plaintext_len` bytes: u32 length, content, zeros.
pub fn pad(content: &[u8], plaintext_len: usize) -> Result<Zeroizing<Vec<u8>>> {
    if content.len() + LENGTH_PREFIX_LEN > plaintext_len {
        return Err(Error::TooLarge(content.len()));
    }
    let mut v = Zeroizing::new(vec![0u8; plaintext_len]);
    let (prefix, body) = v.split_at_mut(LENGTH_PREFIX_LEN);
    prefix.copy_from_slice(&(content.len() as u32).to_be_bytes());
    body[..content.len()].copy_from_slice(content);
    Ok(v)
}

/// Reverses [`pad`]. Fails if the length prefix runs past the end or any
/// padding byte is not zero.
pub fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let Some((prefix, body)) = padded.split_first_chunk::<LENGTH_PREFIX_LEN>() else {
        return Err(Error::Malformed("padding"));
    };
    let n = u32::from_be_bytes(*prefix) as usize;
    if n > body.len() || body[n..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed("padding"));
    }
    Ok(Zeroizing::new(body[..n].to_vec()))
}
