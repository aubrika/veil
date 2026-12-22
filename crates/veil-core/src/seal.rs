//! One key, one ciphertext.
//!
//! AES-256-GCM has a 96-bit nonce and is not key-committing. Veil never
//! encrypts twice under the same key: for every ciphertext, HKDF takes the
//! protecting key and a fresh 32-byte salt and derives an encryption key, a
//! nonce and a 32-byte commitment. Salt and commitment are stored in the
//! clear. A reader compares the commitment before decrypting, which also tells
//! the reader which of their keys opens a record.

use crate::codec::Writer;
use crate::kdf::{hkdf, info, label};
use crate::suite::*;
use crate::{Error, Identity, Result, Rng};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

struct Derived {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 12],
    commitment: [u8; 32],
}

fn derive(suite: u8, protecting_key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN]) -> Derived {
    let mut okm = Zeroizing::new([0u8; 76]);
    hkdf(Some(salt), protecting_key, &info(label::SEAL, suite, &[]), &mut okm[..]);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    Derived { key, nonce: okm[32..44].try_into().unwrap(), commitment: okm[44..76].try_into().unwrap() }
}

/// The commitment a key would produce for a salt. Readers use it to pick the
/// key that opens a ciphertext, without attempting decryption.
pub fn commitment(suite: u8, key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN]) -> [u8; COMMITMENT_LEN] {
    derive(suite, key, salt).commitment
}

/// Salt, commitment and ciphertext (with tag): one sealed object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBox {
    pub salt: [u8; SALT_LEN],
    pub commitment: [u8; COMMITMENT_LEN],
    pub ciphertext: Vec<u8>,
}

impl SealedBox {
    pub fn seal(suite: u8, key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8], rng: &mut impl Rng) -> Self {
        let salt = rng.array();
        Self::seal_with_salt(suite, key, &salt, aad, plaintext)
    }

    /// Deterministic given the salt; exposed for test vectors. The salt must be
    /// fresh and random in real use.
    pub fn seal_with_salt(suite: u8, key: &[u8; KEY_LEN], salt: &[u8; SALT_LEN], aad: &[u8], plaintext: &[u8]) -> Self {
        let d = derive(suite, key, salt);
        let ciphertext = Aes256Gcm::new_from_slice(&d.key[..])
            .unwrap()
            .encrypt(&Nonce::from(d.nonce), Payload { msg: plaintext, aad })
            .expect("AES-GCM encryption of a bounded message");
        SealedBox { salt: *salt, commitment: d.commitment, ciphertext }
    }

    /// True if `key` is the key this box was sealed under (constant time).
    pub fn matches(&self, suite: u8, key: &[u8; KEY_LEN]) -> bool {
        bool::from(commitment(suite, key, &self.salt).ct_eq(&self.commitment))
    }

    /// Compares the commitment first and decrypts only on a match.
    pub fn open(&self, suite: u8, key: &[u8; KEY_LEN], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let d = derive(suite, key, &self.salt);
        if !bool::from(d.commitment.ct_eq(&self.commitment)) {
            return Err(Error::Decrypt);
        }
        Aes256Gcm::new_from_slice(&d.key[..])
            .unwrap()
            .decrypt(&Nonce::from(d.nonce), Payload { msg: &self.ciphertext, aad })
            .map(Zeroizing::new)
            .map_err(|_| Error::Decrypt)
    }

    /// salt || commitment || ciphertext, for boxes nested inside plaintext.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 + self.ciphertext.len());
        v.extend_from_slice(&self.salt);
        v.extend_from_slice(&self.commitment);
        v.extend_from_slice(&self.ciphertext);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < SALT_LEN + COMMITMENT_LEN + TAG_LEN {
            return Err(Error::Malformed("sealed box"));
        }
        Ok(SealedBox {
            salt: b[..32].try_into().unwrap(),
            commitment: b[32..64].try_into().unwrap(),
            ciphertext: b[64..].to_vec(),
        })
    }
}

/// Where a ciphertext sits. Binding it as associated data means a ciphertext
/// cannot be moved to another Veil, record type, record or slot.
#[derive(Clone, Debug)]
pub struct Position<'a> {
    pub suite: u8,
    pub author: &'a Identity,
    pub collection: &'a str,
    pub rkey: &'a str,
    /// Empty for a record's own ciphertext; names a blob or nested slot otherwise.
    pub part: Part,
}

#[derive(Clone, Copy, Debug)]
pub enum Part {
    Record,
    Blob(u32),
    Slot(u32),
}

impl Position<'_> {
    pub fn aad(&self) -> Vec<u8> {
        let mut w = Writer::tagged(label::AAD);
        w.u8(self.suite).raw(&self.author.0).str(self.collection).str(self.rkey);
        match self.part {
            Part::Record => w.u8(0).u32(0),
            Part::Blob(i) => w.u8(1).u32(i),
            Part::Slot(i) => w.u8(2).u32(i),
        };
        w.finish()
    }
    pub fn with_part(&self, part: Part) -> Self {
        Position { part, ..self.clone() }
    }
}

/// Pads `content` into exactly `plaintext_len` bytes: u32 length, content, zeros.
pub fn pad(content: &[u8], plaintext_len: usize) -> Result<Zeroizing<Vec<u8>>> {
    if content.len() + 4 > plaintext_len {
        return Err(Error::TooLarge(content.len()));
    }
    let mut v = Zeroizing::new(vec![0u8; plaintext_len]);
    v[..4].copy_from_slice(&(content.len() as u32).to_be_bytes());
    v[4..4 + content.len()].copy_from_slice(content);
    Ok(v)
}

pub fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if padded.len() < 4 {
        return Err(Error::Malformed("padding"));
    }
    let n = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    if 4 + n > padded.len() || padded[4 + n..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed("padding"));
    }
    Ok(Zeroizing::new(padded[4..4 + n].to_vec()))
}
