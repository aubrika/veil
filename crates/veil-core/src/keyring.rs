//! The keyring: every key a holder owns or has been given, organized by the
//! identity whose Veil each key opens.
//!
//! Plaintext is CBOR (RFC 8949) of [`Keyring`], maps in field order (the
//! keyring is never hashed or signed, so no canonical form is needed),
//! length-prefixed and zero-padded so the ciphertext is a multiple of 64 KiB. It is sealed
//! under the keyring key with a fresh salt on every write. The keyring key is
//! derived from a recovery passphrase with Argon2id. The Argon2id parameters
//! are stored in the record, so they can change without a format change.

use crate::seal::{LENGTH_PREFIX_LEN, Part, Position, SealedBox, pad, unpad};
use crate::suite::*;
use crate::{Error, Identity, Result, Rng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The keyring's ciphertext length is a multiple of this.
pub const KEYRING_STEP: usize = 1 << 16;
pub const KEYRING_VERSION: u32 = 1;

/// Fixed-length bytes, encoded as a CBOR byte string and wiped on drop with
/// the rest of the keyring.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Bytes<const N: usize>(pub [u8; N]);

impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let b = serde_bytes::ByteBuf::deserialize(d)?;
        let a: [u8; N] =
            b.as_slice().try_into().map_err(|_| serde::de::Error::invalid_length(b.len(), &"fixed-length bytes"))?;
        Ok(Bytes(a))
    }
}

pub type B32 = Bytes<32>;
pub type B48 = Bytes<48>;
pub type B16 = Bytes<16>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Keyring {
    pub version: u32,
    /// Rises on every write. A device never replaces its local keyring with a
    /// stored copy whose counter is lower.
    pub counter: u64,
    /// The holder's own Veil keys, if the holder has a Veil.
    pub own: Option<OwnKeys>,
    /// The holder's audiences.
    pub audiences: Vec<Audience>,
    /// Readers the holder has granted to.
    pub readers: Vec<ReaderState>,
    /// For each of the holder's own sealed records, the keys its lock was built
    /// from, so the record can be re-sealed when one of them is replaced.
    pub catalog: Vec<CatalogEntry>,
    /// Other Veils the holder reads.
    pub veils: Vec<VeilEntry>,
    pub groups: Vec<GroupKey>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct OwnKeys {
    pub signing_seed: B32,
    #[serde(with = "serde_bytes")]
    pub decryption_seed: Vec<u8>,
    pub pair_root: B32,
    /// Sequence number of the current key record.
    pub key_seq: u64,
    /// Counter of the last head written.
    pub head_counter: u64,
    /// DID of the repository that hosts this Veil.
    pub locator: String,
    /// Decryption keys replaced by a later key record, kept so grants
    /// addressed to them can still be opened.
    pub retired_decryption_seeds: Vec<Bytes<64>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Audience {
    pub id: B16,
    pub kind: u8,
    pub label: String,
    pub key: B32,
    /// Readers admitted, by reader id.
    pub members: Vec<B48>,
}

/// A reader the holder has granted to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct ReaderState {
    pub id: B48,
    /// True if addressed by a bare ML-KEM key rather than a Veil.
    pub bare: bool,
    pub epoch: u32,
    /// Where this reader's grant entry sits, if it has one.
    pub grant_page: Option<String>,
    pub grant_slot: Option<u32>,
}

/// Kinds of [`LockPart`].
pub mod lock_part {
    /// An audience key, by audience id (16 bytes).
    pub const AUDIENCE: u8 = 1;
    /// The current granted pair key for a reader, by reader id (48 bytes).
    pub const PAIR: u8 = 2;
    /// The outgoing matched pair key for a Veil, by identity (48 bytes).
    pub const MATCHED: u8 = 3;
    /// A group key, by group id (16 bytes).
    pub const GROUP: u8 = 4;
}

/// One key a lock was built from, named by kind and id rather than by value,
/// so the record can be re-sealed after that key is replaced.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct LockPart {
    pub kind: u8,
    #[serde(with = "serde_bytes")]
    pub id: Vec<u8>,
}

/// How one of the holder's sealed records is locked.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct CatalogEntry {
    pub rkey: String,
    pub lock: Vec<LockPart>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct PairKeyEntry {
    pub key: B32,
    /// True if it came from a matching protocol, false if from a grant.
    pub matched: bool,
}

/// One per other Veil, indexed by identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct VeilEntry {
    pub identity: B48,
    pub locators: Vec<String>,
    /// False if first reached through a bare DID (trust on first use).
    pub verified: bool,
    pub key_seq: u64,
    pub head_counter: u64,
    /// That owner's pair keys for this holder.
    pub pair_keys: Vec<PairKeyEntry>,
    /// This holder's matched pair key for that owner, if they matched.
    pub outgoing_matched: Option<B32>,
    /// That owner's root identity, recorded when they matched.
    pub matched_root: Option<B48>,
    /// Audience keys that owner delivered.
    pub audience_keys: Vec<DeliveredKey>,
    /// Successions followed. Two different successors of one identity mean a
    /// stolen key: the client stops and warns.
    pub successions: Vec<Succession>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct DeliveredKey {
    pub kind: u8,
    pub key: B32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Succession {
    pub from: B48,
    pub to: B48,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct GroupKey {
    pub group: B16,
    pub key: B32,
}

impl Drop for Keyring {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Default for Keyring {
    fn default() -> Self {
        Self::new()
    }
}

impl Keyring {
    pub fn new() -> Self {
        Keyring {
            version: KEYRING_VERSION,
            counter: 0,
            own: None,
            audiences: vec![],
            readers: vec![],
            catalog: vec![],
            veils: vec![],
            groups: vec![],
        }
    }

    pub fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::new());
        ciborium::into_writer(self, &mut *v).expect("CBOR encoding of keyring");
        v
    }

    pub fn from_cbor(b: &[u8]) -> Result<Self> {
        let k: Keyring = ciborium::from_reader(b).map_err(|e| Error::Keyring(e.to_string()))?;
        if k.version != KEYRING_VERSION {
            return Err(Error::Keyring(format!("unsupported version {}", k.version)));
        }
        Ok(k)
    }

    pub fn veil(&self, id: &Identity) -> Option<&VeilEntry> {
        self.veils.iter().find(|v| v.identity.0 == id.0)
    }

    /// Returns the entry for `id`, adding an empty one if there is none.
    pub fn veil_mut(&mut self, id: &Identity) -> &mut VeilEntry {
        if let Some(i) = self.veils.iter().position(|v| v.identity.0 == id.0) {
            return &mut self.veils[i];
        }
        self.veils.push(VeilEntry {
            identity: Bytes(id.0),
            locators: vec![],
            verified: true,
            key_seq: 0,
            head_counter: 0,
            pair_keys: vec![],
            outgoing_matched: None,
            matched_root: None,
            audience_keys: vec![],
            successions: vec![],
        });
        // unwrap(): an entry was pushed on the line above.
        self.veils.last_mut().unwrap()
    }
}

/// Argon2id parameters, stored in the clear in the keyring record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: [u8; 32],
}

impl KdfParams {
    /// RFC 9106's second recommended option (64 MiB, 3 passes, 4 lanes).
    pub fn recommended(rng: &mut impl Rng) -> Self {
        KdfParams { mem_kib: 64 * 1024, iterations: 3, parallelism: 4, salt: rng.array() }
    }
    /// For tests only.
    pub fn insecure_fast(rng: &mut impl Rng) -> Self {
        KdfParams { mem_kib: 64, iterations: 1, parallelism: 1, salt: rng.array() }
    }

    /// Derives the keyring key from the recovery passphrase.
    pub fn derive(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        use argon2::{Algorithm, Argon2, Params, Version};
        let params = Params::new(self.mem_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|e| Error::Keyring(e.to_string()))?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, &self.salt, &mut out[..])
            .map_err(|e| Error::Keyring(e.to_string()))?;
        Ok(out)
    }
}

/// The `<ns>.keyring` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringRecord {
    pub suite: u8,
    pub kdf: KdfParams,
    pub sealed: SealedBox,
}

impl KeyringRecord {
    /// Seals `keyring` under `key`, which `kdf` derives from the passphrase.
    /// The record sits at `<ns>.keyring/self` in `owner`'s Veil.
    pub fn seal(
        keyring: &Keyring,
        key: &[u8; 32],
        kdf: KdfParams,
        owner: &Identity,
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let cbor = keyring.to_cbor();
        let steps = (cbor.len() + LENGTH_PREFIX_LEN + TAG_LEN).div_ceil(KEYRING_STEP);
        let pt = pad(&cbor, steps * KEYRING_STEP - TAG_LEN)?;
        let collection = crate::nsid::keyring();
        let pos = Position {
            suite: SUITE_1,
            author: owner,
            collection: &collection,
            rkey: crate::nsid::SELF,
            part: Part::Record,
        };
        Ok(KeyringRecord { suite: SUITE_1, kdf, sealed: SealedBox::seal(SUITE_1, key, &pos.aad(), &pt, rng) })
    }

    pub fn open(&self, key: &[u8; 32], owner: &Identity) -> Result<Keyring> {
        check(self.suite)?;
        if self.sealed.ciphertext.is_empty() || !self.sealed.ciphertext.len().is_multiple_of(KEYRING_STEP) {
            return Err(Error::Malformed("keyring size"));
        }
        let collection = crate::nsid::keyring();
        let pos = Position {
            suite: self.suite,
            author: owner,
            collection: &collection,
            rkey: crate::nsid::SELF,
            part: Part::Record,
        };
        let pt = self.sealed.open(self.suite, key, &pos.aad())?;
        Keyring::from_cbor(&unpad(&pt)?)
    }
}
