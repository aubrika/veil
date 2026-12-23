//! The keyring: every key a holder owns or has been given, organized by the
//! identity whose Veil each key opens.
//!
//! Plaintext is CBOR (RFC 8949) of [`Keyring`], maps in field order (the
//! keyring is never hashed or signed, so no canonical form is needed),
//! length-prefixed and zero-padded so the ciphertext is a multiple of 64 KiB. It is sealed
//! under the keyring key with a fresh salt on every write. The keyring key is
//! derived from a recovery passphrase with Argon2id. The Argon2id parameters
//! are stored in the record, so they can change without a format change.

use crate::kdf::{format_hash, label};
use crate::seal::{LENGTH_PREFIX_LEN, Part, Position, SealedBox, pad, unpad};
use crate::suite::backends::password::argon2id;
use crate::suite::{KEM_SEED_LEN, SIGNING_SEED_LEN, SUITE, SuiteId, TAG_LEN};
use crate::{Error, Identity, Namespace, Result, Rng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The keyring's ciphertext length is a multiple of this.
pub const KEYRING_STEP: usize = 1 << 16;
/// The keyring format's version, which is its first field.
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

/// 32 bytes: a symmetric key.
pub type B32 = Bytes<32>;
/// 48 bytes: an identity or a reader id.
pub type B48 = Bytes<48>;
/// 16 bytes: the id of an audience or a group.
pub type B16 = Bytes<16>;

/// Everything a holder keeps secret or has to remember: the keys of their own
/// Veil, their audiences and readers, how each of their records is locked, and
/// what they hold for each Veil they read.
///
/// Encoded as CBOR. Stored sealed in the Veil as a [`KeyringRecord`], or
/// wherever the caller keeps it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Keyring {
    /// Always [`KEYRING_VERSION`].
    pub version: u32,
    /// The suite byte of the holder's own keys below. Left out of the CBOR
    /// for suite 1, so keyrings written before this field existed still read.
    #[serde(default = "suite_1_byte", skip_serializing_if = "is_suite_1_byte")]
    pub suite: u8,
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
    /// Group keys the holder has been given.
    pub groups: Vec<GroupKey>,
}

/// The keys of the holder's own Veil.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct OwnKeys {
    /// The seed of the signing key.
    pub signing_seed: Bytes<SIGNING_SEED_LEN>,
    /// The seed of the current decryption key.
    #[serde(with = "serde_bytes")]
    pub decryption_seed: Vec<u8>,
    /// The secret that every granted pair key is derived from.
    pub pair_root: B32,
    /// Sequence number of the current key record.
    pub key_seq: u64,
    /// Counter of the last head written.
    pub head_counter: u64,
    /// DID of the repository that hosts this Veil.
    pub locator: String,
    /// Decryption keys replaced by a later key record, kept so grants
    /// addressed to them can still be opened.
    pub retired_decryption_seeds: Vec<Bytes<KEM_SEED_LEN>>,
}

/// Readers who share a key: a circle, or an audience an application defines.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Audience {
    /// A random id, which the catalog names the audience by.
    pub id: B16,
    /// What readers are told the key is for: one of [`crate::delivery::kind`].
    pub kind: u8,
    /// The holder's own name for the audience. It stays in the keyring.
    pub label: String,
    /// The current key. Replaced when a member leaves.
    pub key: B32,
    /// Readers admitted, with what admitted each.
    pub members: Vec<Member>,
    /// True if someone else controls this key, such as an app's members key.
    /// The holder seals under it and never replaces it. Left out of the CBOR
    /// when false, so keyrings written before this field existed still read.
    #[serde(default, skip_serializing_if = "is_false")]
    pub imported: bool,
}

/// Why a reader is in an audience: what admitted them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AdmissionReason {
    /// The reader's grant. They stay when a match with them ends.
    Grant,
    /// A match with the reader's Veil. They leave when the match ends.
    Match,
}

impl AdmissionReason {
    fn byte(self) -> u8 {
        match self {
            AdmissionReason::Grant => 1,
            AdmissionReason::Match => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(AdmissionReason::Grant),
            2 => Some(AdmissionReason::Match),
            _ => None,
        }
    }
}

/// A reader admitted to an audience.
///
/// Encoded as the reader id alone (a 48-byte string) when `reason` is `None`,
/// which is how every member was encoded before reasons were recorded, so
/// earlier keyrings still read. Otherwise encoded as a map of `id` and `tie`
/// (1 for a grant, 2 for a match). The stored field keeps the name `tie` that
/// 1.0 gave it, so that keyrings read in both directions.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Zeroize)]
pub struct Member {
    /// The reader's id.
    pub id: B48,
    /// What admitted them, or `None` for a member admitted before Veil
    /// recorded it. When a match ends, such a member is treated as admitted
    /// by the match, so that an earlier keyring errs toward taking a key back.
    #[zeroize(skip)]
    pub reason: Option<AdmissionReason>,
}

#[derive(Serialize, Deserialize)]
struct MemberWithReason {
    id: B48,
    #[serde(rename = "tie")]
    reason: u8,
}

impl Serialize for Member {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self.reason {
            None => self.id.serialize(s),
            Some(reason) => MemberWithReason { id: self.id, reason: reason.byte() }.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Member;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a reader id, or a map of a reader id and an admission reason")
            }
            fn visit_bytes<E: serde::de::Error>(self, b: &[u8]) -> std::result::Result<Member, E> {
                let id: [u8; 48] = b.try_into().map_err(|_| E::invalid_length(b.len(), &"48 bytes"))?;
                Ok(Member { id: Bytes(id), reason: None })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> std::result::Result<Member, A::Error> {
                let m = MemberWithReason::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                let reason = AdmissionReason::from_byte(m.reason)
                    .ok_or_else(|| serde::de::Error::custom("unknown admission reason"))?;
                Ok(Member { id: m.id, reason: Some(reason) })
            }
        }
        d.deserialize_any(V)
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn suite_1_byte() -> u8 {
    crate::suite::SUITE_1.byte()
}

fn is_suite_1_byte(b: &u8) -> bool {
    *b == suite_1_byte()
}

/// A reader the holder has granted to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct ReaderState {
    /// The reader's id: their root identity, or the hash of their bare key.
    pub id: B48,
    /// True if addressed by a bare ML-KEM key rather than a Veil.
    pub bare: bool,
    /// Rises when the reader is revoked, so that a later grant gives them a
    /// different pair key.
    pub epoch: u32,
    /// Where this reader's grant entry sits, if it has one.
    pub grant_page: Option<String>,
    /// The entry's index within that page.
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
    /// One of [`lock_part`].
    pub kind: u8,
    /// The key's id, of the length its kind has.
    #[serde(with = "serde_bytes")]
    pub id: Vec<u8>,
}

/// How one of the holder's sealed records is locked.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct CatalogEntry {
    /// The record's key.
    pub rkey: String,
    /// The keys the record's lock was built from.
    pub lock: Vec<LockPart>,
    /// The record's nested slots, if it has any, so that each can be sealed
    /// again after one of its keys is replaced. Left out of the CBOR for a
    /// record without slots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<CatalogSlots>,
}

/// How the nested slots of one of the holder's sealed records are locked.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct CatalogSlots {
    /// The ciphertext length of every slot.
    pub size: u32,
    /// One entry per slot, in order: the lock of a used slot, `None` for an
    /// unused one.
    pub locks: Vec<Option<Vec<LockPart>>>,
}

/// A pair key another Veil's owner shares with this holder.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct PairKeyEntry {
    /// The key.
    pub key: B32,
    /// True if it came from a matching protocol, false if from a grant.
    pub matched: bool,
}

/// One per other Veil, indexed by identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct VeilEntry {
    /// The identity pinned: the Veil's current identity when last opened.
    pub identity: B48,
    /// The repositories it has been read from, most recent last.
    pub locators: Vec<String>,
    /// False if first reached through a bare DID (trust on first use).
    pub verified: bool,
    /// The suite byte of that Veil's key record when it was last opened: the
    /// suite is pinned with the identity. `None` until the Veil has been
    /// opened, and left out of the CBOR then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<u8>,
    /// The highest key record sequence number seen for the pinned identity.
    pub key_seq: u64,
    /// The highest head counter seen.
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

/// An audience key another Veil's owner delivered to this holder.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct DeliveredKey {
    /// The kind the owner gave it.
    pub kind: u8,
    /// The key.
    pub key: B32,
}

/// A succession this holder has followed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct Succession {
    /// The earlier identity.
    pub from: B48,
    /// The identity it signed over to.
    pub to: B48,
}

/// A key shared by a group.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
pub struct GroupKey {
    /// The group's id.
    pub group: B16,
    /// The key.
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
    /// An empty keyring, of the suite this build writes.
    pub fn new() -> Self {
        Keyring {
            version: KEYRING_VERSION,
            suite: SUITE.byte(),
            counter: 0,
            own: None,
            audiences: vec![],
            readers: vec![],
            catalog: vec![],
            veils: vec![],
            groups: vec![],
        }
    }

    /// The keyring as CBOR. This holds every secret the holder has.
    pub fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::new());
        ciborium::into_writer(self, &mut *v).expect("CBOR encoding of keyring");
        v
    }

    /// Decodes a keyring. Fails with `Keyring` unless it is CBOR of the current
    /// version.
    pub fn from_cbor(b: &[u8]) -> Result<Self> {
        let k: Keyring = ciborium::from_reader(b).map_err(|e| Error::Keyring(e.to_string()))?;
        if k.version != KEYRING_VERSION {
            return Err(Error::Keyring(format!("unsupported version {}", k.version)));
        }
        Ok(k)
    }

    /// The entry for the Veil pinned as `id`.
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
            suite: None,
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

/// The most memory, in KiB, that Argon2id parameters read from a record may
/// ask for: 1 GiB. The parameters sit in the clear on a host, so without a
/// limit the host could make a client allocate until it fails.
pub const MAX_KDF_MEM_KIB: u32 = 1 << 20;
/// The most passes Argon2id parameters read from a record may ask for.
pub const MAX_KDF_ITERATIONS: u32 = 16;
/// The most lanes Argon2id parameters read from a record may ask for.
pub const MAX_KDF_PARALLELISM: u32 = 16;

/// Argon2id parameters, stored in the clear in the keyring record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory, in KiB.
    pub mem_kib: u32,
    /// Passes over the memory.
    pub iterations: u32,
    /// Lanes.
    pub parallelism: u32,
    /// The salt.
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

    /// Derives the keyring key from the recovery passphrase. Refuses
    /// parameters above the `MAX_KDF_*` limits.
    pub fn derive(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if self.mem_kib > MAX_KDF_MEM_KIB
            || self.iterations > MAX_KDF_ITERATIONS
            || self.parallelism > MAX_KDF_PARALLELISM
        {
            return Err(Error::Keyring("Argon2id parameters above the limit this client accepts".into()));
        }
        argon2id(self.mem_kib, self.iterations, self.parallelism, &self.salt, passphrase)
    }
}

/// A generated recovery secret: 256 random bits, used in place of a passphrase
/// the holder chooses.
///
/// A keyring kept in the Veil is public ciphertext. Anyone can copy it and
/// guess its passphrase offline for as long as they like, so the keyring is
/// only as strong as that passphrase. A generated secret cannot be guessed.
///
/// Written as `veil-recovery:` and 58 base32 characters in groups of four. The
/// last four bytes encoded are a checksum, so a mistyped secret is rejected
/// instead of opening nothing.
#[derive(Clone)]
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

/// What every written recovery key starts with.
pub const RECOVERY_PREFIX: &str = "veil-recovery:";
const RECOVERY_CHECKSUM_LEN: usize = 4;

impl RecoveryKey {
    /// A new recovery key.
    pub fn generate(rng: &mut impl Rng) -> Self {
        RecoveryKey(Zeroizing::new(rng.array()))
    }

    /// The bytes to pass wherever a passphrase is asked for.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn checksum(secret: &[u8; 32]) -> [u8; RECOVERY_CHECKSUM_LEN] {
        let hash = format_hash(&[label::RECOVERY_CHECKSUM.as_bytes(), secret]);
        let mut c = [0u8; RECOVERY_CHECKSUM_LEN];
        c.copy_from_slice(&hash[..RECOVERY_CHECKSUM_LEN]);
        c
    }

    /// Parses the written form. Case, spaces and the dashes between groups
    /// do not matter.
    pub fn parse(s: &str) -> Result<Self> {
        let body = s.trim().strip_prefix(RECOVERY_PREFIX).ok_or(Error::Malformed("recovery key prefix"))?;
        // Built in one buffer of the final size and changed in place, so
        // that no copy of the secret is left behind in freed memory.
        let mut compact = Zeroizing::new(String::with_capacity(body.len()));
        compact.extend(body.chars().filter(|c| !c.is_whitespace() && *c != '-'));
        compact.make_ascii_uppercase();
        let raw = Zeroizing::new(
            data_encoding::BASE32_NOPAD
                .decode(compact.as_bytes())
                .map_err(|_| Error::Malformed("recovery key base32"))?,
        );
        if raw.len() != 32 + RECOVERY_CHECKSUM_LEN {
            return Err(Error::Malformed("recovery key length"));
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&raw[..32]);
        if raw[32..] != Self::checksum(&secret) {
            return Err(Error::Malformed("recovery key checksum"));
        }
        Ok(RecoveryKey(secret))
    }
}

impl std::fmt::Display for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // As in `parse`: one buffer of the final size, changed in place.
        let mut raw = Zeroizing::new(Vec::with_capacity(32 + RECOVERY_CHECKSUM_LEN));
        raw.extend_from_slice(&*self.0);
        raw.extend_from_slice(&Self::checksum(&self.0));
        let mut text = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&raw));
        text.make_ascii_lowercase();
        write!(f, "{RECOVERY_PREFIX}")?;
        for (i, group) in text.as_bytes().chunks(4).enumerate() {
            if i > 0 {
                write!(f, "-")?;
            }
            // unwrap(): base32 text is ASCII, so every chunk is valid UTF-8.
            write!(f, "{}", std::str::from_utf8(group).unwrap())?;
        }
        Ok(())
    }
}

/// The `<ns>.keyring` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringRecord {
    /// The suite the keyring is sealed under.
    pub suite: SuiteId,
    /// How the key is derived from the passphrase.
    pub kdf: KdfParams,
    /// The sealed keyring.
    pub sealed: SealedBox,
}

impl KeyringRecord {
    /// Seals `keyring` under `key`, which `kdf` derives from the passphrase.
    /// The record sits at `<ns>.keyring/self` in `owner`'s Veil.
    pub fn seal(
        ns: &Namespace,
        keyring: &Keyring,
        key: &[u8; 32],
        kdf: KdfParams,
        owner: &Identity,
        rng: &mut impl Rng,
    ) -> Result<Self> {
        let cbor = keyring.to_cbor();
        let steps = (cbor.len() + LENGTH_PREFIX_LEN + TAG_LEN).div_ceil(KEYRING_STEP);
        let pt = pad(&cbor, steps * KEYRING_STEP - TAG_LEN)?;
        let collection = ns.keyring();
        let pos = Position {
            suite: SUITE,
            author: owner,
            collection: &collection,
            rkey: crate::nsid::SELF,
            part: Part::Record,
        };
        Ok(KeyringRecord { suite: SUITE, kdf, sealed: SealedBox::seal(SUITE, key, &pos.aad(), &pt, rng) })
    }

    /// Opens the keyring record of `owner`'s Veil in namespace `ns`.
    pub fn open(&self, ns: &Namespace, key: &[u8; 32], owner: &Identity) -> Result<Keyring> {
        if self.sealed.ciphertext.is_empty() || !self.sealed.ciphertext.len().is_multiple_of(KEYRING_STEP) {
            return Err(Error::Malformed("keyring size"));
        }
        let collection = ns.keyring();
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
