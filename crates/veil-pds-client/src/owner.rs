//! Everything a holder does to their own Veil.
//!
//! Changes are staged, then [`Owner::commit`] writes them. Each commit uploads
//! a new index and writes the changed records and a new signed head in one
//! atomic repository write, so a reader never sees a record the head does not
//! cover. A change too large for one write (the reference PDS host allows 200
//! writes and a 1 MB body) is split into several, each with its own head.

use crate::host::{MAX_JSON_BODY, Repo, Write};
use crate::{ClientError, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use veil_pds_core::address::{random_rkey, reader_id_of_bare_key, rkey_from_bytes};
use veil_pds_core::delivery::{DELIVERY_SLOTS, Delivery, KeyEntry};
use veil_pds_core::grant::{GrantPage, seal_entry};
use veil_pds_core::head::{Head, Index, RecordPath};
use veil_pds_core::kdf::{format_hash, label};
use veil_pds_core::keyrecord::{KeyRecord, VerifiedKey};
use veil_pds_core::keyring::{
    AdmissionReason, Audience, Bytes, CatalogEntry, CatalogSlots, KEYRING_STEP, KdfParams, Keyring, KeyringRecord,
    LockPart, Member, OwnKeys, PairKeyEntry, ReaderState, RecoveryKey, VeilEntry, lock_part,
};
use veil_pds_core::keys::{DecryptionKey, EncryptionKey, SigningKey};
use veil_pds_core::link::{LinkRecord, PrivateAck, private_pointer};
use veil_pds_core::lock::lock;
use veil_pds_core::nsid;
use veil_pds_core::pair::{granted_pair_key, matched_pair_key};
use veil_pds_core::record::Record;
use veil_pds_core::seal::{Part, Position};
use veil_pds_core::sealed::{
    SealedBlobRef, SealedRecord, open_blob, open_content, open_slot, open_slotted, seal_blob, seal_content,
    seal_slotted,
};
use veil_pds_core::suite::{GRANT_ENTRIES_PER_PAGE, SUITE, TAG_LEN};
use veil_pds_core::{Address, Identity, Namespace, ReaderId, Rng, SuiteId};
use zeroize::Zeroizing;

/// The random identifier of an audience in this holder's keyring. It never
/// appears in a public record.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct AudienceId(pub [u8; 16]);

/// One key in a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRef {
    /// The current key of one of this holder's audiences.
    Audience(AudienceId),
    /// The current granted pair key for one reader.
    Reader(ReaderId),
    /// This holder's matched pair key for another Veil (by its root identity).
    Matched(Identity),
    /// A group key from the keyring.
    Group([u8; 16]),
}

impl KeyRef {
    fn to_part(self) -> LockPart {
        match self {
            KeyRef::Audience(a) => LockPart { kind: lock_part::AUDIENCE, id: a.0.to_vec() },
            KeyRef::Reader(r) => LockPart { kind: lock_part::PAIR, id: r.0.to_vec() },
            KeyRef::Matched(i) => LockPart { kind: lock_part::MATCHED, id: i.0.to_vec() },
            KeyRef::Group(g) => LockPart { kind: lock_part::GROUP, id: g.to_vec() },
        }
    }
    fn from_part(part: &LockPart) -> Result<Self> {
        // The length of the id depends on the kind of key, so the id is
        // converted only once the kind is known.
        fn id<const N: usize>(part: &LockPart) -> Result<[u8; N]> {
            part.id.as_slice().try_into().map_err(|_| ClientError::Invalid("bad lock part in catalog".into()))
        }
        Ok(match part.kind {
            lock_part::AUDIENCE => KeyRef::Audience(AudienceId(id(part)?)),
            lock_part::PAIR => KeyRef::Reader(Identity(id(part)?)),
            lock_part::MATCHED => KeyRef::Matched(Identity(id(part)?)),
            lock_part::GROUP => KeyRef::Group(id(part)?),
            _ => return Err(ClientError::Invalid("bad lock part in catalog".into())),
        })
    }
}

/// A reader to grant to: a Veil (identity checked from its key record, see
/// [`crate::reader::fetch_reader_key`]) or a bare encryption key.
#[derive(Clone, Debug)]
pub struct ReaderKey {
    /// The reader's root identity, or the hash of the bare key.
    pub id: ReaderId,
    /// The suite the encryption key belongs to.
    pub suite: SuiteId,
    /// The key to seal the grant to.
    pub encryption_key: EncryptionKey,
    /// True for a bare key, which has no Veil and so no key record or
    /// identity behind it.
    pub bare: bool,
}

impl ReaderKey {
    /// A bare key of the suite this build writes.
    pub fn bare(encryption_key: EncryptionKey) -> Self {
        ReaderKey { id: reader_id_of_bare_key(SUITE, &encryption_key.0), suite: SUITE, encryption_key, bare: true }
    }
}

/// Where the keyring is kept.
pub enum KeyringStore {
    /// In the `<ns>.keyring` record of this Veil, sealed under a key derived
    /// from the recovery passphrase. Rewritten on every commit.
    InVeil {
        /// The key the keyring is sealed under.
        key: Zeroizing<[u8; 32]>,
        /// How that key was derived, which the keyring record carries.
        kdf: KdfParams,
    },
    /// Somewhere else (an operating-system keystore, a file): the caller
    /// saves [`Owner::keyring`] after each commit.
    Elsewhere,
}

impl KeyringStore {
    /// A keyring in the Veil, under a passphrase the holder chooses.
    ///
    /// The sealed keyring is a public record. Anyone can copy it and guess
    /// the passphrase offline, with nothing to slow them but the Argon2id
    /// parameters, so the keyring is only as strong as the passphrase. Prefer
    /// [`from_recovery_key`](Self::from_recovery_key) unless the holder must
    /// be able to remember the secret.
    pub fn from_passphrase(passphrase: &[u8], kdf: KdfParams) -> Result<Self> {
        Ok(KeyringStore::InVeil { key: kdf.derive(passphrase)?, kdf })
    }

    /// A keyring in the Veil, under a generated 256-bit recovery key, which
    /// cannot be guessed. The holder keeps its written form
    /// (`RecoveryKey::to_string`) and gives its bytes wherever a passphrase
    /// is asked for.
    pub fn from_recovery_key(key: &RecoveryKey, kdf: KdfParams) -> Result<Self> {
        Self::from_passphrase(key.as_bytes(), kdf)
    }

    /// The store of an existing Veil: the passphrase with the Argon2id
    /// parameters its keyring record carries.
    ///
    /// The host serves those parameters, and the key they derive seals the
    /// keyring at the next commit. So they are used only if the Veil's signed
    /// head covers the keyring record that carries them: a host cannot
    /// substitute weaker ones.
    pub fn from_repo(ns: &Namespace, repo: &impl Repo, identity: &Identity, passphrase: &[u8]) -> Result<Self> {
        let checked = fetch_checked(ns, repo, identity)?;
        let rec = covered_keyring_record(ns, repo, &checked.index)?;
        Self::from_passphrase(passphrase, rec.kdf)
    }
}

/// What a restore found, for the holder to confirm.
#[derive(Clone, Debug)]
pub struct AudienceSummary {
    /// The audience's id.
    pub id: AudienceId,
    /// The audience kind the holder gave at creation, which is also the kind
    /// readers see in their delivery.
    pub kind: u8,
    /// The holder's own name for it.
    pub label: String,
    /// The readers in it.
    pub members: Vec<ReaderId>,
}

/// What [`Owner::finish_restore`] could not carry over. Both lists are empty
/// when the keyring that was restored is the Veil's latest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Sealed records the keyring lists under an audience key but could not
    /// open: the keyring is older than they are, or the host did not serve
    /// them. They stay in the repository, and the keyring forgets them.
    /// [`Owner::delete`] removes one.
    pub unreadable: Vec<String>,
    /// Sealed records in the repository that the keyring does not list. They
    /// were published after this keyring was saved, and it has no lock for
    /// them. [`Owner::delete`] removes one.
    pub unlisted: Vec<String>,
}

type Key = [u8; 32];

/// A restricted part of a sealed record: content under its own lock, held
/// inside the record. Its readers need the record's lock and this one.
#[derive(Clone, Copy, Debug)]
pub struct Slot<'a> {
    /// The keys of the slot's lock: one to three, as for a record.
    pub lock: &'a [KeyRef],
    /// What the slot holds.
    pub content: &'a [u8],
}

/// The nested slots of a record being written.
///
/// A record type should always use the same number and size of slots, used
/// or not. Everyone who can open the record sees both, and a record whose
/// shape followed its contents would tell them how many restricted parts it
/// has.
#[derive(Clone, Copy, Debug)]
pub struct Slots<'a> {
    /// The ciphertext length of every slot: one of `veil_pds_core::sealed::SLOT_SIZES`.
    pub size: usize,
    /// One entry per slot, at most `veil_pds_core::sealed::MAX_SLOTS`. `None` is
    /// an unused slot, written as random bytes.
    pub slots: &'a [Option<Slot<'a>>],
}

/// One of this holder's own sealed records, opened.
pub struct OwnRecord {
    /// The record's content.
    pub content: Zeroizing<Vec<u8>>,
    /// The record's blobs, opened, in the order the record lists them.
    pub blobs: Vec<Zeroizing<Vec<u8>>>,
    /// The record's nested slots, if it has any.
    pub slots: Option<OwnSlots>,
}

/// The nested slots of one of this holder's own records, opened.
pub struct OwnSlots {
    /// The ciphertext length of every slot.
    pub size: usize,
    /// One entry per slot, in order. `None` is an unused slot.
    pub slots: Vec<Option<OwnSlot>>,
}

/// One used slot: the keys of its lock, and its content.
pub struct OwnSlot {
    /// The keys of the slot's lock.
    pub lock: Vec<KeyRef>,
    /// What the slot holds.
    pub content: Zeroizing<Vec<u8>>,
}

impl OwnSlots {
    /// These slots as input for writing the record again.
    fn as_input(&self) -> Vec<Option<Slot<'_>>> {
        self.slots.iter().map(|s| s.as_ref().map(|s| Slot { lock: &s.lock, content: &s.content })).collect()
    }
}

/// A change staged for the next commit.
#[derive(Clone, Debug)]
enum Staged {
    /// Create the record, or replace the one at the same path.
    Put(Record),
    /// Delete the committed record at this path.
    Delete,
}

/// A holder's own Veil: its keys, its keyring, and the repository it is
/// written to.
///
/// Changes are staged in memory and written by [`commit`](Self::commit), all
/// or nothing, with one new signed head.
pub struct Owner<R: Repo, G: Rng> {
    /// The namespace of this Veil's collections.
    ns: Namespace,
    repo: R,
    rng: G,
    keyring: Keyring,
    sk: SigningKey,
    dk: DecryptionKey,
    key_record: KeyRecord,
    /// The index covered by the head in the repository.
    committed: Index,
    /// Whether the repository has a head record yet. A new Veil has none
    /// until its first commit.
    has_head: bool,
    /// The repository commit our last write produced, sent as `swap_commit`
    /// so that a write from another device in between is refused.
    commit_cid: Option<String>,
    pending: BTreeMap<RecordPath, Staged>,
    store: KeyringStore,
    /// The counter of the head read when this Veil was opened.
    head_seen: u64,
    /// The keyring may be older than the Veil: nothing is written until
    /// [`Owner::finish_restore`] has run.
    restore_pending: bool,
}

/// Most writes in one commit chunk. The reference PDS host allows 200; the rest is
/// left for the keyring and the head.
const CHUNK_WRITES: usize = 180;
/// Most JSON, in bytes, of the staged records in one commit chunk.
const CHUNK_JSON: usize = 600_000;
/// Room left in every write for the head (about 13 KB as JSON) and framing.
const CHUNK_JSON_HEADROOM: usize = 50_000;
/// What a staged delete is counted as against [`CHUNK_JSON`]. A delete has
/// no record body, only its collection and record key.
const DELETE_JSON_ESTIMATE: usize = 100;
/// Extra JSON allowed for the keyring record's fields other than its
/// ciphertext (the suite, salt, commitment and KDF parameters).
const KEYRING_FIELDS_JSON_ESTIMATE: usize = 1024;

impl<R: Repo, G: Rng> Owner<R, G> {
    // ---------------------------------------------------------------- setup

    /// Creates a new Veil in an empty repository.
    pub fn create(ns: &Namespace, repo: R, mut rng: G, store: KeyringStore) -> Result<Self> {
        let sk = SigningKey::generate(&mut rng);
        let dk = DecryptionKey::generate(&mut rng);
        let key_record = KeyRecord::create(&sk, dk.encryption_key(), 0, vec![], &mut rng);
        let mut keyring = Keyring::new();
        keyring.own = Some(OwnKeys {
            signing_seed: Bytes(*sk.seed()),
            decryption_seed: dk.seed().to_vec(),
            pair_root: Bytes(rng.array()),
            key_seq: 0,
            head_counter: 0,
            locator: repo.did(),
            retired_decryption_seeds: vec![],
        });
        let commit_cid = repo.latest_commit()?;
        let mut o = Owner {
            ns: ns.clone(),
            repo,
            rng,
            keyring,
            sk,
            dk,
            key_record: key_record.clone(),
            committed: Index::default(),
            has_head: false,
            commit_cid,
            pending: BTreeMap::new(),
            store,
            head_seen: 0,
            restore_pending: false,
        };
        o.stage(Record::Key(key_record), nsid::SELF);
        o.commit()?;
        Ok(o)
    }

    /// Opens an existing Veil with a keyring this device already holds.
    ///
    /// The keyring must be the Veil's latest: the one that wrote its current
    /// head. If the head is newer, another device has written since, or this
    /// device saved its keyring and then lost a later copy. An older keyring
    /// may still list a reader who has since been removed, under an audience
    /// key that reader holds, so this does not carry on with it:
    ///
    /// - If a newer keyring is stored in the Veil and the head covers it, that
    ///   one is adopted.
    /// - Otherwise this fails with [`ClientError::StaleKeyring`]. Load the
    ///   newer keyring, or call [`Owner::load_stale`].
    pub fn load(ns: &Namespace, repo: R, rng: G, keyring: Keyring, store: KeyringStore) -> Result<Self> {
        let o = Self::assemble(ns, repo, rng, keyring, store, None)?;
        let (head, own) = (o.head_seen, o.own().head_counter);
        if head < own {
            return Err(veil_pds_core::Error::Rollback { got: head, seen: own }.into());
        }
        if head > own {
            // A keyring stored in the Veil counts only if the signed head
            // covers it and it is newer than the one given. It then goes
            // through these same checks.
            if let KeyringStore::InVeil { key, .. } = &o.store
                && let Ok(rec) = covered_keyring_record(&o.ns, &o.repo, &o.committed)
            {
                let stored = rec.open(&o.ns, key, &o.root())?;
                if stored.counter > o.keyring.counter {
                    return Self::load(ns, o.repo, o.rng, stored, o.store);
                }
            }
            return Err(ClientError::StaleKeyring { keyring: own, head });
        }
        o.require_current_keys()?;
        Ok(o)
    }

    /// Opens an existing Veil with a keyring that is, or may be, older than
    /// the Veil. Nothing can be written until the caller has shown the holder
    /// each audience's member list (an old keyring may still list a removed
    /// reader) and called [`Owner::finish_restore`], which replaces every
    /// audience key.
    pub fn load_stale(
        ns: &Namespace,
        repo: R,
        rng: G,
        keyring: Keyring,
        store: KeyringStore,
    ) -> Result<(Self, Vec<AudienceSummary>)> {
        let o = Self::assemble(ns, repo, rng, keyring, store, None)?;
        o.into_pending_restore()
    }

    /// Restores from nothing but the repository and the recovery passphrase
    /// (or the bytes of a [`RecoveryKey`]).
    ///
    /// The host serves the keyring record, so it is used only if the Veil's
    /// signed head covers it. That is checked before the passphrase is put
    /// through Argon2id with the parameters the record carries.
    ///
    /// A restoring device still cannot tell the Veil's current state from an
    /// older one the host kept, so the caller must show the holder each
    /// audience's member list and then call [`Owner::finish_restore`].
    pub fn restore(
        ns: &Namespace,
        repo: R,
        rng: G,
        identity: &Identity,
        passphrase: &[u8],
    ) -> Result<(Self, Vec<AudienceSummary>)> {
        let checked = fetch_checked(ns, &repo, identity)?;
        let rec = covered_keyring_record(ns, &repo, &checked.index)?;
        let key = rec.kdf.derive(passphrase)?;
        let keyring = rec.open(ns, &key, &checked.key.root)?;
        let store = KeyringStore::InVeil { key, kdf: rec.kdf.clone() };
        let o = Self::assemble(ns, repo, rng, keyring, store, Some(checked))?;
        o.into_pending_restore()
    }

    fn into_pending_restore(mut self) -> Result<(Self, Vec<AudienceSummary>)> {
        self.require_current_keys()?;
        // The keyring may be older than the head. The next head must still
        // have a higher counter than any head readers have seen.
        let head_counter = self.own().head_counter.max(self.head_seen);
        self.own_mut().head_counter = head_counter;
        self.restore_pending = true;
        let summary = self.audiences();
        Ok((self, summary))
    }

    /// Sets each audience's confirmed members, then replaces every audience
    /// key this holder controls, re-seals the records they lock and rewrites
    /// every delivery. An imported audience key (see
    /// [`Owner::import_audience`]) is someone else's to replace and is kept.
    ///
    /// A keyring older than the Veil cannot open records sealed after it was
    /// saved. Those are reported, not treated as a failure: the restore would
    /// otherwise leave a Veil that can never be written again.
    pub fn finish_restore(&mut self, confirmed: &[(AudienceId, Vec<ReaderId>)]) -> Result<RestoreReport> {
        let report = self.all_or_nothing(|o| o.finish_restore_steps(confirmed))?;
        self.restore_pending = false;
        self.commit()?;
        Ok(report)
    }

    fn finish_restore_steps(&mut self, confirmed: &[(AudienceId, Vec<ReaderId>)]) -> Result<RestoreReport> {
        for (id, members) in confirmed {
            let a = self.audience_mut(*id)?;
            // A member the keyring already lists keeps what admitted them.
            let reason = |id: &ReaderId| a.members.iter().find(|m| m.id.0 == id.0).and_then(|m| m.reason);
            a.members = members.iter().map(|m| Member { id: Bytes(m.0), reason: reason(m) }).collect();
        }
        let ids: Vec<AudienceId> =
            self.keyring.audiences.iter().filter(|a| !a.imported).map(|a| AudienceId(a.id.0)).collect();
        let parts: Vec<Vec<u8>> = ids.iter().map(|a| a.0.to_vec()).collect();
        let unreadable = self.reseal_where(
            move |p| p.kind == lock_part::AUDIENCE && parts.contains(&p.id),
            |o| {
                for id in &ids {
                    let k = o.rng.array();
                    o.audience_mut(*id)?.key = Bytes(k);
                }
                Ok(())
            },
            true,
        )?;
        let collection = self.ns.sealed();
        let unlisted: Vec<String> = self
            .committed
            .rkeys(&collection)
            .filter(|rkey| {
                !unreadable.iter().any(|u| u == rkey) && !self.keyring.catalog.iter().any(|c| c.rkey == *rkey)
            })
            .map(String::from)
            .collect();
        self.write_all_deliveries()?;
        Ok(RestoreReport { unreadable, unlisted })
    }

    /// Builds an owner from a keyring and what the repository holds, checked
    /// against the keyring's signing key: the key record leads from that key,
    /// the head is signed by the key record's current key, and the head's
    /// index lists the key record. Whether the keyring is current is for the
    /// caller to decide.
    fn assemble(
        ns: &Namespace,
        repo: R,
        rng: G,
        keyring: Keyring,
        store: KeyringStore,
        checked: Option<Checked>,
    ) -> Result<Self> {
        let own = keyring.own.clone().ok_or_else(|| ClientError::Invalid("keyring holds no own keys".into()))?;
        let sk = SigningKey::from_seed(own.signing_seed.0);
        let dk = DecryptionKey::from_seed(
            own.decryption_seed.as_slice().try_into().map_err(|_| ClientError::Invalid("decryption seed".into()))?,
        );
        if keyring.suite != SUITE.byte() {
            return Err(ClientError::Invalid(format!(
                "this keyring's keys are of suite {}, and this build writes suite {}",
                keyring.suite,
                SUITE.byte()
            )));
        }
        let checked = match checked {
            Some(checked) => {
                // Checked against the identity the caller gave. It must also
                // lead from this keyring's signing key.
                checked.key_record.verify_against(&sk.identity(), Some(SUITE))?;
                checked
            }
            None => fetch_checked(ns, &repo, &sk.identity())?,
        };
        let commit_cid = repo.latest_commit()?;
        Ok(Owner {
            ns: ns.clone(),
            repo,
            rng,
            keyring,
            sk,
            dk,
            key_record: checked.key_record,
            committed: checked.index,
            has_head: true,
            commit_cid,
            pending: BTreeMap::new(),
            store,
            head_seen: checked.head.counter,
            restore_pending: false,
        })
    }

    /// Fails unless the keyring's signing and decryption keys are the ones
    /// the key record names. After another device replaced either, this
    /// keyring cannot write the Veil.
    fn require_current_keys(&self) -> Result<()> {
        if self.key_record.identity() != self.sk.identity() {
            return Err(ClientError::Invalid("the keyring's signing key has been succeeded".into()));
        }
        if self.key_record.encryption_key != self.dk.encryption_key().0 {
            return Err(ClientError::Invalid("key record's encryption key is not the keyring's".into()));
        }
        Ok(())
    }

    // ------------------------------------------------------------ accessors

    // `assemble` refuses a keyring without own keys, so every `Owner`
    // has them.
    fn own(&self) -> &OwnKeys {
        self.keyring.own.as_ref().expect("owner keyring has own keys")
    }

    fn own_mut(&mut self) -> &mut OwnKeys {
        self.keyring.own.as_mut().expect("owner keyring has own keys")
    }

    /// The identity readers pin: the hash of the current signing key.
    pub fn identity(&self) -> Identity {
        self.sk.identity()
    }

    /// The identity derivations bind (see `KeyRecord::root_identity`).
    pub fn root(&self) -> Identity {
        self.key_record.root_identity()
    }

    /// This Veil's address: its suite, its current identity, and the repository
    /// it is written to.
    pub fn address(&self) -> Address {
        Address::new(SUITE, self.identity(), Some(self.repo.did()))
    }

    /// The keyring. A caller that keeps it outside the Veil saves it after each
    /// commit.
    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    /// This holder as a reader of other Veils.
    pub fn me(&self) -> crate::reader::Me {
        let mut keys = vec![self.dk.clone()];
        for s in &self.own().retired_decryption_seeds {
            keys.push(DecryptionKey::from_seed(s.0));
        }
        crate::reader::Me { id: self.root(), keys }
    }

    /// Split borrow for readers: the keyring and this holder's reader keys.
    pub fn reader_parts(&mut self) -> (&mut Keyring, crate::reader::Me) {
        let me = self.me();
        (&mut self.keyring, me)
    }

    /// The repository this Veil is written to.
    pub fn repo(&self) -> &R {
        &self.repo
    }

    /// The namespace of this Veil's collections. A reader needs the same one
    /// to open it.
    pub fn namespace(&self) -> &Namespace {
        &self.ns
    }

    /// The index the head in the repository covers.
    pub fn index(&self) -> &Index {
        &self.committed
    }

    /// Every audience, with its members.
    pub fn audiences(&self) -> Vec<AudienceSummary> {
        self.keyring
            .audiences
            .iter()
            .map(|a| AudienceSummary {
                id: AudienceId(a.id.0),
                kind: a.kind,
                label: a.label.clone(),
                members: a.members.iter().map(|m| Identity(m.id.0)).collect(),
            })
            .collect()
    }

    fn audience_mut(&mut self, id: AudienceId) -> Result<&mut Audience> {
        self.keyring
            .audiences
            .iter_mut()
            .find(|a| a.id.0 == id.0)
            .ok_or_else(|| ClientError::NotFound("audience".into()))
    }

    fn audience(&self, id: AudienceId) -> Result<&Audience> {
        self.keyring.audiences.iter().find(|a| a.id.0 == id.0).ok_or_else(|| ClientError::NotFound("audience".into()))
    }

    fn reader_state(&self, id: &ReaderId) -> Option<&ReaderState> {
        self.keyring.readers.iter().find(|r| r.id.0 == id.0)
    }

    fn reader_state_mut(&mut self, id: &ReaderId) -> Option<&mut ReaderState> {
        self.keyring.readers.iter_mut().find(|r| r.id.0 == id.0)
    }

    // ------------------------------------------------------------- staging

    fn stage(&mut self, record: Record, rkey: &str) {
        let path = RecordPath { collection: record.collection(&self.ns), rkey: rkey.to_string() };
        self.pending.insert(path, Staged::Put(record));
    }

    fn stage_delete(&mut self, collection: &str, rkey: &str) {
        let path = RecordPath::new(collection, rkey);
        if self.committed.get(collection, rkey).is_some() {
            self.pending.insert(path, Staged::Delete);
        } else {
            // The record was only ever staged, so there is nothing to delete
            // in the repository.
            self.pending.remove(&path);
        }
    }

    /// Runs `f`, and if it fails, puts the keyring and the staged writes back
    /// as they were. A key replacement that fails part way, after a member
    /// left a list or a delivery was staged for deletion, would otherwise be
    /// published half done by the next commit.
    ///
    /// Blobs already uploaded stay on the host, unreferenced.
    fn all_or_nothing<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let keyring = self.keyring.clone();
        let pending = self.pending.clone();
        let result = f(self);
        if result.is_err() {
            self.keyring = keyring;
            self.pending = pending;
        }
        result
    }

    /// The records the next commit writes or deletes, in path order.
    pub fn staged(&self) -> Vec<RecordPath> {
        self.pending.keys().cloned().collect()
    }

    /// Returns whether the record will exist after the next commit.
    fn exists(&self, collection: &str, rkey: &str) -> bool {
        match self.pending.get(&RecordPath::new(collection, rkey)) {
            Some(Staged::Put(_)) => true,
            Some(Staged::Delete) => false,
            None => self.committed.get(collection, rkey).is_some(),
        }
    }

    /// Returns one of this Veil's own records: the staged version if there is
    /// one, or else the version in the repository, checked against the
    /// committed index.
    fn fetch_own(&self, collection: &str, rkey: &str) -> Result<Record> {
        if let Some(Staged::Put(r)) = self.pending.get(&RecordPath::new(collection, rkey)) {
            return Ok(r.clone());
        }
        let v = self
            .repo
            .get_record(&self.repo.did(), collection, rkey)?
            .ok_or_else(|| ClientError::NotFound(format!("{collection}/{rkey}")))?;
        let r = Record::from_json(&self.ns, collection, &v)?;
        if self.committed.get(collection, rkey) != Some(&r.hash(SUITE)) {
            return Err(veil_pds_core::Error::NotInIndex(format!("{collection}/{rkey}")).into());
        }
        Ok(r)
    }

    /// Writes everything staged. See the module documentation.
    ///
    /// If a chunk fails, the chunks before it stay written (each was complete,
    /// with its own head), and the failed chunk and every later one are staged
    /// again, so that calling `commit` again retries them.
    ///
    /// Fails with [`ClientError::RestorePending`] between a restore (or
    /// [`Owner::load_stale`]) and [`Owner::finish_restore`].
    pub fn commit(&mut self) -> Result<()> {
        if self.restore_pending {
            return Err(ClientError::RestorePending);
        }
        let changes: Vec<(RecordPath, Staged)> = std::mem::take(&mut self.pending).into_iter().collect();
        let persist_keyring = matches!(self.store, KeyringStore::InVeil { .. });
        // With nothing staged, there is still something to write if the Veil
        // has no head yet, or if the keyring is kept in the Veil (its counter
        // goes up on every commit).
        if changes.is_empty() && !persist_keyring && self.has_head {
            return Ok(());
        }

        // Split the changes into chunks that each fit in one repository write.
        let mut chunks: Vec<Vec<(RecordPath, Staged)>> = vec![vec![]];
        let mut chunk_json = 0usize;
        for change in changes {
            let size = match &change.1 {
                // unwrap(): serializing a `serde_json::Value` cannot fail.
                Staged::Put(record) => serde_json::to_vec(&record.to_json(&self.ns)).unwrap().len(),
                Staged::Delete => DELETE_JSON_ESTIMATE,
            };
            let current = chunks.last().unwrap();
            if !current.is_empty() && (current.len() >= CHUNK_WRITES || chunk_json + size > CHUNK_JSON) {
                chunks.push(vec![]);
                chunk_json = 0;
            }
            chunk_json += size;
            chunks.last_mut().unwrap().push(change);
        }

        // The keyring is written with the last chunk, or in a chunk of its own
        // if it would not fit there.
        if persist_keyring {
            let keyring_json = self.keyring_json_estimate();
            let limit = MAX_JSON_BODY - CHUNK_JSON_HEADROOM;
            if keyring_json > limit {
                return Err(ClientError::Invalid(format!(
                    "keyring too large for one record ({keyring_json} bytes as JSON); keep it elsewhere"
                )));
            }
            if !chunks.last().unwrap().is_empty() && chunk_json + keyring_json > limit {
                chunks.push(vec![]);
            }
        }

        let chunk_count = chunks.len();
        let mut chunks = chunks.into_iter().enumerate();
        while let Some((i, chunk)) = chunks.next() {
            let with_keyring = persist_keyring && i + 1 == chunk_count;
            if let Err(e) = self.commit_chunk(&chunk, with_keyring) {
                // Stage this chunk and every later one again.
                let unwritten = chunk.into_iter().chain(chunks.flat_map(|(_, later)| later));
                for (path, staged) in unwritten {
                    self.pending.entry(path).or_insert(staged);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// Returns about how large the keyring record will be as JSON. The sealed
    /// keyring is padded to a multiple of [`KEYRING_STEP`] bytes, and its
    /// ciphertext is base64 in JSON, which is 4/3 the size.
    fn keyring_json_estimate(&self) -> usize {
        // The plaintext is the CBOR with a 4-byte length prefix; sealing adds
        // the AEAD tag.
        let sealed = self.keyring.to_cbor().len() + size_of::<u32>() + TAG_LEN;
        let ciphertext = sealed.div_ceil(KEYRING_STEP) * KEYRING_STEP;
        ciphertext * 4 / 3 + KEYRING_FIELDS_JSON_ESTIMATE
    }

    /// Writes one chunk of staged changes, a new index and a new head, in
    /// one repository write. With `with_keyring`, the keyring record is
    /// sealed again and written too.
    fn commit_chunk(&mut self, chunk: &[(RecordPath, Staged)], with_keyring: bool) -> Result<()> {
        let mut idx = self.committed.clone();
        let mut writes = Vec::new();
        for (RecordPath { collection, rkey }, staged) in chunk {
            match staged {
                Staged::Put(record) => {
                    let exists = idx.get(collection, rkey).is_some();
                    writes.push(create_or_update(exists, collection, rkey, record.to_json(&self.ns)));
                    idx.put(collection, rkey, record.hash(SUITE));
                }
                Staged::Delete => {
                    if idx.get(collection, rkey).is_some() {
                        idx.remove(collection, rkey);
                        writes.push(Write::Delete { collection: collection.clone(), rkey: rkey.clone() });
                    }
                }
            }
        }

        // The counters go up before the keyring is sealed, so the stored
        // keyring records them. If the write fails, they are put back.
        //
        // A counter at its limit cannot go up. Only a holder of this Veil's
        // keys can have put it there, and the Veil then takes no more writes.
        let saved_keyring_counter = self.keyring.counter;
        let saved_head_counter = self.own().head_counter;
        let counter = next(saved_head_counter, "head counter")?;
        let keyring_counter = next(saved_keyring_counter, "keyring counter")?;
        self.own_mut().head_counter = counter;
        // A closure, so that `?` anywhere in it reaches the restore below.
        let result = (|| {
            if with_keyring {
                self.keyring.counter = keyring_counter;
                let KeyringStore::InVeil { key, kdf } = &self.store else {
                    unreachable!("commit asks for the keyring only when it is kept in the Veil")
                };
                let rec = Record::Keyring(KeyringRecord::seal(
                    &self.ns,
                    &self.keyring,
                    key,
                    kdf.clone(),
                    &self.root(),
                    &mut self.rng,
                )?);
                let collection = self.ns.keyring();
                let exists = idx.get(&collection, nsid::SELF).is_some();
                writes.push(create_or_update(exists, &collection, nsid::SELF, rec.to_json(&self.ns)));
                idx.put(&collection, nsid::SELF, rec.hash(SUITE));
            }
            let blob = self.repo.upload_blob(&idx.to_bytes())?;
            let head = Record::Head(Head::create(&self.sk, counter, &self.repo.did(), &idx, Some(blob), &mut self.rng));
            writes.push(create_or_update(self.has_head, &self.ns.head(), nsid::SELF, head.to_json(&self.ns)));
            self.repo.apply_writes(&writes, self.commit_cid.as_deref())
        })();
        let written = match result {
            Ok(commit) => commit,
            Err(e) => {
                self.keyring.counter = saved_keyring_counter;
                self.own_mut().head_counter = saved_head_counter;
                return Err(e);
            }
        };
        self.committed = idx;
        self.has_head = true;
        // The commit to name in the next write's `swap_commit` is the one
        // this write made. Asking the host for its latest commit instead
        // could return another device's, written in between, and the next
        // write would then go through over that device's changes.
        self.commit_cid = match written {
            Some(cid) => Some(cid),
            None => self.repo.latest_commit()?,
        };
        Ok(())
    }

    // ------------------------------------------------------------ audiences

    /// A new audience (circle, app audience…) with a fresh key and no members.
    /// Written with the keyring at the next commit; no public record changes.
    pub fn create_audience(&mut self, kind: u8, label: &str) -> AudienceId {
        let id = AudienceId(self.rng.array());
        let key = self.rng.array();
        self.keyring.audiences.push(Audience {
            id: Bytes(id.0),
            kind,
            label: label.to_string(),
            key: Bytes(key),
            members: vec![],
            imported: false,
        });
        id
    }

    /// Imports an audience key that someone else controls, such as an app's
    /// members key, so this Veil can seal records under it.
    ///
    /// The key stays as imported. Removing or revoking a reader, and
    /// finishing a restore, replace only the keys this holder controls: a
    /// reader dropped from an imported audience keeps its key until whoever
    /// controls it replaces it.
    pub fn import_audience(&mut self, kind: u8, label: &str, key: [u8; 32]) -> AudienceId {
        let id = AudienceId(self.rng.array());
        self.keyring.audiences.push(Audience {
            id: Bytes(id.0),
            kind,
            label: label.to_string(),
            key: Bytes(key),
            members: vec![],
            imported: true,
        });
        id
    }

    /// Stores the key of a group this holder belongs to, replacing any key
    /// already stored for that group.
    pub fn add_group_key(&mut self, group: [u8; 16], key: [u8; 32]) {
        self.keyring.groups.retain(|g| g.group.0 != group);
        self.keyring.groups.push(veil_pds_core::keyring::GroupKey { group: Bytes(group), key: Bytes(key) });
    }

    // -------------------------------------------------------------- readers

    fn pair_key(&self, reader: &ReaderId, epoch: u32) -> Zeroizing<Key> {
        granted_pair_key(SUITE, &self.own().pair_root.0, &self.root(), reader, epoch)
    }

    /// Writes a grant for a reader if they have none, and their delivery
    /// record. The reader does nothing and need not be online.
    ///
    /// The reader's keys must be of the suite this build writes. A grant is
    /// sealed with the reader's suite, and granting across suites is not
    /// built yet.
    pub fn add_reader(&mut self, reader: &ReaderKey) -> Result<()> {
        if reader.suite != SUITE {
            return Err(ClientError::Invalid(format!(
                "the reader's keys are of suite {}, and this build grants only to suite {}",
                reader.suite.byte(),
                SUITE.byte()
            )));
        }
        let epoch = match self.reader_state(&reader.id) {
            Some(s) if s.grant_page.is_some() => return Ok(()),
            Some(s) => s.epoch,
            None => 0,
        };
        let pk = self.pair_key(&reader.id, epoch);
        let entry = seal_entry(SUITE, &reader.encryption_key, &self.root(), &reader.id, &pk)?;

        // Find a grant page with a free slot, or start a new page. The pages
        // are the committed ones and any staged since, less any staged for
        // deletion.
        let pages: Vec<String> = {
            let collection = self.ns.grant();
            let mut pages: Vec<String> = self.committed.rkeys(&collection).map(String::from).collect();
            for path in self.pending.keys() {
                if path.collection == collection && !pages.contains(&path.rkey) {
                    pages.push(path.rkey.clone());
                }
            }
            pages.retain(|rkey| self.exists(&collection, rkey));
            pages
        };
        let page_with_room = pages.iter().find(|p| self.used_grant_slots(p).len() < GRANT_ENTRIES_PER_PAGE);
        let (page_rkey, mut page) = match page_with_room {
            Some(rkey) => match self.fetch_own(&self.ns.grant(), rkey)? {
                Record::Grant(g) => (rkey.clone(), g),
                _ => unreachable!(),
            },
            None => (random_rkey(&mut self.rng), GrantPage::random(SUITE, &mut self.rng)),
        };

        // Put the entry in a random free slot.
        let taken = self.used_grant_slots(&page_rkey);
        let free: Vec<u32> = (0..GRANT_ENTRIES_PER_PAGE as u32).filter(|s| !taken.contains(s)).collect();
        let random_byte = self.rng.array::<1>()[0] as usize;
        let slot = free[random_byte % free.len()];
        page.set_entry(slot as usize, &entry)?;
        self.stage(Record::Grant(page), &page_rkey);
        let state = ReaderState {
            id: Bytes(reader.id.0),
            bare: reader.bare,
            epoch,
            grant_page: Some(page_rkey),
            grant_slot: Some(slot),
        };
        match self.reader_state_mut(&reader.id) {
            Some(s) => *s = state,
            None => self.keyring.readers.push(state),
        }
        self.write_delivery(&reader.id)
    }

    /// Returns the slots of a grant page that hold a current reader's entry.
    fn used_grant_slots(&self, page: &str) -> Vec<u32> {
        self.keyring
            .readers
            .iter()
            .filter(|r| r.grant_page.as_deref() == Some(page))
            .filter_map(|r| r.grant_slot)
            .collect()
    }

    /// Readers with a delivery: every granted reader, and every Veil this
    /// holder matched with.
    fn delivery_targets(&self) -> Vec<ReaderId> {
        let mut v: Vec<ReaderId> =
            self.keyring.readers.iter().filter(|r| r.grant_page.is_some()).map(|r| Identity(r.id.0)).collect();
        for e in &self.keyring.veils {
            if let Some(root) = matched_root(e)
                && !v.contains(&root)
            {
                v.push(root);
            }
        }
        v
    }

    fn delivery_pair_keys(&self, reader: &ReaderId) -> Vec<Zeroizing<Key>> {
        let mut out = Vec::new();
        if let Some(s) = self.reader_state(reader)
            && s.grant_page.is_some()
        {
            out.push(self.pair_key(reader, s.epoch));
        }
        for e in &self.keyring.veils {
            if matched_root(e) == Some(*reader) {
                // unwrap(): `matched_root` is `Some` only when there is an
                // outgoing matched key.
                out.push(Zeroizing::new(e.outgoing_matched.unwrap().0));
            }
        }
        out
    }

    fn write_delivery(&mut self, reader: &ReaderId) -> Result<()> {
        let keys: Vec<KeyEntry> = self
            .keyring
            .audiences
            .iter()
            .filter(|a| a.members.iter().any(|m| m.id.0 == reader.0))
            .map(|a| KeyEntry { kind: a.kind, key: a.key.0 })
            .collect();
        let d = Delivery { keys };
        for pk in self.delivery_pair_keys(reader) {
            let (rkey, rec) = d.seal(&self.ns, SUITE, &pk, &self.root(), &mut self.rng)?;
            self.stage(Record::Delivery(rec), &rkey);
        }
        Ok(())
    }

    /// Rewrites every delivery record. Symmetric encryption only; rewriting
    /// all of them hides which audience changed and how large it is.
    fn write_all_deliveries(&mut self) -> Result<()> {
        for r in self.delivery_targets() {
            self.write_delivery(&r)?;
        }
        Ok(())
    }

    /// Admits a reader to an audience: their delivery record gains the key.
    ///
    /// `reason` says what admits them, and is recorded with the member: their
    /// grant, or a match with their Veil. When the match ends, they leave
    /// every audience the match admitted them to (see [`Owner::end_match`]).
    /// A reason that does not hold for the reader is refused. A member admitted by both
    /// is kept as admitted by the grant, which outlasts the match.
    pub fn admit(&mut self, reader: &ReaderId, audience: AudienceId, reason: AdmissionReason) -> Result<()> {
        let holds = match reason {
            AdmissionReason::Grant => self.reader_state(reader).is_some_and(|s| s.grant_page.is_some()),
            AdmissionReason::Match => self.outgoing_matched_key(reader).is_some(),
        };
        if !holds {
            return Err(ClientError::Invalid(match reason {
                AdmissionReason::Grant => "reader has no grant; add them first".into(),
                AdmissionReason::Match => "no match with that reader".into(),
            }));
        }
        if let Some(m) = self.audience_mut(audience)?.members.iter_mut().find(|m| m.id.0 == reader.0) {
            if reason == AdmissionReason::Grant || m.reason.is_none() {
                m.reason = Some(reason);
            }
            return self.write_delivery(reader);
        }
        // Checked before the member list changes. A delivery has a fixed
        // number of slots, and a reader listed in more audiences than it can
        // carry could never be written a delivery again.
        let held = self.keyring.audiences.iter().filter(|a| a.members.iter().any(|m| m.id.0 == reader.0)).count();
        if held >= DELIVERY_SLOTS {
            return Err(ClientError::Invalid(format!(
                "reader already holds {DELIVERY_SLOTS} audience keys, the most a delivery carries"
            )));
        }
        self.audience_mut(audience)?.members.push(Member { id: Bytes(reader.0), reason: Some(reason) });
        self.write_delivery(reader)
    }

    /// Removes a reader from an audience: a new audience key, every record it
    /// locks re-sealed, every delivery rewritten. The reader keeps what they
    /// already decrypted, and the old key still opens any old copy.
    ///
    /// An imported audience key is not this holder's to replace: the reader
    /// is dropped from the member list and from their delivery, and nothing
    /// is re-sealed.
    pub fn remove(&mut self, reader: &ReaderId, audience: AudienceId) -> Result<()> {
        self.all_or_nothing(|o| {
            let a = o.audience_mut(audience)?;
            a.members.retain(|m| m.id.0 != reader.0);
            if a.imported { o.write_all_deliveries() } else { o.rekey_audiences(&[audience]) }
        })
    }

    /// Replaces audience keys, re-seals what they lock and delivers the new
    /// keys to the members. Fails for an imported audience, whose key someone
    /// else controls.
    pub fn rekey_audiences(&mut self, ids: &[AudienceId]) -> Result<()> {
        for id in ids {
            if self.audience(*id)?.imported {
                return Err(ClientError::Invalid("an imported audience key is not this holder's to replace".into()));
            }
        }
        let ids = ids.to_vec();
        let parts: Vec<Vec<u8>> = ids.iter().map(|a| a.0.to_vec()).collect();
        self.all_or_nothing(|o| {
            o.reseal_where(
                move |p| p.kind == lock_part::AUDIENCE && parts.contains(&p.id),
                move |o| {
                    for id in &ids {
                        let k = o.rng.array();
                        o.audience_mut(*id)?.key = Bytes(k);
                    }
                    Ok(())
                },
                false,
            )?;
            o.write_all_deliveries()
        })
    }

    /// Revokes a reader entirely: raises their epoch, deletes their delivery,
    /// overwrites their grant entry with random bytes, ends any match, and
    /// replaces every audience key they held that this holder controls. They
    /// are dropped from imported audiences, whose keys stay as they are.
    pub fn revoke(&mut self, reader: &ReaderId) -> Result<()> {
        self.all_or_nothing(|o| o.revoke_steps(reader))
    }

    fn revoke_steps(&mut self, reader: &ReaderId) -> Result<()> {
        let held: Vec<AudienceId> = self
            .keyring
            .audiences
            .iter()
            .filter(|a| a.members.iter().any(|m| m.id.0 == reader.0))
            .map(|a| AudienceId(a.id.0))
            .collect();
        for pk in self.delivery_pair_keys(reader) {
            let rkey = Delivery::rkey(SUITE, &pk, &self.root());
            self.stage_delete(&self.ns.delivery(), &rkey);
        }
        let reader_part = reader.0.to_vec();
        // Only the keys this holder controls are replaced, so only the
        // records they lock are sealed again.
        let held_parts: Vec<Vec<u8>> = self
            .keyring
            .audiences
            .iter()
            .filter(|a| !a.imported && held.iter().any(|h| h.0 == a.id.0))
            .map(|a| a.id.0.to_vec())
            .collect();
        let r = *reader;
        self.reseal_where(
            // Every record locked by an audience the reader held, or by the
            // reader's own pair or matched key.
            move |p| {
                (p.kind == lock_part::AUDIENCE && held_parts.contains(&p.id))
                    || ((p.kind == lock_part::PAIR || p.kind == lock_part::MATCHED) && p.id == reader_part)
            },
            move |o| {
                let grant_entry = o.reader_state(&r).map(|s| (s.grant_page.clone(), s.grant_slot));
                if let Some((Some(page), Some(slot))) = grant_entry
                    && let Record::Grant(mut g) = o.fetch_own(&o.ns.grant(), &page)?
                {
                    g.clear_entry(slot as usize, &mut o.rng)?;
                    o.stage(Record::Grant(g), &page);
                }
                if let Some(s) = o.reader_state_mut(&r) {
                    s.epoch = s
                        .epoch
                        .checked_add(1)
                        .ok_or_else(|| ClientError::Invalid("this reader's pair key epoch is at its limit".into()))?;
                    s.grant_page = None;
                    s.grant_slot = None;
                }
                for e in o.keyring.veils.iter_mut() {
                    if matched_root(e) == Some(r) {
                        e.outgoing_matched = None;
                    }
                }
                for id in &held {
                    let k = o.rng.array();
                    let a = o.audience_mut(*id)?;
                    a.members.retain(|m| m.id.0 != r.0);
                    if !a.imported {
                        a.key = Bytes(k);
                    }
                }
                Ok(())
            },
            false,
        )?;
        self.write_all_deliveries()
    }

    // ------------------------------------------------------------- matching

    /// Imports the 32-byte key a matching protocol (such as Hershel) produced
    /// on a mutual pick with another Veil. Two directional pair keys are
    /// derived and stored in that Veil's keyring entry, marked as matched.
    /// On a first match, nothing public is written.
    ///
    /// A pair that match again get a new key, and the newest key wins: every
    /// record and nested slot locked with the old outgoing matched key is
    /// sealed again under the new one, and the delivery under the old key is
    /// replaced by one under the new key. The incoming key from the earlier
    /// match is kept, so what the other Veil sealed under it still opens. A
    /// member who missed the new key opens nothing under it until the pair
    /// match again. Importing the key the pair already hold changes nothing.
    pub fn import_match(&mut self, other: &Identity, other_root: &Identity, shared: &[u8; 32]) -> Result<()> {
        let me = self.root();
        let incoming = matched_pair_key(SUITE, shared, other_root, &me);
        let outgoing = matched_pair_key(SUITE, shared, &me, other_root);
        self.all_or_nothing(|o| {
            let e = o.keyring.veil_mut(other);
            if !e.pair_keys.iter().any(|p| p.key.0 == *incoming) {
                e.pair_keys.push(PairKeyEntry { key: Bytes(*incoming), matched: true });
            }
            let old = o.outgoing_matched_key(other_root);
            let set_outgoing = |o: &mut Self| {
                let e = o.keyring.veil_mut(other);
                e.outgoing_matched = Some(Bytes(*outgoing));
                e.matched_root = Some(Bytes(other_root.0));
            };
            match old {
                Some(old) if *old == *outgoing => Ok(()),
                None => {
                    set_outgoing(o);
                    Ok(())
                }
                Some(old) => {
                    let old_delivery = Delivery::rkey(SUITE, &old, &me);
                    let part = other_root.0.to_vec();
                    o.reseal_where(
                        move |p| p.kind == lock_part::MATCHED && p.id == part,
                        move |o| {
                            set_outgoing(o);
                            o.stage_delete(&o.ns.delivery(), &old_delivery);
                            Ok(())
                        },
                        false,
                    )?;
                    o.write_delivery(other_root)
                }
            }
        })
    }

    /// Ends a match. The other member keeps whatever they already decrypted,
    /// and can open nothing written from here on:
    ///
    /// - This holder stops using the matched key. A record locked with it is
    ///   deleted, and a nested slot locked with it becomes unused, since
    ///   neither can be sealed again without it.
    /// - The other member leaves every audience the match admitted them to
    ///   (see [`Owner::admit`]). Each of those keys is replaced, what it
    ///   locks is sealed again, and the remaining members are delivered the
    ///   new key. An imported audience key is someone else's to replace: the
    ///   member is dropped from the list, and the key stays.
    ///
    /// A member admitted by a grant stays. One whose keyring entry records
    /// no admission reason (admitted before those were recorded) leaves, so that an
    /// earlier keyring errs toward taking a key back. If the match was their
    /// only link to this holder (they hold no grant), they can be delivered
    /// nothing more, and they leave every audience.
    pub fn end_match(&mut self, other_root: &Identity) -> Result<()> {
        self.all_or_nothing(|o| o.end_match_steps(other_root))
    }

    fn end_match_steps(&mut self, other_root: &Identity) -> Result<()> {
        let Some(pk) = self.outgoing_matched_key(other_root) else {
            return Ok(());
        };
        let has_grant = self.reader_state(other_root).is_some_and(|s| s.grant_page.is_some());
        let leaving: Vec<AudienceId> = self
            .keyring
            .audiences
            .iter()
            .filter(|a| {
                a.members
                    .iter()
                    .any(|m| m.id.0 == other_root.0 && (!has_grant || m.reason != Some(AdmissionReason::Grant)))
            })
            .map(|a| AudienceId(a.id.0))
            .collect();
        let rkey = Delivery::rkey(SUITE, &pk, &self.root());
        self.stage_delete(&self.ns.delivery(), &rkey);
        let part = other_root.0.to_vec();
        // Only the keys this holder controls are replaced, so only what they
        // lock is sealed again.
        let replaced: Vec<Vec<u8>> = self
            .keyring
            .audiences
            .iter()
            .filter(|a| !a.imported && leaving.iter().any(|l| l.0 == a.id.0))
            .map(|a| a.id.0.to_vec())
            .collect();
        let r = *other_root;
        self.reseal_where(
            move |p| {
                (p.kind == lock_part::MATCHED && p.id == part)
                    || (p.kind == lock_part::AUDIENCE && replaced.contains(&p.id))
            },
            move |o| {
                for e in o.keyring.veils.iter_mut() {
                    if matched_root(e) == Some(r) {
                        e.outgoing_matched = None;
                        e.pair_keys.retain(|p| !p.matched);
                    }
                }
                for id in &leaving {
                    let k = o.rng.array();
                    let a = o.audience_mut(*id)?;
                    a.members.retain(|m| m.id.0 != r.0);
                    if !a.imported {
                        a.key = Bytes(k);
                    }
                }
                Ok(())
            },
            false,
        )?;
        self.write_all_deliveries()
    }

    // -------------------------------------------------------------- records

    fn resolve(&self, r: &KeyRef) -> Result<Zeroizing<Key>> {
        Ok(match r {
            KeyRef::Audience(a) => Zeroizing::new(self.audience(*a)?.key.0),
            KeyRef::Reader(id) => {
                let s = self.reader_state(id).filter(|s| s.grant_page.is_some());
                let s = s.ok_or_else(|| ClientError::Invalid("no current grant for that reader".into()))?;
                self.pair_key(id, s.epoch)
            }
            KeyRef::Matched(root) => {
                self.outgoing_matched_key(root).ok_or_else(|| ClientError::Invalid("no match with that Veil".into()))?
            }
            KeyRef::Group(g) => {
                let k = self.keyring.groups.iter().find(|x| x.group.0 == *g);
                Zeroizing::new(k.ok_or_else(|| ClientError::NotFound("group key".into()))?.key.0)
            }
        })
    }

    /// Returns this holder's outgoing matched key for the Veil with this root
    /// identity, if they are matched.
    fn outgoing_matched_key(&self, root: &Identity) -> Option<Zeroizing<Key>> {
        let entry = self.keyring.veils.iter().find(|e| matched_root(e) == Some(*root))?;
        // unwrap(): `matched_root` is `Some` only when there is an outgoing
        // matched key.
        Some(Zeroizing::new(entry.outgoing_matched.unwrap().0))
    }

    fn lock_for(&self, refs: &[KeyRef]) -> Result<Zeroizing<Key>> {
        let keys = refs.iter().map(|r| self.resolve(r)).collect::<Result<Vec<_>>>()?;
        let refs: Vec<&Key> = keys.iter().map(|k| &**k).collect();
        Ok(lock(SUITE, &refs)?)
    }

    /// Publishes a sealed record under a lock of one to three keys. Returns its
    /// record key.
    pub fn publish(&mut self, lock: &[KeyRef], content: &[u8], blobs: &[&[u8]]) -> Result<String> {
        let rkey = random_rkey(&mut self.rng);
        self.write_sealed(&rkey, lock, content, None, blobs)?;
        Ok(rkey)
    }

    /// Rewrites a sealed record in place, possibly under a different lock.
    /// The record has no nested slots afterwards.
    pub fn update(&mut self, rkey: &str, lock: &[KeyRef], content: &[u8], blobs: &[&[u8]]) -> Result<()> {
        if !self.exists(&self.ns.sealed(), rkey) {
            return Err(ClientError::NotFound(rkey.to_string()));
        }
        self.write_sealed(rkey, lock, content, None, blobs)
    }

    /// Publishes a sealed record with nested slots: `content` under `lock`,
    /// and each slot's content under the slot's own lock, all in one record.
    /// Returns its record key.
    ///
    /// A slot is inside the record, so a reader needs the record's lock to
    /// reach it and the slot's lock to open it. Blobs are sealed under the
    /// record's lock.
    ///
    /// When a key in a slot's lock is replaced (a reader is removed from an
    /// audience, say), the whole record is sealed again. When such a key
    /// stops existing (a reader is revoked, a match ends), that slot becomes
    /// unused and the rest of the record stays.
    pub fn publish_slotted(
        &mut self,
        lock: &[KeyRef],
        content: &[u8],
        slots: &Slots,
        blobs: &[&[u8]],
    ) -> Result<String> {
        let rkey = random_rkey(&mut self.rng);
        self.write_sealed(&rkey, lock, content, Some(slots), blobs)?;
        Ok(rkey)
    }

    /// Rewrites a sealed record in place, with nested slots. Every slot is
    /// sealed again, so that which slots changed does not show.
    pub fn update_slotted(
        &mut self,
        rkey: &str,
        lock: &[KeyRef],
        content: &[u8],
        slots: &Slots,
        blobs: &[&[u8]],
    ) -> Result<()> {
        if !self.exists(&self.ns.sealed(), rkey) {
            return Err(ClientError::NotFound(rkey.to_string()));
        }
        self.write_sealed(rkey, lock, content, Some(slots), blobs)
    }

    /// Deletes a sealed record and forgets its lock.
    pub fn delete(&mut self, rkey: &str) -> Result<()> {
        self.stage_delete(&self.ns.sealed(), rkey);
        self.keyring.catalog.retain(|c| c.rkey != rkey);
        Ok(())
    }

    fn write_sealed(
        &mut self,
        rkey: &str,
        refs: &[KeyRef],
        content: &[u8],
        slots: Option<&Slots>,
        blobs: &[&[u8]],
    ) -> Result<()> {
        let l = self.lock_for(refs)?;
        let root = self.root();
        let coll = self.ns.sealed();
        let pos = Position { suite: SUITE, author: &root, collection: &coll, rkey, part: Part::Record };
        let sealed = match slots {
            None => seal_content(&l, &pos, content, &mut self.rng)?,
            Some(slots) => {
                let locks: Vec<Option<Zeroizing<Key>>> =
                    slots.slots.iter().map(|s| s.map(|s| self.lock_for(s.lock)).transpose()).collect::<Result<_>>()?;
                let inputs: Vec<Option<(&Key, &[u8])>> = slots
                    .slots
                    .iter()
                    .zip(&locks)
                    .map(|(slot, lock)| slot.zip(lock.as_ref()).map(|(slot, lock)| (&**lock, slot.content)))
                    .collect();
                seal_slotted(&l, &pos, content, slots.size, &inputs, &mut self.rng)?
            }
        };
        let mut refs_out = Vec::new();
        for (i, b) in blobs.iter().enumerate() {
            let sealed_blob = seal_blob(&l, &pos, i as u32, b, &mut self.rng)?;
            let blob = self.repo.upload_blob(&sealed_blob.ciphertext)?;
            refs_out.push(SealedBlobRef { blob, salt: sealed_blob.salt, commitment: sealed_blob.commitment });
        }
        self.stage(Record::Sealed(SealedRecord { suite: SUITE, sealed, blobs: refs_out }), rkey);
        let parts: Vec<LockPart> = refs.iter().map(|r| r.to_part()).collect();
        let slots = slots.map(|slots| CatalogSlots {
            size: slots.size as u32,
            locks: slots.slots.iter().map(|s| s.map(|s| s.lock.iter().map(|r| r.to_part()).collect())).collect(),
        });
        self.keyring.catalog.retain(|c| c.rkey != rkey);
        self.keyring.catalog.push(CatalogEntry { rkey: rkey.to_string(), lock: parts, slots });
        Ok(())
    }

    /// Reads one of this holder's own sealed records: content, blobs and any
    /// nested slots.
    pub fn read(&self, rkey: &str) -> Result<OwnRecord> {
        let entry =
            self.keyring.catalog.iter().find(|c| c.rkey == rkey).ok_or_else(|| ClientError::NotFound(rkey.into()))?;
        let refs = entry.lock.iter().map(KeyRef::from_part).collect::<Result<Vec<_>>>()?;
        let l = self.lock_for(&refs)?;
        let Record::Sealed(rec) = self.fetch_own(&self.ns.sealed(), rkey)? else { unreachable!() };
        let root = self.root();
        let coll = self.ns.sealed();
        let pos = Position { suite: rec.suite, author: &root, collection: &coll, rkey, part: Part::Record };
        let (content, slots) = match &entry.slots {
            None => (open_content(&l, &pos, &rec.sealed)?, None),
            Some(listed) => {
                let opened = open_slotted(&l, &pos, &rec.sealed)?;
                if opened.slots.len() != listed.locks.len() {
                    return Err(ClientError::Invalid("the keyring lists other slots than the record has".into()));
                }
                let mut slots = Vec::new();
                for (i, (slot, parts)) in opened.slots.iter().zip(&listed.locks).enumerate() {
                    slots.push(match parts {
                        None => None,
                        Some(parts) => {
                            let lock = parts.iter().map(KeyRef::from_part).collect::<Result<Vec<_>>>()?;
                            let content = open_slot(&pos, i, slot, &*self.lock_for(&lock)?)?;
                            Some(OwnSlot { lock, content })
                        }
                    });
                }
                (opened.content, Some(OwnSlots { size: opened.slot_size, slots }))
            }
        };
        let mut blobs = Vec::new();
        for (i, b) in rec.blobs.iter().enumerate() {
            let bytes = self.repo.get_blob(&self.repo.did(), &b.blob.cid)?;
            blobs.push(open_blob(&l, &pos, i as u32, b, &bytes)?);
        }
        Ok(OwnRecord { content, blobs, slots })
    }

    /// Returns the keys a sealed record of this holder's is locked with, or
    /// `None` if the keyring has no such record. A catalog entry whose lock
    /// cannot be read is an error, because it means the keyring is corrupt.
    pub fn catalog_lock(&self, rkey: &str) -> Result<Option<Vec<KeyRef>>> {
        let Some(entry) = self.keyring.catalog.iter().find(|c| c.rkey == rkey) else {
            return Ok(None);
        };
        let lock = entry.lock.iter().map(KeyRef::from_part).collect::<Result<Vec<_>>>()?;
        Ok(Some(lock))
    }

    /// Changes keys and seals again every record they lock:
    ///
    /// 1. Reads every record in the catalog whose lock, or the lock of one of
    ///    whose nested slots, has a part matching `pred`, and every record
    ///    with nested slots, while the old keys still open them. Sealing
    ///    every record with slots again, whatever its locks, keeps which
    ///    records hold a used slot from showing in which ones are rewritten.
    /// 2. Calls `mutate`, which replaces or removes keys in the keyring.
    /// 3. Seals each record read in step 1 again, slots included, under the
    ///    same key references, which now resolve to the new keys. A record
    ///    whose lock refers to a key that no longer exists is deleted
    ///    instead. A slot whose lock does becomes an unused slot, and the
    ///    rest of its record stays.
    ///
    /// With `skip_unreadable`, a record that step 1 cannot open (the keyring
    /// has the wrong key for it, the index does not cover it, or the host
    /// does not serve it) is left as it is and dropped from the catalog, and
    /// its record key is returned. Without it, such a record is an error and
    /// nothing changes.
    fn reseal_where(
        &mut self,
        pred: impl Fn(&LockPart) -> bool,
        mutate: impl FnOnce(&mut Self) -> Result<()>,
        skip_unreadable: bool,
    ) -> Result<Vec<String>> {
        struct Affected {
            rkey: String,
            lock: Vec<KeyRef>,
            opened: OwnRecord,
        }

        let mut affected = Vec::new();
        let touches = |c: &CatalogEntry| {
            let slot_parts = c.slots.iter().flat_map(|s| s.locks.iter().flatten().flatten());
            c.slots.is_some() || c.lock.iter().chain(slot_parts).any(&pred)
        };
        for entry in self.keyring.catalog.iter().filter(|c| touches(c)) {
            let lock = entry.lock.iter().map(KeyRef::from_part).collect::<Result<Vec<_>>>()?;
            affected.push((entry.rkey.clone(), lock));
        }
        let mut read = Vec::new();
        let mut unreadable = Vec::new();
        for (rkey, lock) in affected {
            match self.read(&rkey) {
                Ok(opened) => read.push(Affected { rkey, lock, opened }),
                Err(
                    ClientError::Core(veil_pds_core::Error::Decrypt | veil_pds_core::Error::NotInIndex(_))
                    | ClientError::NotFound(_),
                ) if skip_unreadable => unreadable.push(rkey),
                Err(e) => return Err(e),
            }
        }

        mutate(self)?;
        self.keyring.catalog.retain(|c| !unreadable.contains(&c.rkey));

        for Affected { rkey, lock, opened: OwnRecord { content, blobs, mut slots } } in read {
            // A key in the lock no longer exists after an ended match or a
            // revoked reader. The record cannot be sealed as it was, so it is
            // deleted.
            let resolves = |o: &Self, lock: &[KeyRef]| lock.iter().all(|r| o.resolve(r).is_ok());
            if !resolves(self, &lock) {
                self.delete(&rkey)?;
                continue;
            }
            // The same for a slot: it becomes unused, and its content is no
            // longer published to anyone.
            if let Some(slots) = &mut slots {
                for slot in &mut slots.slots {
                    if slot.as_ref().is_some_and(|s| !resolves(self, &s.lock)) {
                        *slot = None;
                    }
                }
            }
            let blobs: Vec<&[u8]> = blobs.iter().map(|b| b.as_slice()).collect();
            let input = slots.as_ref().map(|s| (s.size, s.as_input()));
            let input = input.as_ref().map(|(size, slots)| Slots { size: *size, slots });
            self.write_sealed(&rkey, &lock, &content, input.as_ref(), &blobs)?;
        }
        Ok(unreadable)
    }

    // ----------------------------------------------------------------- keys

    /// Replaces the encryption key. The identity does not change. The old
    /// decryption key is kept so grants already addressed to it still open.
    pub fn rotate_encryption_key(&mut self) -> Result<()> {
        let seq = next(self.key_record.seq, "key record sequence number")?;
        let dk = DecryptionKey::generate(&mut self.rng);
        let rec =
            KeyRecord::create(&self.sk, dk.encryption_key(), seq, self.key_record.predecessors.clone(), &mut self.rng);
        let own = self.keyring.own.as_mut().unwrap();
        own.retired_decryption_seeds.push(Bytes(*self.dk.seed()));
        own.decryption_seed = dk.seed().to_vec();
        own.key_seq = seq;
        self.dk = dk;
        self.key_record = rec.clone();
        self.stage(Record::Key(rec), nsid::SELF);
        Ok(())
    }

    /// Replaces the signing key with a signed succession. Readers who pinned
    /// the old identity follow the chain. Derivations bind the root identity,
    /// so nothing else is rewritten.
    pub fn succeed_signing_key(&mut self) -> Result<Identity> {
        let new_sk = SigningKey::generate(&mut self.rng);
        let rec = KeyRecord::succeed(&self.key_record, &self.sk, &new_sk, self.dk.encryption_key(), &mut self.rng)?;
        let own = self.keyring.own.as_mut().unwrap();
        own.signing_seed = Bytes(*new_sk.seed());
        own.key_seq = 0;
        self.sk = new_sk;
        self.key_record = rec.clone();
        self.stage(Record::Key(rec), nsid::SELF);
        Ok(self.identity())
    }

    // ---------------------------------------------------------------- links

    /// A public link: the other account points at this Veil's address, and
    /// this Veil acknowledges the account in the clear.
    pub fn link_public(&mut self, other: &impl Repo) -> Result<()> {
        let pointer = Record::Link(LinkRecord::PublicPointer { veil: self.address().to_string() });
        put_link(&self.ns, other, pointer)?;
        let account = other.did();
        self.stage(Record::Link(LinkRecord::Acknowledgement { account: account.clone() }), &ack_rkey(&account));
        Ok(())
    }

    /// A private link: the other account holds only a hash of this Veil's
    /// root identity and a random value; the acknowledgement is a sealed record
    /// under an audience's lock, so only that audience learns the link.
    pub fn link_private(&mut self, other: &impl Repo, audience: AudienceId) -> Result<String> {
        let ack = PrivateAck::new(&other.did(), &mut self.rng);
        let pointer = private_pointer(&self.root(), &ack.nonce);
        put_link(&self.ns, other, Record::Link(LinkRecord::PrivatePointer { pointer }))?;
        self.publish(&[KeyRef::Audience(audience)], &ack.to_bytes(), &[])
    }
}

/// Returns the root identity of the Veil that a keyring entry is matched
/// with, or `None` if this holder has no outgoing matched key for it (never
/// matched, or the match ended).
fn matched_root(e: &VeilEntry) -> Option<Identity> {
    match (&e.outgoing_matched, &e.matched_root) {
        (Some(_), Some(root)) => Some(Identity(root.0)),
        _ => None,
    }
}

/// Returns the `self` record of a collection in this repository, or
/// `NotFound(what)` if there is none.
///
/// `Record::from_json` returns the variant for the collection it is given, so
/// callers can destructure the result with `unreachable!()` in the `else`.
fn get_self_record(ns: &Namespace, repo: &impl Repo, collection: &str, what: &str) -> Result<Record> {
    let value =
        repo.get_record(&repo.did(), collection, nsid::SELF)?.ok_or_else(|| ClientError::NotFound(what.into()))?;
    Ok(Record::from_json(ns, collection, &value)?)
}

/// A Veil's key record, head and index, read from its repository and checked.
struct Checked {
    key: VerifiedKey,
    key_record: KeyRecord,
    head: Head,
    index: Index,
}

/// Reads a Veil's key record, head and index from its own repository, and
/// checks that the key record leads from `identity`, that its current key
/// signed the head, that the index is the one the head names, and that the
/// index lists the key record. The Veil must be of the suite this build
/// writes, since its holder is about to write to it.
fn fetch_checked(ns: &Namespace, repo: &impl Repo, identity: &Identity) -> Result<Checked> {
    let Record::Key(key_record) = get_self_record(ns, repo, &ns.key(), "key record")? else { unreachable!() };
    let key = key_record.verify_against(identity, Some(SUITE))?;
    let Record::Head(head) = get_self_record(ns, repo, &ns.head(), "head")? else { unreachable!() };
    if key_record.suite != SUITE || head.suite != SUITE {
        return Err(ClientError::Invalid(format!(
            "this Veil is of suite {} (head: {}), and this build writes suite {}",
            key_record.suite.byte(),
            head.suite.byte(),
            SUITE.byte()
        )));
    }
    head.verify(&key.verification_key, 0)?;
    let blob = head.index_blob.as_ref().ok_or_else(|| ClientError::Invalid("head has no index".into()))?;
    let index = head.check_index(&repo.get_blob(&repo.did(), &blob.cid)?)?;
    require_listed(ns, SUITE, &index, &Record::Key(key_record.clone()), nsid::SELF)?;
    Ok(Checked { key, key_record, head, index })
}

/// Returns the repository's keyring record, if `index` covers it. Its
/// Argon2id parameters are in the clear, so nothing is derived with them
/// before this check.
fn covered_keyring_record(ns: &Namespace, repo: &impl Repo, index: &Index) -> Result<KeyringRecord> {
    let record = get_self_record(ns, repo, &ns.keyring(), "keyring record")?;
    require_listed(ns, SUITE, index, &record, nsid::SELF)?;
    let Record::Keyring(record) = record else { unreachable!() };
    Ok(record)
}

/// Fails unless `index`, the index of a head of `suite`, lists exactly this
/// record at `rkey`.
pub(crate) fn require_listed(ns: &Namespace, suite: SuiteId, index: &Index, record: &Record, rkey: &str) -> Result<()> {
    let collection = record.collection(ns);
    if index.get(&collection, rkey) != Some(&record.hash(suite)) {
        return Err(veil_pds_core::Error::NotInIndex(format!("{collection}/{rkey}")).into());
    }
    Ok(())
}

/// Returns a write that creates the record, or that replaces it if it
/// `exists`.
/// The value after `counter`, or an error if it is at its limit.
fn next(counter: u64, what: &str) -> Result<u64> {
    counter.checked_add(1).ok_or_else(|| ClientError::Invalid(format!("the {what} is at its limit")))
}

fn create_or_update(exists: bool, collection: &str, rkey: &str, value: Value) -> Write {
    let collection = collection.to_string();
    let rkey = rkey.to_string();
    if exists { Write::Update { collection, rkey, value } } else { Write::Create { collection, rkey, value } }
}

/// The record key of a public acknowledgement: derived from the DID, so one
/// account has at most one.
pub fn ack_rkey(did: &str) -> String {
    let hash = format_hash(&[label::LINK_ACK_RKEY.as_bytes(), did.as_bytes()]);
    // unwrap(): the hash is 48 bytes, so it always has 16 to take.
    let first_16: [u8; 16] = hash[..16].try_into().unwrap();
    rkey_from_bytes(&first_16)
}

fn put_link(ns: &Namespace, other: &impl Repo, rec: Record) -> Result<()> {
    let collection = ns.link();
    let exists = other.get_record(&other.did(), &collection, nsid::SELF)?.is_some();
    other.apply_writes(&[create_or_update(exists, &collection, nsid::SELF, rec.to_json(ns))], None)?;
    Ok(())
}
