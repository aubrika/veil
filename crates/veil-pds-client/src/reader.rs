//! Opening another holder's Veil: the five steps of the specification.
//!
//! 1. Follow the locator, fetch the key record, check it against the pinned
//!    identity (following any succession).
//! 2. Fetch and check the head and the index.
//! 3. If the keyring has no pair key from this owner, try every grant entry.
//! 4. Fetch the whole delivery collection, open this reader's delivery, and
//!    store its audience keys.
//! 5. Build the candidate locks and open every sealed record one matches.

use crate::host::Host;
use crate::owner::{ReaderKey, ack_rkey, require_listed};
use crate::{ClientError, Result};
use std::collections::BTreeSet;
use veil_pds_core::delivery::Delivery;
use veil_pds_core::head::{Head, Index};
use veil_pds_core::keyrecord::KeyRecord;
use veil_pds_core::keyring::{Bytes, DeliveredKey, Keyring, PairKeyEntry, Succession};
use veil_pds_core::keys::{DecryptionKey, EncryptionKey};
use veil_pds_core::link::{LinkRecord, PrivateAck};
use veil_pds_core::lock::{CandidateLock, candidate_locks};
use veil_pds_core::nsid;
use veil_pds_core::record::Record;
use veil_pds_core::seal::{Part, Position};
use veil_pds_core::sealed::{Content, SealedBlobRef, open_blob, open_record, open_slots};
use veil_pds_core::{Address, Identity, Namespace, ReaderId, SuiteId};
use zeroize::Zeroizing;

/// A reader: their root identity (or bare-key id) and decryption keys,
/// current first.
#[derive(Clone)]
pub struct Me {
    /// The reader's id: the root identity of their Veil, or the hash of their
    /// bare key.
    pub id: ReaderId,
    /// Their decryption keys, current first. Earlier ones still open grants
    /// made to them.
    pub keys: Vec<DecryptionKey>,
}

impl Me {
    /// A reader with no Veil, addressed by a bare encryption key.
    pub fn bare(dk: DecryptionKey) -> Self {
        Me { id: veil_pds_core::address::reader_id_of_bare_key(dk.suite(), &dk.encryption_key().0), keys: vec![dk] }
    }
}

/// The Veil to open.
pub enum Target {
    /// An address: identity and, optionally, a locator. Verified.
    Address(Address),
    /// A Veil already in the keyring, reached through its last locator.
    Pinned(Identity),
    /// A bare DID: a locator without an identity. The first sight of the key
    /// record is only as strong as atproto's signatures, so the Veil is marked
    /// unverified. From then on the DID is pinned: a key record served there
    /// that does not lead from a Veil this keyring has opened there before is
    /// refused with [`ClientError::WrongVeil`]. An owner who starts a new Veil
    /// at the same DID, in any namespace, is reached by its address.
    UnverifiedDid(String),
}

/// Options for [`open_veil`]. The defaults run all five steps.
#[derive(Default, Clone)]
pub struct OpenOptions {
    /// The namespace of the Veil's collections: the one its owner writes it
    /// in. The default is the placeholder, [`Namespace::placeholder`].
    pub namespace: Namespace,
    /// Stop after step 2 if the head counter has not changed since the last
    /// visit that succeeded. The index is still fetched and the key record
    /// checked against it.
    pub stop_if_unchanged: bool,
    /// Fetch only this reader's delivery record instead of the whole
    /// collection. Faster, and tells the host which record is theirs.
    pub fetch_one_delivery: bool,
}

impl OpenOptions {
    /// The default options, for a Veil whose collections are in `ns`.
    pub fn in_namespace(ns: &Namespace) -> Self {
        OpenOptions { namespace: ns.clone(), ..Default::default() }
    }
}

/// Which keys a record's lock was built from, as far as the reader can tell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockKey {
    /// An audience key the owner delivered.
    Audience {
        /// The kind the owner gave it.
        kind: u8,
    },
    /// A pair key between the owner and this reader alone.
    Pair {
        /// True if it came from a match, false if from a grant.
        matched: bool,
    },
    /// A group key.
    Group,
}

/// A nested slot of a sealed record that this reader could open.
pub struct OpenedSlot {
    /// The slot's position in the record. The app that wrote the record
    /// decides what each position means.
    pub index: usize,
    /// What the slot holds.
    pub content: Zeroizing<Vec<u8>>,
    /// The keys the slot's lock was built from.
    pub lock_keys: Vec<LockKey>,
}

/// A sealed record this reader could open.
pub struct OpenedRecord {
    /// The record's key.
    pub rkey: String,
    /// The record's content.
    pub content: Zeroizing<Vec<u8>>,
    /// The keys the record's lock was built from.
    pub lock_keys: Vec<LockKey>,
    /// How many nested slots the record has, used or not. Zero for a record
    /// without slots.
    pub slot_count: usize,
    /// The nested slots this reader's keys open, in order of position. The
    /// reader cannot tell whether any of the others is in use.
    pub slots: Vec<OpenedSlot>,
    /// References to the record's blobs. [`Opened::blob`] opens one.
    pub blobs: Vec<SealedBlobRef>,
    /// The suite the record is sealed under.
    pub suite: SuiteId,
    /// The lock that opened the record, kept so that its blobs can be opened.
    lock: Zeroizing<[u8; 32]>,
}

/// What [`open_veil`] found.
pub struct Opened {
    /// The namespace the Veil was opened in.
    pub namespace: Namespace,
    /// The identity now pinned (differs from the target after a succession).
    pub identity: Identity,
    /// The first identity in the succession chain.
    pub root: Identity,
    /// The suite of the Veil's key record and head. A caller with a view on
    /// which suites it still trusts applies it here.
    pub suite: SuiteId,
    /// The repository the Veil was read from.
    pub did: String,
    /// False if this Veil has only been reached through a bare DID, and never
    /// through its address.
    pub verified: bool,
    /// The head names another repository as home: this copy may be stale.
    pub mirror: bool,
    /// The head counter.
    pub counter: u64,
    /// The head counter is the same as on the last visit.
    pub unchanged: bool,
    /// The successions the key record showed.
    pub successions: Vec<veil_pds_core::keyrecord::Succession>,
    /// Whether this owner has given this reader any visibility (steps 3–4).
    pub has_pair_key: bool,
    /// How many audience keys this reader's deliveries carried.
    pub audience_keys: usize,
    /// The sealed records this reader's keys open.
    pub records: Vec<OpenedRecord>,
    /// Records the head lists but the host did not serve.
    pub withheld: Vec<(String, String)>,
    /// Records the host served that the head does not cover (ignored).
    pub uncovered: Vec<(String, String)>,
    /// How many sealed records the index lists, including those this reader
    /// could not open.
    pub sealed_total: usize,
    /// The index the head covers.
    pub index: Index,
    /// The owner's current encryption key, from the key record.
    encryption_key: EncryptionKey,
}

impl Opened {
    /// This Veil as a reader to grant to.
    ///
    /// Prefer this to [`fetch_reader_key`] whenever the granter keeps a
    /// keyring: `open_veil` has already checked the key record against what
    /// the keyring pinned on earlier visits, so a host cannot hand over an
    /// encryption key the reader has since replaced.
    pub fn reader_key(&self) -> ReaderKey {
        ReaderKey { id: self.root, suite: self.suite, encryption_key: self.encryption_key.clone(), bare: false }
    }

    /// Fetches and opens blob `i` of an opened record.
    pub fn blob(&self, host: &impl Host, rec: &OpenedRecord, i: usize) -> Result<Zeroizing<Vec<u8>>> {
        let r = rec.blobs.get(i).ok_or_else(|| ClientError::NotFound("blob".into()))?;
        let bytes = host.get_blob(&self.did, &r.blob.cid)?;
        let coll = self.namespace.sealed();
        let pos =
            Position { suite: rec.suite, author: &self.root, collection: &coll, rkey: &rec.rkey, part: Part::Record };
        Ok(open_blob(&rec.lock, &pos, i as u32, r, &bytes)?)
    }
}

/// Returns the identity that keys this Veil's keyring entry, if the keyring
/// has one. `id` may be the current identity or any identity it succeeded.
fn find_entry(keyring: &Keyring, id: &Identity) -> Option<Identity> {
    keyring
        .veils
        .iter()
        .find(|e| e.identity.0 == id.0 || e.successions.iter().any(|s| s.from.0 == id.0))
        .map(|e| Identity(e.identity.0))
}

/// Finds the keyring entry for the key record served at `did`, for a target
/// that names no identity.
///
/// If Veils have been opened at `did` before, the key record must belong to
/// one of them. The host chooses what it serves, so the record's own claim
/// of an identity cannot decide which pin it is held to. If none has, the
/// record may still be of a Veil opened elsewhere, or be new (`None`).
fn entry_at(keyring: &Keyring, did: &str, kr: &KeyRecord) -> Result<Option<Identity>> {
    let claimed = find_entry(keyring, &kr.identity());
    let here: Vec<Identity> =
        keyring.veils.iter().filter(|e| e.locators.iter().any(|l| l == did)).map(|e| Identity(e.identity.0)).collect();
    if here.is_empty() {
        return Ok(claimed);
    }
    here.into_iter()
        .find(|id| {
            claimed == Some(*id) || !matches!(kr.verify_against(id, None), Err(veil_pds_core::Error::IdentityMismatch))
        })
        .map(Some)
        .ok_or(ClientError::WrongVeil)
}

/// Returns the last locator used for this Veil.
fn last_locator(keyring: &Keyring, id: &Identity) -> Option<String> {
    keyring.veil(id)?.locators.last().cloned()
}

fn fetch_record(host: &impl Host, ns: &Namespace, did: &str, collection: &str, rkey: &str) -> Result<Option<Record>> {
    let Some(json) = host.get_record(did, collection, rkey)? else {
        return Ok(None);
    };
    Ok(Some(Record::from_json(ns, collection, &json)?))
}

/// Fetches and checks a Veil's key record, for an owner about to grant to it.
///
/// The key record must lead from the address's identity, and the Veil's
/// signed head must list it. Without the second check a host could serve an
/// earlier key record, which is still validly signed, beside the current
/// head, and the grant would be sealed to an encryption key the reader has
/// replaced.
///
/// This keeps no memory of earlier visits, so it cannot notice a host that
/// serves a whole earlier copy of the Veil. A granter with a keyring should
/// call [`open_veil`] and use [`Opened::reader_key`].
pub fn fetch_reader_key(host: &impl Host, ns: &Namespace, address: &Address) -> Result<ReaderKey> {
    let did = address.locator.as_deref().ok_or_else(|| ClientError::Invalid("address has no locator".into()))?;
    let Some(Record::Key(kr)) = fetch_record(host, ns, did, &ns.key(), nsid::SELF)? else {
        return Err(ClientError::NotFound("key record".into()));
    };
    let v = kr.verify_against(&address.identity, Some(address.suite)).map_err(wrong_veil)?;
    let Some(Record::Head(head)) = fetch_record(host, ns, did, &ns.head(), nsid::SELF)? else {
        return Err(ClientError::NotFound("head".into()));
    };
    require_one_suite(&kr, &head)?;
    head.verify(&v.verification_key, 0)?;
    let blob = head.index_blob.as_ref().ok_or_else(|| ClientError::Invalid("head has no index".into()))?;
    let index = head.check_index(&host.get_blob(did, &blob.cid)?)?;
    let suite = kr.suite;
    require_listed(ns, suite, &index, &Record::Key(kr), nsid::SELF)?;
    Ok(ReaderKey { id: v.root, suite, encryption_key: v.encryption_key, bare: false })
}

/// A key record that does not lead from the expected identity belongs to
/// another Veil. Every other failure keeps its own error.
fn wrong_veil(e: veil_pds_core::Error) -> ClientError {
    match e {
        veil_pds_core::Error::IdentityMismatch => ClientError::WrongVeil,
        e => e.into(),
    }
}

/// Fails unless the head is of the key record's suite.
///
/// The key record's suite is the one the Veil's identity commits to (the
/// suite byte is hashed into it). A head of another suite would have its
/// signature and its index checked with that other suite's algorithms, so a
/// host could move a Veil's integrity onto the weakest suite a reader has.
fn require_one_suite(key_record: &KeyRecord, head: &Head) -> Result<()> {
    if head.suite != key_record.suite {
        return Err(ClientError::Invalid(format!(
            "the head is of suite {} and the key record of suite {}",
            head.suite.byte(),
            key_record.suite.byte()
        )));
    }
    Ok(())
}

/// Records of one collection that the index covers, with any it lists that
/// the host did not serve. `suite` is the suite of the head the index
/// belongs to.
#[allow(clippy::too_many_arguments)]
fn covered(
    host: &impl Host,
    ns: &Namespace,
    did: &str,
    suite: SuiteId,
    index: &Index,
    collection: &str,
    withheld: &mut Vec<(String, String)>,
    uncovered: &mut Vec<(String, String)>,
) -> Result<Vec<(String, Record)>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (rkey, json) in host.list_records(did, collection)? {
        // A record that does not parse, or whose hash is not the one the index
        // lists, is not covered.
        let record = Record::from_json(ns, collection, &json)
            .ok()
            .filter(|r| index.get(collection, &rkey) == Some(&r.hash(suite)));
        match record {
            Some(r) => {
                seen.insert(rkey.clone());
                out.push((rkey, r));
            }
            None => uncovered.push((collection.to_string(), rkey)),
        }
    }
    for rkey in index.rkeys(collection) {
        if !seen.contains(rkey) {
            withheld.push((collection.to_string(), rkey.to_string()));
        }
    }
    Ok(out)
}

/// Opens another holder's Veil for `me`, following the five steps described
/// in the module documentation, and records what it learned in `keyring`.
///
/// Returns an error if the key record or head is missing, if the key record
/// does not lead from the expected identity ([`ClientError::WrongVeil`]), if
/// it shows a succession that conflicts with one already pinned, if the key
/// record or head is older than one seen before, if the head is of another
/// suite than the key record, or if the suite differs from the one pinned. Records the host withholds,
/// or serves without the index covering them, are reported in [`Opened`]
/// rather than as errors.
///
/// `keyring` changes only if this succeeds. A visit that fails part way
/// must not count as having seen the head it failed on: the next visit would
/// take that head for one already checked.
pub fn open_veil(
    host: &impl Host,
    keyring: &mut Keyring,
    me: &Me,
    target: &Target,
    opts: &OpenOptions,
) -> Result<Opened> {
    let mut draft = keyring.clone();
    let opened = visit(host, &mut draft, me, target, opts)?;
    *keyring = draft;
    Ok(opened)
}

/// [`open_veil`], on a keyring that is thrown away if this fails.
fn visit(host: &impl Host, keyring: &mut Keyring, me: &Me, target: &Target, opts: &OpenOptions) -> Result<Opened> {
    let ns = &opts.namespace;
    // Step 1: follow the locator to the key record, and check the record
    // against the identity we expect it to lead from.
    //
    // `expected` is that identity. `entry` identifies this Veil's keyring
    // entry, if we have opened it before. Entries are keyed by the identity
    // pinned most recently, which may be a successor of `expected`.
    //
    // `expected_suite` is the suite `expected` belongs to: an address states
    // it, and a keyring entry records it. The key with that identity must be
    // of that suite.
    let pinned_suite = |id: &Identity| -> Result<Option<SuiteId>> {
        // A keyring entry from before suites were recorded has none, and is
        // given one at this visit.
        let byte = keyring.veil(id).and_then(|e| e.suite);
        Ok(byte.map(SuiteId::new).transpose()?)
    };
    let (expected, expected_suite, entry, did, verified) = match target {
        Target::Address(a) => {
            let entry = find_entry(keyring, &a.identity);
            // Use the address's locator, or else the last one used for this Veil.
            let did = a
                .locator
                .clone()
                .or_else(|| entry.and_then(|id| last_locator(keyring, &id)))
                .ok_or_else(|| ClientError::Invalid("no locator for this Veil".into()))?;
            (Some(a.identity), Some(a.suite), entry, did, true)
        }
        Target::Pinned(id) => {
            let id = find_entry(keyring, id).ok_or_else(|| ClientError::NotFound("Veil not in keyring".into()))?;
            let did = last_locator(keyring, &id).ok_or_else(|| ClientError::Invalid("no locator".into()))?;
            // unwrap(): `find_entry` only returns identities that have an entry.
            let verified = keyring.veil(&id).unwrap().verified;
            (Some(id), pinned_suite(&id)?, Some(id), did, verified)
        }
        Target::UnverifiedDid(did) => (None, None, None, did.clone(), false),
    };
    let Some(Record::Key(kr)) = fetch_record(host, ns, &did, &ns.key(), nsid::SELF)? else {
        return Err(ClientError::NotFound("key record".into()));
    };
    // A bare DID names no identity. Check the key record against the identity
    // pinned for that DID if we have opened a Veil there before, and otherwise
    // against the identity the record itself claims.
    let (expected, expected_suite, entry, verified) = match expected {
        Some(expected) => (expected, expected_suite, entry, verified),
        None => match entry_at(keyring, &did, &kr)? {
            // unwrap(): `entry_at` only returns identities that have an entry.
            Some(id) => (id, pinned_suite(&id)?, Some(id), keyring.veil(&id).unwrap().verified),
            None => (kr.identity(), None, None, false),
        },
    };
    let checked = kr.verify_against(&expected, expected_suite).map_err(wrong_veil)?;
    // The keyring entry that the rest of this function reads and updates.
    let pinned = entry.unwrap_or(expected);
    if let Some(known) = keyring.veil(&pinned) {
        // Two different successors of one identity: stop and warn.
        for new in &checked.successions {
            if known.successions.iter().any(|s| s.from.0 == new.from.0 && s.to.0 != new.to.0) {
                return Err(veil_pds_core::Error::SuccessionConflict.into());
            }
        }
        // The record must also lead from the identity this keyring pinned
        // last, as a key of the suite pinned with it. An older record would
        // undo a succession. The suite byte is hashed into an identity, so
        // the pinned identity under another suite can only be a forgery made
        // with that suite's hash.
        kr.verify_against(&pinned, pinned_suite(&pinned)?).map_err(|e| match e {
            veil_pds_core::Error::IdentityMismatch => {
                ClientError::Invalid("key record predates the pinned identity".into())
            }
            e => e.into(),
        })?;
        if kr.identity() == pinned && kr.seq < known.key_seq {
            return Err(veil_pds_core::Error::Rollback { got: kr.seq, seen: known.key_seq }.into());
        }
    }
    let root = checked.root;

    // Step 2: fetch the head, check it, and fetch the index it names.
    let Some(Record::Head(head)) = fetch_record(host, ns, &did, &ns.head(), nsid::SELF)? else {
        return Err(ClientError::NotFound("head".into()));
    };
    require_one_suite(&kr, &head)?;
    let suite = head.suite;
    let seen = keyring.veil(&pinned).map(|e| e.head_counter).unwrap_or(0);
    head.verify(&checked.verification_key, seen)?;
    let blob = head.index_blob.as_ref().ok_or_else(|| ClientError::Invalid("head has no index".into()))?;
    let index = head.check_index(&host.get_blob(&did, &blob.cid)?)?;
    // The head must list the key record it was checked with. An earlier key
    // record is still validly signed, and a reader who has not seen a later
    // one cannot otherwise tell it has been replaced. This comes before any
    // return, because `Opened` hands the key record's encryption key out.
    require_listed(ns, suite, &index, &Record::Key(kr.clone()), nsid::SELF)?;
    // Record what we learned before going further. On a first visit this
    // creates the keyring entry. After a succession it rekeys the entry to
    // the current identity.
    {
        let e = keyring.veil_mut(&pinned);
        e.identity = Bytes(checked.identity.0);
        for new in &checked.successions {
            if !e.successions.iter().any(|s| s.from.0 == new.from.0) {
                e.successions.push(Succession { from: Bytes(new.from.0), to: Bytes(new.to.0) });
            }
        }
        e.verified = verified;
        e.suite = Some(suite.byte());
        e.key_seq = kr.seq;
        e.locators.retain(|l| *l != did);
        e.locators.push(did.clone());
    }
    // From here on, the keyring entry is keyed by `id`.
    let id = checked.identity;
    let unchanged = head.counter == seen && seen > 0;
    keyring.veil_mut(&id).head_counter = head.counter;
    let mut opened = Opened {
        namespace: ns.clone(),
        identity: id,
        root,
        suite,
        did: did.clone(),
        verified,
        mirror: head.locator != did,
        counter: head.counter,
        unchanged,
        successions: checked.successions.clone(),
        has_pair_key: false,
        audience_keys: 0,
        records: vec![],
        withheld: vec![],
        uncovered: vec![],
        sealed_total: 0,
        index: Index::default(),
        encryption_key: checked.encryption_key.clone(),
    };
    if unchanged && opts.stop_if_unchanged {
        opened.index = index;
        return Ok(opened);
    }

    // Steps 3 and 4: find our pair keys and open our deliveries. This goes
    // around at most twice: the second time after a granted pair key from an
    // earlier visit turns out to be stale, and the grants have been scanned.
    let mut scanned = false;
    loop {
        // unwrap(): the entry was created or rekeyed to `id` in step 2.
        let holds_granted = keyring.veil(&id).unwrap().pair_keys.iter().any(|p| !p.matched);
        if !holds_granted && !scanned {
            scan_grants(host, ns, &did, suite, &index, keyring, me, &id, &root, &mut opened)?;
            scanned = true;
        }
        let pair_keys: Vec<PairKeyEntry> = keyring.veil(&id).unwrap().pair_keys.clone();
        let deliveries: Vec<(String, Record)> = if opts.fetch_one_delivery {
            let mut found = Vec::new();
            for p in &pair_keys {
                let rkey = Delivery::rkey(suite, &p.key.0, &root);
                if let Some(r) = fetch_record(host, ns, &did, &ns.delivery(), &rkey)?
                    && index.get(&ns.delivery(), &rkey) == Some(&r.hash(suite))
                {
                    found.push((rkey, r));
                }
            }
            found
        } else {
            covered(host, ns, &did, suite, &index, &ns.delivery(), &mut opened.withheld, &mut opened.uncovered)?
        };
        let mut keys: Vec<DeliveredKey> = Vec::new();
        let mut opened_with_granted = false;
        for p in &pair_keys {
            let rkey = Delivery::rkey(suite, &p.key.0, &root);
            let Some((_, Record::Delivery(record))) = deliveries.iter().find(|(r, _)| *r == rkey) else {
                continue;
            };
            let Ok(delivery) = Delivery::open(ns, record, &p.key.0, &root, &rkey) else {
                continue;
            };
            opened_with_granted |= !p.matched;
            for entry in delivery.keys {
                if !keys.iter().any(|k| k.key.0 == entry.key) {
                    keys.push(DeliveredKey { kind: entry.kind, key: Bytes(entry.key) });
                }
            }
        }
        let has_granted = pair_keys.iter().any(|p| !p.matched);
        if has_granted && !opened_with_granted {
            // Our granted pair key opens no delivery, so the owner may have
            // raised its epoch. Forget the key, and look for a new grant if we
            // have not already scanned the grants on this visit.
            keyring.veil_mut(&id).pair_keys.retain(|p| p.matched);
            if !scanned {
                continue;
            }
        }
        let e = keyring.veil_mut(&id);
        e.audience_keys = keys;
        opened.has_pair_key = !e.pair_keys.is_empty();
        opened.audience_keys = e.audience_keys.len();
        break;
    }

    // Step 5: build every lock our keys could have made, and open each sealed
    // record that one of them matches.
    let e = keyring.veil(&id).unwrap();
    // A key we hold for more than one reason is listed once, under the first.
    let mut candidates: Vec<CandidateKey> = Vec::new();
    let mut add = |key: [u8; 32], source: LockKey| {
        if !candidates.iter().any(|c| c.key == key) {
            candidates.push(CandidateKey { key, source });
        }
    };
    for k in &e.audience_keys {
        add(k.key.0, LockKey::Audience { kind: k.kind });
    }
    for p in &e.pair_keys {
        add(p.key.0, LockKey::Pair { matched: p.matched });
    }
    for g in &keyring.groups {
        add(g.key.0, LockKey::Group);
    }
    let keys: Vec<[u8; 32]> = candidates.iter().map(|c| c.key).collect();
    // A lock depends on its record's suite, so the candidate locks are built
    // once for each suite the sealed records turn out to use. That is one
    // suite, except while an owner is moving from one to the next.
    let mut locks_by_suite: Vec<(SuiteId, Vec<CandidateLock>)> = Vec::new();
    let sealed = covered(host, ns, &did, suite, &index, &ns.sealed(), &mut opened.withheld, &mut opened.uncovered)?;
    opened.sealed_total = index.rkeys(&ns.sealed()).count();
    let coll = ns.sealed();
    for (rkey, rec) in sealed {
        let Record::Sealed(s) = rec else { continue };
        if !locks_by_suite.iter().any(|(id, _)| *id == s.suite) {
            locks_by_suite.push((s.suite, candidate_locks(s.suite, &keys)));
        }
        // unwrap(): the entry for this suite was added just above.
        let locks = &locks_by_suite.iter().find(|(id, _)| *id == s.suite).unwrap().1;
        let Some(candidate) = locks.iter().find(|c| s.sealed.matches(s.suite, &c.lock)) else {
            continue;
        };
        let lock = &candidate.lock;
        let pos = Position { suite: s.suite, author: &root, collection: &coll, rkey: &rkey, part: Part::Record };
        let sources = |c: &CandidateLock| c.key_indices.iter().map(|&i| candidates[i].source.clone()).collect();
        let (content, slot_count, slots) = match open_record(lock, &pos, &s.sealed) {
            Ok(Content::Plain(content)) => (content, 0, Vec::new()),
            // Any lock this reader can build may be on a slot, whatever lock
            // opened the record.
            Ok(Content::Slotted(slotted)) => {
                let all: Vec<&[u8; 32]> = locks.iter().map(|c| &*c.lock).collect();
                let slots = open_slots(&pos, &slotted.slots, &all)
                    .into_iter()
                    .map(|o| OpenedSlot { index: o.slot, content: o.content, lock_keys: sources(&locks[o.lock]) })
                    .collect();
                (slotted.content, slotted.slots.len(), slots)
            }
            Err(_) => continue,
        };
        opened.records.push(OpenedRecord {
            rkey,
            content,
            lock_keys: sources(candidate),
            slot_count,
            slots,
            blobs: s.blobs,
            suite: s.suite,
            lock: lock.clone(),
        });
    }
    opened.index = index;
    Ok(opened)
}

/// A key that may have gone into a sealed record's lock, and where the reader
/// got it.
struct CandidateKey {
    key: [u8; 32],
    source: LockKey,
}

/// Step 3: tries every grant entry in the Veil, and adds each pair key that
/// one of `me`'s keys opens to the keyring entry `id`.
#[allow(clippy::too_many_arguments)]
fn scan_grants(
    host: &impl Host,
    ns: &Namespace,
    did: &str,
    suite: SuiteId,
    index: &Index,
    keyring: &mut Keyring,
    me: &Me,
    id: &Identity,
    root: &Identity,
    opened: &mut Opened,
) -> Result<()> {
    let pages = covered(host, ns, did, suite, index, &ns.grant(), &mut opened.withheld, &mut opened.uncovered)?;
    // Try every decryption key we have, so that a grant made to a key we
    // have since rotated is still found.
    for (_, rec) in pages {
        let Record::Grant(page) = rec else { continue };
        for dk in &me.keys {
            if let Some((_, pk)) = page.find(dk, root, &me.id) {
                let e = keyring.veil_mut(id);
                if !e.pair_keys.iter().any(|p| p.key.0 == *pk) {
                    e.pair_keys.push(PairKeyEntry { key: Bytes(*pk), matched: false });
                }
            }
        }
    }
    Ok(())
}

/// What a link from another account turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkStatus {
    /// The account points at this Veil and the Veil acknowledges the account.
    Confirmed(Address),
    /// The account points at a Veil that does not acknowledge it.
    Unacknowledged(Address),
    /// A private pointer this reader could not confirm.
    Private,
    /// The account has no link record, or one that is not a pointer.
    None,
}

/// Checks a public link, or a private one against a Veil this reader can open.
pub fn check_link(
    host: &impl Host,
    ns: &Namespace,
    keyring: &mut Keyring,
    me: &Me,
    account: &str,
    candidate: Option<&Address>,
) -> Result<LinkStatus> {
    let Some(Record::Link(l)) = fetch_record(host, ns, account, &ns.link(), nsid::SELF)? else {
        return Ok(LinkStatus::None);
    };
    match l {
        LinkRecord::PublicPointer { veil } => {
            let addr = Address::parse(&veil)?;
            let o = open_veil(host, keyring, me, &Target::Address(addr.clone()), &OpenOptions::in_namespace(ns))?;
            let rkey = ack_rkey(account);
            let acknowledged = match fetch_record(host, ns, &o.did, &ns.link(), &rkey)? {
                Some(r) if o.index.get(&ns.link(), &rkey) == Some(&r.hash(o.suite)) => {
                    r == Record::Link(LinkRecord::Acknowledgement { account: account.to_string() })
                }
                _ => false,
            };
            Ok(if acknowledged { LinkStatus::Confirmed(addr) } else { LinkStatus::Unacknowledged(addr) })
        }
        LinkRecord::PrivatePointer { pointer } => {
            let Some(addr) = candidate else { return Ok(LinkStatus::Private) };
            let o = open_veil(host, keyring, me, &Target::Address(addr.clone()), &OpenOptions::in_namespace(ns))?;
            let confirmed = o.records.iter().any(|r| {
                PrivateAck::from_bytes(&r.content).is_ok_and(|a| a.account == account && a.confirms(&o.root, &pointer))
            });
            Ok(if confirmed { LinkStatus::Confirmed(addr.clone()) } else { LinkStatus::Private })
        }
        LinkRecord::Acknowledgement { .. } => Ok(LinkStatus::None),
    }
}
