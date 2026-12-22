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
use crate::owner::{ack_rkey, ReaderKey};
use crate::{ClientError, Result};
use std::collections::BTreeSet;
use veil_core::delivery::{Delivery, DeliveryRecord};
use veil_core::head::Index;
use veil_core::keyring::{Bytes, DeliveredKey, Keyring, PairKeyEntry, Succession};
use veil_core::keys::DecryptionKey;
use veil_core::link::{LinkRecord, PrivateAck};
use veil_core::lock::candidate_locks;
use veil_core::nsid;
use veil_core::record::Record;
use veil_core::seal::{Part, Position};
use veil_core::sealed::{open_blob, open_content, SealedBlobRef};
use veil_core::{Address, Identity, ReaderId};
use zeroize::Zeroizing;

/// A reader: their root identity (or bare-key id) and decryption keys,
/// current first.
#[derive(Clone)]
pub struct Me {
    pub id: ReaderId,
    pub keys: Vec<DecryptionKey>,
}

impl Me {
    /// A reader with no Veil, addressed by a bare ML-KEM-1024 key.
    pub fn bare(dk: DecryptionKey) -> Self {
        Me { id: veil_core::address::reader_id_of_bare_key(&dk.encryption_key().0), keys: vec![dk] }
    }
}

pub enum Target {
    /// An address: identity and, optionally, a locator. Verified.
    Address(Address),
    /// A Veil already in the keyring, reached through its last locator.
    Pinned(Identity),
    /// A bare DID: a locator without an identity. The first sight of the key
    /// record is only as strong as atproto's signatures, so the Veil is marked
    /// unverified; pinning protects later visits.
    UnverifiedDid(String),
}

#[derive(Default, Clone)]
pub struct OpenOptions {
    /// Stop after step 2 if the head counter has not changed since the last visit.
    pub stop_if_unchanged: bool,
    /// Fetch only this reader's delivery record instead of the whole
    /// collection. Faster, and tells the host which record is theirs.
    pub fetch_one_delivery: bool,
}

/// Which keys a record's lock was built from, as far as the reader can tell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockKey {
    Audience { kind: u8 },
    Pair { matched: bool },
    Group,
}

pub struct OpenedRecord {
    pub rkey: String,
    pub content: Zeroizing<Vec<u8>>,
    pub lock_keys: Vec<LockKey>,
    pub blobs: Vec<SealedBlobRef>,
    lock: Zeroizing<[u8; 32]>,
}

pub struct Opened {
    /// The identity now pinned (differs from the target after a succession).
    pub identity: Identity,
    pub root: Identity,
    pub did: String,
    pub verified: bool,
    /// The head names another repository as home: this copy may be stale.
    pub mirror: bool,
    pub counter: u64,
    pub unchanged: bool,
    pub successions: Vec<(Identity, Identity)>,
    /// Whether this owner has given this reader any visibility (steps 3–4).
    pub has_pair_key: bool,
    pub audience_keys: usize,
    pub records: Vec<OpenedRecord>,
    /// Records the head lists but the host did not serve.
    pub withheld: Vec<(String, String)>,
    /// Records the host served that the head does not cover (ignored).
    pub uncovered: Vec<(String, String)>,
    pub sealed_total: usize,
    pub index: Index,
}

impl Opened {
    pub fn blob(&self, host: &impl Host, rec: &OpenedRecord, i: usize) -> Result<Zeroizing<Vec<u8>>> {
        let r = rec.blobs.get(i).ok_or_else(|| ClientError::NotFound("blob".into()))?;
        let bytes = host.get_blob(&self.did, &r.blob.cid)?;
        let coll = nsid::sealed();
        let pos = Position { suite: veil_core::suite::SUITE_1, author: &self.root, collection: &coll, rkey: &rec.rkey, part: Part::Record };
        Ok(open_blob(&rec.lock, &pos, i as u32, r, &bytes)?)
    }
}

fn find_entry(keyring: &Keyring, id: &Identity) -> Option<Identity> {
    keyring
        .veils
        .iter()
        .find(|e| e.identity.0 == id.0 || e.successions.iter().any(|s| s.from.0 == id.0))
        .map(|e| Identity(e.identity.0))
}

fn fetch_record(host: &impl Host, did: &str, collection: &str, rkey: &str) -> Result<Option<Record>> {
    host.get_record(did, collection, rkey)?.map(|v| Record::from_json(collection, &v).map_err(Into::into)).transpose()
}

/// Fetches and checks a Veil's key record, for an owner about to grant to it.
pub fn fetch_reader_key(host: &impl Host, address: &Address) -> Result<ReaderKey> {
    let did = address.locator.as_deref().ok_or_else(|| ClientError::Invalid("address has no locator".into()))?;
    let Some(Record::Key(kr)) = fetch_record(host, did, &nsid::key(), nsid::SELF)? else {
        return Err(ClientError::NotFound("key record".into()));
    };
    let v = kr.verify_against(&address.identity).map_err(|_| ClientError::WrongVeil)?;
    Ok(ReaderKey { id: v.root, encryption_key: v.encryption_key, bare: false })
}

/// Records of one collection that the index covers, with any it lists that
/// the host did not serve.
fn covered(
    host: &impl Host,
    did: &str,
    index: &Index,
    collection: &str,
    withheld: &mut Vec<(String, String)>,
    uncovered: &mut Vec<(String, String)>,
) -> Result<Vec<(String, Record)>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (rkey, v) in host.list_records(did, collection)? {
        let ok = Record::from_json(collection, &v).ok().filter(|r| index.get(collection, &rkey) == Some(&r.hash()));
        match ok {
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

pub fn open_veil(host: &impl Host, keyring: &mut Keyring, me: &Me, target: &Target, opts: &OpenOptions) -> Result<Opened> {
    // ---- step 1: locator and key record
    // `from` is the identity the key record is checked against; `entry` is
    // the keyring entry this Veil already has, if any (keyed by the identity
    // most recently pinned, which may be a successor of `from`).
    let (from, entry, did, verified_target) = match target {
        Target::Address(a) => {
            let entry = find_entry(keyring, &a.identity);
            let did = a
                .locator
                .clone()
                .or_else(|| entry.and_then(|id| keyring.veil(&id)?.locators.last().cloned()))
                .ok_or_else(|| ClientError::Invalid("no locator for this Veil".into()))?;
            (Some(a.identity), entry, did, true)
        }
        Target::Pinned(id) => {
            let id = find_entry(keyring, id).ok_or_else(|| ClientError::NotFound("Veil not in keyring".into()))?;
            let did = keyring.veil(&id).unwrap().locators.last().cloned().ok_or_else(|| ClientError::Invalid("no locator".into()))?;
            (Some(id), Some(id), did, keyring.veil(&id).unwrap().verified)
        }
        Target::UnverifiedDid(did) => (None, None, did.clone(), false),
    };
    let Some(Record::Key(kr)) = fetch_record(host, &did, &nsid::key(), nsid::SELF)? else {
        return Err(ClientError::NotFound("key record".into()));
    };
    let (from, entry, verified) = match from {
        Some(p) => (p, entry, verified_target),
        None => match find_entry(keyring, &kr.identity()) {
            Some(e) => (e, Some(e), keyring.veil(&e).unwrap().verified),
            None => (kr.identity(), None, false),
        },
    };
    let vk = kr.verify_against(&from).map_err(|e| match e {
        veil_core::Error::IdentityMismatch => ClientError::WrongVeil,
        e => e.into(),
    })?;
    let pinned = entry.unwrap_or(from);
    if let Some(e) = keyring.veil(&pinned) {
        // Two different successors of one identity: stop and warn.
        for (f, to) in &vk.successions {
            if e.successions.iter().any(|s| s.from.0 == f.0 && s.to.0 != to.0) {
                return Err(veil_core::Error::SuccessionConflict.into());
            }
        }
        // The record must also lead from the identity this keyring pinned
        // last; an older record would undo a succession.
        if pinned != from {
            kr.verify_against(&pinned).map_err(|_| ClientError::Invalid("key record predates the pinned identity".into()))?;
        }
        if kr.identity() == pinned && kr.seq < e.key_seq {
            return Err(veil_core::Error::Rollback { got: kr.seq, seen: e.key_seq }.into());
        }
    }
    let root = vk.root;

    // ---- step 2: head and index
    let Some(Record::Head(head)) = fetch_record(host, &did, &nsid::head(), nsid::SELF)? else {
        return Err(ClientError::NotFound("head".into()));
    };
    let seen = keyring.veil(&pinned).map(|e| e.head_counter).unwrap_or(0);
    head.verify(&vk.verification_key, seen)?;
    {
        // Record what was learned before going further.
        let e = keyring.veil_mut(&pinned);
        e.identity = Bytes(vk.identity.0);
        for (from, to) in &vk.successions {
            if !e.successions.iter().any(|s| s.from.0 == from.0) {
                e.successions.push(Succession { from: Bytes(from.0), to: Bytes(to.0) });
            }
        }
        e.verified = verified;
        e.key_seq = kr.seq;
        e.locators.retain(|l| *l != did);
        e.locators.push(did.clone());
    }
    let id = vk.identity;
    let unchanged = head.counter == seen && seen > 0;
    keyring.veil_mut(&id).head_counter = head.counter;
    let mut opened = Opened {
        identity: id,
        root,
        did: did.clone(),
        verified,
        mirror: head.locator != did,
        counter: head.counter,
        unchanged,
        successions: vk.successions.clone(),
        has_pair_key: false,
        audience_keys: 0,
        records: vec![],
        withheld: vec![],
        uncovered: vec![],
        sealed_total: 0,
        index: Index::default(),
    };
    if unchanged && opts.stop_if_unchanged {
        return Ok(opened);
    }
    let blob = head.index_blob.as_ref().ok_or_else(|| ClientError::Invalid("head has no index".into()))?;
    let index = head.check_index(&host.get_blob(&did, &blob.cid)?)?;

    // ---- steps 3 and 4: pair keys and delivery
    let mut scanned = false;
    loop {
        if keyring.veil(&id).unwrap().pair_keys.iter().all(|p| p.matched) && !scanned {
            scan_grants(host, &did, &index, keyring, me, &id, &root, &mut opened)?;
            scanned = true;
        }
        let pair_keys: Vec<PairKeyEntry> = keyring.veil(&id).unwrap().pair_keys.clone();
        let deliveries: Vec<(String, Record)> = if opts.fetch_one_delivery {
            let mut v = Vec::new();
            for p in &pair_keys {
                let rkey = Delivery::rkey(veil_core::suite::SUITE_1, &p.key.0, &root);
                if let Some(r) = fetch_record(host, &did, &nsid::delivery(), &rkey)? {
                    if index.get(&nsid::delivery(), &rkey) == Some(&r.hash()) {
                        v.push((rkey, r));
                    }
                }
            }
            v
        } else {
            covered(host, &did, &index, &nsid::delivery(), &mut opened.withheld, &mut opened.uncovered)?
        };
        let mut keys: Vec<DeliveredKey> = Vec::new();
        let mut granted_found = false;
        for p in &pair_keys {
            let rkey = Delivery::rkey(veil_core::suite::SUITE_1, &p.key.0, &root);
            if let Some((_, Record::Delivery(d))) = deliveries.iter().find(|(r, _)| *r == rkey) {
                let d: &DeliveryRecord = d;
                if let Ok(del) = Delivery::open(d, &p.key.0, &root, &rkey) {
                    granted_found |= !p.matched;
                    for (kind, key) in del.keys {
                        if !keys.iter().any(|k| k.key.0 == key) {
                            keys.push(DeliveredKey { kind, key: Bytes(key) });
                        }
                    }
                }
            }
        }
        let has_granted = pair_keys.iter().any(|p| !p.matched);
        if has_granted && !granted_found && !scanned {
            // The granted pair key opens no delivery: the epoch may have been
            // raised. Forget it and look for a grant again.
            keyring.veil_mut(&id).pair_keys.retain(|p| p.matched);
            continue;
        }
        if has_granted && !granted_found {
            keyring.veil_mut(&id).pair_keys.retain(|p| p.matched);
        }
        let e = keyring.veil_mut(&id);
        e.audience_keys = keys;
        opened.has_pair_key = !e.pair_keys.is_empty();
        opened.audience_keys = e.audience_keys.len();
        break;
    }

    // ---- step 5: candidate locks and sealed records
    let e = keyring.veil(&id).unwrap();
    let mut cands: Vec<([u8; 32], LockKey)> = Vec::new();
    let mut add = |k: [u8; 32], d: LockKey| {
        if !cands.iter().any(|c| c.0 == k) {
            cands.push((k, d));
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
    let keys: Vec<[u8; 32]> = cands.iter().map(|c| c.0).collect();
    let locks = candidate_locks(veil_core::suite::SUITE_1, &keys);
    let sealed = covered(host, &did, &index, &nsid::sealed(), &mut opened.withheld, &mut opened.uncovered)?;
    opened.sealed_total = index.rkeys(&nsid::sealed()).count();
    let coll = nsid::sealed();
    for (rkey, rec) in sealed {
        let Record::Sealed(s) = rec else { continue };
        let Some((idx, l)) = locks.iter().find(|(_, l)| s.sealed.matches(s.suite, l)) else { continue };
        let pos = Position { suite: s.suite, author: &root, collection: &coll, rkey: &rkey, part: Part::Record };
        if let Ok(content) = open_content(l, &pos, &s.sealed) {
            opened.records.push(OpenedRecord {
                rkey,
                content,
                lock_keys: idx.iter().map(|&i| cands[i].1.clone()).collect(),
                blobs: s.blobs,
                lock: l.clone(),
            });
        }
    }
    opened.index = index;
    Ok(opened)
}

#[allow(clippy::too_many_arguments)]
fn scan_grants(
    host: &impl Host,
    did: &str,
    index: &Index,
    keyring: &mut Keyring,
    me: &Me,
    id: &Identity,
    root: &Identity,
    opened: &mut Opened,
) -> Result<()> {
    let pages = covered(host, did, index, &nsid::grant(), &mut opened.withheld, &mut opened.uncovered)?;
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
    None,
}

/// Checks a public link, or a private one against a Veil this reader can open.
pub fn check_link(host: &impl Host, keyring: &mut Keyring, me: &Me, account: &str, candidate: Option<&Address>) -> Result<LinkStatus> {
    let Some(Record::Link(l)) = fetch_record(host, account, &nsid::link(), nsid::SELF)? else {
        return Ok(LinkStatus::None);
    };
    match l {
        LinkRecord::PublicPointer { veil } => {
            let addr = Address::parse(&veil)?;
            let o = open_veil(host, keyring, me, &Target::Address(addr.clone()), &OpenOptions::default())?;
            let rkey = ack_rkey(account);
            let ok = match fetch_record(host, &o.did, &nsid::link(), &rkey)? {
                Some(r) if o.index.get(&nsid::link(), &rkey) == Some(&r.hash()) => {
                    r == Record::Link(LinkRecord::Acknowledgement { account: account.to_string() })
                }
                _ => false,
            };
            Ok(if ok { LinkStatus::Confirmed(addr) } else { LinkStatus::Unacknowledged(addr) })
        }
        LinkRecord::PrivatePointer { pointer } => {
            let Some(addr) = candidate else { return Ok(LinkStatus::Private) };
            let o = open_veil(host, keyring, me, &Target::Address(addr.clone()), &OpenOptions::default())?;
            let confirmed = o.records.iter().any(|r| {
                PrivateAck::from_bytes(&r.content).is_ok_and(|a| a.account == account && a.confirms(&o.root, &pointer))
            });
            Ok(if confirmed { LinkStatus::Confirmed(addr.clone()) } else { LinkStatus::Private })
        }
        LinkRecord::Acknowledgement { .. } => Ok(LinkStatus::None),
    }
}
