//! One group of tests for each finding of the December 2026 review, on the
//! in-memory host. The finding's number is in each test's comment.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use veil_pds_client::host::{Host, Repo, Write};
use veil_pds_client::reader::fetch_reader_key;
use veil_pds_client::*;
use veil_pds_core::delivery::{DELIVERY_SLOTS, kind};
use veil_pds_core::head::{Head, Index};
use veil_pds_core::keyrecord::{KeyRecord, Predecessor};
use veil_pds_core::keyring::{KdfParams, Keyring, MAX_KDF_MEM_KIB, RecoveryKey};
use veil_pds_core::keys::{DecryptionKey, SigningKey};
use veil_pds_core::lock::lock;
use veil_pds_core::record::Record;
use veil_pds_core::sealed::BlobRef;
use veil_pds_core::suite::{SIGNATURE_LEN, SUITE};
use veil_pds_core::{Address, Error, OsRng};
use veil_tests::memory::{MemoryHost, MemoryRepo, RepoState};
use veil_tests::{ns, nsid};

type TestOwner = Owner<MemoryRepo, OsRng>;

/// A keyring store with a fast, insecure KDF, so that tests run quickly.
fn store() -> KeyringStore {
    KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap()
}

/// Creates a Veil in a new repository on `host`, with its keyring in the Veil.
fn veil(host: &MemoryHost, did: &str) -> TestOwner {
    Owner::create(&ns(), host.create_repo(did), OsRng, store()).unwrap()
}

/// Opens `target` as `reader`, with default options.
fn open(host: &MemoryHost, reader: &mut TestOwner, target: Target) -> Result<Opened> {
    let (kr, me) = reader.reader_parts();
    open_veil(host, kr, &me, &target, &OpenOptions::default())
}

/// Returns the opened records' contents as strings, sorted.
fn contents(o: &Opened) -> Vec<String> {
    let mut v: Vec<String> = o.records.iter().map(|r| String::from_utf8(r.content.to_vec()).unwrap()).collect();
    v.sort();
    v
}

/// Fetches `reader`'s key record and adds them as a reader of `owner`.
fn grant(host: &MemoryHost, owner: &mut TestOwner, reader: &TestOwner) -> veil_pds_core::ReaderId {
    let rk = fetch_reader_key(host, &ns(), &reader.address()).unwrap();
    owner.add_reader(&rk).unwrap();
    rk.id
}

/// Returns the key record a repository holds.
fn key_record(host: &MemoryHost, did: &str) -> KeyRecord {
    let json = host.get_record(did, &nsid::key(), "self").unwrap().unwrap();
    let Record::Key(k) = Record::from_json(&ns(), &nsid::key(), &json).unwrap() else { unreachable!() };
    k
}

/// Puts a whole Veil into a new repository: `key_record`, the listed records
/// copied from `source`, and a head signed by `sk` over all of them.
fn publish_veil(host: &MemoryHost, did: &str, sk: &SigningKey, key_record: KeyRecord, source: Option<&str>) {
    let repo = host.create_repo(did);
    let mut index = Index::default();
    let key = Record::Key(key_record);
    index.put(&nsid::key(), "self", key.hash(SUITE));
    let mut writes = vec![Write::Create { collection: nsid::key(), rkey: "self".into(), value: key.to_json(&ns()) }];
    for collection in [nsid::grant(), nsid::delivery(), nsid::sealed()] {
        for (rkey, json) in source.map(|s| host.list_records(s, &collection).unwrap()).unwrap_or_default() {
            index.put(&collection, &rkey, Record::from_json(&ns(), &collection, &json).unwrap().hash(SUITE));
            writes.push(Write::Create { collection: collection.clone(), rkey, value: json });
        }
    }
    let blob = repo.upload_blob(&index.to_bytes()).unwrap();
    let head = Record::Head(Head::create(sk, 1, did, &index, Some(blob), &mut OsRng));
    writes.push(Write::Create { collection: nsid::head(), rkey: "self".into(), value: head.to_json(&ns()) });
    repo.apply_writes(&writes, None).unwrap();
}

// ------------------------------------------------------------- finding 1

/// A key record for a new key that names the victim's key as its predecessor,
/// with a succession signature the victim never made.
fn forged_successor(victim: &KeyRecord, signature: Vec<u8>) -> (SigningKey, DecryptionKey, KeyRecord) {
    let sk = SigningKey::generate(&mut OsRng);
    let dk = DecryptionKey::generate(&mut OsRng);
    let mut chain = victim.predecessors.clone();
    chain.push(Predecessor { suite: victim.suite, verification_key: victim.verification_key.clone(), signature });
    let record = KeyRecord::create(&sk, dk.encryption_key(), 0, chain, &mut OsRng);
    (sk, dk, record)
}

/// Finding 1. The root identity is the first key in the succession chain, and
/// derivations bind it. Every link of the chain has to be signed.
#[test]
fn a_key_record_cannot_claim_a_root_that_never_signed_for_it() {
    let host = MemoryHost::new();
    let mut victim = veil(&host, "did:plc:victim");
    let victim_record = key_record(&host, "did:plc:victim");

    // Random bytes where the victim's succession signature should be.
    let (sk, _, forged) = forged_successor(&victim_record, vec![7u8; SIGNATURE_LEN]);
    assert_eq!(forged.root_identity(), victim.identity(), "the record does name the victim as its root");
    assert_eq!(forged.verify_self(), Err(Error::BadSignature));
    assert_eq!(forged.verify_against(&sk.identity(), Some(SUITE)).err(), Some(Error::BadSignature));

    // A real succession signature of the victim's, for a different successor.
    victim.succeed_signing_key().unwrap();
    victim.commit().unwrap();
    let succeeded = key_record(&host, "did:plc:victim");
    let real_signature = succeeded.predecessors[0].signature.clone();
    let (_, _, replayed) = forged_successor(&victim_record, real_signature);
    assert_eq!(replayed.verify_self(), Err(Error::BadSignature));

    // The same key twice in one chain.
    let mut doubled = succeeded.clone();
    doubled.predecessors.push(doubled.predecessors[0].clone());
    assert!(doubled.verify_self().is_err());

    // The genuine chain still verifies, from either end.
    assert!(succeeded.verify_against(&victim.root(), Some(SUITE)).is_ok());
    assert!(succeeded.verify_against(&victim.identity(), Some(SUITE)).is_ok());
}

/// Finding 1, as an owner meets it: granting to a Veil whose key record claims
/// someone else's root would derive that other reader's pair key and seal it
/// to the forger's encryption key.
#[test]
fn a_granter_refuses_a_veil_that_claims_another_readers_root() {
    let host = MemoryHost::new();
    let _victim = veil(&host, "did:plc:victim");
    let (sk, _, forged) = forged_successor(&key_record(&host, "did:plc:victim"), vec![7u8; SIGNATURE_LEN]);
    publish_veil(&host, "did:plc:mallory", &sk, forged, None);
    let address = Address::new(SUITE, sk.identity(), Some("did:plc:mallory".into()));
    assert!(fetch_reader_key(&host, &ns(), &address).is_err());
}

/// Finding 1, as a reader meets it: records sealed under the victim's root
/// cannot be republished under another key and still open.
#[test]
fn a_reader_refuses_records_republished_under_a_forged_root() {
    let host = MemoryHost::new();
    let mut victim = veil(&host, "did:plc:victim");
    let mut bob = veil(&host, "did:plc:bob");
    let bob_id = grant(&host, &mut victim, &bob);
    victim.publish(&[KeyRef::Reader(bob_id)], b"from the victim to bob", &[]).unwrap();
    victim.commit().unwrap();

    let (sk, _, forged) = forged_successor(&key_record(&host, "did:plc:victim"), vec![7u8; SIGNATURE_LEN]);
    publish_veil(&host, "did:plc:mallory", &sk, forged, Some("did:plc:victim"));
    let address = Address::new(SUITE, sk.identity(), Some("did:plc:mallory".into()));
    assert!(open(&host, &mut bob, Target::Address(address)).is_err());
    // Bob still reads the record where the victim published it.
    assert_eq!(
        contents(&open(&host, &mut bob, Target::Address(victim.address())).unwrap()),
        ["from the victim to bob"]
    );
}

// ------------------------------------------------------------- finding 2

/// A Veil whose owner admitted a reader to a circle, published, and then
/// removed the reader and published again.
struct Removed {
    owner: TestOwner,
    reader: TestOwner,
    circle: AudienceId,
    reader_id: veil_pds_core::ReaderId,
    /// The owner's keyring from before the removal.
    stale: Keyring,
    /// The repository from before the removal.
    earlier: RepoState,
    /// The circle key the removed reader was given.
    old_key: [u8; 32],
    /// The record published before the removal.
    before: String,
    /// The record published after it.
    after: String,
}

/// Builds a [`Removed`] at `did:plc:a`, with the owner's keyring kept in
/// `store`.
fn removed_reader(host: &MemoryHost, store: KeyringStore) -> Removed {
    let mut owner = Owner::create(&ns(), host.create_repo("did:plc:a"), OsRng, store).unwrap();
    let mut reader = veil(host, "did:plc:x");
    let circle = owner.create_audience(kind::CIRCLE, "circle");
    let reader_id = grant(host, &mut owner, &reader);
    owner.admit(&reader_id, circle, AdmissionReason::Grant).unwrap();
    let before = owner.publish(&[KeyRef::Audience(circle)], b"before", &[]).unwrap();
    owner.commit().unwrap();
    let stale = owner.keyring().clone();
    let earlier = host.snapshot("did:plc:a");
    open(host, &mut reader, Target::Address(owner.address())).unwrap();
    let old_key = reader.keyring().veil(&owner.identity()).unwrap().audience_keys[0].key.0;
    owner.remove(&reader_id, circle).unwrap();
    let after = owner.publish(&[KeyRef::Audience(circle)], b"after", &[]).unwrap();
    owner.commit().unwrap();
    Removed { owner, reader, circle, reader_id, stale, earlier, old_key, before, after }
}

/// Returns whether the sealed record at `rkey` is locked by `key` alone.
fn locked_by(host: &MemoryHost, did: &str, rkey: &str, key: &[u8; 32]) -> bool {
    let json = host.get_record(did, &nsid::sealed(), rkey).unwrap().unwrap();
    let Record::Sealed(s) = Record::from_json(&ns(), &nsid::sealed(), &json).unwrap() else { unreachable!() };
    s.sealed.matches(SUITE, &lock(SUITE, &[key]).unwrap())
}

/// Finding 2. A keyring saved before a reader was removed still lists that
/// reader, under the key they hold. Loading it must not carry on.
#[test]
fn load_refuses_a_keyring_older_than_the_head() {
    let host = MemoryHost::new();
    let r = removed_reader(&host, KeyringStore::Elsewhere);
    let head = r.owner.keyring().own.as_ref().unwrap().head_counter;
    let saved = r.stale.own.as_ref().unwrap().head_counter;
    match Owner::load(&ns(), host.repo("did:plc:a"), OsRng, r.stale.clone(), KeyringStore::Elsewhere) {
        Err(ClientError::StaleKeyring { keyring, head: h }) => assert_eq!((keyring, h), (saved, head)),
        other => panic!("expected StaleKeyring, got {:?}", other.err()),
    }
    // The current keyring loads as before.
    assert!(
        Owner::load(&ns(), host.repo("did:plc:a"), OsRng, r.owner.keyring().clone(), KeyringStore::Elsewhere).is_ok()
    );
}

/// Finding 2. The way on from a stale keyring is the same as after a restore:
/// nothing is written until the holder has confirmed who is in each audience.
#[test]
fn a_stale_keyring_writes_nothing_until_the_restore_is_finished() {
    let host = MemoryHost::new();
    let mut r = removed_reader(&host, KeyringStore::Elsewhere);
    let (mut a2, summary) =
        Owner::load_stale(&ns(), host.repo("did:plc:a"), OsRng, r.stale.clone(), KeyringStore::Elsewhere).unwrap();
    assert_eq!(summary[0].members, vec![r.reader_id], "the stale keyring still lists the removed reader");
    a2.publish(&[KeyRef::Audience(r.circle)], b"too early", &[]).unwrap();
    assert!(matches!(a2.commit(), Err(ClientError::RestorePending)));

    // The holder confirms nobody. Every key is replaced, so nothing written
    // from here on is under the key the removed reader holds.
    let report = a2.finish_restore(&[(r.circle, vec![])]).unwrap();
    // The stale keyring had the old key for "before", which has since been
    // sealed again, and knew nothing of "after".
    assert_eq!(report.unreadable, vec![r.before.clone()]);
    assert_eq!(report.unlisted, vec![r.after.clone()]);
    let rkey = a2.publish(&[KeyRef::Audience(r.circle)], b"after the restore", &[]).unwrap();
    a2.commit().unwrap();
    assert!(!locked_by(&host, "did:plc:a", &rkey, &r.old_key));
    assert!(open(&host, &mut r.reader, Target::Address(a2.address())).unwrap().records.is_empty());
    // The records the keyring could not carry over can be deleted.
    for rkey in report.unreadable.iter().chain(&report.unlisted) {
        a2.delete(rkey).unwrap();
    }
    a2.commit().unwrap();
    assert_eq!(host.record_count("did:plc:a", &nsid::sealed()), 2, "the two records this keyring sealed");
}

/// Finding 2, with the keyring kept in the Veil. A newer stored keyring is
/// adopted only if the head covers it. A host that serves an earlier one
/// beside the current head, or withholds it, gets a refusal, not a stale load.
#[test]
fn a_stored_keyring_is_adopted_only_if_the_head_covers_it() {
    let host = MemoryHost::new();
    let r = removed_reader(&host, store());
    let identity = r.owner.identity();
    // Served honestly, the newer stored keyring replaces the stale one.
    let honest = KeyringStore::from_repo(&ns(), &host.repo("did:plc:a"), &identity, b"pass").unwrap();
    let adopted = Owner::load(&ns(), host.repo("did:plc:a"), OsRng, r.stale.clone(), honest).unwrap();
    assert_eq!(adopted.keyring().counter, r.owner.keyring().counter);
    assert!(adopted.audiences()[0].members.is_empty());

    // A device that remembers its Argon2id parameters needs nothing from the
    // host to build its store.
    let json = host.get_record("did:plc:a", &nsid::keyring(), "self").unwrap().unwrap();
    let Record::Keyring(current) = Record::from_json(&ns(), &nsid::keyring(), &json).unwrap() else { unreachable!() };
    let remembered = || KeyringStore::from_passphrase(b"pass", current.kdf.clone()).unwrap();
    let load = || Owner::load(&ns(), host.repo("did:plc:a"), OsRng, r.stale.clone(), remembered());
    assert!(load().is_ok());

    // The keyring record from before the removal, beside the current head.
    let old_keyring = r.earlier.records[&(nsid::keyring(), "self".to_string())].clone();
    host.tamper("did:plc:a", &nsid::keyring(), "self", |v| *v = old_keyring);
    assert!(matches!(load(), Err(ClientError::StaleKeyring { .. })));
    assert!(KeyringStore::from_repo(&ns(), &host.repo("did:plc:a"), &identity, b"pass").is_err());

    // No keyring record at all.
    host.withhold("did:plc:a", &nsid::keyring(), "self");
    assert!(matches!(load(), Err(ClientError::StaleKeyring { .. })));
}

// ------------------------------------------------------------- finding 3

/// Finding 3. A keyring in the Veil is public ciphertext, so it is as strong
/// as its passphrase. A generated recovery key is the alternative.
#[test]
fn a_generated_recovery_key_restores_a_veil() {
    let host = MemoryHost::new();
    let recovery = RecoveryKey::generate(&mut OsRng);
    let store = KeyringStore::from_recovery_key(&recovery, KdfParams::insecure_fast(&mut OsRng)).unwrap();
    let mut a = Owner::create(&ns(), host.create_repo("did:plc:a"), OsRng, store).unwrap();
    let circle = a.create_audience(kind::CIRCLE, "friends");
    a.publish(&[KeyRef::Audience(circle)], b"kept", &[]).unwrap();
    a.commit().unwrap();
    let identity = a.identity();
    drop(a);

    // What the holder wrote down: a prefix, then groups of four characters.
    let written = recovery.to_string();
    assert!(written.starts_with("veil-recovery:"));
    assert_eq!(written.len(), "veil-recovery:".len() + 58 + 14);
    let typed =
        RecoveryKey::parse(&written.to_uppercase().replace('-', " ").replace("VEIL RECOVERY:", "veil-recovery:"))
            .unwrap();
    let (mut a2, summary) = Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, typed.as_bytes()).unwrap();
    let report = a2.finish_restore(&[(summary[0].id, vec![])]).unwrap();
    assert_eq!(report, RestoreReport::default());
    assert_eq!(&a2.read(&a2.keyring().catalog[0].rkey.clone()).unwrap().content[..], b"kept");

    // One wrong character is caught by the checksum, before any Argon2id.
    let mut wrong = written.into_bytes();
    let first = "veil-recovery:".len();
    wrong[first] = if wrong[first] == b'a' { b'b' } else { b'a' };
    assert!(RecoveryKey::parse(std::str::from_utf8(&wrong).unwrap()).is_err());
    assert!(RecoveryKey::parse("not a recovery key").is_err());
}

// ------------------------------------------------------------- finding 4

/// Finding 4. Restore used any keyring record the host served. It now takes
/// only the one the signed head covers.
#[test]
fn restore_refuses_a_keyring_record_the_head_does_not_cover() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let circle = a.create_audience(kind::CIRCLE, "circle");
    a.publish(&[KeyRef::Audience(circle)], b"one", &[]).unwrap();
    a.commit().unwrap();
    let earlier = host.snapshot("did:plc:a");
    a.publish(&[KeyRef::Audience(circle)], b"two", &[]).unwrap();
    a.commit().unwrap();
    let identity = a.identity();
    drop(a);

    // The current head, with the keyring record of the commit before it.
    let old_keyring = earlier.records[&(nsid::keyring(), "self".to_string())].clone();
    host.tamper("did:plc:a", &nsid::keyring(), "self", |v| *v = old_keyring);
    match Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, b"pass") {
        Err(ClientError::Core(Error::NotInIndex(_))) => {}
        other => panic!("expected NotInIndex, got {:?}", other.err()),
    }
    // A whole earlier copy is consistent, and restores. The specification
    // states this limit: a restoring device has seen no head to compare with.
    host.serve_stale("did:plc:a", Some(earlier));
    assert!(Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, b"pass").is_ok());
}

// ------------------------------------------------------------- finding 5

/// Finding 5. An imported audience key belongs to whoever issued it. Nothing
/// this holder does replaces it.
#[test]
fn an_imported_audience_key_is_never_replaced() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let b = veil(&host, "did:plc:b");
    let c = veil(&host, "did:plc:c");
    let app_key = [9u8; 32];
    let members = a.import_audience(kind::APP, "app members", app_key);
    let own = a.create_audience(kind::CIRCLE, "own");
    let bid = grant(&host, &mut a, &b);
    let cid = grant(&host, &mut a, &c);
    for id in [bid, cid] {
        a.admit(&id, members, AdmissionReason::Grant).unwrap();
        a.admit(&id, own, AdmissionReason::Grant).unwrap();
    }
    let profile = a.publish(&[KeyRef::Audience(members)], b"profile under the app key", &[]).unwrap();
    a.commit().unwrap();
    let key_of = |o: &TestOwner, id: AudienceId| o.keyring().audiences.iter().find(|x| x.id.0 == id.0).unwrap().key.0;
    let own_key = key_of(&a, own);

    // Removing a reader replaces a key this holder controls, and leaves an
    // imported one alone.
    a.remove(&bid, own).unwrap();
    a.remove(&bid, members).unwrap();
    assert_ne!(key_of(&a, own), own_key);
    assert_eq!(key_of(&a, members), app_key);
    assert!(a.rekey_audiences(&[members]).is_err());
    // So does revoking one.
    a.revoke(&cid).unwrap();
    a.commit().unwrap();
    assert_eq!(key_of(&a, members), app_key);
    assert!(a.audiences().iter().all(|s| s.members.is_empty()));

    // And so does a restore.
    let identity = a.identity();
    drop(a);
    let (mut a2, summary) = Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, b"pass").unwrap();
    let confirmed: Vec<_> = summary.iter().map(|s| (s.id, s.members.clone())).collect();
    assert_eq!(a2.finish_restore(&confirmed).unwrap(), RestoreReport::default());
    assert_eq!(key_of(&a2, members), app_key);
    assert!(locked_by(&host, "did:plc:a", &profile, &app_key));
}

// ------------------------------------------------------------- finding 6

/// Finding 6. An earlier key record is still validly signed. The head has to
/// list the key record it is checked with.
#[test]
fn a_replaced_key_record_is_refused_beside_the_current_head() {
    let host = MemoryHost::new();
    let mut alice = veil(&host, "did:plc:alice");
    let mut bob = veil(&host, "did:plc:bob");
    let earlier = host.snapshot("did:plc:bob");
    let old_key = fetch_reader_key(&host, &ns(), &bob.address()).unwrap().encryption_key;
    bob.rotate_encryption_key().unwrap();
    bob.commit().unwrap();
    let new_key = fetch_reader_key(&host, &ns(), &bob.address()).unwrap().encryption_key;
    assert_ne!(old_key, new_key);

    // The host serves Bob's earlier key record beside his current head.
    let old_record = earlier.records[&(nsid::key(), "self".to_string())].clone();
    let current_record = host.get_record("did:plc:bob", &nsid::key(), "self").unwrap().unwrap();
    host.tamper("did:plc:bob", &nsid::key(), "self", |v| *v = old_record);
    assert!(matches!(fetch_reader_key(&host, &ns(), &bob.address()), Err(ClientError::Core(Error::NotInIndex(_)))));
    let mut first_time = veil(&host, "did:plc:carol");
    assert!(matches!(
        open(&host, &mut first_time, Target::Address(bob.address())),
        Err(ClientError::Core(Error::NotInIndex(_)))
    ));
    host.tamper("did:plc:bob", &nsid::key(), "self", |v| *v = current_record);

    // A granter who has opened Bob's Veil before is also protected from a
    // whole earlier copy, which a first visit cannot tell from the present.
    let key = open(&host, &mut alice, Target::Address(bob.address())).unwrap().reader_key();
    assert_eq!(key.encryption_key, new_key);
    assert_eq!(key.id, bob.root());
    host.serve_stale("did:plc:bob", Some(earlier));
    assert_eq!(
        fetch_reader_key(&host, &ns(), &bob.address()).unwrap().encryption_key,
        old_key,
        "no memory, no protection"
    );
    assert!(matches!(
        open(&host, &mut alice, Target::Address(bob.address())),
        Err(ClientError::Core(Error::Rollback { .. }))
    ));
}

// ------------------------------------------------------------- finding 7

/// Finding 7. The Argon2id parameters come from the host. They are used only
/// if the head covers the record that carries them, and never above a limit.
#[test]
fn password_hash_parameters_from_the_host_are_checked() {
    let host = MemoryHost::new();
    let a = veil(&host, "did:plc:a");
    let identity = a.identity();
    drop(a);
    assert!(KeyringStore::from_repo(&ns(), &host.repo("did:plc:a"), &identity, b"pass").is_ok());

    // The host lowers the cost. The next commit would have sealed the keyring
    // under the key these parameters derive, and published it.
    host.tamper("did:plc:a", &nsid::keyring(), "self", |v| v["kdf"]["memKib"] = 8.into());
    for result in [
        KeyringStore::from_repo(&ns(), &host.repo("did:plc:a"), &identity, b"pass").map(|_| ()),
        Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, b"pass").map(|_| ()),
    ] {
        assert!(matches!(result, Err(ClientError::Core(Error::NotInIndex(_)))), "{:?}", result.err());
    }

    // Parameters that would take all the memory there is are refused before
    // anything is allocated.
    let salt = [0u8; 32];
    for params in [
        KdfParams { mem_kib: MAX_KDF_MEM_KIB + 1, iterations: 1, parallelism: 1, salt },
        KdfParams { mem_kib: 1024, iterations: u32::MAX, parallelism: 1, salt },
        KdfParams { mem_kib: 1024, iterations: 1, parallelism: u32::MAX, salt },
    ] {
        let started = std::time::Instant::now();
        assert!(params.derive(b"pass").is_err());
        assert!(started.elapsed().as_millis() < 100);
    }
    assert!(KdfParams::recommended(&mut OsRng).mem_kib <= MAX_KDF_MEM_KIB);
}

// ------------------------------------------------------------- finding 8

/// A repository on which another device writes straight after this one does,
/// before this one can ask what the latest commit is.
#[derive(Clone)]
struct Raced {
    inner: MemoryRepo,
    armed: Arc<AtomicBool>,
}

impl Host for Raced {
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<serde_json::Value>> {
        self.inner.get_record(did, collection, rkey)
    }
    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, serde_json::Value)>> {
        self.inner.list_records(did, collection)
    }
    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>> {
        self.inner.get_blob(did, cid)
    }
}

impl Repo for Raced {
    fn did(&self) -> String {
        self.inner.did()
    }
    fn upload_blob(&self, bytes: &[u8]) -> Result<BlobRef> {
        self.inner.upload_blob(bytes)
    }
    fn latest_commit(&self) -> Result<Option<String>> {
        self.inner.latest_commit()
    }
    fn apply_writes(&self, writes: &[Write], swap_commit: Option<&str>) -> Result<Option<String>> {
        let commit = self.inner.apply_writes(writes, swap_commit)?;
        if self.armed.swap(false, Ordering::SeqCst) {
            let other =
                Record::Link(veil_pds_core::link::LinkRecord::Acknowledgement { account: "did:plc:other".into() });
            let write =
                Write::Create { collection: nsid::link(), rkey: "other-device".into(), value: other.to_json(&ns()) };
            self.inner.apply_writes(&[write], None)?;
        }
        Ok(commit)
    }
}

/// Finding 8. The commit to swap against is the one this device's write made.
/// Reading the latest commit back afterwards could return another device's,
/// and the next write would then go through over that device's changes.
#[test]
fn the_next_write_swaps_against_the_commit_this_device_made() {
    let host = MemoryHost::new();
    let armed = Arc::new(AtomicBool::new(false));
    let repo = Raced { inner: host.create_repo("did:plc:a"), armed: armed.clone() };
    let mut a = Owner::create(&ns(), repo, OsRng, KeyringStore::Elsewhere).unwrap();
    let circle = a.create_audience(kind::CIRCLE, "c");
    a.publish(&[KeyRef::Audience(circle)], b"one", &[]).unwrap();
    armed.store(true, Ordering::SeqCst);
    a.commit().unwrap();
    assert_eq!(host.record_count("did:plc:a", &nsid::link()), 1, "the other device wrote");
    a.publish(&[KeyRef::Audience(circle)], b"two", &[]).unwrap();
    assert!(matches!(a.commit(), Err(ClientError::Conflict)));
}

// ------------------------------------------------------------- finding 9

/// Finding 9. A delivery carries 32 keys. Admitting a reader to a 33rd
/// audience has to fail before the member list changes, or every later
/// rewrite of that reader's delivery fails too.
#[test]
fn admitting_past_the_delivery_limit_changes_nothing() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let b = veil(&host, "did:plc:b");
    let c = veil(&host, "did:plc:c");
    let bid = grant(&host, &mut a, &b);
    let cid = grant(&host, &mut a, &c);
    let circles: Vec<AudienceId> =
        (0..=DELIVERY_SLOTS).map(|i| a.create_audience(kind::CIRCLE, &format!("c{i}"))).collect();
    for circle in &circles[..DELIVERY_SLOTS] {
        a.admit(&bid, *circle, AdmissionReason::Grant).unwrap();
    }
    let error = a.admit(&bid, circles[DELIVERY_SLOTS], AdmissionReason::Grant).unwrap_err();
    assert!(error.to_string().contains("32 audience keys"), "{error}");
    let listed = a.audiences().iter().filter(|s| s.members.contains(&bid)).count();
    assert_eq!(listed, DELIVERY_SLOTS);
    // Admitting to an audience the reader is already in is still fine.
    a.admit(&bid, circles[0], AdmissionReason::Grant).unwrap();
    // Changes that rewrite every delivery still go through.
    a.admit(&cid, circles[0], AdmissionReason::Grant).unwrap();
    a.remove(&cid, circles[0]).unwrap();
    a.commit().unwrap();
}
