//! End-to-end flows on the in-memory host, including a hostile host.

use veil_pds_client::host::{Host, Repo};
use veil_pds_client::reader::{LinkStatus, LockKey, check_link, fetch_reader_key};
use veil_pds_client::*;
use veil_pds_core::delivery::kind;
use veil_pds_core::keyrecord::Succession;
use veil_pds_core::keyring::{KdfParams, Keyring};
use veil_pds_core::keys::DecryptionKey;
use veil_pds_core::lock::lock;
use veil_pds_core::record::Record;
use veil_pds_core::{Address, Identity, OsRng, SUITE};
use veil_tests::TestRng;
use veil_tests::memory::{MemoryHost, MemoryRepo};
use veil_tests::{ns, nsid};

type TestOwner = Owner<MemoryRepo, OsRng>;

/// A keyring store with a fast, insecure KDF, so that tests run quickly.
fn store() -> KeyringStore {
    KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap()
}

/// Creates a Veil in a new repository on `host`.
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

#[test]
fn circles_two_key_locks_and_one_reader_records() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:alice");
    let mut b = veil(&host, "did:plc:bob");
    let mut c = veil(&host, "did:plc:carol");
    let mut d = veil(&host, "did:plc:dave");
    let friends = a.create_audience(kind::CIRCLE, "friends");
    let work = a.create_audience(kind::CIRCLE, "work");
    let bid = grant(&host, &mut a, &b);
    let cid = grant(&host, &mut a, &c);
    a.admit(&bid, friends, AdmissionReason::Grant).unwrap();
    a.admit(&cid, friends, AdmissionReason::Grant).unwrap();
    a.admit(&cid, work, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(friends)], b"for friends", &[]).unwrap();
    a.publish(&[KeyRef::Audience(friends), KeyRef::Audience(work)], b"friends at work", &[]).unwrap();
    a.publish(&[KeyRef::Reader(bid)], b"for bob only", &[]).unwrap();
    a.commit().unwrap();

    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert!(ob.verified && !ob.mirror && ob.has_pair_key);
    assert_eq!(contents(&ob), ["for bob only", "for friends"]);
    assert!(ob.withheld.is_empty() && ob.uncovered.is_empty());
    let only = ob.records.iter().find(|r| &r.content[..] == b"for bob only").unwrap();
    assert_eq!(only.lock_keys, vec![LockKey::Pair { matched: false }]);

    let oc = open(&host, &mut c, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&oc), ["for friends", "friends at work"]);

    // Dave has no grant, so he can open nothing. He can still count the
    // sealed records.
    let od = open(&host, &mut d, Target::Address(a.address())).unwrap();
    assert!(!od.has_pair_key && od.records.is_empty());
    assert_eq!(od.sealed_total, 3);

    // Each reader with a grant has one delivery record, and Dave has none.
    assert_eq!(host.record_count("did:plc:alice", &nsid::delivery()), 2);
}

#[test]
fn removal_and_revocation() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let mut c = veil(&host, "did:plc:c");
    let circle = a.create_audience(kind::CIRCLE, "c");
    let bid = grant(&host, &mut a, &b);
    let cid = grant(&host, &mut a, &c);
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    a.admit(&cid, circle, AdmissionReason::Grant).unwrap();
    let rk = a.publish(&[KeyRef::Audience(circle)], b"before", &[b"photo bytes"]).unwrap();
    a.publish(&[KeyRef::Reader(bid)], b"bob's note", &[]).unwrap();
    a.commit().unwrap();
    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&ob), ["before", "bob's note"]);
    let rec = ob.records.iter().find(|r| r.rkey == rk).unwrap();
    assert_eq!(&ob.blob(&host, rec, 0).unwrap()[..], b"photo bytes");
    let old_blob = rec.blobs[0].blob.cid.clone();

    // Remove Bob from the circle. The circle's records are sealed again, so
    // Bob can no longer open them and Carol still can.
    let deliveries_before: Vec<_> =
        host.snapshot("did:plc:a").records.keys().filter(|k| k.0 == nsid::delivery()).cloned().collect();
    a.remove(&bid, circle).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"after", &[]).unwrap();
    a.commit().unwrap();
    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&ob), ["bob's note"]);
    let oc = open(&host, &mut c, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&oc), ["after", "before"]);
    let rec = oc.records.iter().find(|r| r.rkey == rk).unwrap();
    assert_eq!(&oc.blob(&host, rec, 0).unwrap()[..], b"photo bytes");
    // Sealing the record again uploaded a new blob, and the host deleted the
    // old one once no record referred to it.
    assert!(!host.snapshot("did:plc:a").blobs.contains_key(&old_blob));
    // The delivery records keep their record keys when they are rewritten.
    let snap = host.snapshot("did:plc:a");
    for k in &deliveries_before {
        assert!(snap.records.contains_key(k), "delivery record {k:?} is missing");
    }

    // Revoke Bob entirely.
    a.revoke(&bid).unwrap();
    a.commit().unwrap();
    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert!(!ob.has_pair_key);
    assert!(ob.records.is_empty());
    assert_eq!(host.record_count("did:plc:a", &nsid::delivery()), 1);
    // Bob's one-reader record could not be sealed again, so it was deleted.
    let oc = open(&host, &mut c, Target::Address(a.address())).unwrap();
    assert_eq!(oc.sealed_total, 2);
    // Granting Bob again uses a new epoch, and so a new pair key.
    let before = b.keyring().veil(&a.identity()).map(|e| e.pair_keys.len());
    assert_eq!(before, Some(0));
    grant(&host, &mut a, &b);
    a.commit().unwrap();
    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert!(ob.has_pair_key && ob.records.is_empty());
}

#[test]
fn bare_key_reader() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let dk = DecryptionKey::generate(&mut OsRng);
    let rk = ReaderKey::bare(dk.encryption_key().clone());
    a.add_reader(&rk).unwrap();
    a.publish(&[KeyRef::Reader(rk.id)], b"to a key", &[]).unwrap();
    a.commit().unwrap();
    let mut kr = Keyring::new();
    let o = open_veil(&host, &mut kr, &Me::bare(dk), &Target::Address(a.address()), &OpenOptions::default()).unwrap();
    assert_eq!(contents(&o), ["to a key"]);
}

#[test]
fn matched_keys_and_requiring_a_match() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    // The secret a matching protocol would leave both sides holding.
    let shared = [42u8; 32];
    a.import_match(&b.identity(), &b.root(), &shared).unwrap();
    b.import_match(&a.identity(), &a.root(), &shared).unwrap();
    let matches = a.import_audience(kind::APP, "matches", [9; 32]);
    let circle = a.create_audience(kind::CIRCLE, "circle");
    a.admit(&b.root(), matches, AdmissionReason::Match).unwrap();
    a.publish(&[KeyRef::Matched(b.root())], b"only if matched", &[]).unwrap();
    a.publish(&[KeyRef::Audience(matches)], b"all matches", &[]).unwrap();
    a.publish(&[KeyRef::Audience(matches), KeyRef::Audience(circle)], b"matches in circle", &[]).unwrap();
    a.commit().unwrap();
    // Matching writes no grant record, so nothing public shows the match.
    assert_eq!(host.record_count("did:plc:a", &nsid::grant()), 0);
    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&ob), ["all matches", "only if matched"]);
    // A reader with only a granted pair key cannot open the matched-only record.
    let mut c = veil(&host, "did:plc:c");
    let cid = grant(&host, &mut a, &c);
    a.admit(&cid, matches, AdmissionReason::Grant).unwrap();
    a.commit().unwrap();
    let oc = open(&host, &mut c, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&oc), ["all matches"]);
    // Matched keys work in both directions: B can also write a record that
    // only A can open.
    b.publish(&[KeyRef::Matched(a.root())], b"back to a", &[]).unwrap();
    b.commit().unwrap();
    let oa = open(&host, &mut a, Target::Address(b.address())).unwrap();
    assert_eq!(contents(&oa), ["back to a"]);

    // When A ends the match, the matched-only record and B's matched delivery
    // are deleted, so B can open nothing. The match was B's only link to A, so
    // B also leaves A's audiences. The matches key here is imported: A drops
    // B from its list and cannot replace the key.
    a.end_match(&b.root()).unwrap();
    a.commit().unwrap();
    let ob = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert!(ob.records.is_empty());
    assert_eq!(ob.sealed_total, 2);
    let listed = a.audiences().into_iter().find(|s| s.id == matches).unwrap();
    assert_eq!(listed.members, vec![cid]);
    assert_eq!(a.keyring().audiences.iter().find(|x| x.id.0 == matches.0).unwrap().key.0, [9; 32]);
    // C, who is still in the audience, reads on.
    assert_eq!(contents(&open(&host, &mut c, Target::Address(a.address())).unwrap()), ["all matches"]);
}

/// The current key of one of an owner's audiences.
fn audience_key(owner: &TestOwner, id: AudienceId) -> [u8; 32] {
    owner.keyring().audiences.iter().find(|a| a.id.0 == id.0).unwrap().key.0
}

/// Returns whether a sealed record, as the host holds it, is locked by `key` alone.
fn locked_by(host: &MemoryHost, did: &str, rkey: &str, key: &[u8; 32]) -> bool {
    let json = host.get_record(did, &nsid::sealed(), rkey).unwrap().unwrap();
    let Record::Sealed(s) = Record::from_json(&ns(), &nsid::sealed(), &json).unwrap() else { unreachable!() };
    s.sealed.matches(SUITE, &lock(SUITE, &[key]).unwrap())
}

/// Matches `owner` and `other` with each other.
fn make_match(owner: &mut TestOwner, other: &mut TestOwner, shared: [u8; 32]) {
    owner.import_match(&other.identity(), &other.root(), &shared).unwrap();
    other.import_match(&owner.identity(), &owner.root(), &shared).unwrap();
}

/// Ending a match takes back what the match gave. The other member was
/// delivered audience keys, and the ciphertext is public, so each of those
/// keys is replaced and the members who remain are given the new one.
#[test]
fn ending_a_match_replaces_the_keys_the_match_gave() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let mut c = veil(&host, "did:plc:c");
    make_match(&mut a, &mut b, [1; 32]);
    make_match(&mut a, &mut c, [2; 32]);
    let matches = a.create_audience(kind::APP, "matches");
    let circle = a.create_audience(kind::CIRCLE, "circle");
    a.admit(&b.root(), matches, AdmissionReason::Match).unwrap();
    a.admit(&c.root(), matches, AdmissionReason::Match).unwrap();
    a.admit(&b.root(), circle, AdmissionReason::Match).unwrap();
    let for_matches = a.publish(&[KeyRef::Audience(matches)], b"for matches", &[]).unwrap();
    let for_circle = a.publish(&[KeyRef::Audience(circle)], b"for the circle", &[]).unwrap();
    a.commit().unwrap();
    assert_eq!(
        contents(&open(&host, &mut b, Target::Address(a.address())).unwrap()),
        ["for matches", "for the circle"]
    );
    let (old_matches, old_circle) = (audience_key(&a, matches), audience_key(&a, circle));
    assert!(locked_by(&host, "did:plc:a", &for_matches, &old_matches));

    // Ending a match that does not exist changes nothing.
    a.end_match(&Identity([7; 48])).unwrap();
    assert_eq!(audience_key(&a, matches), old_matches);

    // The match admitted B to both audiences, so B leaves both.
    a.end_match(&b.root()).unwrap();
    a.commit().unwrap();
    assert!(open(&host, &mut b, Target::Address(a.address())).unwrap().records.is_empty());
    // Neither record is still under a key B was given.
    assert!(!locked_by(&host, "did:plc:a", &for_matches, &old_matches));
    assert!(!locked_by(&host, "did:plc:a", &for_circle, &old_circle));
    assert!(locked_by(&host, "did:plc:a", &for_matches, &audience_key(&a, matches)));
    // C, still a match, was delivered the new key.
    assert_eq!(contents(&open(&host, &mut c, Target::Address(a.address())).unwrap()), ["for matches"]);
    let members = |id: AudienceId| a.audiences().into_iter().find(|s| s.id == id).unwrap().members;
    assert_eq!(members(matches), vec![c.root()]);
    assert!(members(circle).is_empty());
}

/// A reader who also holds a grant stays a reader when their match ends. They
/// leave the audiences the match admitted them to, and keep those their grant
/// did.
#[test]
fn a_granted_reader_keeps_their_other_audiences_when_a_match_ends() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let bid = grant(&host, &mut a, &b);
    make_match(&mut a, &mut b, [1; 32]);
    let matches = a.create_audience(kind::APP, "matches");
    let friends = a.create_audience(kind::CIRCLE, "friends");
    a.admit(&bid, matches, AdmissionReason::Match).unwrap();
    a.admit(&bid, friends, AdmissionReason::Grant).unwrap();
    let for_matches = a.publish(&[KeyRef::Audience(matches)], b"for matches", &[]).unwrap();
    a.publish(&[KeyRef::Audience(friends)], b"for friends", &[]).unwrap();
    a.publish(&[KeyRef::Matched(b.root())], b"for this match", &[]).unwrap();
    a.commit().unwrap();
    assert_eq!(
        contents(&open(&host, &mut b, Target::Address(a.address())).unwrap()),
        ["for friends", "for matches", "for this match"]
    );
    let (old_matches, old_friends) = (audience_key(&a, matches), audience_key(&a, friends));

    a.end_match(&b.root()).unwrap();
    a.commit().unwrap();
    assert_eq!(contents(&open(&host, &mut b, Target::Address(a.address())).unwrap()), ["for friends"]);
    assert!(!locked_by(&host, "did:plc:a", &for_matches, &old_matches), "the matches key was replaced");
    assert_eq!(audience_key(&a, friends), old_friends, "the friends key was not");
    let members = |id: AudienceId| a.audiences().into_iter().find(|s| s.id == id).unwrap().members;
    assert!(members(matches).is_empty());
    assert_eq!(members(friends), vec![bid]);
}

/// Veil records what admitted each member, so ending a match needs nothing
/// from the application. Before, `end_match` took the audiences to take back,
/// and an application that named none left a member who also held a grant in
/// every audience the match had given them.
#[test]
fn ending_a_match_takes_back_what_it_admitted_without_being_told() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let c = veil(&host, "did:plc:c");
    let matches = a.create_audience(kind::APP, "matches");
    let friends = a.create_audience(kind::CIRCLE, "friends");
    let earlier = a.create_audience(kind::CIRCLE, "admitted before reasons were recorded");

    // A reason that does not hold for the reader is refused.
    let cid = grant(&host, &mut a, &c);
    assert!(a.admit(&cid, matches, AdmissionReason::Match).is_err(), "C is not matched");
    assert!(a.admit(&b.root(), friends, AdmissionReason::Grant).is_err(), "B holds no grant yet");

    let bid = grant(&host, &mut a, &b);
    make_match(&mut a, &mut b, [1; 32]);
    a.admit(&bid, matches, AdmissionReason::Match).unwrap();
    a.admit(&bid, friends, AdmissionReason::Grant).unwrap();
    a.admit(&bid, earlier, AdmissionReason::Grant).unwrap();
    // Admitted again by the match: the grant outlasts it, so it is kept.
    a.admit(&bid, friends, AdmissionReason::Match).unwrap();
    for (audience, text) in [(matches, "for matches"), (friends, "for friends"), (earlier, "for the earlier circle")] {
        a.publish(&[KeyRef::Audience(audience)], text.as_bytes(), &[]).unwrap();
    }
    a.commit().unwrap();

    // A keyring written before reasons were recorded lists B in `earlier` with
    // no reason. Such a member is taken to have been admitted by the match.
    let mut keyring = a.keyring().clone();
    let entry = keyring.audiences.iter_mut().find(|x| x.id.0 == earlier.0).unwrap();
    entry.members[0].reason = None;
    let mut a = Owner::load(&ns(), host.repo("did:plc:a"), OsRng, keyring, KeyringStore::Elsewhere).unwrap();

    a.end_match(&b.root()).unwrap();
    a.commit().unwrap();
    assert_eq!(contents(&open(&host, &mut b, Target::Address(a.address())).unwrap()), ["for friends"]);
    let members = |id: AudienceId| a.audiences().into_iter().find(|s| s.id == id).unwrap().members;
    assert!(members(matches).is_empty());
    assert!(members(earlier).is_empty());
    assert_eq!(members(friends), vec![bid]);
}

/// Replacing an audience's keys delivers the new key to its members. Before,
/// `rekey_audiences` sealed again under the new key and delivered nothing,
/// so the members opened nothing afterwards.
#[test]
fn members_are_delivered_a_replaced_key() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let bid = grant(&host, &mut a, &b);
    let circle = a.create_audience(kind::CIRCLE, "circle");
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"for the circle", &[]).unwrap();
    a.commit().unwrap();
    let old = audience_key(&a, circle);

    a.rekey_audiences(&[circle]).unwrap();
    a.commit().unwrap();
    assert_ne!(audience_key(&a, circle), old);
    assert_eq!(contents(&open(&host, &mut b, Target::Address(a.address())).unwrap()), ["for the circle"]);
}

/// A key replacement that fails part way leaves nothing half done: the
/// member lists, the keys and the staged writes are what they were. Before,
/// a failed `remove` left the reader off the list with the key unchanged, and
/// the next commit published that.
#[test]
fn a_failed_key_replacement_changes_nothing() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let b = veil(&host, "did:plc:b");
    let mut c = veil(&host, "did:plc:c");
    let bid = grant(&host, &mut a, &b);
    make_match(&mut a, &mut c, [3; 32]);
    let circle = a.create_audience(kind::CIRCLE, "circle");
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    a.admit(&c.root(), circle, AdmissionReason::Match).unwrap();
    let rkey = a.publish(&[KeyRef::Audience(circle)], b"for the circle", &[]).unwrap();
    a.commit().unwrap();
    // The host serves something else at that path, so the record cannot be
    // read, and so cannot be sealed again under a new key.
    host.tamper("did:plc:a", &nsid::sealed(), &rkey, |v| v["salt"] = veil_pds_core::record::bytes(&[0; 32]));
    // A write staged before the failing call is kept.
    a.publish(&[KeyRef::Audience(circle)], b"staged before", &[]).unwrap();
    let (keyring, staged) = (a.keyring().clone(), a.staged());

    let unchanged = |a: &TestOwner, what: &str| {
        assert!(a.keyring() == &keyring, "{what}: the keyring changed");
        assert_eq!(a.staged(), staged, "{what}: the staged writes changed");
    };
    assert!(a.remove(&bid, circle).is_err());
    unchanged(&a, "remove");
    assert!(a.revoke(&bid).is_err());
    unchanged(&a, "revoke");
    assert!(a.end_match(&c.root()).is_err());
    unchanged(&a, "end_match");
}

#[test]
fn hostile_host() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let b = veil(&host, "did:plc:b");
    let circle = a.create_audience(kind::CIRCLE, "c");
    let bid = grant(&host, &mut a, &b);
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    let r1 = a.publish(&[KeyRef::Audience(circle)], b"one", &[]).unwrap();
    let r2 = a.publish(&[KeyRef::Audience(circle)], b"two", &[]).unwrap();
    a.commit().unwrap();
    let old = host.snapshot("did:plc:a");
    a.remove(&bid, circle).unwrap();
    a.commit().unwrap();

    // A withheld record is reported.
    let mut c = veil(&host, "did:plc:c");
    let cid = grant(&host, &mut a, &c);
    a.admit(&cid, circle, AdmissionReason::Grant).unwrap();
    a.commit().unwrap();
    host.withhold("did:plc:a", &nsid::sealed(), &r1);
    let oc = open(&host, &mut c, Target::Address(a.address())).unwrap();
    assert_eq!(oc.withheld, vec![(nsid::sealed(), r1.clone())]);
    assert_eq!(contents(&oc), ["two"]);

    // An altered record is reported as not covered by the index, and is not
    // opened.
    host.tamper("did:plc:a", &nsid::sealed(), &r2, |v| v["salt"] = veil_pds_core::record::bytes(&[0; 32]));
    let oc = open(&host, &mut c, Target::Address(a.address())).unwrap();
    assert!(oc.uncovered.contains(&(nsid::sealed(), r2.clone())));
    assert!(oc.records.is_empty());

    // Serve a copy from before Bob's removal. A reader who has seen a newer
    // head refuses it.
    host.serve_stale("did:plc:a", Some(old));
    match open(&host, &mut c, Target::Address(a.address())) {
        Err(ClientError::Core(veil_pds_core::Error::Rollback { .. })) => {}
        other => panic!("expected rollback, got {:?}", other.map(|o| o.counter)),
    }
    // A first-time reader cannot tell. The specification states this limit.
    let mut e = veil(&host, "did:plc:e");
    assert!(open(&host, &mut e, Target::Address(a.address())).is_ok());
    host.serve_stale("did:plc:a", None);

    // A locator that leads to a different Veil is rejected, not followed.
    let wrong = Address::new(SUITE, a.identity(), Some("did:plc:b".into()));
    assert!(matches!(open(&host, &mut c, Target::Address(wrong)), Err(ClientError::WrongVeil)));

    // A head signed by another Veil's key is rejected.
    let _mallory = veil(&host, "did:plc:mallory");
    let fake_head = host.snapshot("did:plc:mallory").records[&(nsid::head(), "self".to_string())].clone();
    host.tamper("did:plc:a", &nsid::head(), "self", |v| *v = fake_head);
    assert!(open(&host, &mut c, Target::Address(a.address())).is_err());
}

#[test]
fn mirrors_and_unverified_dids() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let bid = grant(&host, &mut a, &b);
    a.publish(&[KeyRef::Reader(bid)], b"hi", &[]).unwrap();
    a.commit().unwrap();
    host.mirror("did:plc:a", "did:plc:mirror");
    let o =
        open(&host, &mut b, Target::Address(Address::new(SUITE, a.identity(), Some("did:plc:mirror".into())))).unwrap();
    assert!(o.verified && o.mirror);
    assert_eq!(contents(&o), ["hi"]);
    let mut c = veil(&host, "did:plc:c");
    let o = open(&host, &mut c, Target::UnverifiedDid("did:plc:a".into())).unwrap();
    assert!(!o.verified);
    assert_eq!(o.identity, a.identity());
}

#[test]
fn succession_and_key_rotation() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let bid = grant(&host, &mut a, &b);
    a.publish(&[KeyRef::Reader(bid)], b"hello", &[]).unwrap();
    a.commit().unwrap();
    let old_id = a.identity();
    open(&host, &mut b, Target::Address(a.address())).unwrap();
    // Keep the old signing key, so that a thief can forge a second successor
    // with it below.
    let thief_key = a.keyring().own.as_ref().unwrap().signing_seed.0;

    a.succeed_signing_key().unwrap();
    a.rotate_encryption_key().unwrap();
    a.commit().unwrap();
    assert_ne!(a.identity(), old_id);
    assert_eq!(a.root(), old_id);
    let o = open(&host, &mut b, Target::Pinned(old_id)).unwrap();
    assert_eq!(o.identity, a.identity());
    assert_eq!(o.successions, vec![Succession { from: old_id, to: a.identity() }]);
    assert_eq!(contents(&o), ["hello"], "no rewrite needed after succession");

    // Someone who stole the old key signs a second successor.
    let thief_old = veil_pds_core::keys::SigningKey::from_seed(thief_key);
    let thief_new = veil_pds_core::keys::SigningKey::generate(&mut OsRng);
    let original = veil_pds_core::keyrecord::KeyRecord::create(
        &thief_old,
        &veil_pds_core::keys::EncryptionKey(DecryptionKey::generate(&mut OsRng).encryption_key().0.clone()),
        0,
        vec![],
        &mut OsRng,
    );
    let forged = veil_pds_core::keyrecord::KeyRecord::succeed(
        &original,
        &thief_old,
        &thief_new,
        DecryptionKey::generate(&mut OsRng).encryption_key(),
        &mut OsRng,
    )
    .unwrap();
    host.mirror("did:plc:a", "did:plc:thief");
    host.tamper("did:plc:thief", &nsid::key(), "self", |v| {
        *v = veil_pds_core::record::Record::Key(forged).to_json(&ns())
    });
    let r = open(&host, &mut b, Target::Address(Address::new(SUITE, old_id, Some("did:plc:thief".into()))));
    assert!(matches!(r, Err(ClientError::Core(veil_pds_core::Error::SuccessionConflict))), "{:?}", r.err());

    // A new reader can still be granted under the rotated encryption key.
    let mut c = veil(&host, "did:plc:c");
    c.rotate_encryption_key().unwrap();
    c.commit().unwrap();
    let cid = grant(&host, &mut a, &c);
    a.publish(&[KeyRef::Reader(cid)], b"for c", &[]).unwrap();
    a.commit().unwrap();
    assert_eq!(contents(&open(&host, &mut c, Target::Address(a.address())).unwrap()), ["for c"]);
}

#[test]
fn restore_from_passphrase_and_multi_device() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let mut c = veil(&host, "did:plc:c");
    let circle = a.create_audience(kind::CIRCLE, "friends");
    let bid = grant(&host, &mut a, &b);
    let cid = grant(&host, &mut a, &c);
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    a.admit(&cid, circle, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"post", &[]).unwrap();
    a.commit().unwrap();
    open(&host, &mut b, Target::Address(a.address())).unwrap();
    let identity = a.identity();
    let old_key = b.keyring().veil(&identity).unwrap().audience_keys[0].key.0;

    // Every device is lost. Restore from the repository and the passphrase.
    drop(a);
    let (mut a2, summary) = Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, b"pass").unwrap();
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0].label, "friends");
    assert_eq!(summary[0].members.len(), 2);
    // The holder confirms only Carol.
    a2.finish_restore(&[(summary[0].id, vec![cid])]).unwrap();
    let ob = open(&host, &mut b, Target::Address(a2.address())).unwrap();
    assert!(ob.records.is_empty());
    let oc = open(&host, &mut c, Target::Address(a2.address())).unwrap();
    assert_eq!(contents(&oc), ["post"]);
    assert_ne!(c.keyring().veil(&identity).unwrap().audience_keys[0].key.0, old_key);
    assert!(Owner::restore(&ns(), host.repo("did:plc:a"), OsRng, &identity, b"wrong").is_err());

    // A second device with an older local keyring adopts the newer stored one.
    let stale = a2.keyring().clone();
    a2.publish(&[KeyRef::Audience(summary[0].id)], b"newer", &[]).unwrap();
    a2.commit().unwrap();
    let store = KeyringStore::from_repo(&ns(), &host.repo("did:plc:a"), &identity, b"pass").unwrap();
    let a3 = Owner::load(&ns(), host.repo("did:plc:a"), OsRng, stale, store).unwrap();
    assert_eq!(a3.keyring().counter, a2.keyring().counter);
    // A holder never accepts a head older than its keyring.
    let snap = host.snapshot("did:plc:a");
    a2.publish(&[KeyRef::Audience(summary[0].id)], b"newest", &[]).unwrap();
    a2.commit().unwrap();
    let current = a2.keyring().clone();
    host.serve_stale("did:plc:a", Some(snap));
    assert!(Owner::load(&ns(), host.repo("did:plc:a"), OsRng, current, KeyringStore::Elsewhere).is_err());
    host.serve_stale("did:plc:a", None);
}

#[test]
fn concurrent_writers_conflict() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let kr = a.keyring().clone();
    let mut a2 = Owner::load(&ns(), host.repo("did:plc:a"), OsRng, kr, KeyringStore::Elsewhere).unwrap();
    let circle1 = a.create_audience(kind::CIRCLE, "x");
    a.publish(&[KeyRef::Audience(circle1)], b"from device 1", &[]).unwrap();
    a.commit().unwrap();
    let circle2 = a2.create_audience(kind::CIRCLE, "y");
    a2.publish(&[KeyRef::Audience(circle2)], b"from device 2", &[]).unwrap();
    assert!(matches!(a2.commit(), Err(ClientError::Conflict)));
}

#[test]
fn many_readers_split_commits() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let circle = a.create_audience(kind::CIRCLE, "big");
    let mut readers = vec![];
    for _ in 0..400 {
        let dk = DecryptionKey::generate(&mut OsRng);
        let rk = ReaderKey::bare(dk.encryption_key().clone());
        a.add_reader(&rk).unwrap();
        a.admit(&rk.id, circle, AdmissionReason::Grant).unwrap();
        readers.push((dk, rk.id));
    }
    a.publish(&[KeyRef::Audience(circle)], b"to 400", &[]).unwrap();
    a.commit().unwrap();
    // 400 readers fill 25 grant pages of 16 entries each.
    assert_eq!(host.record_count("did:plc:a", &nsid::grant()), 25);
    assert_eq!(host.record_count("did:plc:a", &nsid::delivery()), 400);
    let (_, removed) = &readers[0];
    a.remove(removed, circle).unwrap();
    a.commit().unwrap();
    // The removed reader opens nothing, and the others still open the post.
    for (reader, expected_records) in [(0, 0), (1, 1), (399, 1)] {
        let (dk, _) = &readers[reader];
        let mut kr = Keyring::new();
        let o =
            open_veil(&host, &mut kr, &Me::bare(dk.clone()), &Target::Address(a.address()), &OpenOptions::default())
                .unwrap();
        assert_eq!(o.records.len(), expected_records, "reader {reader}");
    }
}

#[test]
fn fetch_one_delivery_and_stop_if_unchanged() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let circle = a.create_audience(kind::CIRCLE, "c");
    let bid = grant(&host, &mut a, &b);
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"x", &[]).unwrap();
    a.commit().unwrap();
    let (kr, me) = b.reader_parts();
    let opts = OpenOptions { fetch_one_delivery: true, stop_if_unchanged: true, ..Default::default() };
    let o = open_veil(&host, kr, &me, &Target::Address(a.address()), &opts).unwrap();
    assert_eq!(contents(&o), ["x"]);
    let o = open_veil(&host, kr, &me, &Target::Address(a.address()), &opts).unwrap();
    assert!(o.unchanged && o.records.is_empty());
}

#[test]
fn links() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let mut b = veil(&host, "did:plc:b");
    let social = host.create_repo("did:plc:social");
    a.link_public(&social).unwrap();
    a.commit().unwrap();
    let (kr, me) = b.reader_parts();
    assert_eq!(check_link(&host, &ns(), kr, &me, "did:plc:social", None).unwrap(), LinkStatus::Confirmed(a.address()));
    // Another account points at A's Veil, and A has not acknowledged it.
    let liar = host.create_repo("did:plc:liar");
    let ptr = veil_pds_core::record::Record::Link(veil_pds_core::link::LinkRecord::PublicPointer {
        veil: a.address().to_string(),
    });
    liar.apply_writes(
        &[veil_pds_client::host::Write::Create {
            collection: nsid::link(),
            rkey: "self".into(),
            value: ptr.to_json(&ns()),
        }],
        None,
    )
    .unwrap();
    assert_eq!(
        check_link(&host, &ns(), kr, &me, "did:plc:liar", None).unwrap(),
        LinkStatus::Unacknowledged(a.address())
    );

    // Private link, visible to one circle.
    let circle = a.create_audience(kind::CIRCLE, "c");
    let bid = grant(&host, &mut a, &b);
    a.admit(&bid, circle, AdmissionReason::Grant).unwrap();
    let other = host.create_repo("did:plc:other");
    a.link_private(&other, circle).unwrap();
    a.commit().unwrap();
    let (kr, me) = b.reader_parts();
    assert_eq!(
        check_link(&host, &ns(), kr, &me, "did:plc:other", Some(&a.address())).unwrap(),
        LinkStatus::Confirmed(a.address())
    );
    let mut c = veil(&host, "did:plc:c");
    let (kr, me) = c.reader_parts();
    assert_eq!(check_link(&host, &ns(), kr, &me, "did:plc:other", Some(&a.address())).unwrap(), LinkStatus::Private);
}

/// Two Veils created from the same test RNG seed get the same identity.
#[test]
fn deterministic_rng_is_test_only_but_works() {
    let host = MemoryHost::new();
    let a = Owner::create(&ns(), host.create_repo("did:plc:t"), TestRng::new(b"x"), KeyringStore::Elsewhere).unwrap();
    let b =
        Owner::create(&ns(), MemoryHost::new().create_repo("did:plc:t"), TestRng::new(b"x"), KeyringStore::Elsewhere)
            .unwrap();
    assert_eq!(a.identity(), b.identity());
}

#[test]
fn a_corrupt_catalog_entry_is_an_error() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let circle = a.create_audience(kind::CIRCLE, "friends");
    let rkey = a.publish(&[KeyRef::Audience(circle)], b"hello", &[]).unwrap();
    a.commit().unwrap();
    assert_eq!(a.catalog_lock(&rkey).unwrap(), Some(vec![KeyRef::Audience(circle)]));
    assert_eq!(a.catalog_lock("no-such-record").unwrap(), None);

    // Load the same Veil with a keyring whose catalog entry names a kind of
    // key that doesn't exist.
    let mut corrupt = a.keyring().clone();
    let entry = corrupt.catalog.iter_mut().find(|c| c.rkey == rkey).unwrap();
    entry.lock[0].kind = 99;
    let a2 = Owner::load(&ns(), host.repo("did:plc:a"), OsRng, corrupt, KeyringStore::Elsewhere).unwrap();
    assert!(a2.catalog_lock(&rkey).is_err());
}
