//! Nested slots: one sealed record whose parts are under different locks.
//!
//! The record in these tests is shaped like a profile. Its main content is
//! for an app's members. Inside it are four slots: one for a circle, one for
//! a single reader, one that takes both the circle key and a reader's pair
//! key, and one unused.

use veil_pds_client::host::Host;
use veil_pds_client::reader::fetch_reader_key;
use veil_pds_client::*;
use veil_pds_core::delivery::{Delivery, kind};
use veil_pds_core::keyring::KdfParams;
use veil_pds_core::lock::lock;
use veil_pds_core::pair::matched_pair_key;
use veil_pds_core::record::Record;
use veil_pds_core::seal::{Part, Position};
use veil_pds_core::sealed::{
    Content, MAX_SLOTS, RECORD_SIZES, SLOT_SIZES, open_content, open_record, open_slot, open_slotted, seal_content,
    seal_slotted, slot_len,
};
use veil_pds_core::{Error, Identity, OsRng, ReaderId, SUITE};
use veil_tests::memory::{MemoryHost, MemoryRepo};
use veil_tests::{ns, nsid};

type TestOwner = Owner<MemoryRepo, OsRng>;

const SLOT_SIZE: usize = 256;

/// Creates a Veil in a new repository on `host`, with its keyring in the Veil.
fn veil(host: &MemoryHost, did: &str) -> TestOwner {
    let store = KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap();
    Owner::create(&ns(), host.create_repo(did), OsRng, store).unwrap()
}

/// Opens the owner's Veil as `reader` and returns its one record.
fn read(host: &MemoryHost, reader: &mut TestOwner, owner: &TestOwner) -> Option<OpenedRecord> {
    let (keyring, me) = reader.reader_parts();
    let mut opened = open_veil(host, keyring, &me, &Target::Address(owner.address()), &OpenOptions::default()).unwrap();
    assert!(opened.records.len() <= 1);
    opened.records.pop()
}

/// Returns the positions and contents of the slots a reader opened.
fn slots_of(record: &OpenedRecord) -> Vec<(usize, String)> {
    record.slots.iter().map(|s| (s.index, String::from_utf8(s.content.to_vec()).unwrap())).collect()
}

/// An owner, five readers and one slotted record.
struct Profile {
    host: MemoryHost,
    owner: TestOwner,
    /// In the members audience only.
    member: TestOwner,
    /// In the members audience and the circle.
    friend: TestOwner,
    /// In the members audience, with a slot of their own.
    single: TestOwner,
    /// In the members audience and the circle, with a slot that takes both
    /// the circle key and their pair key.
    close: TestOwner,
    /// Granted, and in no audience.
    stranger: TestOwner,
    members: AudienceId,
    circle: AudienceId,
    friend_id: ReaderId,
    close_id: ReaderId,
    rkey: String,
}

/// The slots of the profile record, for `publish_slotted`.
fn profile_slots(circle: AudienceId, single: ReaderId, close: ReaderId) -> [Vec<KeyRef>; 3] {
    [
        vec![KeyRef::Audience(circle)],
        vec![KeyRef::Reader(single)],
        vec![KeyRef::Audience(circle), KeyRef::Reader(close)],
    ]
}

fn profile() -> Profile {
    let host = MemoryHost::new();
    let mut owner = veil(&host, "did:plc:owner");
    let member = veil(&host, "did:plc:member");
    let friend = veil(&host, "did:plc:friend");
    let single = veil(&host, "did:plc:single");
    let close = veil(&host, "did:plc:close");
    let stranger = veil(&host, "did:plc:stranger");
    let members = owner.create_audience(kind::APP, "members");
    let circle = owner.create_audience(kind::CIRCLE, "circle");
    let mut grant = |reader: &TestOwner, audiences: &[AudienceId]| {
        let key = fetch_reader_key(&host, &ns(), &reader.address()).unwrap();
        owner.add_reader(&key).unwrap();
        for audience in audiences {
            owner.admit(&key.id, *audience, AdmissionReason::Grant).unwrap();
        }
        key.id
    };
    grant(&member, &[members]);
    let friend_id = grant(&friend, &[members, circle]);
    let single_id = grant(&single, &[members]);
    let close_id = grant(&close, &[members, circle]);
    grant(&stranger, &[]);

    let locks = profile_slots(circle, single_id, close_id);
    let slots = [
        Some(Slot { lock: &locks[0], content: b"circle section" }),
        Some(Slot { lock: &locks[1], content: b"for one reader" }),
        Some(Slot { lock: &locks[2], content: b"for one reader in the circle" }),
        None,
    ];
    let rkey = owner
        .publish_slotted(
            &[KeyRef::Audience(members)],
            b"members section",
            &Slots { size: SLOT_SIZE, slots: &slots },
            &[b"photo"],
        )
        .unwrap();
    owner.commit().unwrap();
    Profile { host, owner, member, friend, single, close, stranger, members, circle, friend_id, close_id, rkey }
}

/// One record, five readers, and each sees the parts their keys allow.
#[test]
fn each_reader_opens_the_parts_their_keys_allow() {
    let mut p = profile();

    let member = read(&p.host, &mut p.member, &p.owner).unwrap();
    assert_eq!(&member.content[..], b"members section");
    assert_eq!(member.slot_count, 4, "anyone who opens the record sees how many slots it has");
    assert!(member.slots.is_empty());

    let friend = read(&p.host, &mut p.friend, &p.owner).unwrap();
    assert_eq!(slots_of(&friend), [(0, "circle section".to_string())]);
    assert_eq!(friend.slots[0].lock_keys, [LockKey::Audience { kind: kind::CIRCLE }]);

    let single = read(&p.host, &mut p.single, &p.owner).unwrap();
    assert_eq!(slots_of(&single), [(1, "for one reader".to_string())]);
    assert_eq!(single.slots[0].lock_keys, [LockKey::Pair { matched: false }]);

    let close = read(&p.host, &mut p.close, &p.owner).unwrap();
    assert_eq!(slots_of(&close), [(0, "circle section".to_string()), (2, "for one reader in the circle".to_string())]);
    assert_eq!(close.slots[1].lock_keys.len(), 2, "a lock of two keys");
    for record in [&member, &friend, &single, &close] {
        assert_eq!(&record.content[..], b"members section");
        assert_eq!(record.lock_keys, [LockKey::Audience { kind: kind::APP }]);
    }

    // Holding a slot's key is not enough: the slot is inside the record.
    assert!(read(&p.host, &mut p.stranger, &p.owner).is_none());

    // Blobs are under the record's lock, so every reader of the record gets them.
    let (keyring, me) = p.member.reader_parts();
    let opened =
        open_veil(&p.host, keyring, &me, &Target::Address(p.owner.address()), &OpenOptions::default()).unwrap();
    assert_eq!(&opened.blob(&p.host, &opened.records[0], 0).unwrap()[..], b"photo");

    // The owner reads all of it back.
    let own = p.owner.read(&p.rkey).unwrap();
    let slots = own.slots.unwrap();
    assert_eq!(slots.size, SLOT_SIZE);
    let contents: Vec<Option<&[u8]>> = slots.slots.iter().map(|s| s.as_ref().map(|s| &s.content[..])).collect();
    let expected: [Option<&[u8]>; 4] =
        [Some(b"circle section"), Some(b"for one reader"), Some(b"for one reader in the circle"), None];
    assert_eq!(contents, expected);
}

/// To anyone without the record's lock, a record with slots is one padded
/// ciphertext like any other. Nothing in the clear says it has slots.
#[test]
fn a_record_with_slots_looks_like_any_other_from_outside() {
    let p = profile();
    let json = p.host.get_record("did:plc:owner", &nsid::sealed(), &p.rkey).unwrap().unwrap();
    let mut fields: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort();
    let mut plain = p.owner;
    let other = plain.publish(&[KeyRef::Audience(p.members)], b"no slots", &[b"photo"]).unwrap();
    plain.commit().unwrap();
    let other = p.host.get_record("did:plc:owner", &nsid::sealed(), &other).unwrap().unwrap();
    let mut other_fields: Vec<&str> = other.as_object().unwrap().keys().map(String::as_str).collect();
    other_fields.sort();
    assert_eq!(fields, other_fields);
    let Record::Sealed(sealed) = Record::from_json(&ns(), &nsid::sealed(), &json).unwrap() else { unreachable!() };
    // Four slots of 256 bytes and the content fit the 4 KiB size.
    assert_eq!(sealed.sealed.ciphertext.len(), RECORD_SIZES[1]);
}

/// The record's own lock, and its slots as stored, read straight from the host.
fn stored(p: &Profile, owner: &TestOwner) -> (Vec<Vec<u8>>, Identity) {
    let json = p.host.get_record("did:plc:owner", &nsid::sealed(), &p.rkey).unwrap().unwrap();
    let Record::Sealed(sealed) = Record::from_json(&ns(), &nsid::sealed(), &json).unwrap() else { unreachable!() };
    let root = owner.root();
    let members_key = audience_key(owner, p.members);
    let outer = lock(SUITE, &[&members_key]).unwrap();
    let collection = nsid::sealed();
    let position = Position { suite: SUITE, author: &root, collection: &collection, rkey: &p.rkey, part: Part::Record };
    (open_slotted(&outer, &position, &sealed.sealed).unwrap().slots, root)
}

/// The current key of one of the owner's audiences.
fn audience_key(owner: &TestOwner, id: AudienceId) -> [u8; 32] {
    owner.keyring().audiences.iter().find(|a| a.id.0 == id.0).unwrap().key.0
}

/// Removing a reader from a circle replaces the circle key. A slot under that
/// key has to be sealed again, or the removed reader's key would keep opening
/// it in every later version of the record.
#[test]
fn a_removed_reader_cannot_open_a_slot_afterwards() {
    let mut p = profile();
    assert_eq!(slots_of(&read(&p.host, &mut p.friend, &p.owner).unwrap()).len(), 1);
    let old_circle_key = audience_key(&p.owner, p.circle);

    p.owner.remove(&p.friend_id, p.circle).unwrap();
    p.owner.commit().unwrap();

    // Still a member, so the record opens. The circle slot does not.
    let friend = read(&p.host, &mut p.friend, &p.owner).unwrap();
    assert_eq!(&friend.content[..], b"members section");
    assert!(friend.slots.is_empty());
    // The other circle member was given the new key and still opens both.
    assert_eq!(slots_of(&read(&p.host, &mut p.close, &p.owner).unwrap()).len(), 2);
    assert_eq!(slots_of(&read(&p.host, &mut p.single, &p.owner).unwrap()).len(), 1);

    // And not only because the reader was told nothing new: the key they kept
    // does not fit the slot as it is stored now.
    let (slots, root) = stored(&p, &p.owner);
    let collection = nsid::sealed();
    let position = Position { suite: SUITE, author: &root, collection: &collection, rkey: &p.rkey, part: Part::Record };
    let with = |key: [u8; 32]| open_slot(&position, 0, &slots[0], &lock(SUITE, &[&key]).unwrap());
    assert_eq!(with(old_circle_key), Err(Error::Decrypt));
    assert_eq!(&with(audience_key(&p.owner, p.circle)).unwrap()[..], b"circle section");
}

/// A key replacement seals every record with slots again, not only those
/// whose locks hold the replaced key. Otherwise which records it rewrote
/// would tell a reader who holds only a record's lock that the record has a
/// used slot, and when that slot's audience changed. A record without slots
/// has nothing to hide this way, and is left as it is.
#[test]
fn a_key_replacement_rewrites_every_record_with_slots() {
    let mut p = profile();
    let unused: [Option<Slot>; 2] = [None, None];
    let empty = p
        .owner
        .publish_slotted(
            &[KeyRef::Audience(p.members)],
            b"two unused slots",
            &Slots { size: SLOT_SIZE, slots: &unused },
            &[],
        )
        .unwrap();
    let plain = p.owner.publish(&[KeyRef::Audience(p.members)], b"no slots", &[]).unwrap();
    p.owner.commit().unwrap();
    let stored = |p: &Profile, rkey: &str| p.host.get_record("did:plc:owner", &nsid::sealed(), rkey).unwrap().unwrap();
    let (empty_before, plain_before) = (stored(&p, &empty), stored(&p, &plain));

    p.owner.remove(&p.friend_id, p.circle).unwrap();
    p.owner.commit().unwrap();
    assert_ne!(stored(&p, &empty), empty_before, "the record whose slots are all unused was sealed again");
    assert_eq!(stored(&p, &plain), plain_before, "the record without slots was not");
    assert_eq!(&p.owner.read(&empty).unwrap().content[..], b"two unused slots");
}

/// Revoking a reader removes their pair key for good. A slot locked with it
/// cannot be sealed again, so it becomes unused. The rest of the record stays.
#[test]
fn revoking_a_reader_empties_their_slots_and_keeps_the_record() {
    let mut p = profile();
    p.owner.revoke(&p.close_id).unwrap();
    p.owner.commit().unwrap();

    let own = p.owner.read(&p.rkey).unwrap();
    let used: Vec<bool> = own.slots.unwrap().slots.iter().map(Option::is_some).collect();
    assert_eq!(used, [true, true, false, false], "the slot that needed the revoked reader's key is unused");
    assert_eq!(&own.content[..], b"members section");

    assert!(read(&p.host, &mut p.close, &p.owner).is_none(), "the revoked reader opens nothing");
    assert_eq!(slots_of(&read(&p.host, &mut p.friend, &p.owner).unwrap()), [(0, "circle section".to_string())]);
    assert_eq!(slots_of(&read(&p.host, &mut p.single, &p.owner).unwrap()), [(1, "for one reader".to_string())]);
    assert_eq!(read(&p.host, &mut p.member, &p.owner).unwrap().slot_count, 4, "the shape does not change");
}

/// A restore replaces every audience key. Slots under them are sealed again.
#[test]
fn slots_come_through_a_restore() {
    let mut p = profile();
    let identity = p.owner.identity();
    let before = stored(&p, &p.owner).0;
    let (mut restored, summary) =
        Owner::restore(&ns(), p.host.repo("did:plc:owner"), OsRng, &identity, b"pass").unwrap();
    let confirmed: Vec<_> = summary.iter().map(|s| (s.id, s.members.clone())).collect();
    assert_eq!(restored.finish_restore(&confirmed).unwrap(), RestoreReport::default());

    let own = restored.read(&p.rkey).unwrap();
    assert_eq!(own.slots.unwrap().slots.iter().filter(|s| s.is_some()).count(), 3);
    assert_eq!(slots_of(&read(&p.host, &mut p.friend, &restored).unwrap()), [(0, "circle section".to_string())]);
    assert_eq!(slots_of(&read(&p.host, &mut p.close, &restored).unwrap()).len(), 2);
    assert!(read(&p.host, &mut p.member, &restored).unwrap().slots.is_empty());
    // Every slot was written again, the unused one too.
    let after = stored(&p, &restored).0;
    assert!(before.iter().zip(&after).all(|(b, a)| b != a));
}

/// Which slots are in use, and which of them changed, does not show to a
/// reader of the record: every slot has the same length, and every rewrite
/// replaces all of them.
#[test]
fn the_slots_keep_one_shape_whatever_they_hold() {
    let mut p = profile();
    let before = stored(&p, &p.owner).0;
    assert_eq!(before.len(), 4);
    assert!(before.iter().all(|s| s.len() == slot_len(SLOT_SIZE)));

    // Rewritten with one slot in use, in another position.
    let circle = [KeyRef::Audience(p.circle)];
    let slots = [None, None, None, Some(Slot { lock: &circle, content: b"moved" })];
    p.owner
        .update_slotted(
            &p.rkey,
            &[KeyRef::Audience(p.members)],
            b"members section",
            &Slots { size: SLOT_SIZE, slots: &slots },
            &[],
        )
        .unwrap();
    p.owner.commit().unwrap();
    let after = stored(&p, &p.owner).0;
    assert!(after.iter().all(|s| s.len() == slot_len(SLOT_SIZE)));
    assert!(before.iter().zip(&after).all(|(b, a)| b != a), "no slot keeps its bytes");

    let member = read(&p.host, &mut p.member, &p.owner).unwrap();
    assert_eq!((member.slot_count, member.slots.len()), (4, 0), "a member sees the same as before");
    assert_eq!(slots_of(&read(&p.host, &mut p.friend, &p.owner).unwrap()), [(3, "moved".to_string())]);
    assert!(read(&p.host, &mut p.single, &p.owner).unwrap().slots.is_empty());

    // A plain update turns it back into a record without slots.
    p.owner.update(&p.rkey, &[KeyRef::Audience(p.members)], b"no slots now", &[]).unwrap();
    p.owner.commit().unwrap();
    let plain = read(&p.host, &mut p.friend, &p.owner).unwrap();
    assert_eq!((plain.slot_count, &plain.content[..]), (0, &b"no slots now"[..]));
    assert!(p.owner.read(&p.rkey).unwrap().slots.is_none());
}

/// The case a dating profile has: a section for matches inside a profile for
/// members. When a match ends, the member still reads the profile, and the
/// matches section is sealed again under a key they were never given.
#[test]
fn ending_a_match_closes_the_matches_slot_to_them() {
    let host = MemoryHost::new();
    let mut owner = veil(&host, "did:plc:owner");
    let mut ex = veil(&host, "did:plc:ex");
    let mut current = veil(&host, "did:plc:current");
    let members = owner.create_audience(kind::APP, "members");
    let matches = owner.create_audience(kind::APP, "matches");
    for (other, shared) in [(&mut ex, [1u8; 32]), (&mut current, [2u8; 32])] {
        let key = fetch_reader_key(&host, &ns(), &other.address()).unwrap();
        owner.add_reader(&key).unwrap();
        owner.import_match(&other.identity(), &other.root(), &shared).unwrap();
        other.import_match(&owner.identity(), &owner.root(), &shared).unwrap();
        owner.admit(&key.id, members, AdmissionReason::Grant).unwrap();
        owner.admit(&key.id, matches, AdmissionReason::Match).unwrap();
    }
    let lock_for_matches = [KeyRef::Audience(matches)];
    let slots = [Some(Slot { lock: &lock_for_matches, content: b"matches section" }), None];
    let rkey = owner
        .publish_slotted(
            &[KeyRef::Audience(members)],
            b"members section",
            &Slots { size: SLOT_SIZE, slots: &slots },
            &[],
        )
        .unwrap();
    owner.commit().unwrap();
    assert_eq!(slots_of(&read(&host, &mut ex, &owner).unwrap()), [(0, "matches section".to_string())]);
    let old_matches_key = audience_key(&owner, matches);

    owner.end_match(&ex.root()).unwrap();
    owner.commit().unwrap();

    // Still a member: the profile opens, and the matches section does not.
    let seen = read(&host, &mut ex, &owner).unwrap();
    assert_eq!((&seen.content[..], seen.slot_count, seen.slots.len()), (&b"members section"[..], 2, 0));
    assert_eq!(slots_of(&read(&host, &mut current, &owner).unwrap()), [(0, "matches section".to_string())]);

    // The key they were given no longer fits the slot as it is stored.
    let json = host.get_record("did:plc:owner", &nsid::sealed(), &rkey).unwrap().unwrap();
    let Record::Sealed(sealed) = Record::from_json(&ns(), &nsid::sealed(), &json).unwrap() else { unreachable!() };
    let (root, collection) = (owner.root(), nsid::sealed());
    let position = Position { suite: SUITE, author: &root, collection: &collection, rkey: &rkey, part: Part::Record };
    let outer = lock(SUITE, &[&audience_key(&owner, members)]).unwrap();
    let stored = open_slotted(&outer, &position, &sealed.sealed).unwrap().slots;
    let with = |key: [u8; 32]| open_slot(&position, 0, &stored[0], &lock(SUITE, &[&key]).unwrap());
    assert_eq!(with(old_matches_key), Err(Error::Decrypt));
    assert_eq!(&with(audience_key(&owner, matches)).unwrap()[..], b"matches section");
}

/// What a record with slots may look like is fixed: a few slot sizes, at most
/// sixteen slots, and a lock of at most three keys on each.
#[test]
fn slots_outside_the_allowed_shape_are_refused() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let outer = [KeyRef::Audience(a.create_audience(kind::APP, "members"))];
    let circles: Vec<KeyRef> =
        (0..4).map(|i| KeyRef::Audience(a.create_audience(kind::CIRCLE, &format!("c{i}")))).collect();
    let one = Slot { lock: &circles[..1], content: b"x" };
    let mut publish =
        |size: usize, slots: &[Option<Slot>]| a.publish_slotted(&outer, b"content", &Slots { size, slots }, &[]);

    assert!(publish(SLOT_SIZE, &[Some(one), None]).is_ok());
    assert!(publish(300, &[Some(one)]).is_err(), "a size not in the list");
    assert!(publish(SLOT_SIZE, &[]).is_err(), "no slots at all");
    assert!(publish(SLOT_SIZE, &vec![None; MAX_SLOTS]).is_ok());
    assert!(publish(SLOT_SIZE, &vec![None; MAX_SLOTS + 1]).is_err(), "too many slots");
    let long = vec![7u8; SLOT_SIZE];
    assert!(publish(SLOT_SIZE, &[Some(Slot { lock: &circles[..1], content: &long })]).is_err(), "content too long");
    assert!(publish(SLOT_SIZE, &[Some(Slot { lock: &circles[..3], content: b"x" })]).is_ok(), "three keys");
    assert!(publish(SLOT_SIZE, &[Some(Slot { lock: &circles[..4], content: b"x" })]).is_err(), "four keys");
    assert!(publish(SLOT_SIZE, &[Some(Slot { lock: &[], content: b"x" })]).is_err(), "no keys");
    // Sixteen of the largest slots do not fit the largest record.
    assert!(publish(SLOT_SIZES[3], &vec![None; MAX_SLOTS]).is_err());
    assert!(publish(SLOT_SIZES[3], &[None, None, None]).is_ok());
}

/// The two layouts cannot be confused, and a slot cannot be moved.
#[test]
fn a_slot_is_bound_to_its_layout_its_record_and_its_position() {
    let mut rng = OsRng;
    let (outer, inner, other) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let author = Identity([9; 48]);
    let collection = nsid::sealed();
    let at = |rkey: &'static str| Position {
        suite: SUITE,
        author: &author,
        collection: &collection,
        rkey,
        part: Part::Record,
    };
    let position = at("3jzfcijpj2z2a");

    let slotted =
        seal_slotted(&outer, &position, b"main", SLOT_SIZE, &[Some((&inner, b"restricted")), None], &mut rng).unwrap();
    let plain = seal_content(&outer, &position, b"main", &mut rng).unwrap();
    // Each layout opens only as itself.
    assert_eq!(open_content(&outer, &position, &slotted).err(), Some(Error::Decrypt));
    assert_eq!(open_slotted(&outer, &position, &plain).err(), Some(Error::Decrypt));
    assert!(matches!(open_record(&outer, &position, &plain), Ok(Content::Plain(c)) if &c[..] == b"main"));
    let Ok(Content::Slotted(opened)) = open_record(&outer, &position, &slotted) else { panic!("slotted") };
    assert_eq!((&opened.content[..], opened.slots.len(), opened.slot_size), (&b"main"[..], 2, SLOT_SIZE));
    assert_eq!(open_record(&other, &position, &slotted).err(), Some(Error::Decrypt));

    // The slot opens with its lock, in its position, in its record.
    assert_eq!(&open_slot(&position, 0, &opened.slots[0], &inner).unwrap()[..], b"restricted");
    assert_eq!(open_slot(&position, 0, &opened.slots[0], &outer), Err(Error::Decrypt), "the record's lock");
    assert_eq!(open_slot(&position, 1, &opened.slots[0], &inner), Err(Error::Decrypt), "another position");
    assert_eq!(open_slot(&at("3jzfcijpj2z2b"), 0, &opened.slots[0], &inner), Err(Error::Decrypt), "another record");
    // An unused slot opens with nothing.
    assert_eq!(open_slot(&position, 1, &opened.slots[1], &inner), Err(Error::Decrypt));
}

/// A keyring written before slots existed still reads, and a record without
/// slots adds nothing to the keyring.
#[test]
fn a_record_without_slots_leaves_the_keyring_as_it_was() {
    let host = MemoryHost::new();
    let mut a = veil(&host, "did:plc:a");
    let members = a.create_audience(kind::APP, "members");
    a.publish(&[KeyRef::Audience(members)], b"plain", &[]).unwrap();
    let cbor = a.keyring().to_cbor();
    assert!(!cbor.windows(5).any(|w| w == b"slots"), "no slots field for a record without slots");
    let circle = [KeyRef::Audience(members)];
    let slots = [Some(Slot { lock: &circle, content: b"x" })];
    a.publish_slotted(&[KeyRef::Audience(members)], b"slotted", &Slots { size: SLOT_SIZE, slots: &slots }, &[])
        .unwrap();
    assert!(a.keyring().to_cbor().windows(5).any(|w| w == b"slots"));
}

/// An owner matched with `matched`, who is in the members audience. `friend`
/// is granted, in the members audience and the circle. One record is under
/// the members key, with a slot under the circle key and a slot under the
/// matched key: the record the review's probe used.
struct Rematch {
    host: MemoryHost,
    owner: TestOwner,
    matched: TestOwner,
    friend_id: ReaderId,
    members: AudienceId,
    circle: AudienceId,
    rkey: String,
}

fn rematch() -> Rematch {
    let host = MemoryHost::new();
    let mut owner = veil(&host, "did:plc:owner");
    let mut matched = veil(&host, "did:plc:matched");
    let friend = veil(&host, "did:plc:friend");
    let members = owner.create_audience(kind::APP, "members");
    let circle = owner.create_audience(kind::CIRCLE, "circle");
    let friend_id = fetch_reader_key(&host, &ns(), &friend.address()).unwrap().id;
    owner.add_reader(&fetch_reader_key(&host, &ns(), &friend.address()).unwrap()).unwrap();
    owner.admit(&friend_id, members, AdmissionReason::Grant).unwrap();
    owner.admit(&friend_id, circle, AdmissionReason::Grant).unwrap();
    owner.import_match(&matched.identity(), &matched.root(), &[1; 32]).unwrap();
    matched.import_match(&owner.identity(), &owner.root(), &[1; 32]).unwrap();
    owner.admit(&matched.root(), members, AdmissionReason::Match).unwrap();
    let locks = [vec![KeyRef::Audience(circle)], vec![KeyRef::Matched(matched.root())]];
    let slots = [
        Some(Slot { lock: &locks[0], content: b"circle section" }),
        Some(Slot { lock: &locks[1], content: b"for this match" }),
    ];
    let rkey = owner
        .publish_slotted(
            &[KeyRef::Audience(members)],
            b"members section",
            &Slots { size: SLOT_SIZE, slots: &slots },
            &[],
        )
        .unwrap();
    owner.commit().unwrap();
    assert_eq!(slots_of(&read(&host, &mut matched, &owner).unwrap()), [(1, "for this match".to_string())]);

    // They match again, and the matching protocol gives a new key.
    owner.import_match(&matched.identity(), &matched.root(), &[2; 32]).unwrap();
    matched.import_match(&owner.identity(), &owner.root(), &[2; 32]).unwrap();
    owner.commit().unwrap();
    Rematch { host, owner, matched, friend_id, members, circle, rkey }
}

/// The outgoing matched key `owner` derives from `shared` for `other`.
fn matched_key(owner: &TestOwner, other: &TestOwner, shared: [u8; 32]) -> [u8; 32] {
    *matched_pair_key(SUITE, &shared, &owner.root(), &other.root())
}

/// A matching protocol gives a new key each time a pair match again, and the
/// newest key wins. What the old key locked is sealed again under the new
/// one, and the delivery moves to the new key. Before, the owner could no
/// longer open the slot under the old key, and every key replacement that
/// touched its record failed.
#[test]
fn matching_again_seals_under_the_new_key() {
    let mut r = rematch();
    let (old, new) = (matched_key(&r.owner, &r.matched, [1; 32]), matched_key(&r.owner, &r.matched, [2; 32]));

    // The slot is sealed under the new key, and no longer under the old one.
    let json = r.host.get_record("did:plc:owner", &nsid::sealed(), &r.rkey).unwrap().unwrap();
    let Record::Sealed(sealed) = Record::from_json(&ns(), &nsid::sealed(), &json).unwrap() else { unreachable!() };
    let (root, collection) = (r.owner.root(), nsid::sealed());
    let position = Position { suite: SUITE, author: &root, collection: &collection, rkey: &r.rkey, part: Part::Record };
    let outer = lock(SUITE, &[&audience_key(&r.owner, r.members)]).unwrap();
    let stored = open_slotted(&outer, &position, &sealed.sealed).unwrap().slots;
    let with = |key: [u8; 32]| open_slot(&position, 1, &stored[1], &lock(SUITE, &[&key]).unwrap());
    assert_eq!(with(old), Err(Error::Decrypt));
    assert_eq!(&with(new).unwrap()[..], b"for this match");

    // The delivery moved to the new key.
    let delivery =
        |key: [u8; 32]| r.host.get_record("did:plc:owner", &nsid::delivery(), &Delivery::rkey(SUITE, &key, &root));
    assert!(delivery(old).unwrap().is_none());
    assert!(delivery(new).unwrap().is_some());
    assert_eq!(slots_of(&read(&r.host, &mut r.matched, &r.owner).unwrap()), [(1, "for this match".to_string())]);

    // Every call that failed in the review's probe succeeds.
    r.owner.read(&r.rkey).unwrap();
    r.owner.remove(&r.friend_id, r.circle).unwrap();
    r.owner.rekey_audiences(&[r.members]).unwrap();
    r.owner.commit().unwrap();
    assert_eq!(slots_of(&read(&r.host, &mut r.matched, &r.owner).unwrap()), [(1, "for this match".to_string())]);
    r.owner.end_match(&r.matched.root()).unwrap();
    r.owner.commit().unwrap();
    assert!(read(&r.host, &mut r.matched, &r.owner).is_none());
}

/// The same, ending with a revoke instead of an ended match.
#[test]
fn a_member_matched_again_can_be_revoked() {
    let mut r = rematch();
    r.owner.revoke(&r.matched.root()).unwrap();
    r.owner.commit().unwrap();
    assert!(read(&r.host, &mut r.matched, &r.owner).is_none());
}

/// Importing the key a pair already holds changes nothing.
#[test]
fn importing_the_same_match_key_again_changes_nothing() {
    let r = rematch();
    let mut owner = r.owner;
    let keyring = owner.keyring().clone();
    owner.import_match(&r.matched.identity(), &r.matched.root(), &[2; 32]).unwrap();
    assert!(owner.keyring() == &keyring);
    assert!(owner.staged().is_empty());
}
