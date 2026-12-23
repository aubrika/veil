use veil_pds_core::delivery::{Delivery, KeyEntry, kind};
use veil_pds_core::grant::{GrantPage, open_entry, seal_entry};
use veil_pds_core::head::{Head, Index};
use veil_pds_core::keyrecord::{KeyRecord, Succession};
use veil_pds_core::keyring::{AdmissionReason, Audience, Bytes, KdfParams, Keyring, KeyringRecord, Member, OwnKeys};
use veil_pds_core::keys::{DecryptionKey, SigningKey};
use veil_pds_core::lock::{candidate_locks, lock};
use veil_pds_core::pair::{granted_pair_key, matched_pair_key};
use veil_pds_core::record::Record;
use veil_pds_core::seal::{Part, Position, SealedBox};
use veil_pds_core::sealed::*;
use veil_pds_core::suite::*;
use veil_pds_core::*;
use veil_tests::{TestRng, ns, nsid};

fn rng(tag: &str) -> TestRng {
    TestRng::new(tag.as_bytes())
}

#[test]
fn address_round_trip_and_checksum() {
    let sk = SigningKey::generate(&mut rng("a"));
    let a = Address::new(SUITE, sk.identity(), Some("did:plc:abc123".into()));
    let s = a.to_string();
    assert!(s.starts_with("veil:"));
    assert_eq!(Address::parse(&s).unwrap(), a);
    let bare = Address::new(SUITE, sk.identity(), None).to_string();
    // "veil:" plus 53 bytes (suite, identity and checksum) in unpadded base32.
    assert_eq!(bare.len(), 5 + 85);
    assert_eq!(Address::parse(&bare).unwrap().suite, SUITE);
    // flip one character: checksum fails
    let mut b = bare.clone().into_bytes();
    b[10] = if b[10] == b'a' { b'b' } else { b'a' };
    assert!(Address::parse(std::str::from_utf8(&b).unwrap()).is_err());
}

#[test]
fn seal_commitment_and_aad() {
    let mut r = rng("seal");
    let id = SigningKey::generate(&mut r).identity();
    let k1: [u8; 32] = r.array();
    let k2: [u8; 32] = r.array();
    let coll = nsid::sealed();
    let pos = Position { suite: SUITE_1, author: &id, collection: &coll, rkey: "aaaa", part: Part::Record };
    let b = SealedBox::seal(SUITE_1, &k1, &pos.aad(), b"hello", &mut r);
    assert!(b.matches(SUITE_1, &k1));
    assert!(!b.matches(SUITE_1, &k2));
    assert_eq!(&b.open(SUITE_1, &k1, &pos.aad()).unwrap()[..], b"hello");
    assert_eq!(b.open(SUITE_1, &k2, &pos.aad()), Err(Error::Decrypt));
    // moved to another record key: fails authentication
    let moved = Position { rkey: "bbbb", ..pos.clone() };
    assert_eq!(b.open(SUITE_1, &k1, &moved.aad()), Err(Error::Decrypt));
    // same key, same plaintext: different salt, different everything
    let b2 = SealedBox::seal(SUITE_1, &k1, &pos.aad(), b"hello", &mut r);
    assert_ne!(b.salt, b2.salt);
    assert_ne!(b.commitment, b2.commitment);
    assert_ne!(b.ciphertext, b2.ciphertext);
}

#[test]
fn locks() {
    let mut r = rng("lock");
    let keys: Vec<[u8; 32]> = (0..32).map(|_| r.array()).collect();
    let l = lock(SUITE_1, &[&keys[3], &keys[1]]).unwrap();
    assert_eq!(*l, *lock(SUITE_1, &[&keys[1], &keys[3]]).unwrap());
    assert_ne!(*l, *lock(SUITE_1, &[&keys[1]]).unwrap());
    assert_ne!(*lock(SUITE_1, &[&keys[1]]).unwrap(), keys[1]);
    assert!(lock(SUITE_1, &[]).is_err());
    assert!(lock(SUITE_1, &[&keys[0], &keys[1], &keys[2], &keys[3]]).is_err());
    assert!(lock(SUITE_1, &[&keys[0], &keys[0]]).is_err());
    assert_eq!(candidate_locks(SUITE_1, &keys).len(), 5488);
    // 3 single keys, 3 pairs and 1 triple.
    let small = candidate_locks(SUITE_1, &keys[..3]);
    assert_eq!(small.len(), 7);
}

#[test]
fn grants_by_trial_decryption() {
    let mut r = rng("grant");
    let owner = SigningKey::generate(&mut r).identity();
    let alice_sk = SigningKey::generate(&mut r);
    let alice = DecryptionKey::generate(&mut r);
    let bob = DecryptionKey::generate(&mut r);
    let bob_id = SigningKey::generate(&mut r).identity();
    let pk: [u8; 32] = r.array();
    let e = seal_entry(SUITE_1, alice.encryption_key(), &owner, &alice_sk.identity(), &pk).unwrap();
    assert_eq!(e.len(), 1616);
    assert_eq!(*open_entry(SUITE_1, &e, &alice, &owner, &alice_sk.identity()).unwrap(), pk);
    assert!(open_entry(SUITE_1, &e, &bob, &owner, &bob_id).is_err());
    // the context binds the identities: the right key with a wrong owner fails
    assert!(open_entry(SUITE_1, &e, &alice, &bob_id, &alice_sk.identity()).is_err());
    let mut page = GrantPage::random(SUITE_1, &mut r);
    page.set_entry(11, &e).unwrap();
    let (slot, got) = page.find(&alice, &owner, &alice_sk.identity()).unwrap();
    assert_eq!((slot, *got), (11, pk));
    assert!(page.find(&bob, &owner, &bob_id).is_none());
    assert_eq!(page.entries.len(), 16 * 1616);
}

#[test]
fn pair_keys_are_directional() {
    let mut r = rng("pair");
    let a = SigningKey::generate(&mut r).identity();
    let b = SigningKey::generate(&mut r).identity();
    let root: [u8; 32] = r.array();
    assert_ne!(*granted_pair_key(SUITE_1, &root, &a, &b, 0), *granted_pair_key(SUITE_1, &root, &a, &b, 1));
    assert_ne!(*granted_pair_key(SUITE_1, &root, &a, &b, 0), *granted_pair_key(SUITE_1, &root, &b, &a, 0));
    let m: [u8; 32] = r.array();
    assert_ne!(*matched_pair_key(SUITE_1, &m, &a, &b), *matched_pair_key(SUITE_1, &m, &b, &a));
}

#[test]
fn deliveries() {
    let mut r = rng("delivery");
    let owner = SigningKey::generate(&mut r).identity();
    let pk: [u8; 32] = r.array();
    let d = Delivery {
        keys: vec![KeyEntry { kind: kind::CIRCLE, key: r.array() }, KeyEntry { kind: kind::APP, key: r.array() }],
    };
    let (rkey, rec) = d.seal(&ns(), SUITE_1, &pk, &owner, &mut r).unwrap();
    assert_eq!(rkey, Delivery::rkey(SUITE_1, &pk, &owner));
    assert_eq!(rec.sealed.to_bytes().len(), 2048);
    assert_eq!(Delivery::open(&ns(), &rec, &pk, &owner, &rkey).unwrap(), d);
    let other: [u8; 32] = r.array();
    assert!(Delivery::open(&ns(), &rec, &other, &owner, &rkey).is_err());
    // an empty delivery is the same size
    let (_, empty) = Delivery::default().seal(&ns(), SUITE_1, &pk, &owner, &mut r).unwrap();
    assert_eq!(empty.sealed.ciphertext.len(), rec.sealed.ciphertext.len());
}

#[test]
fn sealed_records_blobs_and_slots() {
    let mut r = rng("sealed");
    let author = SigningKey::generate(&mut r).identity();
    let l: [u8; 32] = r.array();
    let coll = nsid::sealed();
    let pos = Position { suite: SUITE_1, author: &author, collection: &coll, rkey: "rk", part: Part::Record };
    for (n, want) in [(0usize, 1024usize), (1004, 1024), (1005, 4096), (65516, 65536)] {
        let b = seal_content(&l, &pos, &vec![7u8; n], &mut r).unwrap();
        assert_eq!(b.ciphertext.len(), want, "content {n}");
        assert_eq!(open_content(&l, &pos, &b).unwrap().len(), n);
    }
    assert!(seal_content(&l, &pos, &vec![0u8; 65517], &mut r).is_err());
    let sealed_blob = seal_blob(&l, &pos, 0, b"photo", &mut r).unwrap();
    let bytes = sealed_blob.ciphertext;
    assert_eq!(bytes.len(), 1 << 16);
    let br = SealedBlobRef {
        blob: BlobRef { cid: "bafk".into(), size: bytes.len() as u64 },
        salt: sealed_blob.salt,
        commitment: sealed_blob.commitment,
    };
    assert_eq!(&open_blob(&l, &pos, 0, &br, &bytes).unwrap()[..], b"photo");
    assert!(open_blob(&l, &pos, 1, &br, &bytes).is_err(), "blob bound to its index");
    let l2: [u8; 32] = r.array();
    let slots = seal_slots(&pos, 256, &[Some((&l, b"one")), None, Some((&l2, b"three")), None], &mut r).unwrap();
    assert!(slots.iter().all(|s| s.len() == 64 + 256));
    let opened = open_slots(&pos, &slots, &[&l2]);
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].slot, 2);
    assert_eq!(&opened[0].content[..], b"three");
}

#[test]
fn key_records_and_succession() {
    let mut r = rng("keyrec");
    let sk = SigningKey::generate(&mut r);
    let dk = DecryptionKey::generate(&mut r);
    let rec = KeyRecord::create(&sk, dk.encryption_key(), 0, vec![], &mut r);
    let v = rec.verify_against(&sk.identity(), Some(SUITE)).unwrap();
    assert!(v.successions.is_empty());
    let other = SigningKey::generate(&mut r).identity();
    assert_eq!(rec.verify_against(&other, Some(SUITE)), Err(Error::IdentityMismatch));
    let mut bad = rec.clone();
    bad.seq = 5;
    assert_eq!(bad.verify_self(), Err(Error::BadSignature));
    // A -> B -> C
    let sk_b = SigningKey::generate(&mut r);
    let rec_b = KeyRecord::succeed(&rec, &sk, &sk_b, dk.encryption_key(), &mut r).unwrap();
    let sk_c = SigningKey::generate(&mut r);
    let rec_c = KeyRecord::succeed(&rec_b, &sk_b, &sk_c, dk.encryption_key(), &mut r).unwrap();
    let v = rec_c.verify_against(&sk.identity(), Some(SUITE)).unwrap();
    assert_eq!(v.identity, sk_c.identity());
    assert_eq!(
        v.successions,
        vec![
            Succession { from: sk.identity(), to: sk_b.identity() },
            Succession { from: sk_b.identity(), to: sk_c.identity() },
        ]
    );
    assert_eq!(rec_c.verify_against(&sk_b.identity(), Some(SUITE)).unwrap().successions.len(), 1);
    // a forged chain link fails
    let mut forged = rec_c.clone();
    forged.predecessors[0].signature[10] ^= 1;
    assert!(forged.verify_against(&sk.identity(), Some(SUITE)).is_err());
}

#[test]
fn head_and_index() {
    let mut r = rng("head");
    let sk = SigningKey::generate(&mut r);
    let mut idx = Index::default();
    idx.put(&nsid::sealed(), "b", [2; 48]);
    idx.put(&nsid::key(), "self", [1; 48]);
    let bytes = idx.to_bytes();
    assert_eq!(Index::from_bytes(&bytes).unwrap(), idx);
    let h = Head::create(&sk, 7, "did:plc:x", &idx, None, &mut r);
    h.verify(sk.verification_key(), 7).unwrap();
    assert_eq!(h.verify(sk.verification_key(), 8), Err(Error::Rollback { got: 7, seen: 8 }));
    let other = SigningKey::generate(&mut r);
    assert!(h.verify(other.verification_key(), 0).is_err());
    assert_eq!(h.check_index(&bytes).unwrap(), idx);
    let mut idx2 = idx.clone();
    idx2.remove(&nsid::sealed(), "b");
    assert_eq!(h.check_index(&idx2.to_bytes()), Err(Error::IndexMismatch));
    let mut forged = h.clone();
    forged.counter = 9;
    assert!(forged.verify(sk.verification_key(), 0).is_err());
}

#[test]
fn keyring_round_trip() {
    let mut r = rng("keyring");
    let sk = SigningKey::generate(&mut r);
    let mut kr = Keyring::new();
    kr.counter = 3;
    kr.own = Some(OwnKeys {
        signing_seed: veil_pds_core::keyring::Bytes(*sk.seed()),
        decryption_seed: vec![1; 64],
        pair_root: veil_pds_core::keyring::Bytes([2; 32]),
        key_seq: 0,
        head_counter: 1,
        locator: "did:plc:x".into(),
        retired_decryption_seeds: vec![],
    });
    kr.veil_mut(&sk.identity()).locators.push("did:plc:y".into());
    let kdf = KdfParams::insecure_fast(&mut r);
    let key = kdf.derive(b"correct horse").unwrap();
    let rec = KeyringRecord::seal(&ns(), &kr, &key, kdf.clone(), &sk.identity(), &mut r).unwrap();
    assert_eq!(rec.sealed.ciphertext.len(), 65536);
    assert_eq!(rec.open(&ns(), &key, &sk.identity()).unwrap(), kr);
    let wrong = kdf.derive(b"wrong").unwrap();
    assert!(rec.open(&ns(), &wrong, &sk.identity()).is_err());
    // JSON round trip keeps the record and its hash
    let rr = Record::Keyring(rec);
    let back = Record::from_json(&ns(), &nsid::keyring(), &rr.to_json(&ns())).unwrap();
    assert_eq!(back, rr);
}

/// What admitted each audience member is recorded with them. A member with no
/// admission reason is encoded as the reader id alone, which is how every member was
/// encoded before reasons were recorded, so earlier keyrings still read.
#[test]
fn audience_members_keep_their_reasons_and_earlier_keyrings_read() {
    let ids = [Bytes([1; 48]), Bytes([2; 48]), Bytes([3; 48])];

    // Written before reasons were recorded: a list of 48-byte strings.
    let earlier: Vec<Member> = ciborium::from_reader(&cbor(&ids.to_vec())[..]).unwrap();
    assert!(earlier.iter().zip(&ids).all(|(m, id)| m.id == *id && m.reason.is_none()));
    // A member with no reason is written exactly as before.
    let without_reason: Vec<Member> = ids.iter().map(|id| Member { id: *id, reason: None }).collect();
    assert_eq!(cbor(&without_reason), cbor(&ids.to_vec()));

    // Reasons come back through a whole keyring.
    let mut kr = Keyring::new();
    kr.audiences.push(Audience {
        id: Bytes([9; 16]),
        kind: 1,
        label: "circle".into(),
        key: Bytes([7; 32]),
        members: vec![
            Member { id: ids[0], reason: Some(AdmissionReason::Grant) },
            Member { id: ids[1], reason: Some(AdmissionReason::Match) },
            Member { id: ids[2], reason: None },
        ],
        imported: false,
    });
    assert_eq!(Keyring::from_cbor(&kr.to_cbor()).unwrap(), kr);

    // The stored field is `tie`. A value this version does not know is refused rather than guessed.
    #[derive(serde::Serialize)]
    struct Stored {
        id: Bytes<48>,
        tie: u8,
    }
    let unknown = cbor(&vec![Stored { id: ids[0], tie: 3 }]);
    assert!(ciborium::from_reader::<Vec<Member>, _>(&unknown[..]).is_err());
}

fn cbor(v: &impl serde::Serialize) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    out
}

#[test]
fn json_round_trip_all_records() {
    let mut r = rng("json");
    let sk = SigningKey::generate(&mut r);
    let dk = DecryptionKey::generate(&mut r);
    let id = sk.identity();
    let key = Record::Key(KeyRecord::create(&sk, dk.encryption_key(), 2, vec![], &mut r));
    let head = Record::Head(Head::create(
        &sk,
        1,
        "did:plc:x",
        &Index::default(),
        Some(BlobRef { cid: "bafkreix".into(), size: 20 }),
        &mut r,
    ));
    let grant = Record::Grant(GrantPage::random(SUITE_1, &mut r));
    let (_, d) = Delivery::default().seal(&ns(), SUITE_1, &[1; 32], &id, &mut r).unwrap();
    let delivery = Record::Delivery(d);
    let coll = nsid::sealed();
    let pos = Position { suite: SUITE_1, author: &id, collection: &coll, rkey: "x", part: Part::Record };
    let sealed = Record::Sealed(SealedRecord {
        suite: SUITE_1,
        sealed: seal_content(&[3; 32], &pos, b"hi", &mut r).unwrap(),
        blobs: vec![SealedBlobRef {
            blob: BlobRef { cid: "bafkreiy".into(), size: 65536 },
            salt: [4; 32],
            commitment: [5; 32],
        }],
    });
    let link = Record::Link(veil_pds_core::link::LinkRecord::Acknowledgement { account: "did:plc:z".into() });
    for rec in [key, head, grant, delivery, sealed, link] {
        let j = rec.to_json(&ns());
        let s = serde_json::to_string(&j).unwrap();
        let back = Record::from_json(&ns(), &rec.collection(&ns()), &serde_json::from_str(&s).unwrap()).unwrap();
        assert_eq!(back, rec);
        assert_eq!(back.hash(SUITE_1), rec.hash(SUITE_1));
    }
}
