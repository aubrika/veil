//! Swapping the suite.
//!
//! Three ways to run this file:
//!
//! - `cargo test`: one suite. The rule that keeps algorithms in `suite/`, and
//!   what happens to a suite byte this build does not have.
//! - `cargo test -p veil-tests --features swap-read --test swap`: veil-pds-core's
//!   test-only second suite is compiled in beside suite 1, and one build
//!   reads both.
//! - `cargo test -p veil-tests --features swap --test swap --test flows
//!   --test review`: the second suite is the active one, and every flow runs
//!   on it unchanged.

use std::path::Path;
use veil_pds_client::reader::fetch_reader_key;
use veil_pds_client::*;
use veil_pds_core::delivery::kind;
use veil_pds_core::kdf::{format_hash, label};
use veil_pds_core::keyring::KdfParams;
use veil_pds_core::record::Record;
use veil_pds_core::{Address, Error, OsRng, SUITE, SuiteId};
use veil_tests::memory::{MemoryHost, MemoryRepo};
use veil_tests::{ns, nsid};

type TestOwner = Owner<MemoryRepo, OsRng>;

/// Creates a Veil in a new repository on `host`, with its keyring in the Veil.
fn veil(host: &MemoryHost, did: &str) -> TestOwner {
    let store = KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap();
    Owner::create(&ns(), host.create_repo(did), OsRng, store).unwrap()
}

/// Opens `target` as `reader`, with default options.
fn open(host: &MemoryHost, reader: &mut TestOwner, target: Target) -> Result<Opened> {
    let (kr, me) = reader.reader_parts();
    open_veil(host, kr, &me, &target, &OpenOptions::default())
}

/// A Veil at `did:plc:a` with one reader, at `did:plc:b`, in one circle, and
/// one post to the circle. Returns the owner, the reader and the circle.
fn veil_with_a_reader(host: &MemoryHost) -> (TestOwner, TestOwner, AudienceId) {
    let mut a = veil(host, "did:plc:a");
    let b = veil(host, "did:plc:b");
    let circle = a.create_audience(kind::CIRCLE, "circle");
    let key = fetch_reader_key(host, &ns(), &b.address()).unwrap();
    a.add_reader(&key).unwrap();
    a.admit(&key.id, circle, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"under the active suite", &[]).unwrap();
    a.commit().unwrap();
    (a, b, circle)
}

// ------------------------------------------------------------- the rule

/// The crates that implement an algorithm.
const ALGORITHM_CRATES: [&str; 13] = [
    "sha2",
    "sha3",
    "hkdf",
    "hmac",
    "aes_gcm",
    "chacha20poly1305",
    "hpke_rs",
    "hpke_rs_crypto",
    "libcrux_ml_dsa",
    "libcrux_ml_kem",
    "argon2",
    "ml_dsa",
    "ml_kem",
];

/// Returns the algorithm crate a line of Rust refers to by path, if any.
fn algorithm_crate_in(line: &str) -> Option<&'static str> {
    let code = line.split("//").next().unwrap_or("");
    ALGORITHM_CRATES.into_iter().find(|name| {
        code.match_indices(name).any(|(at, _)| {
            let before = code[..at].chars().next_back();
            let after = &code[at + name.len()..];
            // The crate's name as a whole path segment: `name::…`, `use name;`.
            let starts_segment = !before.is_some_and(|c| c.is_alphanumeric() || c == '_');
            starts_segment && (after.starts_with("::") || after.starts_with(';') || after.starts_with(" as "))
        })
    })
}

/// Collects every `.rs` file under `dir`.
fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The fusebox only works as the one place to change an algorithm if no other
/// file names one. This reads the two crates' sources and fails on any path
/// into an algorithm crate outside `veil-pds-core/src/suite/`.
#[test]
fn no_algorithm_crate_is_used_outside_the_suite_directory() {
    assert_eq!(algorithm_crate_in("use sha2::{Digest, Sha384};"), Some("sha2"));
    assert_eq!(algorithm_crate_in("let k = ::hkdf::Hkdf::<X>::new(a, b);"), Some("hkdf"));
    assert_eq!(algorithm_crate_in("use crate::kdf::{hash, label}; // not hkdf::"), None);
    assert_eq!(algorithm_crate_in("use crate::suite::backends::password::argon2id;"), None);

    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let suite_dir = crates.join("veil-pds-core/src/suite");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(files.len() > 20, "found only {} source files under {}", files.len(), crates.display());
    let mut found = Vec::new();
    for file in files.iter().filter(|f| !f.starts_with(&suite_dir)) {
        for (number, line) in std::fs::read_to_string(file).unwrap().lines().enumerate() {
            if let Some(name) = algorithm_crate_in(line) {
                found.push(format!("{}:{}: {name}", file.display(), number + 1));
            }
        }
    }
    assert!(found.is_empty(), "algorithm crates used outside suite/:\n{}", found.join("\n"));

    // The client does not depend on one either.
    let manifest = std::fs::read_to_string(crates.join("veil-pds-client/Cargo.toml")).unwrap();
    for name in ALGORITHM_CRATES {
        let package = name.replace('_', "-");
        assert!(!manifest.lines().any(|l| l.starts_with(&package)), "veil-pds-client depends on {package}");
    }
}

// ------------------------------------------------ what a build writes

/// Every record an owner writes carries the suite byte of the active suite.
#[test]
fn every_record_written_carries_the_active_suite() {
    let host = MemoryHost::new();
    let (a, _, _) = veil_with_a_reader(&host);
    let snapshot = host.snapshot("did:plc:a");
    let mut collections = std::collections::BTreeSet::new();
    for ((collection, _), value) in &snapshot.records {
        assert_eq!(value["suite"], SUITE.byte(), "{collection}");
        collections.insert(collection.clone());
    }
    let expected = [nsid::delivery(), nsid::grant(), nsid::head(), nsid::key(), nsid::keyring(), nsid::sealed()];
    assert_eq!(collections.into_iter().collect::<Vec<_>>(), expected);
    assert_eq!(a.keyring().suite, SUITE.byte());
    #[cfg(not(feature = "swap"))]
    assert_eq!(SUITE, veil_pds_core::SUITE_1);
    #[cfg(feature = "swap")]
    assert!(SUITE.byte() >= veil_pds_core::suite::FIRST_TEST_SUITE);
}

// --------------------------------------------- a suite this build lacks

/// A record of a suite this build does not have is refused where it is read,
/// before any of its bytes reach an algorithm.
#[test]
fn a_suite_this_build_lacks_is_refused() {
    const UNKNOWN: u8 = 0x03;
    assert_eq!(SuiteId::new(UNKNOWN), Err(Error::UnsupportedSuite(UNKNOWN)));

    let host = MemoryHost::new();
    let (a, mut b, _) = veil_with_a_reader(&host);
    let snapshot = host.snapshot("did:plc:a");
    for ((collection, _), value) in &snapshot.records {
        let mut other = value.clone();
        other["suite"] = UNKNOWN.into();
        assert_eq!(Record::from_json(&ns(), collection, &other), Err(Error::UnsupportedSuite(UNKNOWN)), "{collection}");
    }

    // A sealed record of an unknown suite is reported and skipped. The same
    // key record or head is an error: nothing can be checked without them.
    let sealed = snapshot.records.keys().find(|(c, _)| *c == nsid::sealed()).unwrap().1.clone();
    host.tamper("did:plc:a", &nsid::sealed(), &sealed, |v| v["suite"] = UNKNOWN.into());
    let o = open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert!(o.records.is_empty());
    assert_eq!(o.uncovered, vec![(nsid::sealed(), sealed)]);
    host.tamper("did:plc:a", &nsid::head(), "self", |v| v["suite"] = UNKNOWN.into());
    match open(&host, &mut b, Target::Address(a.address())) {
        Err(ClientError::Core(Error::UnsupportedSuite(UNKNOWN))) => {}
        other => panic!("expected UnsupportedSuite, got {:?}", other.err()),
    }
}

/// An address states the suite of the identity it names, and a reader pins
/// that suite with the identity. A build without the suite cannot check the
/// Veil, and says so.
#[test]
fn an_identity_is_pinned_with_its_suite() {
    let host = MemoryHost::new();
    let (a, mut b, _) = veil_with_a_reader(&host);
    assert_eq!(a.address().suite, SUITE);
    assert_eq!(Address::parse(&a.address().to_string()).unwrap(), a.address());
    open(&host, &mut b, Target::Address(a.address())).unwrap();
    let (keyring, _) = b.reader_parts();
    assert_eq!(keyring.veil(&a.identity()).unwrap().suite, Some(SUITE.byte()));

    // An address whose suite byte this build does not have, with a correct
    // checksum over it.
    const UNKNOWN: u8 = 0x03;
    let mut body = vec![UNKNOWN];
    body.extend_from_slice(&a.identity().0);
    let checksum = format_hash(&[label::ADDRESS_CHECKSUM.as_bytes(), &body]);
    body.extend_from_slice(&checksum[..4]);
    let written = format!("veil:{}@did:plc:a", data_encoding::BASE32_NOPAD.encode(&body).to_ascii_lowercase());
    assert_eq!(Address::parse(&written), Err(Error::UnsupportedSuite(UNKNOWN)));

    // As if the Veil had been pinned by a build with a suite this one lacks.
    let elsewhere = SUITE.byte() ^ 0x40;
    keyring.veil_mut(&a.identity()).suite = Some(elsewhere);
    for target in
        [Target::Address(a.address()), Target::Pinned(a.identity()), Target::UnverifiedDid("did:plc:a".into())]
    {
        match open(&host, &mut b, target) {
            Err(ClientError::Core(Error::UnsupportedSuite(suite))) => assert_eq!(suite, elsewhere),
            other => panic!("expected UnsupportedSuite, got {:?}", other.err()),
        }
    }

    // An entry from before the suite was recorded is pinned at the next visit.
    let (keyring, _) = b.reader_parts();
    keyring.veil_mut(&a.identity()).suite = None;
    open(&host, &mut b, Target::Address(a.address())).unwrap();
    assert_eq!(b.keyring().veil(&a.identity()).unwrap().suite, Some(SUITE.byte()));
}

// ------------------------------------------------ two suites in one build

#[cfg(feature = "swap-read")]
mod two_suites {
    use super::*;
    use veil_pds_client::host::{Host, Repo, Write};
    use veil_pds_core::delivery::{Delivery, KeyEntry};
    use veil_pds_core::head::{Head, Index};
    use veil_pds_core::keyrecord::{KeyRecord, Predecessor, Succession, succession_message};
    use veil_pds_core::keys::{DecryptionKey, SigningKey};
    use veil_pds_core::lock::lock;
    use veil_pds_core::pair::granted_pair_key;
    use veil_pds_core::seal::{Part, Position, SealedBox};
    use veil_pds_core::sealed::{SealedRecord, seal_content};
    use veil_pds_core::suite::fusebox::{Cnsa2, SwapTest};
    use veil_pds_core::suite::{AeadAlg, Suite};
    use veil_pds_core::{Identity, SUITE_1};

    /// Returns the two suites this build has.
    fn suites() -> (SuiteId, SuiteId) {
        (SuiteId::new(Cnsa2::ID).unwrap(), SuiteId::new(SwapTest::ID).unwrap())
    }

    /// The second suite really is different: another nonce length, so another
    /// split of the derived bytes, and another hash behind every derivation.
    #[test]
    fn the_test_suite_differs_from_suite_1() {
        assert_ne!(<Cnsa2 as Suite>::ID, <SwapTest as Suite>::ID);
        assert_ne!(<<Cnsa2 as Suite>::Aead as AeadAlg>::NONCE_LEN, <<SwapTest as Suite>::Aead as AeadAlg>::NONCE_LEN);
        let (one, two) = suites();
        assert_eq!(one, SUITE_1);
        assert_ne!(veil_pds_core::kdf::hash(one, &[b"x"]), veil_pds_core::kdf::hash(two, &[b"x"]));
    }

    /// One build seals and opens under either suite, chosen by the suite
    /// byte, and nothing made under one suite opens under the other.
    #[test]
    fn each_suite_opens_only_its_own() {
        let (one, two) = suites();
        let key = [7u8; 32];
        let owner = Identity([1; 48]);
        let reader = Identity([2; 48]);
        for (suite, other) in [(one, two), (two, one)] {
            // Sealing.
            let sealed = SealedBox::seal(suite, &key, b"aad", b"content", &mut OsRng);
            assert_eq!(&sealed.open(suite, &key, b"aad").unwrap()[..], b"content");
            assert!(sealed.matches(suite, &key) && !sealed.matches(other, &key));
            assert_eq!(sealed.open(other, &key, b"aad"), Err(Error::Decrypt));
            // Derivations.
            assert_ne!(lock(suite, &[&key]).unwrap(), lock(other, &[&key]).unwrap());
            assert_ne!(
                granted_pair_key(suite, &key, &owner, &reader, 0),
                granted_pair_key(other, &key, &owner, &reader, 0)
            );
            assert_ne!(Delivery::rkey(suite, &key, &owner), Delivery::rkey(other, &key, &owner));
            // A delivery record, through its JSON form.
            let delivery = Delivery { keys: vec![KeyEntry { kind: kind::CIRCLE, key: [9; 32] }] };
            let (rkey, record) = delivery.seal(&ns(), suite, &key, &owner, &mut OsRng).unwrap();
            let json = Record::Delivery(record).to_json(&ns());
            assert_eq!(json["suite"], suite.byte());
            let Record::Delivery(mut read) = Record::from_json(&ns(), &nsid::delivery(), &json).unwrap() else {
                unreachable!()
            };
            assert_eq!(Delivery::open(&ns(), &read, &key, &owner, &rkey).unwrap(), delivery);
            // The same bytes relabelled as the other suite do not open.
            read.suite = other;
            assert!(Delivery::open(&ns(), &read, &key, &owner, &rkey).is_err());
        }
    }

    /// Rebuilds the index of `did` from what the host holds, adds `extra`,
    /// and writes it with a new head signed by `sk`.
    fn add_and_sign(
        host: &MemoryHost,
        did: &str,
        sk: &SigningKey,
        counter: u64,
        extra: (String, String, Record),
        head: impl FnOnce(Head, &Index) -> Head,
    ) {
        let repo = host.repo(did);
        let mut index = Index::default();
        let collections = [nsid::key(), nsid::keyring(), nsid::grant(), nsid::delivery(), nsid::sealed()];
        for collection in collections {
            for (rkey, json) in host.list_records(did, &collection).unwrap() {
                index.put(&collection, &rkey, Record::from_json(&ns(), &collection, &json).unwrap().hash(SUITE));
            }
        }
        let (collection, rkey, record) = extra;
        index.put(&collection, &rkey, record.hash(SUITE));
        let blob = repo.upload_blob(&index.to_bytes()).unwrap();
        let signed = head(Head::create(sk, counter, did, &index, Some(blob), &mut OsRng), &index);
        repo.apply_writes(
            &[
                Write::Create { collection, rkey, value: record.to_json(&ns()) },
                Write::Update {
                    collection: nsid::head(),
                    rkey: "self".into(),
                    value: Record::Head(signed).to_json(&ns()),
                },
            ],
            None,
        )
        .unwrap();
    }

    /// The owner's signing key and the next head counter, from its keyring.
    fn signer(owner: &TestOwner) -> (SigningKey, u64) {
        let own = owner.keyring().own.as_ref().unwrap();
        (SigningKey::from_seed(own.signing_seed.0), own.head_counter + 1)
    }

    /// While an owner moves from one suite to the next, a Veil holds sealed
    /// records of both. A reader opens each with its own suite's algorithms.
    #[test]
    fn a_reader_opens_records_of_two_suites_in_one_veil() {
        let (one, two) = suites();
        // This test writes with suite 1 and adds a record of the other.
        let other = if SUITE == one { two } else { one };
        let host = MemoryHost::new();
        let (a, mut b, _) = veil_with_a_reader(&host);
        let circle_key = a.keyring().audiences[0].key.0;
        let (root, collection, rkey) = (a.root(), nsid::sealed(), "2222222222222222222222222a".to_string());
        let position =
            Position { suite: other, author: &root, collection: &collection, rkey: &rkey, part: Part::Record };
        let sealed =
            seal_content(&lock(other, &[&circle_key]).unwrap(), &position, b"under the other suite", &mut OsRng);
        let record = Record::Sealed(SealedRecord { suite: other, sealed: sealed.unwrap(), blobs: vec![] });
        let (sk, counter) = signer(&a);
        add_and_sign(&host, "did:plc:a", &sk, counter, (collection, rkey, record), |head, _| head);

        let o = open(&host, &mut b, Target::Address(a.address())).unwrap();
        let mut read: Vec<(u8, String)> =
            o.records.iter().map(|r| (r.suite.byte(), String::from_utf8(r.content.to_vec()).unwrap())).collect();
        read.sort();
        let mut expected =
            vec![(SUITE.byte(), "under the active suite".to_string()), (other.byte(), "under the other suite".into())];
        expected.sort();
        assert_eq!(read, expected);
        assert_eq!(o.suite, SUITE);
    }

    /// A head must be of its key record's suite, even if its signature
    /// verifies under the other one. The identity commits to the key record's
    /// suite, so this keeps a Veil's signed frame on that suite. Without it, a
    /// host that could forge under any one suite a reader still has could
    /// present a head under that suite.
    #[test]
    fn a_head_of_another_suite_than_the_key_record_is_refused() {
        let (one, two) = suites();
        let other = if SUITE == one { two } else { one };
        let host = MemoryHost::new();
        let (a, mut b, _) = veil_with_a_reader(&host);
        let (sk, counter) = signer(&a);
        let link = Record::Link(veil_pds_core::link::LinkRecord::Acknowledgement { account: "did:plc:x".into() });
        // The two test suites share a signature scheme, so the owner's own key
        // can stand in for a forger: it signs a head that is valid in every
        // way under the other suite.
        add_and_sign(&host, "did:plc:a", &sk, counter, (nsid::link(), "x".into(), link), |mut head, index| {
            let mut other_index = Index::default();
            for path in index.entries.keys() {
                let json = host.get_record("did:plc:a", &path.collection, &path.rkey).unwrap();
                let record = match json {
                    Some(json) => Record::from_json(&ns(), &path.collection, &json).unwrap(),
                    None => {
                        Record::Link(veil_pds_core::link::LinkRecord::Acknowledgement { account: "did:plc:x".into() })
                    }
                };
                other_index.put(&path.collection, &path.rkey, record.hash(other));
            }
            let blob = host.repo("did:plc:a").upload_blob(&other_index.to_bytes()).unwrap();
            head.suite = other;
            head.identity = sk.verification_key().identity(other);
            head.index_hash = other_index.hash(other);
            head.index_blob = Some(blob);
            head.signature = Vec::new();
            // The signed bytes are the canonical bytes without the signature,
            // which is written last with a 4-byte length.
            let mut message = head.canonical();
            message.truncate(message.len() - 4);
            head.signature = sk.sign(label::SIG_HEAD, &message, &mut OsRng);
            // It does verify under the other suite.
            head.verify(sk.verification_key(), 0).unwrap();
            head
        });
        match open(&host, &mut b, Target::Address(a.address())) {
            Err(ClientError::Invalid(why)) => assert!(why.contains("the head is of suite"), "{why}"),
            other => panic!("expected a suite mismatch, got {:?}", other.err()),
        }
        assert!(fetch_reader_key(&host, &ns(), &a.address()).is_err());
    }

    /// The suite an identity belongs to is part of what names a Veil. The suite
    /// byte is hashed into the identity, so the same identity as a key of
    /// another suite can only be a forgery made with that suite's hash. A
    /// reader refuses it at first contact, where the suite comes from the
    /// address, and afterwards, where it comes from the keyring.
    #[test]
    fn an_identity_is_refused_as_a_key_of_another_suite() {
        let (one, two) = suites();
        let other = if SUITE == one { two } else { one };
        let host = MemoryHost::new();
        let (a, mut b, _) = veil_with_a_reader(&host);
        let mismatch = Error::SuiteMismatch { expected: other.byte(), found: SUITE.byte() };
        let refused = |r: Result<Opened>| matches!(r, Err(ClientError::Core(e)) if e == mismatch);

        // First contact, from an address that gives the Veil's identity as an
        // identity of the other suite.
        let address = Address::new(other, a.identity(), Some("did:plc:a".into()));
        assert_eq!(Address::parse(&address.to_string()).unwrap(), address);
        assert_ne!(address.to_string(), a.address().to_string());
        assert!(matches!(fetch_reader_key(&host, &ns(), &address), Err(ClientError::Core(e)) if e == mismatch));
        let mut c = veil(&host, "did:plc:c");
        assert!(refused(open(&host, &mut c, Target::Address(address))));
        assert!(c.keyring().veil(&a.identity()).is_none(), "nothing is pinned from a refused key record");

        // Later visits, by a reader whose keyring pinned it under the other suite.
        open(&host, &mut b, Target::Address(a.address())).unwrap();
        b.reader_parts().0.veil_mut(&a.identity()).suite = Some(other.byte());
        assert!(refused(open(&host, &mut b, Target::Address(a.address()))));
        assert!(refused(open(&host, &mut b, Target::Pinned(a.identity()))));
        assert!(refused(open(&host, &mut b, Target::UnverifiedDid("did:plc:a".into()))));
        b.reader_parts().0.veil_mut(&a.identity()).suite = Some(SUITE.byte());
        open(&host, &mut b, Target::Pinned(a.identity())).unwrap();
    }

    /// A succession can lead from a key of one suite to a key of another: each
    /// key in the chain carries its suite, is hashed with that suite's hash,
    /// and signs with that suite's scheme. Nothing makes such a succession
    /// yet. This is the format a later release needs in order to move a Veil
    /// to a new suite without losing the readers who pinned it.
    #[test]
    fn a_succession_chain_can_cross_suites() {
        let (one, two) = suites();
        let other = if SUITE == one { two } else { one };
        let (old_sk, new_sk) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let dk = DecryptionKey::generate(&mut OsRng);
        // The old key is a key of the other suite. The two test suites share
        // a signature scheme, so `sign` makes that suite's signature.
        let old_id = old_sk.verification_key().identity(other);
        let new_id = new_sk.identity();
        assert_ne!(old_id, old_sk.identity(), "one key is a different identity under each suite");
        let link = |own: SuiteId, next: SuiteId| Predecessor {
            suite: own,
            verification_key: old_sk.verification_key().0.clone(),
            signature: old_sk.sign(
                label::SIG_SUCCESSION,
                &succession_message(own, next, &new_sk.verification_key().0),
                &mut OsRng,
            ),
        };
        let record_with =
            |link: Predecessor| KeyRecord::create(&new_sk, dk.encryption_key(), 0, vec![link], &mut OsRng);
        let record = record_with(link(other, SUITE));
        record.verify_self().unwrap();
        assert_eq!((record.root_identity(), record.identity()), (old_id, new_id));
        let json = Record::Key(record.clone()).to_json(&ns());
        assert_eq!(json["predecessors"][0]["suite"], other.byte());
        assert_eq!(Record::from_json(&ns(), &nsid::key(), &json).unwrap(), Record::Key(record.clone()));

        // A reader who pinned the old identity, under its suite, follows the
        // succession to the new one.
        let followed = record.verify_against(&old_id, Some(other)).unwrap();
        assert_eq!((followed.identity, followed.suite, followed.root), (new_id, SUITE, old_id));
        assert_eq!(followed.successions, vec![Succession { from: old_id, to: new_id }]);
        assert!(record.verify_against(&new_id, Some(SUITE)).unwrap().successions.is_empty());

        // Each identity only as a key of its own suite.
        let as_suite = |id, suite: SuiteId| record.verify_against(id, Some(suite)).err();
        assert_eq!(
            as_suite(&old_id, SUITE),
            Some(Error::SuiteMismatch { expected: SUITE.byte(), found: other.byte() })
        );
        assert_eq!(
            as_suite(&new_id, other),
            Some(Error::SuiteMismatch { expected: other.byte(), found: SUITE.byte() })
        );
        assert_eq!(record.verify_against(&old_sk.identity(), None).err(), Some(Error::IdentityMismatch));

        // The old key signed its own suite and its successor's. A record that
        // gives either differently does not verify, although the record's own
        // signature is good.
        let mut relabelled = link(other, SUITE);
        relabelled.suite = SUITE;
        assert_eq!(record_with(relabelled).verify_self(), Err(Error::BadSignature));
        assert_eq!(record_with(link(other, other)).verify_self(), Err(Error::BadSignature));
        assert_eq!(record_with(link(SUITE, SUITE)).verify_self(), Ok(()));
    }

    /// An owner grants only to readers whose keys are of the suite it writes.
    #[test]
    fn a_grant_to_a_reader_of_another_suite_is_refused() {
        let (one, two) = suites();
        let other = if SUITE == one { two } else { one };
        let host = MemoryHost::new();
        let (mut a, b, _) = veil_with_a_reader(&host);
        let mut key = fetch_reader_key(&host, &ns(), &b.address()).unwrap();
        assert_eq!(key.suite, SUITE);
        key.suite = other;
        key.id = Identity([5; 48]);
        let error = a.add_reader(&key).unwrap_err();
        assert!(error.to_string().contains("grants only to suite"), "{error}");
    }
}
