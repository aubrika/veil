//! Swapping the suite.
//!
//! Three ways to run this file:
//!
//! - `cargo test`: one suite. The rule that keeps algorithms in `suite/`, and
//!   what happens to a suite byte this build does not have.
//! - `cargo test -p veil-tests --features swap-read --test swap`: veil-core's
//!   test-only second suite is compiled in beside suite 1, and one build
//!   reads both.
//! - `cargo test -p veil-tests --features swap --test swap --test flows
//!   --test review`: the second suite is the active one, and every flow runs
//!   on it unchanged.

use std::path::Path;
use veil_client::reader::fetch_reader_key;
use veil_client::*;
use veil_core::delivery::kind;
use veil_core::keyring::KdfParams;
use veil_core::record::Record;
use veil_core::{Error, OsRng, SUITE, SuiteId, nsid};
use veil_tests::memory::{MemoryHost, MemoryRepo};

type TestOwner = Owner<MemoryRepo, OsRng>;

/// Creates a Veil in a new repository on `host`, with its keyring in the Veil.
fn veil(host: &MemoryHost, did: &str) -> TestOwner {
    let store = KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap();
    Owner::create(host.create_repo(did), OsRng, store).unwrap()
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
    let key = fetch_reader_key(host, &b.address()).unwrap();
    a.add_reader(&key).unwrap();
    a.admit(&key.id, circle, Tie::Grant).unwrap();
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
/// into an algorithm crate outside `veil-core/src/suite/`.
#[test]
fn no_algorithm_crate_is_used_outside_the_suite_directory() {
    assert_eq!(algorithm_crate_in("use sha2::{Digest, Sha384};"), Some("sha2"));
    assert_eq!(algorithm_crate_in("let k = ::hkdf::Hkdf::<X>::new(a, b);"), Some("hkdf"));
    assert_eq!(algorithm_crate_in("use crate::kdf::{hash, label}; // not hkdf::"), None);
    assert_eq!(algorithm_crate_in("use crate::suite::backends::password::argon2id;"), None);

    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let suite_dir = crates.join("veil-core/src/suite");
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
    let manifest = std::fs::read_to_string(crates.join("veil-client/Cargo.toml")).unwrap();
    for name in ALGORITHM_CRATES {
        let package = name.replace('_', "-");
        assert!(!manifest.lines().any(|l| l.starts_with(&package)), "veil-client depends on {package}");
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
    assert_eq!(SUITE, veil_core::SUITE_1);
    #[cfg(feature = "swap")]
    assert!(SUITE.byte() >= veil_core::suite::FIRST_TEST_SUITE);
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
        assert_eq!(Record::from_json(collection, &other), Err(Error::UnsupportedSuite(UNKNOWN)), "{collection}");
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

/// A reader pins a Veil's suite with its identity, and refuses the Veil under
/// any other. The suite byte is hashed into the identity, so only a forgery
/// under another suite's hash could present the same identity there.
#[test]
fn a_pinned_veil_is_refused_under_another_suite() {
    let host = MemoryHost::new();
    let (a, mut b, _) = veil_with_a_reader(&host);
    open(&host, &mut b, Target::Address(a.address())).unwrap();
    let (keyring, _) = b.reader_parts();
    assert_eq!(keyring.veil(&a.identity()).unwrap().suite, Some(SUITE.byte()));

    // As if the Veil had been pinned under another suite than it is served
    // under now.
    let elsewhere = SUITE.byte() ^ 0x40;
    keyring.veil_mut(&a.identity()).suite = Some(elsewhere);
    match open(&host, &mut b, Target::Address(a.address())) {
        Err(ClientError::SuiteChanged { pinned, served }) => assert_eq!((pinned, served), (elsewhere, SUITE.byte())),
        other => panic!("expected SuiteChanged, got {:?}", other.err()),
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
    use veil_client::host::{Host, Repo, Write};
    use veil_core::delivery::{Delivery, KeyEntry};
    use veil_core::head::{Head, Index};
    use veil_core::kdf::label;
    use veil_core::keys::SigningKey;
    use veil_core::lock::lock;
    use veil_core::pair::granted_pair_key;
    use veil_core::seal::{Part, Position, SealedBox};
    use veil_core::sealed::{SealedRecord, seal_content};
    use veil_core::suite::fusebox::{Cnsa2, SwapTest};
    use veil_core::suite::{AeadAlg, Suite};
    use veil_core::{Identity, SUITE_1};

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
        assert_ne!(veil_core::kdf::hash(one, &[b"x"]), veil_core::kdf::hash(two, &[b"x"]));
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
            let (rkey, record) = delivery.seal(suite, &key, &owner, &mut OsRng).unwrap();
            let json = Record::Delivery(record).to_json();
            assert_eq!(json["suite"], suite.byte());
            let Record::Delivery(mut read) = Record::from_json(&nsid::delivery(), &json).unwrap() else {
                unreachable!()
            };
            assert_eq!(Delivery::open(&read, &key, &owner, &rkey).unwrap(), delivery);
            // The same bytes relabelled as the other suite do not open.
            read.suite = other;
            assert!(Delivery::open(&read, &key, &owner, &rkey).is_err());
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
                index.put(&collection, &rkey, Record::from_json(&collection, &json).unwrap().hash(SUITE));
            }
        }
        let (collection, rkey, record) = extra;
        index.put(&collection, &rkey, record.hash(SUITE));
        let blob = repo.upload_blob(&index.to_bytes()).unwrap();
        let signed = head(Head::create(sk, counter, did, &index, Some(blob), &mut OsRng), &index);
        repo.apply_writes(
            &[
                Write::Create { collection, rkey, value: record.to_json() },
                Write::Update { collection: nsid::head(), rkey: "self".into(), value: Record::Head(signed).to_json() },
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
        let link = Record::Link(veil_core::link::LinkRecord::Acknowledgement { account: "did:plc:x".into() });
        // The two test suites share a signature scheme, so the owner's own key
        // can stand in for a forger: it signs a head that is valid in every
        // way under the other suite.
        add_and_sign(&host, "did:plc:a", &sk, counter, (nsid::link(), "x".into(), link), |mut head, index| {
            let mut other_index = Index::default();
            for path in index.entries.keys() {
                let json = host.get_record("did:plc:a", &path.collection, &path.rkey).unwrap();
                let record = match json {
                    Some(json) => Record::from_json(&path.collection, &json).unwrap(),
                    None => Record::Link(veil_core::link::LinkRecord::Acknowledgement { account: "did:plc:x".into() }),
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
        assert!(fetch_reader_key(&host, &a.address()).is_err());
    }

    /// An owner grants only to readers whose keys are of the suite it writes.
    #[test]
    fn a_grant_to_a_reader_of_another_suite_is_refused() {
        let (one, two) = suites();
        let other = if SUITE == one { two } else { one };
        let host = MemoryHost::new();
        let (mut a, b, _) = veil_with_a_reader(&host);
        let mut key = fetch_reader_key(&host, &b.address()).unwrap();
        assert_eq!(key.suite, SUITE);
        key.suite = other;
        key.id = Identity([5; 48]);
        let error = a.add_reader(&key).unwrap_err();
        assert!(error.to_string().contains("grants only to suite"), "{error}");
    }
}
