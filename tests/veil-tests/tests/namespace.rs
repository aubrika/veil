//! The namespace of a Veil's collections.
//!
//! The caller chooses it, as a `Namespace` given to the owner and to every
//! reader. The other tests all run in the placeholder namespace. These run a
//! Veil in another one, beside a reader whose own Veil is in the placeholder,
//! and check that a Veil cannot be moved or read across namespaces.

use veil_pds_client::host::{Repo, Write};
use veil_pds_client::reader::{LinkStatus, check_link, fetch_reader_key};
use veil_pds_client::*;
use veil_pds_core::delivery::{Delivery, KeyEntry, kind};
use veil_pds_core::keyring::{KdfParams, Keyring, KeyringRecord};
use veil_pds_core::record::Record;
use veil_pds_core::{Address, Error, Identity, Namespace, OsRng, SUITE};
use veil_tests::memory::{MemoryHost, MemoryRepo};
use veil_tests::ns;

type TestOwner = Owner<MemoryRepo, OsRng>;

/// A namespace that is not the placeholder.
fn other() -> Namespace {
    Namespace::new("social.example-app.veil").unwrap()
}

/// Creates a Veil in namespace `ns`, in a new repository on `host`.
fn veil_in(host: &MemoryHost, ns: &Namespace, did: &str) -> TestOwner {
    let store = KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap();
    Owner::create(ns, host.create_repo(did), OsRng, store).unwrap()
}

/// Opens `target` in namespace `ns` as `reader`.
fn open_in(host: &MemoryHost, ns: &Namespace, reader: &mut TestOwner, target: Target) -> Result<Opened> {
    let (keyring, me) = reader.reader_parts();
    open_veil(host, keyring, &me, &target, &OpenOptions::in_namespace(ns))
}

fn contents(o: &Opened) -> Vec<String> {
    let mut v: Vec<String> = o.records.iter().map(|r| String::from_utf8(r.content.to_vec()).unwrap()).collect();
    v.sort();
    v
}

/// A Veil in `there` at `did:plc:a`, with one reader whose own Veil is in the
/// placeholder namespace at `did:plc:b`, and one post with a blob.
fn veil_and_reader(host: &MemoryHost, there: &Namespace) -> (TestOwner, TestOwner, AudienceId) {
    let mut a = veil_in(host, there, "did:plc:a");
    let b = veil_in(host, &ns(), "did:plc:b");
    // The reader's key record is in the reader's namespace, not the owner's.
    let key = fetch_reader_key(host, &ns(), &b.address()).unwrap();
    a.add_reader(&key).unwrap();
    let circle = a.create_audience(kind::CIRCLE, "friends");
    a.admit(&key.id, circle, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"for the circle", &[b"a blob"]).unwrap();
    a.commit().unwrap();
    (a, b, circle)
}

#[test]
fn a_veil_lives_wholly_in_the_namespace_it_was_created_in() {
    let host = MemoryHost::new();
    let there = other();
    let (mut a, mut b, circle) = veil_and_reader(&host, &there);
    assert_eq!(a.namespace(), &there);

    // Every record is in a collection of that namespace, and says so.
    let records = host.snapshot("did:plc:a").records;
    let mut collections: Vec<&str> = records.keys().map(|(collection, _)| collection.as_str()).collect();
    collections.dedup();
    assert_eq!(collections.len(), 6, "key, head, grant, delivery, sealed and keyring: {collections:?}");
    for ((collection, _), value) in &records {
        assert!(there.all().contains(collection), "{collection}");
        assert_eq!(value["$type"], collection.as_str());
    }

    // A reader opens it there, and finds nothing in the placeholder namespace.
    let o = open_in(&host, &there, &mut b, Target::Address(a.address())).unwrap();
    assert_eq!(contents(&o), ["for the circle"]);
    assert_eq!(o.namespace, there);
    assert_eq!(&o.blob(&host, &o.records[0], 0).unwrap()[..], b"a blob");
    assert!(matches!(open_in(&host, &ns(), &mut b, Target::Address(a.address())), Err(ClientError::NotFound(_))));
    assert!(matches!(open_in(&host, &ns(), &mut b, Target::Pinned(a.identity())), Err(ClientError::NotFound(_))));
    assert!(matches!(fetch_reader_key(&host, &ns(), &a.address()), Err(ClientError::NotFound(_))));
    // The failed visits changed nothing the reader had pinned.
    assert_eq!(contents(&open_in(&host, &there, &mut b, Target::Pinned(a.identity())).unwrap()), ["for the circle"]);

    // A link from another account, and its acknowledgement, are in it too.
    let social = host.create_repo("did:plc:social");
    a.link_public(&social).unwrap();
    a.commit().unwrap();
    assert!(host.snapshot("did:plc:social").records.contains_key(&(there.link(), "self".into())));
    let (keyring, me) = b.reader_parts();
    assert_eq!(
        check_link(&host, &there, keyring, &me, "did:plc:social", None).unwrap(),
        LinkStatus::Confirmed(a.address())
    );
    assert_eq!(check_link(&host, &ns(), keyring, &me, "did:plc:social", None).unwrap(), LinkStatus::None);

    // The owner comes back to it from a saved keyring, and from nothing but
    // the passphrase. Neither finds it in another namespace.
    let saved: Keyring = a.keyring().clone();
    let repo = || host.repo("did:plc:a");
    let store = |ns: &Namespace| KeyringStore::from_repo(ns, &repo(), &a.identity(), b"pass");
    assert!(matches!(store(&ns()), Err(ClientError::NotFound(_))));
    let mut loaded = Owner::load(&there, repo(), OsRng, saved, store(&there).unwrap()).unwrap();
    loaded.publish(&[KeyRef::Audience(circle)], b"from a loaded keyring", &[]).unwrap();
    loaded.commit().unwrap();
    assert!(matches!(Owner::restore(&ns(), repo(), OsRng, &a.identity(), b"pass"), Err(ClientError::NotFound(_))));
    let (mut restored, audiences) = Owner::restore(&there, repo(), OsRng, &a.identity(), b"pass").unwrap();
    assert_eq!(restored.namespace(), &there);
    let confirmed: Vec<_> = audiences.iter().map(|s| (s.id, s.members.clone())).collect();
    restored.finish_restore(&confirmed).unwrap();
    restored.commit().unwrap();
    assert_eq!(
        contents(&open_in(&host, &there, &mut b, Target::Pinned(a.identity())).unwrap()),
        ["for the circle", "from a loaded keyring"]
    );
    assert!(host.snapshot("did:plc:a").records.keys().all(|(collection, _)| there.all().contains(collection)));
}

/// A host cannot serve a Veil under another namespace. The head signs an
/// index that lists every record under its collection name, so a copy of the
/// records under other collection names is not the Veil the head covers.
#[test]
fn a_veil_copied_into_another_namespace_is_refused() {
    let host = MemoryHost::new();
    let (here, there) = (ns(), other());
    let (a, mut b, _) = veil_and_reader(&host, &here);

    // A mirror of the repository, with every record also written under the
    // other namespace's collection names and `$type`s.
    host.mirror("did:plc:a", "did:plc:copy");
    let moved: Vec<Write> = host
        .snapshot("did:plc:a")
        .records
        .into_iter()
        .map(|((collection, rkey), mut value)| {
            let collection = collection.replace(here.as_str(), there.as_str());
            value["$type"] = collection.clone().into();
            Write::Create { collection, rkey, value }
        })
        .collect();
    assert_eq!(moved.len(), host.snapshot("did:plc:a").records.len());
    host.repo("did:plc:copy").apply_writes(&moved, None).unwrap();

    let copy = Address::new(SUITE, a.identity(), Some("did:plc:copy".into()));
    // As a mirror in the namespace it was written in, it opens.
    assert_eq!(contents(&open_in(&host, &here, &mut b, Target::Address(copy.clone())).unwrap()), ["for the circle"]);
    // In the other namespace every record parses and every signature is
    // good, and the head does not cover them.
    let mut c = veil_in(&host, &here, "did:plc:c");
    for reader in [&mut b, &mut c] {
        match open_in(&host, &there, reader, Target::Address(copy.clone())) {
            Err(ClientError::Core(Error::NotInIndex(path))) => assert!(path.starts_with(&there.key()), "{path}"),
            other => panic!("expected NotInIndex, got {:?}", other.err()),
        }
    }
    assert!(matches!(fetch_reader_key(&host, &there, &copy), Err(ClientError::Core(Error::NotInIndex(_)))));
    assert!(matches!(
        Owner::restore(&there, host.repo("did:plc:copy"), OsRng, &a.identity(), b"pass"),
        Err(ClientError::Core(Error::NotInIndex(_)))
    ));
}

/// The collection name is in the associated data of everything sealed, and a
/// record's JSON names its collection. Nothing made for one namespace opens
/// or parses as a record of another.
#[test]
fn what_is_sealed_in_one_namespace_does_not_open_in_another() {
    let (here, there) = (ns(), other());
    let owner = Identity([1; 48]);
    let key = [7u8; 32];

    let delivery = Delivery { keys: vec![KeyEntry { kind: kind::CIRCLE, key: [9; 32] }] };
    let (rkey, record) = delivery.seal(&here, SUITE, &key, &owner, &mut OsRng).unwrap();
    assert_eq!(Delivery::open(&here, &record, &key, &owner, &rkey).unwrap(), delivery);
    assert_eq!(Delivery::open(&there, &record, &key, &owner, &rkey), Err(Error::Decrypt));

    let keyring = Keyring::new();
    let kdf = KdfParams::insecure_fast(&mut OsRng);
    let sealed = KeyringRecord::seal(&here, &keyring, &key, kdf, &owner, &mut OsRng).unwrap();
    assert_eq!(sealed.open(&here, &key, &owner).unwrap(), keyring);
    assert_eq!(sealed.open(&there, &key, &owner), Err(Error::Decrypt));

    let record = Record::Delivery(record);
    assert_eq!(record.collection(&there), "social.example-app.veil.delivery");
    let json = record.to_json(&here);
    assert_eq!(json["$type"], here.delivery());
    assert_eq!(Record::from_json(&here, &here.delivery(), &json).unwrap(), record);
    assert_eq!(Record::from_json(&there, &there.delivery(), &json), Err(Error::Malformed("record $type")));
    assert_eq!(Record::from_json(&there, &here.delivery(), &json), Err(Error::Malformed("not a Veil collection")));
}
