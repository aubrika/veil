//! What a reader remembers between visits, against a host that lies.
//!
//! From two reports against 1.0.1: a DID's pin was looked up by the identity
//! the host served, and a visit that failed still moved the head counter.

use veil_pds_client::*;
use veil_pds_core::keyring::{KdfParams, Keyring};
use veil_pds_core::keys::DecryptionKey;
use veil_pds_core::{Error, OsRng};
use veil_tests::memory::{MemoryHost, MemoryRepo};
use veil_tests::{ns, nsid};

type TestOwner = Owner<MemoryRepo, OsRng>;
const A: &str = "did:plc:a";

fn veil(host: &MemoryHost, did: &str) -> TestOwner {
    let store = KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap();
    Owner::create(&ns(), host.create_repo(did), OsRng, store).unwrap()
}

fn reader() -> (Keyring, Me) {
    (Keyring::new(), Me::bare(DecryptionKey::generate(&mut OsRng)))
}

fn by_did(host: &MemoryHost, keyring: &mut Keyring, me: &Me) -> Result<Opened> {
    open_veil(host, keyring, me, &Target::UnverifiedDid(A.into()), &OpenOptions::default())
}

#[test]
fn a_did_opened_before_does_not_open_as_another_veil() {
    let host = MemoryHost::new();
    let (a, m) = (veil(&host, A), veil(&host, "did:plc:m"));
    let honest = host.snapshot(A);
    let (mut keyring, me) = reader();
    by_did(&host, &mut keyring, &me).unwrap();

    // A Veil the reader has never seen.
    host.replace(A, host.snapshot("did:plc:m"));
    let before = keyring.clone();
    assert!(matches!(by_did(&host, &mut keyring, &me), Err(ClientError::WrongVeil)));
    assert_eq!(keyring, before, "a refused visit changes nothing");

    // A Veil the reader knows, from somewhere else.
    open_veil(&host, &mut keyring, &me, &Target::Address(m.address()), &OpenOptions::default()).unwrap();
    assert!(matches!(by_did(&host, &mut keyring, &me), Err(ClientError::WrongVeil)));

    host.replace(A, honest);
    assert_eq!(by_did(&host, &mut keyring, &me).unwrap().identity, a.identity());
}

#[test]
fn a_did_follows_a_succession_and_not_back() {
    let host = MemoryHost::new();
    let mut a = veil(&host, A);
    let old = host.snapshot(A);
    let (mut keyring, me) = reader();
    by_did(&host, &mut keyring, &me).unwrap();
    a.succeed_signing_key().unwrap();
    a.commit().unwrap();
    assert_eq!(by_did(&host, &mut keyring, &me).unwrap().identity, a.identity());
    host.replace(A, old);
    assert!(by_did(&host, &mut keyring, &me).is_err());
}

/// An owner who starts again at the same DID has a new identity, which only
/// an address can vouch for. After that the DID opens it.
#[test]
fn a_new_veil_at_a_known_did_needs_its_address() {
    let host = MemoryHost::new();
    veil(&host, A);
    let (mut keyring, me) = reader();
    by_did(&host, &mut keyring, &me).unwrap();
    let new = veil(&host, "did:plc:new");
    host.replace(A, host.snapshot("did:plc:new"));
    assert!(matches!(by_did(&host, &mut keyring, &me), Err(ClientError::WrongVeil)));
    let mut address = new.address();
    address.locator = Some(A.into());
    open_veil(&host, &mut keyring, &me, &Target::Address(address), &OpenOptions::default()).unwrap();
    assert_eq!(by_did(&host, &mut keyring, &me).unwrap().identity, new.identity());
}

/// A host serves the current head beside a replaced key record. No visit may
/// hand out the replaced encryption key, however often it is tried.
#[test]
fn a_replaced_encryption_key_is_refused_on_every_visit() {
    let host = MemoryHost::new();
    let mut a = veil(&host, A);
    let (mut keyring, me) = reader();
    let quick = OpenOptions { stop_if_unchanged: true, ..Default::default() };
    let target = Target::Address(a.address());
    let path = (nsid::key(), "self".to_string());
    let replaced = host.snapshot(A).records[&path].clone();
    let old = open_veil(&host, &mut keyring, &me, &target, &quick).unwrap().reader_key().encryption_key;
    a.rotate_encryption_key().unwrap();
    a.commit().unwrap();
    let honest = host.snapshot(A);
    let mut mixed = honest.clone();
    mixed.records.insert(path, replaced);
    host.replace(A, mixed);

    let before = keyring.clone();
    for _ in 0..3 {
        let result = open_veil(&host, &mut keyring, &me, &target, &quick);
        assert!(matches!(result, Err(ClientError::Core(Error::NotInIndex(_)))));
        assert_eq!(keyring, before);
    }
    // A keyring that 1.0.1 left with the new counter and the old key record.
    let mut poisoned = keyring.clone();
    let counter = a.keyring().own.as_ref().unwrap().head_counter;
    poisoned.veil_mut(&a.identity()).head_counter = counter;
    assert!(open_veil(&host, &mut poisoned, &me, &target, &quick).is_err());

    host.replace(A, honest);
    let opened = open_veil(&host, &mut keyring, &me, &target, &quick).unwrap();
    assert!(!opened.unchanged, "the refused visits did not count as seeing this head");
    assert_ne!(opened.reader_key().encryption_key, old);
}
