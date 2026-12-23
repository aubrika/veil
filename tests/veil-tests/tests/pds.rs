//! Against a real, unmodified reference PDS. Start one with
//! `tests/pds` (see its README), then:
//!
//!   VEIL_PDS_URL=http://localhost:PORT cargo test -p veil-tests --test pds -- --ignored --test-threads 1

use veil_pds_client::host::{Host, Repo, Write};
use veil_pds_client::reader::fetch_reader_key;
use veil_pds_client::xrpc::{XrpcHost, XrpcRepo, random_handle};
use veil_pds_client::*;
use veil_pds_core::OsRng;
use veil_pds_core::delivery::kind;
use veil_pds_core::keyring::{KdfParams, Keyring};
use veil_pds_core::keys::DecryptionKey;
use veil_tests::{ns, nsid};

/// The password of every account these tests create.
const PASSWORD: &str = "password-for-tests";

fn url() -> String {
    std::env::var("VEIL_PDS_URL").expect("set VEIL_PDS_URL to a running PDS")
}

/// Creates a new account on the PDS with a random handle.
fn account() -> XrpcRepo {
    let handle = random_handle(&mut OsRng, "test");
    let email = format!("{}@example.invalid", handle.split('.').next().unwrap());
    XrpcHost::new(&url()).create_account(&handle, &email, PASSWORD, None).unwrap()
}

/// A keyring store with a fast, insecure KDF, so that tests run quickly.
fn store() -> KeyringStore {
    KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap()
}

#[test]
#[ignore]
fn end_to_end_on_a_real_pds() {
    let host = XrpcHost::new(&url());
    let mut a = Owner::create(&ns(), account(), OsRng, store()).unwrap();
    let mut b = Owner::create(&ns(), account(), OsRng, store()).unwrap();
    let circle = a.create_audience(kind::CIRCLE, "friends");
    let rk = fetch_reader_key(&host, &ns(), &b.address()).unwrap();
    a.add_reader(&rk).unwrap();
    a.admit(&rk.id, circle, AdmissionReason::Grant).unwrap();
    let photo = vec![0xabu8; 100_000];
    let rkey = a.publish(&[KeyRef::Audience(circle)], b"hello from a real PDS", &[&photo]).unwrap();
    a.commit().unwrap();

    // Records survive the PDS's round trip from JSON to DAG-CBOR and back
    // unchanged, so every hash matches the signed index.
    let (kr, me) = b.reader_parts();
    let o = open_veil(&host, kr, &me, &Target::Address(a.address()), &OpenOptions::default()).unwrap();
    assert!(o.withheld.is_empty() && o.uncovered.is_empty(), "{:?} {:?}", o.withheld, o.uncovered);
    assert_eq!(o.records.len(), 1);
    assert_eq!(&o.records[0].content[..], b"hello from a real PDS");
    assert_eq!(&o.blob(&host, &o.records[0], 0).unwrap()[..], &photo[..]);
    let old_blob = o.records[0].blobs[0].blob.cid.clone();

    // Removing B seals the record and its blob again, and the PDS deletes the
    // old blob.
    a.remove(&rk.id, circle).unwrap();
    a.commit().unwrap();
    let o = open_veil(&host, kr, &me, &Target::Address(a.address()), &OpenOptions::default()).unwrap();
    assert!(o.records.is_empty());
    // The PDS may delete the blob after the write returns, so wait for up to
    // five seconds.
    let mut gone = false;
    for _ in 0..20 {
        if host.get_blob(&a.repo().did(), &old_blob).is_err() {
            gone = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(gone, "the PDS still serves a blob no record references");
    let record = a.read(&rkey).unwrap();
    assert_eq!(&record.content[..], b"hello from a real PDS");
    assert_eq!(&record.blobs[0][..], &photo[..]);
}

#[test]
#[ignore]
fn apply_writes_is_atomic() {
    let a = Owner::create(&ns(), account(), OsRng, store()).unwrap();
    let repo = a.repo();
    let probe = veil_pds_core::record::Record::Link(veil_pds_core::link::LinkRecord::Acknowledgement {
        account: "did:plc:probe".into(),
    });
    let head = repo.get_record(&repo.did(), &nsid::head(), "self").unwrap().unwrap();
    let result = repo.apply_writes(
        &[
            Write::Create { collection: nsid::link(), rkey: "probe".into(), value: probe.to_json(&ns()) },
            // Fails: the head already exists.
            Write::Create { collection: nsid::head(), rkey: "self".into(), value: head },
        ],
        None,
    );
    assert!(result.is_err());
    assert!(
        repo.get_record(&repo.did(), &nsid::link(), "probe").unwrap().is_none(),
        "first write of a failed batch was applied"
    );
}

#[test]
#[ignore]
fn swap_commit_detects_another_writer() {
    let mut a = Owner::create(&ns(), account(), OsRng, KeyringStore::Elsewhere).unwrap();
    let kr = a.keyring().clone();
    let did = a.repo().did();
    let circle1 = a.create_audience(kind::CIRCLE, "x");
    // A second device signs in to the same account, with the same keyring.
    let repo = XrpcHost::new(&url()).login(&did, PASSWORD).unwrap();
    let mut other = Owner::load(&ns(), repo, OsRng, kr, KeyringStore::Elsewhere).unwrap();
    a.publish(&[KeyRef::Audience(circle1)], b"one", &[]).unwrap();
    a.commit().unwrap();
    let circle2 = other.create_audience(kind::CIRCLE, "y");
    other.publish(&[KeyRef::Audience(circle2)], b"two", &[]).unwrap();
    assert!(matches!(other.commit(), Err(ClientError::Conflict)));
}

#[test]
#[ignore]
fn more_than_200_writes_split_across_commits() {
    let host = XrpcHost::new(&url());
    let mut a = Owner::create(&ns(), account(), OsRng, store()).unwrap();
    let circle = a.create_audience(kind::CIRCLE, "big");
    let mut readers = vec![];
    for _ in 0..230 {
        let dk = DecryptionKey::generate(&mut OsRng);
        let rk = ReaderKey::bare(dk.encryption_key().clone());
        a.add_reader(&rk).unwrap();
        a.admit(&rk.id, circle, AdmissionReason::Grant).unwrap();
        readers.push(dk);
    }
    a.publish(&[KeyRef::Audience(circle)], b"to 230 readers", &[]).unwrap();
    a.commit().unwrap();
    assert_eq!(host.list_records(&a.repo().did(), &nsid::delivery()).unwrap().len(), 230);
    let mut kr = Keyring::new();
    let last = readers.last().unwrap().clone();
    let o = open_veil(&host, &mut kr, &Me::bare(last), &Target::Address(a.address()), &OpenOptions::default()).unwrap();
    assert_eq!(o.records.len(), 1);
}

#[test]
#[ignore]
fn restore_on_a_real_pds() {
    let host = XrpcHost::new(&url());
    let acct = account();
    let did = acct.did();
    let mut a = Owner::create(&ns(), acct, OsRng, store()).unwrap();
    let mut b = Owner::create(&ns(), account(), OsRng, store()).unwrap();
    let circle = a.create_audience(kind::CIRCLE, "friends");
    let rk = fetch_reader_key(&host, &ns(), &b.address()).unwrap();
    a.add_reader(&rk).unwrap();
    a.admit(&rk.id, circle, AdmissionReason::Grant).unwrap();
    a.publish(&[KeyRef::Audience(circle)], b"kept", &[]).unwrap();
    a.commit().unwrap();
    let identity = a.identity();
    drop(a);
    // Every device is lost: sign in again and restore from the passphrase.
    let repo = XrpcHost::new(&url()).login(&did, PASSWORD).unwrap();
    let (mut a2, summary) = Owner::restore(&ns(), repo, OsRng, &identity, b"pass").unwrap();
    assert_eq!(summary[0].members, vec![rk.id]);
    a2.finish_restore(&[(summary[0].id, summary[0].members.clone())]).unwrap();
    let (kr, me) = b.reader_parts();
    let o = open_veil(&host, kr, &me, &Target::Address(a2.address()), &OpenOptions::default()).unwrap();
    assert_eq!(&o.records[0].content[..], b"kept");
}
