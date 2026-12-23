//! A tour of Veil that runs: three people, one circle, and what each of them
//! and the host can see.
//!
//! In memory, with nothing to set up:
//!
//!   cargo run -p veil-tests --example tour
//!
//! Against a real PDS (it creates three throwaway accounts there, so use a
//! local one: see `tests/pds/README.md`):
//!
//!   VEIL_PDS_URL=http://localhost:PORT cargo run -p veil-tests --example tour
//!
//! Every step checks what it claims, so the tour fails if Veil does not do
//! what this file says.

use std::cell::RefCell;
use std::collections::HashMap;
use veil_pds_client::host::{Host, Repo};
use veil_pds_client::reader::fetch_reader_key;
use veil_pds_client::xrpc::{XrpcHost, random_handle};
use veil_pds_client::{
    AdmissionReason, KeyRef, KeyringStore, Namespace, OpenOptions, Opened, Owner, Slot, Slots, Target, open_veil,
};
use veil_pds_core::delivery::kind;
use veil_pds_core::keyring::{KdfParams, RecoveryKey};
use veil_pds_core::{Address, OsRng};
use veil_tests::MemoryHost;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::var("VEIL_PDS_URL") {
        Ok(url) => {
            println!("Host: the PDS at {url}\n");
            const PASSWORD: &str = "a-password-for-the-tour";
            let handles = RefCell::new(HashMap::new());
            let account = |name: &str| {
                let handle = random_handle(&mut OsRng, "test");
                handles.borrow_mut().insert(name.to_string(), handle.clone());
                let email = format!("{name}-{}@example.invalid", handle.split('.').next().unwrap_or("x"));
                XrpcHost::new(&url).create_account(&handle, &email, PASSWORD, None)
            };
            let sign_in = |name: &str| XrpcHost::new(&url).login(&handles.borrow()[name], PASSWORD);
            tour(&XrpcHost::new(&url), account, sign_in)
        }
        Err(_) => {
            println!("Host: in memory. Set VEIL_PDS_URL to use a real PDS.\n");
            let host = MemoryHost::new();
            let did = |name: &str| format!("did:plc:{name}");
            tour(&host, |name| Ok(host.create_repo(&did(name))), |name| Ok(host.repo(&did(name))))
        }
    }
}

/// The text of what a reader opened, sorted.
fn texts(opened: &Opened) -> Vec<String> {
    let mut all: Vec<String> = opened.records.iter().map(|r| String::from_utf8_lossy(&r.content).into()).collect();
    all.sort();
    all
}

/// `account` makes a new account and returns write access to its repository.
/// `sign_in` returns write access to one of those accounts again, as another
/// device would get it.
fn tour<H: Host, R: Repo>(
    host: &H,
    account: impl Fn(&str) -> veil_pds_client::Result<R>,
    sign_in: impl Fn(&str) -> veil_pds_client::Result<R>,
) -> Result<(), Box<dyn std::error::Error>> {
    // The namespace of the Veil's collections. Owner and readers use the same
    // one. The placeholder is right for a trial like this.
    let ns = Namespace::placeholder();

    // 1. Three people make a Veil each, in repositories of their own.
    //
    // Alice's keyring is stored in her Veil, sealed under a recovery key that
    // was generated for her and cannot be guessed. She keeps its written form.
    let recovery = RecoveryKey::generate(&mut OsRng);
    let recovery_written = recovery.to_string();
    let store = KeyringStore::from_recovery_key(&recovery, KdfParams::recommended(&mut OsRng))?;
    let mut alice = Owner::create(&ns, account("alice")?, OsRng, store)?;
    alice.commit()?;
    let passphrase = |words: &[u8]| KeyringStore::from_passphrase(words, KdfParams::recommended(&mut OsRng));
    let mut bob = Owner::create(&ns, account("bob")?, OsRng, passphrase(b"bob's long passphrase")?)?;
    bob.commit()?;
    let mut carol = Owner::create(&ns, account("carol")?, OsRng, passphrase(b"carol's long passphrase")?)?;
    carol.commit()?;
    let alice_address: Address = alice.address();
    println!("1. Alice, Bob and Carol each have a Veil.");
    println!("   Alice's address:      {alice_address}");
    println!("   Alice's recovery key: {recovery_written}\n");

    // 2. Alice lets Bob in: a grant addressed to the key in Bob's Veil, and a
    //    place in her circle of friends. Carol gets nothing.
    let bob_key = fetch_reader_key(host, &ns, &bob.address())?;
    alice.add_reader(&bob_key)?;
    let friends = alice.create_audience(kind::CIRCLE, "friends");
    alice.admit(&bob_key.id, friends, AdmissionReason::Grant)?;

    // 3. She publishes: a post with a photo for her friends, and a profile
    //    whose main part is for friends and whose one used slot is for Bob
    //    alone. The profile always has four slots, used or not.
    let photo = vec![0xAB; 50_000];
    alice.publish(&[KeyRef::Audience(friends)], b"Dinner at mine on Friday", &[&photo])?;
    let slots =
        [Some(Slot { lock: &[KeyRef::Reader(bob_key.id)], content: b"Bob: bring the good wine" }), None, None, None];
    let profile = alice.publish_slotted(
        &[KeyRef::Audience(friends)],
        b"Alice. Cooks too much.",
        &Slots { size: 256, slots: &slots },
        &[],
    )?;
    alice.commit()?;
    println!("2. Alice granted Bob, put him in her friends circle, and published a post and a profile.\n");

    // 4. What the host holds, and what anyone who is not Bob can learn.
    let did = alice.repo().did();
    println!("3. What the host stores for Alice ({did}):");
    for collection in ns.all() {
        let records = host.list_records(&did, &collection)?;
        if !records.is_empty() {
            println!("   {collection:<22} {} record(s)", records.len());
        }
    }
    let (_, sealed) = host.list_records(&did, &ns.sealed())?.remove(0);
    let ciphertext = sealed["ciphertext"]["$bytes"].as_str().unwrap_or("");
    println!("   A sealed record is a salt, a commitment and {} bytes of ciphertext:", ciphertext.len() * 3 / 4);
    println!("   {}…\n", &ciphertext[..ciphertext.len().min(60)]);

    // Carol has Alice's address and no grant. She can check that the Veil is
    // Alice's and count its records. She can open none of them.
    let (keyring, me) = carol.reader_parts();
    let seen = open_veil(host, keyring, &me, &Target::Address(alice_address.clone()), &OpenOptions::in_namespace(&ns))?;
    assert!(seen.records.is_empty() && !seen.has_pair_key);
    println!("4. Carol, with no grant: the Veil verifies as Alice's and holds {} sealed records.", seen.sealed_total);
    println!("   She can open {} of them.\n", seen.records.len());

    // 5. Bob opens it. His client finds his grant by trying each entry, takes
    //    the circle key Alice delivered to him, and opens what his keys fit.
    let (keyring, me) = bob.reader_parts();
    let seen = open_veil(host, keyring, &me, &Target::Address(alice_address.clone()), &OpenOptions::in_namespace(&ns))?;
    assert_eq!(texts(&seen), ["Alice. Cooks too much.", "Dinner at mine on Friday"]);
    let post = seen.records.iter().find(|r| !r.blobs.is_empty()).ok_or("the post")?;
    assert_eq!(&seen.blob(host, post, 0)?[..], &photo[..]);
    let profile_seen = seen.records.iter().find(|r| r.rkey == profile).ok_or("the profile")?;
    assert_eq!((profile_seen.slot_count, profile_seen.slots.len()), (4, 1));
    println!("5. Bob, granted and in the circle, opens:");
    for text in texts(&seen) {
        println!("   - {text}");
    }
    println!("   - the photo ({} bytes)", photo.len());
    let slot = &profile_seen.slots[0];
    println!("   - slot {} of the profile's 4: {}\n", slot.index, String::from_utf8_lossy(&slot.content));

    // 6. Alice removes Bob from the circle. The circle gets a new key, and
    //    everything under the old one is sealed again. Bob keeps his grant,
    //    so he still reaches the Veil, and now opens nothing in it.
    alice.remove(&bob_key.id, friends)?;
    alice.publish(&[KeyRef::Audience(friends)], b"Friday is cancelled", &[])?;
    alice.commit()?;
    let seen = open_veil(host, keyring, &me, &Target::Pinned(alice_address.identity), &OpenOptions::in_namespace(&ns))?;
    assert!(seen.records.is_empty() && seen.sealed_total == 3);
    println!("6. Alice removed Bob from the circle and posted again.");
    println!("   Bob now opens {} of its {} records.\n", seen.records.len(), seen.sealed_total);

    // 7. Alice loses her device. From the repository and the recovery key
    //    alone she gets her Veil back, confirms who is in each audience, and
    //    reads her own records.
    let recovered = RecoveryKey::parse(&recovery_written)?;
    let (mut again, audiences) =
        Owner::restore(&ns, sign_in("alice")?, OsRng, &alice_address.identity, recovered.as_bytes())?;
    let confirmed: Vec<_> = audiences.iter().map(|a| (a.id, a.members.clone())).collect();
    let report = again.finish_restore(&confirmed)?;
    assert!(report.unreadable.is_empty() && report.unlisted.is_empty());
    assert_eq!(&again.read(&profile)?.content[..], b"Alice. Cooks too much.");
    println!(
        "7. Alice restored her Veil from her recovery key: {} audience(s), every record readable.\n",
        audiences.len()
    );

    println!("Done. Every step above was checked as it ran.");
    Ok(())
}
