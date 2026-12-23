//! Nothing a host or another Veil's owner can serve makes this library panic.
//!
//! A reader opens Veils whose owners it has no reason to trust, from hosts it
//! has no reason to trust. Between them they choose every byte the reader
//! parses: a host can change anything it stores, and an owner can sign
//! anything and seal any plaintext under keys the reader holds. A panic in a
//! client is a way to stop it reading at all, so every path from those bytes
//! has to end in a value or an error.
//!
//! Three kinds of input, all from a seeded generator, so a failure repeats:
//!
//! 1. text and bytes given straight to the parsers;
//! 2. a repository changed by its host: any field of any record, any blob;
//! 3. a Veil written by a hostile owner: signed and sealed correctly, with
//!    contents no honest owner writes.
//!
//! `VEIL_HOSTILE_ROUNDS` sets how many changed repositories part 2 tries
//! (default 400).

use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};
use veil_pds_client::reader::{check_link, fetch_reader_key};
use veil_pds_client::*;
use veil_pds_core::address::rkey_from_bytes;
use veil_pds_core::delivery::{DELIVERY_PLAINTEXT_LEN, DeliveryRecord, kind};
use veil_pds_core::grant::{GrantPage, seal_entry};
use veil_pds_core::head::{Head, Index};
use veil_pds_core::kdf::{hash, label};
use veil_pds_core::keyrecord::KeyRecord;
use veil_pds_core::keyring::{KdfParams, Keyring, RecoveryKey};
use veil_pds_core::keys::{EncryptionKey, SigningKey};
use veil_pds_core::link::PrivateAck;
use veil_pds_core::lock::lock;
use veil_pds_core::pair::{delivery_key, delivery_rkey};
use veil_pds_core::record::Record;
use veil_pds_core::seal::{Part, Position, SealedBox, pad, unpad};
use veil_pds_core::sealed::{BlobRef, RECORD_SIZES, SealedBlobRef, SealedRecord};
use veil_pds_core::suite::TAG_LEN;
use veil_pds_core::{Address, Identity, Namespace, OsRng, ReaderId, Rng, SUITE};
use veil_tests::memory::{MemoryHost, MemoryRepo, RepoState, blob_cid};
use veil_tests::{TestRng, ns, nsid};

type TestOwner = Owner<MemoryRepo, OsRng>;

const VEIL: &str = "did:plc:a";

/// Runs `f`. If it panics, fails the test and says which input did it.
fn no_panic<T>(what: &str, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| panic!("panicked on: {what}"))
}

/// A number below `n`, which must not be 0.
fn below(rng: &mut TestRng, n: usize) -> usize {
    (u64::from_be_bytes(rng.array()) % n as u64) as usize
}

/// Changes `bytes` in one of the ways a careless or hostile writer might.
fn garble(rng: &mut TestRng, bytes: &mut Vec<u8>) {
    match below(rng, 7) {
        0 if !bytes.is_empty() => {
            let at = below(rng, bytes.len());
            bytes[at] ^= 1 << below(rng, 8);
        }
        1 if !bytes.is_empty() => bytes.truncate(below(rng, bytes.len())),
        2 => {
            let more = 1 + below(rng, 64);
            bytes.extend(rng.vec(more));
        }
        3 => bytes.clear(),
        4 => rng.fill(bytes),
        5 => bytes.fill(0xFF),
        _ => {
            // A length or count field set as high as it goes.
            let at = below(rng, bytes.len().max(1));
            for b in bytes.iter_mut().skip(at).take(4) {
                *b = 0xFF;
            }
        }
    }
}

// ----------------------------------------------------------------- 1. parsers

/// `text` with one character replaced, removed or added, or cut short.
fn respell(rng: &mut TestRng, text: &str) -> String {
    const ODD: [&str; 12] = ["", "a", "Z", "7", "@", ":", ".", "-", " ", "\0", "é", "veil:"];
    let mut chars: Vec<String> = text.chars().map(String::from).collect();
    let at = below(rng, chars.len().max(1));
    match below(rng, 4) {
        0 if !chars.is_empty() => chars[at] = ODD[below(rng, ODD.len())].to_string(),
        1 => chars.insert(at, ODD[below(rng, ODD.len())].to_string()),
        2 => chars.truncate(at),
        _ => chars.extend(std::iter::repeat_n("a".to_string(), below(rng, 200))),
    }
    chars.concat()
}

#[test]
fn parsers_take_any_text_and_bytes() {
    let mut rng = TestRng::new(b"hostile: parsers");
    let address = Address::new(SUITE, Identity(rng.array()), Some("did:plc:abc".into())).to_string();
    let recovery = RecoveryKey::generate(&mut rng).to_string();
    for text in [address.as_str(), recovery.as_str(), "dev.example"] {
        // Every prefix, and many respellings of respellings.
        let mut variants: Vec<String> =
            (0..=text.len()).filter(|&i| text.is_char_boundary(i)).map(|i| text[..i].to_string()).collect();
        let mut next = text.to_string();
        for round in 0..3000 {
            next = if round % 8 == 0 { respell(&mut rng, text) } else { respell(&mut rng, &next) };
            variants.push(next.clone());
        }
        for v in &variants {
            no_panic(v, || {
                let _ = Address::parse(v);
                let _ = RecoveryKey::parse(v);
                let _ = Namespace::new(v);
            });
        }
    }
    // The text forms survive a round trip, so the loop above started from
    // something the parsers accept.
    assert_eq!(Address::parse(&address).unwrap().to_string(), address);
    assert_eq!(RecoveryKey::parse(&recovery).unwrap().to_string(), recovery);

    // Binary formats: every prefix of a real one, and many garbled copies.
    let world = World::new();
    let state = world.host.snapshot(VEIL);
    let index = Forge::index_of(&state).to_bytes();
    let keyring = world.a.keyring().to_cbor().to_vec();
    let boxed = SealedBox::seal(SUITE, &[1; 32], b"aad", b"plaintext", &mut rng).to_bytes();
    let ack = PrivateAck::new("did:plc:someone", &mut rng).to_bytes();
    let padded = pad(b"content", 64).unwrap().to_vec();
    let parse = |bytes: &[u8]| {
        let _ = Index::from_bytes(bytes);
        let _ = Keyring::from_cbor(bytes);
        let _ = SealedBox::from_bytes(bytes);
        let _ = PrivateAck::from_bytes(bytes);
        let _ = unpad(bytes);
    };
    for real in [&index, &keyring, &boxed, &ack, &padded] {
        for cut in 0..=real.len().min(4096) {
            no_panic(&format!("{} bytes of {}", cut, hex::encode(&real[..real.len().min(24)])), || parse(&real[..cut]));
        }
        for _ in 0..2000 {
            let mut bytes = real.clone();
            for _ in 0..=below(&mut rng, 3) {
                garble(&mut rng, &mut bytes);
            }
            no_panic(&hex::encode(&bytes[..bytes.len().min(200)]), || parse(&bytes));
        }
    }
    assert!(Index::from_bytes(&index).is_ok() && Keyring::from_cbor(&keyring).is_ok());

    // A grant page built by hand need not have the length a parsed one has.
    for len in [0, 1, 100, SUITE.sizes().grant_entry, SUITE.sizes().grant_entry * 16 + 1] {
        let mut page = GrantPage { suite: SUITE, entries: rng.vec(len) };
        no_panic(&format!("a grant page of {len} bytes"), || {
            let _ = page.find(&world.me.keys[0], &world.root, &world.reader);
            for i in [0, 1, 15, 16, usize::MAX / 2, usize::MAX] {
                let _ = page.entry(i);
                let _ = page.set_entry(i, &[0; 8]);
                let _ = page.set_entry(i, &vec![0; SUITE.sizes().grant_entry]);
                let _ = page.clear_entry(i, &mut OsRng);
            }
        });
    }

    // Records as JSON: every record of a real Veil, garbled, through the
    // parser and everything that then reads the parsed record.
    let records: Vec<(&(String, String), &Value)> = state.records.iter().collect();
    for round in 0..4000 {
        let ((collection, _), value) = records[round % records.len()];
        let mut value = value.clone();
        for _ in 0..=below(&mut rng, 2) {
            garble_json(&mut rng, &mut value);
        }
        no_panic(&format!("{collection}: {value}"), || {
            let Ok(record) = Record::from_json(&ns(), collection, &value) else { return };
            let _ = (record.canonical(), record.hash(SUITE), record.to_json(&ns()), record.blob_refs());
            match &record {
                Record::Key(k) => {
                    let _ = (k.verify_self(), k.root_identity(), k.verify_against(&world.identity, Some(SUITE)));
                }
                Record::Head(h) => {
                    let _ = (h.verify(world.a_key.verification_key(), 0), h.check_index(&index));
                }
                Record::Grant(g) => {
                    let _ = g.validate();
                }
                Record::Delivery(d) => {
                    let _ = veil_pds_core::delivery::Delivery::open(&ns(), d, &world.pair_key, &world.root, "x");
                }
                _ => {}
            }
        });
    }
}

/// Changes one node of a JSON value: its type, its bytes, its number or its
/// presence.
fn garble_json(rng: &mut TestRng, value: &mut Value) {
    fn paths(v: &Value, at: String, out: &mut Vec<String>) {
        out.push(at.clone());
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| paths(v, format!("{at}/{k}"), out)),
            Value::Array(a) => a.iter().enumerate().for_each(|(i, v)| paths(v, format!("{at}/{i}"), out)),
            _ => {}
        }
    }
    let mut all = Vec::new();
    paths(value, String::new(), &mut all);
    let path = all[below(rng, all.len())].clone();
    // Sometimes remove the node from its parent instead of changing it.
    if below(rng, 8) == 0
        && let Some((parent, key)) = path.rsplit_once('/')
        && let Some(Value::Object(m)) = value.pointer_mut(parent)
    {
        m.remove(key);
        return;
    }
    let node = value.pointer_mut(&path).expect("a path just listed");
    *node = match (below(rng, 14), &*node) {
        (0, _) => Value::Null,
        (1, _) => json!(true),
        (2, _) => json!(0),
        (3, _) => json!(u64::MAX),
        (4, _) => json!(-1),
        (5, _) => json!(1.5),
        (6, _) => json!(""),
        (7, _) => json!("x".repeat(below(rng, 3000))),
        (8, _) => json!([]),
        (9, _) => json!({}),
        (10, _) => json!({ "$bytes": "not base64 !!" }),
        (_, Value::Number(n)) => json!(n.as_u64().unwrap_or(0).wrapping_add(below(rng, 3) as u64).wrapping_sub(1)),
        (_, Value::String(s)) => match data_encoding::BASE64_NOPAD.decode(s.as_bytes()) {
            // Most strings in a record are the base64 of a `$bytes` field.
            Ok(mut bytes) => {
                garble(rng, &mut bytes);
                json!(data_encoding::BASE64_NOPAD.encode(&bytes))
            }
            Err(_) => json!(respell(rng, s)),
        },
        (_, other) => json!([other.clone(), other.clone()]),
    };
}

// ------------------------------------------------------------ the Veil at risk

/// A Veil at [`VEIL`] with something of every kind in it, and a reader.
struct World {
    host: MemoryHost,
    a: TestOwner,
    a_key: SigningKey,
    address: Address,
    identity: Identity,
    root: Identity,
    /// The reader, with their keyring before any visit and after one.
    me: Me,
    reader: ReaderId,
    reader_key: EncryptionKey,
    fresh: Keyring,
    pinned: Keyring,
    /// Keys the reader holds for this Veil, which its owner also holds.
    pair_key: [u8; 32],
    circle_key: [u8; 32],
}

impl World {
    fn new() -> Self {
        let host = MemoryHost::new();
        let veil = |did: &str| {
            let store = KeyringStore::from_passphrase(b"pass", KdfParams::insecure_fast(&mut OsRng)).unwrap();
            Owner::create(&ns(), host.create_repo(did), OsRng, store).unwrap()
        };
        let (mut a, mut b): (TestOwner, TestOwner) = (veil(VEIL), veil("did:plc:b"));
        let key = fetch_reader_key(&host, &ns(), &b.address()).unwrap();
        a.add_reader(&key).unwrap();
        let circle = a.create_audience(kind::CIRCLE, "friends");
        a.admit(&key.id, circle, AdmissionReason::Grant).unwrap();
        a.publish(&[KeyRef::Audience(circle)], b"a post", &[b"a blob"]).unwrap();
        a.publish(&[KeyRef::Reader(key.id)], b"for one reader", &[]).unwrap();
        let slots = [Some(Slot { lock: &[KeyRef::Reader(key.id)], content: b"in a slot" }), None, None, None];
        a.publish_slotted(&[KeyRef::Audience(circle)], b"around slots", &Slots { size: 256, slots: &slots }, &[])
            .unwrap();
        a.link_public(&host.create_repo("did:plc:social")).unwrap();
        a.link_private(&host.create_repo("did:plc:quiet"), circle).unwrap();
        a.commit().unwrap();

        let (me, fresh) = (b.me(), b.keyring().clone());
        let (keyring, _) = b.reader_parts();
        let opened = open_veil(&host, keyring, &me, &Target::Address(a.address()), &OpenOptions::default()).unwrap();
        assert_eq!(opened.records.len(), 4, "two posts, one slotted record and the private link's record");
        let pinned = b.keyring().clone();
        let entry = pinned.veil(&a.identity()).unwrap();
        let own = a.keyring().own.as_ref().unwrap();
        World {
            a_key: SigningKey::from_seed(own.signing_seed.0),
            address: a.address(),
            identity: a.identity(),
            root: a.root(),
            reader: key.id,
            reader_key: key.encryption_key,
            pair_key: entry.pair_keys[0].key.0,
            circle_key: a.keyring().audiences[0].key.0,
            me,
            fresh,
            pinned,
            a,
            host,
        }
    }

    /// Runs what a reader runs against whatever the host now serves for the
    /// Veil: from a keyring that has seen it and one that has not, by each
    /// kind of target, with and without the short cuts, then its blobs, its
    /// links and its key. Returns how many times the Veil opened, which is
    /// [`EVERY_WAY`] for a Veil nothing is wrong with.
    ///
    /// `pick` chooses one combination, or `None` runs them all.
    fn read(&self, what: &str, pick: Option<usize>) -> usize {
        let mut opened = 0;
        let quick = OpenOptions { stop_if_unchanged: true, fetch_one_delivery: true, ..Default::default() };
        let combinations = 2 * 3 * 2;
        for n in 0..combinations {
            if pick.is_some_and(|p| p % combinations != n) {
                continue;
            }
            let mut keyring = if n % 2 == 0 { self.pinned.clone() } else { self.fresh.clone() };
            let target = match (n / 2) % 3 {
                0 => Target::Address(self.address.clone()),
                1 => Target::Pinned(self.identity),
                _ => Target::UnverifiedDid(VEIL.into()),
            };
            let options = if n / 6 == 0 { OpenOptions::default() } else { quick.clone() };
            let result = no_panic(what, || open_veil(&self.host, &mut keyring, &self.me, &target, &options));
            if let Ok(o) = result {
                opened += 1;
                for record in &o.records {
                    for i in 0..=record.blobs.len() {
                        let _ = no_panic(what, || o.blob(&self.host, record, i));
                    }
                }
            }
        }
        // Its links, from each keyring, or from the one `pick` chose.
        for (n, keyring) in [&self.pinned, &self.fresh].into_iter().enumerate() {
            if pick.is_some_and(|p| p % 2 != n) {
                continue;
            }
            let mut keyring = keyring.clone();
            no_panic(what, || {
                let _ = check_link(&self.host, &ns(), &mut keyring, &self.me, "did:plc:social", None);
                let _ = check_link(&self.host, &ns(), &mut keyring, &self.me, "did:plc:quiet", Some(&self.address));
            });
        }
        let _ = no_panic(what, || fetch_reader_key(&self.host, &ns(), &self.address));
        opened
    }

    /// Runs what the Veil's own holder runs against whatever the host now
    /// holds: a load from a saved keyring and a restore from the passphrase,
    /// each followed by reading and writing. These write, so the caller
    /// replaces the repository afterwards.
    fn own(&self, what: &str) {
        let repo = || self.host.repo(VEIL);
        let use_it = |o: &mut TestOwner| {
            let rkeys: Vec<String> = o.index().rkeys(&nsid::sealed()).map(String::from).collect();
            for rkey in rkeys {
                let _ = (o.read(&rkey), o.catalog_lock(&rkey));
            }
            if let Some(audience) = o.audiences().first() {
                let _ = o.publish(&[KeyRef::Audience(audience.id)], b"written afterwards", &[b"with a blob"]);
                let _ = o.rekey_audiences(&[audience.id]);
            }
            let _ = o.revoke(&self.reader);
            let _ = o.rotate_encryption_key();
            let _ = o.commit();
            let _ = o.succeed_signing_key();
            let _ = o.commit();
        };
        no_panic(what, || {
            let _ = KeyringStore::from_repo(&ns(), &repo(), &self.identity, b"pass");
            let saved = self.a.keyring().clone();
            let Ok(mut o) = Owner::load(&ns(), repo(), OsRng, saved.clone(), KeyringStore::Elsewhere) else {
                // A keyring older than the Veil loads this way.
                let Ok((mut o, audiences)) = Owner::load_stale(&ns(), repo(), OsRng, saved, KeyringStore::Elsewhere)
                else {
                    return;
                };
                let confirmed: Vec<_> = audiences.iter().map(|s| (s.id, s.members.clone())).collect();
                let _ = o.finish_restore(&confirmed);
                return use_it(&mut o);
            };
            use_it(&mut o);
        });
        no_panic(what, || {
            let Ok((mut o, audiences)) = Owner::restore(&ns(), repo(), OsRng, &self.identity, b"pass") else { return };
            let confirmed: Vec<_> = audiences.iter().map(|s| (s.id, s.members.clone())).collect();
            let _ = o.finish_restore(&confirmed);
            use_it(&mut o);
        });
    }
}

/// How many of the twelve ways [`World::read`] opens a Veil succeed when
/// nothing is wrong with it: all but the two that ask a keyring that has
/// never seen the Veil to open it as one it has pinned.
const EVERY_WAY: usize = 10;

// ------------------------------------------------------------ 2. hostile host

#[test]
fn a_host_can_change_anything_it_stores() {
    let rounds: usize = std::env::var("VEIL_HOSTILE_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(400);
    let mut rng = TestRng::new(b"hostile: host");
    let world = World::new();
    let dids = [VEIL, "did:plc:social", "did:plc:quiet"];
    let clean: Vec<RepoState> = dids.iter().map(|did| world.host.snapshot(did)).collect();
    assert_eq!(world.read("the Veil as written", None), EVERY_WAY);

    let mut opened = 0;
    for round in 0..rounds {
        // Mostly the Veil itself. Sometimes an account that links to it.
        let which = if below(&mut rng, 5) == 0 { 1 + below(&mut rng, 2) } else { 0 };
        let mut state = clean[which].clone();
        let mut what = format!("round {round}, {}:", dids[which]);
        for _ in 0..=below(&mut rng, 2) {
            let paths: Vec<(String, String)> = state.records.keys().cloned().collect();
            if paths.is_empty() {
                break;
            }
            let path = paths[below(&mut rng, paths.len())].clone();
            let cids: Vec<String> = state.blobs.keys().cloned().collect();
            match below(&mut rng, 10) {
                0 => {
                    state.records.remove(&path);
                    what += &format!(" removed {}/{}", path.0, path.1);
                }
                1 => {
                    // One record's body served where another is asked for.
                    let other = paths[below(&mut rng, paths.len())].clone();
                    let body = state.records[&other].clone();
                    state.records.insert(path.clone(), body);
                    what += &format!(" {}/{} served as {}/{}", other.0, other.1, path.0, path.1);
                }
                2 | 3 if !cids.is_empty() => {
                    let cid = &cids[below(&mut rng, cids.len())];
                    if below(&mut rng, 4) == 0 {
                        state.blobs.remove(cid);
                    } else {
                        garble(&mut rng, state.blobs.get_mut(cid).unwrap());
                    }
                    what += &format!(" changed blob {cid}");
                }
                _ => {
                    let value = state.records.get_mut(&path).unwrap();
                    garble_json(&mut rng, value);
                    what += &format!(" {}/{} = {}", path.0, path.1, value);
                }
            }
        }
        world.host.replace(dids[which], state);
        opened += world.read(&what, Some(round));
        if round % 4 == 0 {
            world.own(&what);
            world.host.replace(VEIL, clean[0].clone());
        }
        world.host.replace(dids[which], clean[which].clone());
    }
    // Some changes leave the Veil readable (a withheld record, a changed
    // link). Most do not. Both happened, so the rounds reached both paths.
    assert!(opened > rounds / 20 && opened < rounds, "{opened} of {rounds} changed repositories opened");
    assert_eq!(world.read("the Veil as written, afterwards", None), EVERY_WAY);
}

// ----------------------------------------------------------- 3. hostile owner

/// Writes what the Veil's owner could write: it has the signing key, so it
/// can put any record in the repository and sign a head that covers it.
struct Forge {
    base: RepoState,
    key: SigningKey,
    counter: u64,
}

impl Forge {
    fn new(world: &World) -> Self {
        let own = world.a.keyring().own.as_ref().unwrap();
        Forge { base: world.host.snapshot(VEIL), key: world.a_key.clone(), counter: own.head_counter + 1 }
    }

    /// The index of every record in `state` that parses, as an honest owner
    /// would build it.
    fn index_of(state: &RepoState) -> Index {
        let mut index = Index::default();
        for ((collection, rkey), value) in &state.records {
            if *collection != nsid::head()
                && let Ok(record) = Record::from_json(&ns(), collection, value)
            {
                index.put(collection, rkey, record.hash(SUITE));
            }
        }
        index
    }

    /// Signs a head over `index`, which need not be a valid index, and puts
    /// both in `state`. `change` alters the head before it is signed.
    fn sign(&self, state: &mut RepoState, index: Vec<u8>, change: impl FnOnce(&mut Head)) {
        let blob = BlobRef { cid: blob_cid(&index), size: index.len() as u64 };
        let mut head = Head {
            suite: SUITE,
            identity: self.key.identity(),
            counter: self.counter,
            locator: VEIL.into(),
            index_hash: hash(SUITE, &[&index]),
            index_blob: Some(blob.clone()),
            signature: Vec::new(),
        };
        change(&mut head);
        // The signed bytes are the canonical bytes without the signature,
        // which is written last with a 4-byte length.
        let mut message = head.canonical();
        message.truncate(message.len() - 4);
        head.signature = self.key.sign(label::SIG_HEAD, &message, &mut OsRng);
        state.blobs.insert(blob.cid, index);
        state.records.insert((nsid::head(), "self".into()), Record::Head(head).to_json(&ns()));
    }

    /// The Veil with `change` made to it and an honest head over the result.
    fn with(&self, change: impl FnOnce(&mut RepoState)) -> RepoState {
        let mut state = self.base.clone();
        change(&mut state);
        let index = Self::index_of(&state).to_bytes();
        self.sign(&mut state, index, |_| {});
        state
    }

    /// The Veil with `record` added at `rkey`.
    fn with_record(&self, rkey: &str, record: Record) -> RepoState {
        self.with(|state| {
            state.records.insert((record.collection(&ns()), rkey.to_string()), record.to_json(&ns()));
        })
    }
}

#[test]
fn an_owner_can_sign_and_seal_anything() {
    let mut rng = TestRng::new(b"hostile: owner");
    let world = World::new();
    let forge = Forge::new(&world);
    // Each case: what it is, the repository, and whether to read it every
    // way or (for the many random ones) one way, a different one each time.
    let mut cases: Vec<(String, RepoState, bool)> = Vec::new();

    // The forge writes a Veil readers accept, so what follows is refused, or
    // not, for what it contains.
    world.host.replace(VEIL, forge.with(|_| {}));
    assert_eq!(world.read("the forge's own copy", None), EVERY_WAY);

    // --- Deliveries: any plaintext, sealed correctly to the reader.
    let (root, sealed_collection) = (world.root, nsid::sealed());
    let delivery_collection = nsid::delivery();
    let delivery_at = delivery_rkey(SUITE, &world.pair_key, &root);
    let delivery_position = Position {
        suite: SUITE,
        author: &root,
        collection: &delivery_collection,
        rkey: &delivery_at,
        part: Part::Record,
    };
    let key_for_delivery = delivery_key(SUITE, &world.pair_key, &root);
    let Ok(Record::Delivery(real)) = Record::from_json(
        &ns(),
        &delivery_collection,
        &forge.base.records[&(delivery_collection.clone(), delivery_at.clone())],
    ) else {
        panic!("the reader's delivery record")
    };
    let delivered = real.sealed.open(SUITE, &key_for_delivery, &delivery_position.aad()).unwrap().to_vec();
    assert_eq!(delivered.len(), DELIVERY_PLAINTEXT_LEN);
    let mut plaintexts: Vec<Vec<u8>> = vec![
        vec![],
        vec![1],
        delivered[..delivered.len() - 1].to_vec(),
        [&delivered[..], &[0]].concat(),
        vec![0; DELIVERY_PLAINTEXT_LEN],
        vec![0xFF; DELIVERY_PLAINTEXT_LEN],
        // Every slot used, all with one kind and key.
        [&[1u8][..], &[7u8; DELIVERY_PLAINTEXT_LEN - 1]].concat(),
    ];
    let chosen = plaintexts.len();
    for _ in 0..200 {
        let mut plaintext = delivered.clone();
        garble(&mut rng, &mut plaintext);
        plaintexts.push(plaintext);
    }
    for (i, plaintext) in plaintexts.into_iter().enumerate() {
        let sealed = SealedBox::seal(SUITE, &key_for_delivery, &delivery_position.aad(), &plaintext, &mut rng);
        let record = Record::Delivery(DeliveryRecord { suite: SUITE, sealed });
        let name = format!("delivery plaintext {}", hex::encode(&plaintext[..plaintext.len().min(80)]));
        cases.push((name, forge.with_record(&delivery_at, record), i < chosen));
    }

    // --- Grant pages: any length, and every entry a different pair key
    // sealed to the reader.
    let entry_len = SUITE.sizes().grant_entry;
    let mut pages: Vec<Vec<u8>> = [0, 1, entry_len - 1, entry_len, entry_len * 16 - 1, entry_len * 16 + 1, 1 << 18]
        .iter()
        .map(|&len| rng.vec(len))
        .collect();
    let to_reader = |pair_key: [u8; 32]| seal_entry(SUITE, &world.reader_key, &root, &world.reader, &pair_key).unwrap();
    pages.push((0..16).flat_map(|i| to_reader([i; 32])).collect());
    for entries in pages {
        let name = format!("grant page of {} bytes", entries.len());
        let record = Record::Grant(GrantPage { suite: SUITE, entries });
        cases.push((name, forge.with_record(&rkey_from_bytes(&rng.array()), record), true));
    }

    // --- Sealed records: any plaintext under a lock the reader holds.
    let circle_lock = lock(SUITE, &[&world.circle_key]).unwrap();
    let pair_lock = lock(SUITE, &[&world.pair_key]).unwrap();
    let sealed_at = |rng: &mut TestRng, part: Part, plaintext: &[u8], blobs: Vec<SealedBlobRef>| {
        let rkey = rkey_from_bytes(&rng.array());
        let position = Position { suite: SUITE, author: &root, collection: &sealed_collection, rkey: &rkey, part };
        let sealed = SealedBox::seal(SUITE, &circle_lock, &position.aad(), plaintext, rng);
        (rkey, Record::Sealed(SealedRecord { suite: SUITE, sealed, blobs }))
    };
    let size = RECORD_SIZES[0] - TAG_LEN;
    // A slot that opens under the reader's pair key at index 0 of a record
    // at `rkey`, with `plaintext` in it.
    let slot = |rng: &mut TestRng, rkey: &str, index: u32, plaintext: &[u8]| {
        let position =
            Position { suite: SUITE, author: &root, collection: &sealed_collection, rkey, part: Part::Slot(index) };
        SealedBox::seal(SUITE, &pair_lock, &position.aad(), plaintext, rng).to_bytes()
    };
    let slotted = |count: u8, slot_size: u32, rest: &[u8]| [&[count][..], &slot_size.to_be_bytes(), rest].concat();
    let mut bodies: Vec<(String, Part, Vec<u8>)> = vec![
        ("no padding at all".into(), Part::Record, rng.vec(size)),
        ("a length past the end".into(), Part::Record, [&u32::MAX.to_be_bytes()[..], &vec![0; size - 4]].concat()),
        ("padding that is not zero".into(), Part::Record, [&[0, 0, 0, 1, 7][..], &vec![1; size - 5]].concat()),
        ("an empty plaintext".into(), Part::Record, vec![]),
        ("a plaintext of an unlisted size".into(), Part::Record, vec![0; 100]),
        ("a private link's record, cut short".into(), Part::Record, pad(&[0u8; 7], size).unwrap().to_vec()),
    ];
    for (name, count, slot_size, rest) in [
        ("no slot header", 0u8, 0u32, 0usize),
        ("255 slots of the largest size", 255, u32::MAX, 16),
        ("17 slots", 17, 256, 400),
        ("16 slots of 16 KiB in 1 KiB", 16, 16384, 600),
        ("slots of an unlisted size", 2, 257, 700),
        ("slots of size 0", 4, 0, 300),
        ("one slot, cut short", 1, 256, 100),
        ("four unused slots", 4, 256, 4 * 320),
        ("no slots", 0, 256, 10),
    ] {
        let body = if name == "no slot header" { vec![] } else { slotted(count, slot_size, &rng.vec(rest)) };
        for part in [Part::Slotted, Part::Record] {
            let padded = pad(&body[..body.len().min(size - 4)], size).unwrap().to_vec();
            bodies.push((format!("slotted body: {name}, as {part:?}"), part, padded));
        }
    }
    for (name, part, plaintext) in bodies {
        let (rkey, record) = sealed_at(&mut rng, part, &plaintext, vec![]);
        cases.push((name, forge.with_record(&rkey, record), true));
    }
    // Slots that open under the reader's key and hold anything, at the right
    // position and at the wrong one.
    for (name, at, plaintext) in [
        ("a slot with no padding", 0u32, vec![9u8; 256 - TAG_LEN]),
        ("a slot with a length past the end", 0, [&[0xFF; 4][..], &[0; 256 - TAG_LEN - 4]].concat()),
        ("a slot of the wrong length", 0, vec![0; 10]),
        ("a slot sealed for another position", 3, pad(b"moved", 256 - TAG_LEN).unwrap().to_vec()),
        ("a good slot", 0, pad(b"in a forged slot", 256 - TAG_LEN).unwrap().to_vec()),
    ] {
        let rkey = rkey_from_bytes(&rng.array());
        let mut first = slot(&mut rng, &rkey, at, &plaintext);
        first.resize(64 + 256, 0);
        let body = slotted(2, 256, &[&first[..], &rng.vec(64 + 256), b"outer"].concat());
        let position =
            Position { suite: SUITE, author: &root, collection: &sealed_collection, rkey: &rkey, part: Part::Slotted };
        let sealed = SealedBox::seal(SUITE, &circle_lock, &position.aad(), &pad(&body, size).unwrap(), &mut rng);
        let record = Record::Sealed(SealedRecord { suite: SUITE, sealed, blobs: vec![] });
        cases.push((name.into(), forge.with_record(&rkey, record), true));
    }
    // Blob references to nothing, to the wrong thing and of impossible size.
    let any_cid = forge.base.blobs.keys().next().unwrap().clone();
    for (name, cid, size_claimed) in [
        ("a blob that is not there", blob_cid(b"nowhere"), 10u64),
        ("a blob that is something else", any_cid.clone(), 10),
        ("a blob of no size", any_cid.clone(), 0),
        ("a blob of the largest size", any_cid, u64::MAX),
        ("a blob with no CID", String::new(), 1),
    ] {
        let reference =
            SealedBlobRef { blob: BlobRef { cid, size: size_claimed }, salt: rng.array(), commitment: rng.array() };
        let blobs = vec![reference; 3];
        let (rkey, record) = sealed_at(&mut rng, Part::Record, &pad(b"with blobs", size).unwrap(), blobs);
        cases.push((name.into(), forge.with_record(&rkey, record), true));
    }

    // --- The index: a head signed over bytes that are not an honest index.
    let honest = Forge::index_of(&forge.base);
    let bytes = honest.to_bytes();
    let mut listed_twice = honest.clone();
    listed_twice.put(&sealed_collection, "zzzz", [3; 48]);
    let mut unsorted = bytes.clone();
    let tail = unsorted.split_off(unsorted.len() - 2 * (4 + 4 + 48 + sealed_collection.len()));
    unsorted.extend(tail.iter().rev());
    let mut elsewhere = honest.clone();
    for (collection, rkey) in
        [("", ""), ("com.example.other", "self"), (&*sealed_collection, ""), ("x", &*"k".repeat(70_000))]
    {
        elsewhere.put(collection, rkey, [5; 48]);
    }
    let mut crowded = honest.clone();
    for i in 0..1000u32 {
        crowded.put(&sealed_collection, &format!("missing{i:05}"), [6; 48]);
    }
    let indexes: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("cut short", bytes[..bytes.len() - 5].to_vec()),
        ("with a byte after its end", [&bytes[..], &[0]].concat()),
        ("out of order", unsorted),
        ("random", rng.vec(300)),
        ("claiming more entries than it has", {
            let mut b = bytes.clone();
            let count_at = 4 + "veil/index/v1".len();
            b[count_at..count_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            b
        }),
        ("listing records that are not there", listed_twice.to_bytes()),
        ("listing other collections and odd record keys", elsewhere.to_bytes()),
        ("listing 1000 missing records", crowded.to_bytes()),
    ];
    for (name, index) in indexes {
        let mut state = forge.base.clone();
        forge.sign(&mut state, index, |_| {});
        cases.push((format!("an index {name}"), state, true));
    }

    // --- The head and the key record: fields at their limits.
    type HeadChange = Box<dyn Fn(&mut Head)>;
    let heads: Vec<(&str, HeadChange)> = vec![
        ("no index blob", Box::new(|h| h.index_blob = None)),
        (
            "an index blob that is not there",
            Box::new(|h| h.index_blob = Some(BlobRef { cid: blob_cid(b"x"), size: 1 })),
        ),
        (
            "an index blob with no CID",
            Box::new(|h| h.index_blob = Some(BlobRef { cid: String::new(), size: u64::MAX })),
        ),
        ("no locator", Box::new(|h| h.locator = String::new())),
        ("a long locator", Box::new(|h| h.locator = "did:plc:".to_string() + &"a".repeat(50_000))),
        ("the highest counter", Box::new(|h| h.counter = u64::MAX)),
        ("counter 0", Box::new(|h| h.counter = 0)),
        ("another identity", Box::new(|h| h.identity = Identity([4; 48]))),
    ];
    for (name, change) in heads {
        let mut state = forge.base.clone();
        forge.sign(&mut state, bytes.clone(), change);
        cases.push((format!("a head with {name}"), state, true));
    }
    let own_key = world.a.me().keys[0].encryption_key().clone();
    let mut chain = KeyRecord::create(&world.a_key, &own_key, 0, vec![], &mut rng);
    let mut last = world.a_key.clone();
    for _ in 0..40 {
        let next = SigningKey::generate(&mut rng);
        chain = KeyRecord::succeed(&chain, &last, &next, &own_key, &mut rng).unwrap();
        last = next;
    }
    let long_chain = Forge { base: forge.base.clone(), key: last, counter: forge.counter };
    cases.push(("a key record after 40 successions".into(), long_chain.with_record("self", Record::Key(chain)), false));
    for (name, record) in [
        ("the highest sequence number", KeyRecord::create(&world.a_key, &own_key, u64::MAX, vec![], &mut rng)),
        ("an encryption key that is not one", {
            KeyRecord::create(&world.a_key, &EncryptionKey(vec![0xFF; own_key.0.len()]), 9, vec![], &mut rng)
        }),
        (
            "an encryption key of no length",
            KeyRecord::create(&world.a_key, &EncryptionKey(vec![]), 9, vec![], &mut rng),
        ),
    ] {
        cases.push((format!("a key record with {name}"), forge.with_record("self", Record::Key(record)), true));
    }

    // Every case, read every way a reader reads, and by the owner's own
    // restore and load (as if someone else held the signing key too).
    let (mut opened, total) = (0, cases.len());
    for (i, (name, state, every_way)) in cases.into_iter().enumerate() {
        world.host.replace(VEIL, state);
        let times = world.read(&name, if every_way { None } else { Some(i) });
        if every_way || i % 8 == 0 {
            world.own(&name);
        }
        opened += usize::from(times > 0);
    }
    // A reader skips what it cannot open and keeps the rest, so most of
    // these Veils still open. Some are refused outright.
    assert!(total >= 250, "{total} cases");
    assert!(opened > total / 3 && opened < total, "{opened} of {total} forged Veils opened");
}

/// Two of the cases above, for what they do and not only that they do not
/// panic. A holder of the signing key can set a counter to its limit. The
/// Veil's holder then gets an error where the counter would have to rise,
/// and not a counter that wraps round to 0 in a release build.
#[test]
fn a_counter_at_its_limit_is_an_error() {
    let world = World::new();
    let forge = Forge::new(&world);
    let load = |state: RepoState| {
        world.host.replace(VEIL, state);
        let saved = world.a.keyring().clone();
        Owner::load_stale(&ns(), world.host.repo(VEIL), OsRng, saved, KeyringStore::Elsewhere).unwrap()
    };
    let confirm =
        |audiences: &[AudienceSummary]| -> Vec<_> { audiences.iter().map(|s| (s.id, s.members.clone())).collect() };

    // The head counter.
    let mut state = forge.base.clone();
    forge.sign(&mut state, Forge::index_of(&forge.base).to_bytes(), |head| head.counter = u64::MAX);
    let (mut owner, audiences) = load(state);
    let error = owner.finish_restore(&confirm(&audiences)).unwrap_err();
    assert!(error.to_string().contains("head counter is at its limit"), "{error}");

    // The key record's sequence number.
    let own_key = world.a.me().keys[0].encryption_key().clone();
    let record = KeyRecord::create(&world.a_key, &own_key, u64::MAX, vec![], &mut OsRng);
    let (mut owner, audiences) = load(forge.with_record("self", Record::Key(record)));
    owner.finish_restore(&confirm(&audiences)).unwrap();
    let error = owner.rotate_encryption_key().unwrap_err();
    assert!(error.to_string().contains("sequence number is at its limit"), "{error}");
    // Everything else still works.
    owner.publish(&[KeyRef::Reader(world.reader)], b"still writable", &[]).unwrap();
    owner.commit().unwrap();
}
