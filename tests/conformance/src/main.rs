//! Veil suite 1 test vectors.
//!
//!   veil-conformance generate tests/vectors/suite1.json
//!   veil-conformance check    tests/vectors/suite1.json
//!
//! Deterministic operations are checked by recomputing them. Randomized ones
//! (HPKE encapsulation) are checked by opening the stored output. A second
//! implementation runs the same checks; `tests/conformance-ts` is one.

use serde_json::{Value, json};
use veil_pds_core::address::Address;
use veil_pds_core::delivery::{Delivery, KeyEntry, kind};
use veil_pds_core::grant::{GrantPage, open_entry, seal_entry};
use veil_pds_core::head::{Head, Index};
use veil_pds_core::kdf::{format_hash, label};
use veil_pds_core::keyrecord::{KeyRecord, Predecessor};
use veil_pds_core::keyring::{Bytes, KdfParams, Keyring, KeyringRecord, OwnKeys};
use veil_pds_core::keys::{DecryptionKey, SigningKey, VerificationKey};
use veil_pds_core::lock::{candidate_locks, lock};
use veil_pds_core::pair::{delivery_key, delivery_rkey, granted_pair_key, matched_pair_key};
use veil_pds_core::record::Record;
use veil_pds_core::seal::{Part, Position, SealedBox};
use veil_pds_core::sealed::{SealedRecord, open_content, open_slot, open_slotted, seal_content, seal_slotted};
use veil_pds_core::suite::SUITE_1;
use veil_pds_core::*;
use veil_tests::{TestRng, ns, nsid};

/// The locator used wherever a vector needs one.
const LOCATOR: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
/// The record key used wherever a vector needs one for a sealed record.
const SEALED_RKEY: &str = "3jzfcijpj2z2a";
const SLOTTED_RKEY: &str = "3jzfcijpj2z2b";

/// Encodes bytes as a hex string.
fn h(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}
/// Decodes a hex string.
fn unh(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}
/// Decodes a hex string of exactly `N` bytes.
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    unh(v).try_into().expect("length")
}
fn ident(v: &Value) -> Identity {
    Identity(arr(v))
}

fn part_json(p: Part) -> Value {
    match p {
        Part::Record => json!({ "kind": "record", "index": 0 }),
        Part::Blob(i) => json!({ "kind": "blob", "index": i }),
        Part::Slot(i) => json!({ "kind": "slot", "index": i }),
        Part::Slotted => json!({ "kind": "slotted", "index": 0 }),
    }
}
fn part_of(v: &Value) -> Part {
    let i = v["index"].as_u64().unwrap() as u32;
    match v["kind"].as_str().unwrap() {
        "record" => Part::Record,
        "blob" => Part::Blob(i),
        "slotted" => Part::Slotted,
        _ => Part::Slot(i),
    }
}

/// Builds the vector file. Every value comes from one seeded RNG, so the output
/// is the same on every run, except for grant entries: HPKE encapsulation
/// draws its own randomness.
///
/// Values are drawn from the RNG in order, so moving or adding a draw changes
/// every value after it.
fn generate() -> Value {
    let mut rng = TestRng::new(b"veil suite 1 test vectors");
    let sk = SigningKey::from_seed(rng.array());
    let reader_sk = SigningKey::from_seed(rng.array());
    let dk = DecryptionKey::from_seed(rng.array());
    let reader_dk = DecryptionKey::from_seed(rng.array());
    let owner = sk.identity();
    let reader = reader_sk.identity();

    let identity = [sk.clone(), reader_sk.clone()]
        .iter()
        .map(|k| {
            json!({
                "signing_seed": h(k.seed()),
                "verification_key": h(&k.verification_key().0),
                "identity": h(&k.identity().0),
                "address": Address::new(SUITE_1, k.identity(), None).to_string(),
                "locator": LOCATOR,
                "address_with_locator": Address::new(SUITE_1, k.identity(), Some(LOCATOR.into())).to_string(),
            })
        })
        .collect::<Vec<_>>();
    let kem = [&dk, &reader_dk]
        .iter()
        .map(|d| json!({ "seed": h(d.seed()), "encryption_key": h(&d.encryption_key().0) }))
        .collect::<Vec<_>>();
    let bare_reader = veil_pds_core::address::reader_id_of_bare_key(SUITE_1, &reader_dk.encryption_key().0);

    let pair_root: [u8; 32] = rng.array();
    let pair: Vec<Value> = [0u32, 1, 7]
        .iter()
        .map(|&epoch| {
            json!({
                "pair_root": h(&pair_root),
                "owner": h(&owner.0),
                "reader": h(&reader.0),
                "epoch": epoch,
                "key": h(&*granted_pair_key(SUITE_1, &pair_root, &owner, &reader, epoch)),
            })
        })
        .collect();
    // One matched key in each direction.
    let shared: [u8; 32] = rng.array();
    let matched = vec![
        json!({
            "shared": h(&shared),
            "author": h(&owner.0),
            "reader": h(&reader.0),
            "key": h(&*matched_pair_key(SUITE_1, &shared, &owner, &reader)),
        }),
        json!({
            "shared": h(&shared),
            "author": h(&reader.0),
            "reader": h(&owner.0),
            "key": h(&*matched_pair_key(SUITE_1, &shared, &reader, &owner)),
        }),
    ];
    let pair_key = granted_pair_key(SUITE_1, &pair_root, &owner, &reader, 0);
    let delivery = vec![json!({
        "pair_key": h(&*pair_key),
        "owner": h(&owner.0),
        "key": h(&*delivery_key(SUITE_1, &pair_key, &owner)),
        "rkey": delivery_rkey(SUITE_1, &pair_key, &owner),
    })];
    // Locks of one, two and three keys, with the keys given out of order.
    let keys: Vec<[u8; 32]> = (0..3).map(|_| rng.array()).collect();
    let locks: Vec<Value> = [vec![0], vec![1, 0], vec![2, 0, 1]]
        .iter()
        .map(|indices| {
            let lock_keys: Vec<&[u8; 32]> = indices.iter().map(|&i| &keys[i]).collect();
            json!({
                "keys": lock_keys.iter().map(|k| h(*k)).collect::<Vec<_>>(),
                "lock": h(&*lock(SUITE_1, &lock_keys).unwrap()),
            })
        })
        .collect();
    // 32 distinct keys, which is how many a delivery holds.
    let candidate_keys: Vec<[u8; 32]> = (0..32u8).map(|i| [i; 32]).collect();
    let lock_candidates = json!({ "keys": 32, "count": candidate_locks(SUITE_1, &candidate_keys).len() });

    // One sealed box for each kind of part.
    let seal_cases = [
        (Part::Record, "sealed", b"hello, veil".to_vec()),
        (Part::Blob(2), "sealed", vec![0u8; 0]),
        (Part::Slot(5), "delivery", vec![7u8; 100]),
    ];
    let seal: Vec<Value> = seal_cases
        .into_iter()
        .map(|(part, coll, plaintext)| {
            let key: [u8; 32] = rng.array();
            let salt: [u8; 32] = rng.array();
            let collection = format!("{}.{coll}", ns());
            let pos = Position { suite: SUITE_1, author: &owner, collection: &collection, rkey: SEALED_RKEY, part };
            let sealed = SealedBox::seal_with_salt(SUITE_1, &key, &salt, &pos.aad(), &plaintext);
            json!({
                "key": h(&key),
                "salt": h(&salt),
                "author": h(&owner.0),
                "collection": collection,
                "rkey": SEALED_RKEY,
                "part": part_json(part),
                "aad": h(&pos.aad()),
                "plaintext": h(&plaintext),
                "commitment": h(&sealed.commitment),
                "ciphertext": h(&sealed.ciphertext),
            })
        })
        .collect();

    // Sealing a grant entry is randomized, so the checks open these entries
    // rather than recomputing them.
    let entry = seal_entry(SUITE_1, reader_dk.encryption_key(), &owner, &reader, &pair_key).unwrap();
    let entry_bare = seal_entry(SUITE_1, reader_dk.encryption_key(), &owner, &bare_reader, &pair_key).unwrap();
    let grant = vec![
        json!({
            "reader_kem_seed": h(reader_dk.seed()),
            "reader": h(&reader.0),
            "owner": h(&owner.0),
            "entry": h(&entry),
            "expect": h(&*pair_key),
        }),
        json!({
            "reader_kem_seed": h(reader_dk.seed()),
            "reader": h(&bare_reader.0),
            "owner": h(&owner.0),
            "entry": h(&entry_bare),
            "expect": h(&*pair_key),
            "note": "bare-key reader",
        }),
        json!({
            "reader_kem_seed": h(reader_dk.seed()),
            "reader": h(&reader.0),
            "owner": h(&reader.0),
            "entry": h(&entry),
            "expect": "fail",
            "note": "wrong owner in context",
        }),
        json!({
            "reader_kem_seed": h(dk.seed()),
            "reader": h(&reader.0),
            "owner": h(&owner.0),
            "entry": h(&entry),
            "expect": "fail",
            "note": "another reader's key",
        }),
    ];

    // Key records: valid, after a succession, altered, and checked against
    // the wrong identity.
    let key_record = KeyRecord::create(&sk, dk.encryption_key(), 3, vec![], &mut rng);
    let successor_sk = SigningKey::from_seed(rng.array());
    let successor_record = KeyRecord::succeed(&key_record, &sk, &successor_sk, dk.encryption_key(), &mut rng).unwrap();
    let successor = successor_sk.identity();
    let mut tampered = key_record.clone();
    tampered.seq = 4;
    let mut key_records = vec![
        json!({
            "record": Record::Key(key_record.clone()).to_json(&ns()),
            "pinned": h(&owner.0),
            "pinned_suite": 1,
            "expect": { "identity": h(&owner.0), "root": h(&owner.0), "successions": [] },
        }),
        json!({
            "record": Record::Key(successor_record.clone()).to_json(&ns()),
            "pinned": h(&owner.0),
            "pinned_suite": 1,
            "expect": {
                "identity": h(&successor.0),
                "root": h(&owner.0),
                "successions": [[h(&owner.0), h(&successor.0)]],
            },
        }),
        json!({
            "record": Record::Key(tampered).to_json(&ns()),
            "pinned": h(&owner.0),
            "pinned_suite": 1,
            "expect": "fail",
            "note": "seq changed after signing",
        }),
        json!({
            "record": Record::Key(key_record.clone()).to_json(&ns()),
            "pinned": h(&reader.0),
            "pinned_suite": 1,
            "expect": "fail",
            "note": "wrong identity",
        }),
    ];

    // Heads: valid, rolled back, and altered after signing.
    let mut index = Index::default();
    index.put(&nsid::key(), "self", Record::Key(key_record.clone()).hash(SUITE_1));
    index.put(&nsid::sealed(), SEALED_RKEY, [0x11; 48]);
    let head = Head::create(&sk, 9, LOCATOR, &index, None, &mut rng);
    let mut forged = head.clone();
    forged.counter = 10;
    let heads = vec![
        json!({
            "record": Record::Head(head.clone()).to_json(&ns()),
            "verification_key": h(&sk.verification_key().0),
            "index": h(&index.to_bytes()),
            "highest_seen": 9,
            "expect": "ok",
        }),
        json!({
            "record": Record::Head(head.clone()).to_json(&ns()),
            "verification_key": h(&sk.verification_key().0),
            "index": h(&index.to_bytes()),
            "highest_seen": 10,
            "expect": "fail",
            "note": "rollback",
        }),
        json!({
            "record": Record::Head(forged).to_json(&ns()),
            "verification_key": h(&sk.verification_key().0),
            "index": h(&index.to_bytes()),
            "highest_seen": 0,
            "expect": "fail",
            "note": "counter changed after signing",
        }),
    ];
    let index_entries: Vec<Value> = index
        .entries
        .iter()
        .map(|(path, hash)| json!({ "collection": path.collection, "rkey": path.rkey, "hash": h(hash) }))
        .collect();
    let index_vectors = vec![json!({
        "entries": index_entries,
        "bytes": h(&index.to_bytes()),
        "hash": h(&index.hash(SUITE_1)),
    })];

    let delivered = Delivery {
        keys: vec![KeyEntry { kind: kind::CIRCLE, key: keys[0] }, KeyEntry { kind: kind::APP, key: keys[1] }],
    };
    let (delivery_record_rkey, delivery_record) = delivered.seal(&ns(), SUITE_1, &pair_key, &owner, &mut rng).unwrap();
    let delivered_keys: Vec<Value> =
        delivered.keys.iter().map(|e| json!({ "kind": e.kind, "key": h(&e.key) })).collect();
    let delivery_open = vec![json!({
        "record": Record::Delivery(delivery_record).to_json(&ns()),
        "rkey": delivery_record_rkey,
        "pair_key": h(&*pair_key),
        "owner": h(&owner.0),
        "keys": delivered_keys,
    })];

    // A record sealed for two circles at once.
    let two_key_lock = lock(SUITE_1, &[&keys[0], &keys[1]]).unwrap();
    let coll = nsid::sealed();
    let pos = Position { suite: SUITE_1, author: &owner, collection: &coll, rkey: SEALED_RKEY, part: Part::Record };
    let content = br#"{"$type":"app.example.post","text":"for two circles"}"#;
    let sealed = SealedRecord {
        suite: SUITE_1,
        sealed: seal_content(&two_key_lock, &pos, content, &mut rng).unwrap(),
        blobs: vec![],
    };
    let sealed_open = vec![json!({
        "record": Record::Sealed(sealed.clone()).to_json(&ns()),
        "rkey": SEALED_RKEY,
        "author": h(&owner.0),
        "lock": h(&*two_key_lock),
        "content": h(content),
    })];

    let mut keyring = Keyring::new();
    keyring.counter = 1;
    keyring.own = Some(OwnKeys {
        signing_seed: Bytes(*sk.seed()),
        decryption_seed: dk.seed().to_vec(),
        pair_root: Bytes(pair_root),
        key_seq: 3,
        head_counter: 9,
        locator: LOCATOR.into(),
        retired_decryption_seeds: vec![],
    });
    // Small Argon2id parameters, so that checking the vector is quick.
    let kdf = KdfParams { mem_kib: 1024, iterations: 2, parallelism: 1, salt: rng.array() };
    let passphrase = "correct horse battery staple";
    let keyring_key = kdf.derive(passphrase.as_bytes()).unwrap();
    let keyring_record = KeyringRecord::seal(&ns(), &keyring, &keyring_key, kdf, &owner, &mut rng).unwrap();
    let keyring_open = vec![json!({
        "record": Record::Keyring(keyring_record).to_json(&ns()),
        "passphrase": passphrase,
        "owner": h(&owner.0),
        "keyring_key": h(&*keyring_key),
        "cbor": h(&keyring.to_cbor()),
    })];

    // One record of each type, with its canonical encoding and hash.
    let page = {
        let mut p = GrantPage::random(SUITE_1, &mut rng);
        p.set_entry(5, &entry).unwrap();
        p
    };
    let acknowledgement = veil_pds_core::link::LinkRecord::Acknowledgement { account: "did:plc:abc".into() };
    let records: Vec<Value> = [
        (Record::Key(key_record.clone()), "self"),
        (Record::Key(successor_record.clone()), "self"),
        (Record::Head(head), "self"),
        (Record::Grant(page), "2222222222222222222222222a"),
        (Record::Sealed(sealed), SEALED_RKEY),
        (Record::Link(acknowledgement), "x"),
    ]
    .iter()
    .map(|(rec, rkey)| {
        json!({
            "collection": rec.collection(&ns()),
            "rkey": rkey,
            "record": rec.to_json(&ns()),
            "canonical": h(&rec.canonical()),
            "hash": h(&rec.hash(SUITE_1)),
        })
    })
    .collect();

    // A record with nested slots: its own content for one audience, a slot
    // for a circle inside it, and a slot that takes two keys. Two slots are
    // unused. This is the last thing drawn from the RNG, so that adding it
    // changed no earlier value.
    let slotted_lock = lock(SUITE_1, &[&keys[0]]).unwrap();
    let slot_locks = [lock(SUITE_1, &[&keys[1]]).unwrap(), lock(SUITE_1, &[&keys[1], &keys[2]]).unwrap()];
    let slot_contents: [&[u8]; 2] = [br#"{"text":"for the circle"}"#, br#"{"text":"for one match in the circle"}"#];
    let slotted_content = br#"{"$type":"app.example.profile","text":"for members"}"#;
    let slotted_pos =
        Position { suite: SUITE_1, author: &owner, collection: &coll, rkey: SLOTTED_RKEY, part: Part::Record };
    let slot_inputs =
        [Some((&*slot_locks[0], slot_contents[0])), None, Some((&*slot_locks[1], slot_contents[1])), None];
    let slotted = SealedRecord {
        suite: SUITE_1,
        sealed: seal_slotted(&slotted_lock, &slotted_pos, slotted_content, 256, &slot_inputs, &mut rng).unwrap(),
        blobs: vec![],
    };
    let slotted_open = vec![json!({
        "record": Record::Sealed(slotted).to_json(&ns()),
        "rkey": SLOTTED_RKEY,
        "author": h(&owner.0),
        "lock": h(&*slotted_lock),
        "content": h(slotted_content),
        "slot_count": 4,
        "slot_size": 256,
        "slots": [
            { "index": 0, "lock": h(&*slot_locks[0]), "content": h(slot_contents[0]) },
            { "index": 2, "lock": h(&*slot_locks[1]), "content": h(slot_contents[1]) },
        ],
    })];

    // Everything below draws from an RNG of its own, so adding to it leaves
    // the values above as they are.
    let mut rng = TestRng::new(b"veil suite 1 test vectors: suites in addresses and chains");

    // Key records again: the suite of the pinned identity, the suite of each
    // key in the chain, and a chain whose first key signed nothing.
    let mut other_suite_predecessor = Record::Key(successor_record.clone()).to_json(&ns());
    other_suite_predecessor["predecessors"][0]["suite"] = json!(2);
    let usurper_sk = SigningKey::from_seed(rng.array());
    let unsigned_chain = KeyRecord::create(
        &usurper_sk,
        dk.encryption_key(),
        0,
        // The owner's key, with the signature it gave its real successor.
        vec![Predecessor { ..successor_record.predecessors[0].clone() }],
        &mut rng,
    );
    key_records.extend([
        json!({
            "record": Record::Key(key_record.clone()).to_json(&ns()),
            "pinned": h(&owner.0),
            "pinned_suite": 2,
            "expect": "fail",
            "note": "the identity was pinned as a key of another suite",
        }),
        json!({
            "record": other_suite_predecessor,
            "pinned": h(&owner.0),
            "pinned_suite": 1,
            "expect": "fail",
            "note": "a key in the chain relabelled as another suite",
        }),
        json!({
            "record": Record::Key(unsigned_chain).to_json(&ns()),
            "pinned": h(&usurper_sk.identity().0),
            "pinned_suite": 1,
            "expect": "fail",
            "note": "names a first key that did not sign over to it",
        }),
    ]);

    // Addresses that must not parse.
    let written = Address::new(SUITE_1, owner, None).to_string();
    let base32 = |bytes: &[u8]| data_encoding::BASE32_NOPAD.encode(bytes).to_ascii_lowercase();
    let with_checksum = |body: Vec<u8>| {
        let sum = format_hash(&[label::ADDRESS_CHECKSUM.as_bytes(), &body]);
        format!("veil:{}", base32(&[&body[..], &sum[..4]].concat()))
    };
    // The last character holds only padding bits, so change the one before.
    let mut mistyped = written.clone().into_bytes();
    let at = mistyped.len() - 2;
    mistyped[at] = if mistyped[at] == b'a' { b'b' } else { b'a' };
    let addresses = vec![
        json!({ "address": written, "expect": { "suite": 1, "identity": h(&owner.0) } }),
        json!({
            "address": String::from_utf8(mistyped).unwrap(),
            "expect": "fail",
            "note": "one character changed",
        }),
        json!({
            "address": with_checksum([&[2u8][..], &owner.0].concat()),
            "expect": "fail",
            "note": "a suite this file does not cover, with a correct checksum",
        }),
        json!({
            "address": with_checksum(owner.0.to_vec()),
            "expect": "fail",
            "note": "no suite byte",
        }),
        json!({
            "address": format!("{}@example.com", Address::new(SUITE_1, owner, None)),
            "expect": "fail",
            "note": "the locator is not a DID",
        }),
    ];

    json!({
        "description": "Veil suite 1 test vectors, generated by the reference implementation. All byte strings are hex; record bodies are atproto JSON.",
        "suite": SUITE_1.byte(),
        "namespace": ns().as_str(),
        "identity": identity,
        "address": addresses,
        "kem": kem,
        "derive": { "pair": pair, "matched": matched, "delivery": delivery, "lock": locks, "lock_candidates": lock_candidates },
        "seal": seal,
        "grant": grant,
        "key_record": key_records,
        "head": heads,
        "index": index_vectors,
        "delivery_open": delivery_open,
        "sealed_open": sealed_open,
        "slotted_open": slotted_open,
        "keyring_open": keyring_open,
        "records": records,
    })
}

/// Counts passing checks and names failing ones.
struct Checker {
    ok: usize,
    failed: Vec<String>,
}

impl Checker {
    fn check(&mut self, name: impl Into<String>, cond: bool) {
        if cond { self.ok += 1 } else { self.failed.push(name.into()) }
    }
}

fn expect_fail(v: &Value) -> bool {
    v["expect"].as_str() == Some("fail")
}

/// Runs every check in a vector file.
fn check(v: &Value) -> Checker {
    let mut c = Checker { ok: 0, failed: vec![] };
    assert_eq!(v["suite"], 1);
    // The checks below read collection names from the test helpers.
    assert_eq!(v["namespace"], ns().as_str());
    for (i, t) in v["identity"].as_array().unwrap().iter().enumerate() {
        let sk = SigningKey::from_seed(arr(&t["signing_seed"]));
        c.check(format!("identity[{i}].vk"), sk.verification_key().0 == unh(&t["verification_key"]));
        c.check(format!("identity[{i}].id"), sk.identity().0.to_vec() == unh(&t["identity"]));
        let a = Address::parse(t["address"].as_str().unwrap()).unwrap();
        c.check(
            format!("identity[{i}].address"),
            a.suite == SUITE_1 && a.identity == sk.identity() && a.to_string() == t["address"],
        );
        let a = Address::parse(t["address_with_locator"].as_str().unwrap()).unwrap();
        c.check(format!("identity[{i}].locator"), a.locator.as_deref() == t["locator"].as_str());
    }
    for (i, t) in v["address"].as_array().unwrap().iter().enumerate() {
        let parsed = Address::parse(t["address"].as_str().unwrap());
        let ok = match (&parsed, expect_fail(t)) {
            (Err(_), true) => true,
            (Ok(a), false) => {
                u64::from(a.suite.byte()) == t["expect"]["suite"] && a.identity == ident(&t["expect"]["identity"])
            }
            _ => false,
        };
        c.check(format!("address[{i}]"), ok);
    }
    for (i, t) in v["kem"].as_array().unwrap().iter().enumerate() {
        let dk = DecryptionKey::from_seed(arr(&t["seed"]));
        c.check(format!("kem[{i}]"), dk.encryption_key().0 == unh(&t["encryption_key"]));
    }
    let d = &v["derive"];
    for (i, t) in d["pair"].as_array().unwrap().iter().enumerate() {
        let k = granted_pair_key(
            SUITE_1,
            &arr(&t["pair_root"]),
            &ident(&t["owner"]),
            &ident(&t["reader"]),
            t["epoch"].as_u64().unwrap() as u32,
        );
        c.check(format!("pair[{i}]"), k.to_vec() == unh(&t["key"]));
    }
    for (i, t) in d["matched"].as_array().unwrap().iter().enumerate() {
        let k = matched_pair_key(SUITE_1, &arr(&t["shared"]), &ident(&t["author"]), &ident(&t["reader"]));
        c.check(format!("matched[{i}]"), k.to_vec() == unh(&t["key"]));
    }
    for (i, t) in d["delivery"].as_array().unwrap().iter().enumerate() {
        let pk = arr(&t["pair_key"]);
        let o = ident(&t["owner"]);
        c.check(format!("delivery_key[{i}]"), delivery_key(SUITE_1, &pk, &o).to_vec() == unh(&t["key"]));
        c.check(format!("delivery_rkey[{i}]"), delivery_rkey(SUITE_1, &pk, &o) == t["rkey"]);
    }
    for (i, t) in d["lock"].as_array().unwrap().iter().enumerate() {
        let ks: Vec<[u8; 32]> = t["keys"].as_array().unwrap().iter().map(arr).collect();
        let refs: Vec<&[u8; 32]> = ks.iter().collect();
        c.check(format!("lock[{i}]"), lock(SUITE_1, &refs).unwrap().to_vec() == unh(&t["lock"]));
    }
    let n = d["lock_candidates"]["keys"].as_u64().unwrap() as u8;
    let candidate_keys: Vec<[u8; 32]> = (0..n).map(|i| [i; 32]).collect();
    let count = candidate_locks(SUITE_1, &candidate_keys).len() as u64;
    c.check("lock_candidates", count == d["lock_candidates"]["count"]);
    for (i, t) in v["seal"].as_array().unwrap().iter().enumerate() {
        let author = ident(&t["author"]);
        let coll = t["collection"].as_str().unwrap();
        let pos = Position {
            suite: SUITE_1,
            author: &author,
            collection: coll,
            rkey: t["rkey"].as_str().unwrap(),
            part: part_of(&t["part"]),
        };
        c.check(format!("seal[{i}].aad"), pos.aad() == unh(&t["aad"]));
        let b =
            SealedBox::seal_with_salt(SUITE_1, &arr(&t["key"]), &arr(&t["salt"]), &pos.aad(), &unh(&t["plaintext"]));
        c.check(format!("seal[{i}].commitment"), b.commitment.to_vec() == unh(&t["commitment"]));
        c.check(format!("seal[{i}].ciphertext"), b.ciphertext == unh(&t["ciphertext"]));
    }
    for (i, t) in v["grant"].as_array().unwrap().iter().enumerate() {
        let dk = DecryptionKey::from_seed(arr(&t["reader_kem_seed"]));
        let opened = open_entry(SUITE_1, &unh(&t["entry"]), &dk, &ident(&t["owner"]), &ident(&t["reader"]));
        let ok =
            if expect_fail(t) { opened.is_err() } else { opened.map(|k| k.to_vec()).ok() == Some(unh(&t["expect"])) };
        c.check(format!("grant[{i}]"), ok);
    }
    for (i, t) in v["key_record"].as_array().unwrap().iter().enumerate() {
        let verified = match Record::from_json(&ns(), &nsid::key(), &t["record"]) {
            // The pinned identity's suite, as a suite this build has. If it
            // has no such suite, no key in the record can be of it.
            Ok(Record::Key(k)) => SuiteId::new(t["pinned_suite"].as_u64().unwrap() as u8)
                .and_then(|suite| k.verify_against(&ident(&t["pinned"]), Some(suite)))
                .ok(),
            _ => None,
        };
        let ok = match (&verified, expect_fail(t)) {
            (None, true) => true,
            (Some(key), false) => {
                let expected = &t["expect"];
                let successions = expected["successions"].as_array().unwrap();
                key.identity.0.to_vec() == unh(&expected["identity"])
                    && key.root.0.to_vec() == unh(&expected["root"])
                    && key.successions.len() == successions.len()
                    && key.successions.iter().zip(successions).all(|(succession, s)| {
                        succession.from.0.to_vec() == unh(&s[0]) && succession.to.0.to_vec() == unh(&s[1])
                    })
            }
            _ => false,
        };
        c.check(format!("key_record[{i}]"), ok);
    }
    for (i, t) in v["head"].as_array().unwrap().iter().enumerate() {
        let vk = VerificationKey::from_bytes(SUITE_1, &unh(&t["verification_key"])).unwrap();
        let accepted = match Record::from_json(&ns(), &nsid::head(), &t["record"]) {
            Ok(Record::Head(head)) => {
                head.verify(&vk, t["highest_seen"].as_u64().unwrap()).is_ok()
                    && head.check_index(&unh(&t["index"])).is_ok()
            }
            _ => false,
        };
        let ok = if expect_fail(t) { !accepted } else { accepted };
        c.check(format!("head[{i}]"), ok);
    }
    for (i, t) in v["index"].as_array().unwrap().iter().enumerate() {
        let mut idx = Index::default();
        for e in t["entries"].as_array().unwrap() {
            idx.put(e["collection"].as_str().unwrap(), e["rkey"].as_str().unwrap(), arr(&e["hash"]));
        }
        c.check(format!("index[{i}].bytes"), idx.to_bytes() == unh(&t["bytes"]));
        c.check(format!("index[{i}].hash"), idx.hash(SUITE_1).to_vec() == unh(&t["hash"]));
    }
    for (i, t) in v["delivery_open"].as_array().unwrap().iter().enumerate() {
        let expected = t["keys"].as_array().unwrap();
        let opened = match Record::from_json(&ns(), &nsid::delivery(), &t["record"]) {
            Ok(Record::Delivery(record)) => {
                Delivery::open(&ns(), &record, &arr(&t["pair_key"]), &ident(&t["owner"]), t["rkey"].as_str().unwrap())
                    .ok()
            }
            _ => None,
        };
        let ok = opened.is_some_and(|d| {
            d.keys.len() == expected.len()
                && d.keys.iter().zip(expected).all(|(entry, e)| {
                    entry.kind as u64 == e["kind"].as_u64().unwrap() && entry.key.to_vec() == unh(&e["key"])
                })
        });
        c.check(format!("delivery_open[{i}]"), ok);
    }
    for (i, t) in v["sealed_open"].as_array().unwrap().iter().enumerate() {
        let author = ident(&t["author"]);
        let coll = nsid::sealed();
        let pos = Position {
            suite: SUITE_1,
            author: &author,
            collection: &coll,
            rkey: t["rkey"].as_str().unwrap(),
            part: Part::Record,
        };
        let ok = match Record::from_json(&ns(), &coll, &t["record"]) {
            Ok(Record::Sealed(s)) => open_content(&arr(&t["lock"]), &pos, &s.sealed)
                .map(|p| p.to_vec() == unh(&t["content"]))
                .unwrap_or(false),
            _ => false,
        };
        c.check(format!("sealed_open[{i}]"), ok);
    }
    for (i, t) in v["slotted_open"].as_array().unwrap().iter().enumerate() {
        let author = ident(&t["author"]);
        let coll = nsid::sealed();
        let pos = Position {
            suite: SUITE_1,
            author: &author,
            collection: &coll,
            rkey: t["rkey"].as_str().unwrap(),
            part: Part::Record,
        };
        let lock: [u8; 32] = arr(&t["lock"]);
        let listed = t["slots"].as_array().unwrap();
        let ok = match Record::from_json(&ns(), &coll, &t["record"]) {
            Ok(Record::Sealed(s)) => match open_slotted(&lock, &pos, &s.sealed) {
                Ok(o) => {
                    let used = |index: usize| listed.iter().find(|l| l["index"].as_u64() == Some(index as u64));
                    // The layout is its own: the plain layout does not open it.
                    open_content(&lock, &pos, &s.sealed).is_err()
                        && o.content.to_vec() == unh(&t["content"])
                        && o.slots.len() as u64 == t["slot_count"].as_u64().unwrap()
                        && o.slot_size as u64 == t["slot_size"].as_u64().unwrap()
                        // Each listed slot opens with its lock, and no other
                        // slot opens with any of the locks.
                        && o.slots.iter().enumerate().all(|(index, slot)| {
                            listed.iter().all(|l| {
                                let opened = open_slot(&pos, index, slot, &arr(&l["lock"]));
                                match used(index) {
                                    Some(u) if u["lock"] == l["lock"] => {
                                        opened.is_ok_and(|c| c.to_vec() == unh(&u["content"]))
                                    }
                                    _ => opened.is_err(),
                                }
                            })
                        })
                }
                Err(_) => false,
            },
            _ => false,
        };
        c.check(format!("slotted_open[{i}]"), ok);
    }
    for (i, t) in v["keyring_open"].as_array().unwrap().iter().enumerate() {
        let ok = match Record::from_json(&ns(), &nsid::keyring(), &t["record"]) {
            Ok(Record::Keyring(k)) => {
                let key = k.kdf.derive(t["passphrase"].as_str().unwrap().as_bytes()).unwrap();
                key.to_vec() == unh(&t["keyring_key"])
                    && k.open(&ns(), &key, &ident(&t["owner"]))
                        .map(|kr| kr.to_cbor().to_vec() == unh(&t["cbor"]))
                        .unwrap_or(false)
            }
            _ => false,
        };
        c.check(format!("keyring_open[{i}]"), ok);
    }
    for (i, t) in v["records"].as_array().unwrap().iter().enumerate() {
        let coll = t["collection"].as_str().unwrap();
        match Record::from_json(&ns(), coll, &t["record"]) {
            Ok(r) => {
                c.check(format!("records[{i}].canonical"), r.canonical() == unh(&t["canonical"]));
                c.check(format!("records[{i}].hash"), r.hash(SUITE_1).to_vec() == unh(&t["hash"]));
                c.check(format!("records[{i}].json"), r.to_json(&ns()) == t["record"]);
            }
            Err(_) => c.check(format!("records[{i}].parse"), false),
        }
    }
    c
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("generate") => {
            let path = args.get(2).expect("output path");
            let v = generate();
            std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
            let c = check(&v);
            assert!(c.failed.is_empty(), "generated vectors fail their own checks: {:?}", c.failed);
            println!("wrote {path}: {} checks pass", c.ok);
        }
        Some("check") => {
            let path = args.get(2).expect("vector file");
            let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            let c = check(&v);
            println!("{} checks pass, {} fail", c.ok, c.failed.len());
            for f in &c.failed {
                println!("FAIL {f}");
            }
            std::process::exit(if c.failed.is_empty() { 0 } else { 1 });
        }
        _ => {
            eprintln!("usage: veil-conformance generate|check <file>");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn committed_vectors_pass() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/suite1.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let c = super::check(&v);
        assert!(c.failed.is_empty(), "{:?}", c.failed);
        assert!(c.ok >= 60);
    }

    #[test]
    fn regenerated_vectors_pass() {
        let c = super::check(&super::generate());
        assert!(c.failed.is_empty(), "{:?}", c.failed);
    }
}
