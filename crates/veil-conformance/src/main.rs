//! Veil suite 1 test vectors.
//!
//!   veil-conformance generate conformance/vectors/suite1.json
//!   veil-conformance check    conformance/vectors/suite1.json
//!
//! Deterministic operations are checked by recomputing them. Randomized ones
//! (HPKE encapsulation) are checked by opening the stored output. A second
//! implementation runs the same checks; `conformance/js` is one.

use serde_json::{json, Value};
use veil_core::address::Address;
use veil_core::delivery::{kind, Delivery};
use veil_core::grant::{open_entry, seal_entry, GrantPage};
use veil_core::head::{Head, Index};
use veil_core::keyrecord::KeyRecord;
use veil_core::keyring::{Bytes, KdfParams, Keyring, KeyringRecord, OwnKeys};
use veil_core::keys::{DecryptionKey, EncryptionKey, SigningKey, VerificationKey};
use veil_core::lock::{candidate_locks, lock};
use veil_core::pair::{delivery_key, delivery_rkey, granted_pair_key, matched_pair_key};
use veil_core::record::Record;
use veil_core::seal::{Part, Position, SealedBox};
use veil_core::sealed::{open_content, seal_content, SealedRecord};
use veil_core::suite::SUITE_1;
use veil_core::*;

fn h(b: &[u8]) -> Value {
    Value::String(hex::encode(b))
}
fn unh(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}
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
    }
}
fn part_of(v: &Value) -> Part {
    let i = v["index"].as_u64().unwrap() as u32;
    match v["kind"].as_str().unwrap() {
        "record" => Part::Record,
        "blob" => Part::Blob(i),
        _ => Part::Slot(i),
    }
}

fn generate() -> Value {
    let mut r = TestRng::new(b"veil suite 1 test vectors");
    let sk = SigningKey::from_seed(r.array());
    let sk2 = SigningKey::from_seed(r.array());
    let dk = DecryptionKey::from_seed(r.array());
    let reader_dk = DecryptionKey::from_seed(r.array());
    let owner = sk.identity();
    let reader = sk2.identity();

    let identity = vec![sk.clone(), sk2.clone()]
        .iter()
        .map(|k| {
            json!({
                "signing_seed": h(k.seed()),
                "verification_key": h(&k.verification_key().0),
                "identity": h(&k.identity().0),
                "address": Address::new(k.identity(), None).to_string(),
                "locator": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
                "address_with_locator": Address::new(k.identity(), Some("did:plc:ewvi7nxzyoun6zhxrhs64oiz".into())).to_string(),
            })
        })
        .collect::<Vec<_>>();
    let kem = vec![&dk, &reader_dk]
        .iter()
        .map(|d| json!({ "seed": h(d.seed()), "encryption_key": h(&d.encryption_key().0) }))
        .collect::<Vec<_>>();
    let bare_reader = veil_core::address::reader_id_of_bare_key(&reader_dk.encryption_key().0);

    let root: [u8; 32] = r.array();
    let pair: Vec<Value> = [0u32, 1, 7]
        .iter()
        .map(|&e| json!({ "pair_root": h(&root), "owner": h(&owner.0), "reader": h(&reader.0), "epoch": e, "key": h(&*granted_pair_key(SUITE_1, &root, &owner, &reader, e)) }))
        .collect();
    let shared: [u8; 32] = r.array();
    let matched = vec![
        json!({ "shared": h(&shared), "author": h(&owner.0), "reader": h(&reader.0), "key": h(&*matched_pair_key(SUITE_1, &shared, &owner, &reader)) }),
        json!({ "shared": h(&shared), "author": h(&reader.0), "reader": h(&owner.0), "key": h(&*matched_pair_key(SUITE_1, &shared, &reader, &owner)) }),
    ];
    let pk = granted_pair_key(SUITE_1, &root, &owner, &reader, 0);
    let delivery = vec![json!({ "pair_key": h(&*pk), "owner": h(&owner.0), "key": h(&*delivery_key(SUITE_1, &pk, &owner)), "rkey": delivery_rkey(SUITE_1, &pk, &owner) })];
    let keys: Vec<[u8; 32]> = (0..3).map(|_| r.array()).collect();
    let locks: Vec<Value> = [vec![0], vec![1, 0], vec![2, 0, 1]]
        .iter()
        .map(|idx| {
            let ks: Vec<&[u8; 32]> = idx.iter().map(|&i| &keys[i]).collect();
            json!({ "keys": ks.iter().map(|k| h(*k)).collect::<Vec<_>>(), "lock": h(&*lock(SUITE_1, &ks).unwrap()) })
        })
        .collect();

    let seal: Vec<Value> = [(Part::Record, "sealed", b"hello, veil".to_vec()), (Part::Blob(2), "sealed", vec![0u8; 0]), (Part::Slot(5), "delivery", vec![7u8; 100])]
        .into_iter()
        .map(|(part, coll, pt)| {
            let key: [u8; 32] = r.array();
            let salt: [u8; 32] = r.array();
            let collection = format!("{}.{coll}", nsid::NAMESPACE);
            let pos = Position { suite: SUITE_1, author: &owner, collection: &collection, rkey: "3jzfcijpj2z2a", part };
            let b = SealedBox::seal_with_salt(SUITE_1, &key, &salt, &pos.aad(), &pt);
            json!({ "key": h(&key), "salt": h(&salt), "author": h(&owner.0), "collection": collection, "rkey": "3jzfcijpj2z2a",
                    "part": part_json(part), "aad": h(&pos.aad()), "plaintext": h(&pt),
                    "commitment": h(&b.commitment), "ciphertext": h(&b.ciphertext) })
        })
        .collect();

    // Grants: randomized, so vectors are opened, not recomputed.
    let entry = seal_entry(SUITE_1, reader_dk.encryption_key(), &owner, &reader, &pk).unwrap();
    let entry_bare = seal_entry(SUITE_1, reader_dk.encryption_key(), &owner, &bare_reader, &pk).unwrap();
    let grant = vec![
        json!({ "reader_kem_seed": h(reader_dk.seed()), "reader": h(&reader.0), "owner": h(&owner.0), "entry": h(&entry), "expect": h(&*pk) }),
        json!({ "reader_kem_seed": h(reader_dk.seed()), "reader": h(&bare_reader.0), "owner": h(&owner.0), "entry": h(&entry_bare), "expect": h(&*pk), "note": "bare-key reader" }),
        json!({ "reader_kem_seed": h(reader_dk.seed()), "reader": h(&reader.0), "owner": h(&reader.0), "entry": h(&entry), "expect": "fail", "note": "wrong owner in context" }),
        json!({ "reader_kem_seed": h(dk.seed()), "reader": h(&reader.0), "owner": h(&owner.0), "entry": h(&entry), "expect": "fail", "note": "another reader's key" }),
    ];

    // Records.
    let key_rec = KeyRecord::create(&sk, dk.encryption_key(), 3, vec![], &mut r);
    let sk3 = SigningKey::from_seed(r.array());
    let succ = KeyRecord::succeed(&key_rec, &sk, &sk3, dk.encryption_key(), &mut r).unwrap();
    let mut tampered = key_rec.clone();
    tampered.seq = 4;
    let key_records = vec![
        json!({ "record": Record::Key(key_rec.clone()).to_json(), "pinned": h(&owner.0), "expect": { "identity": h(&owner.0), "root": h(&owner.0), "successions": [] } }),
        json!({ "record": Record::Key(succ.clone()).to_json(), "pinned": h(&owner.0), "expect": { "identity": h(&sk3.identity().0), "root": h(&owner.0), "successions": [[h(&owner.0), h(&sk3.identity().0)]] } }),
        json!({ "record": Record::Key(tampered).to_json(), "pinned": h(&owner.0), "expect": "fail", "note": "seq changed after signing" }),
        json!({ "record": Record::Key(key_rec.clone()).to_json(), "pinned": h(&reader.0), "expect": "fail", "note": "wrong identity" }),
    ];
    let mut index = Index::default();
    index.put(&nsid::key(), "self", Record::Key(key_rec.clone()).hash());
    index.put(&nsid::sealed(), "3jzfcijpj2z2a", [0x11; 48]);
    let head = Head::create(&sk, 9, "did:plc:ewvi7nxzyoun6zhxrhs64oiz", &index, None, &mut r);
    let mut forged = head.clone();
    forged.counter = 10;
    let heads = vec![
        json!({ "record": Record::Head(head.clone()).to_json(), "verification_key": h(&sk.verification_key().0), "index": h(&index.to_bytes()), "highest_seen": 9, "expect": "ok" }),
        json!({ "record": Record::Head(head.clone()).to_json(), "verification_key": h(&sk.verification_key().0), "index": h(&index.to_bytes()), "highest_seen": 10, "expect": "fail", "note": "rollback" }),
        json!({ "record": Record::Head(forged).to_json(), "verification_key": h(&sk.verification_key().0), "index": h(&index.to_bytes()), "highest_seen": 0, "expect": "fail", "note": "counter changed after signing" }),
    ];
    let index_v = vec![json!({
        "entries": index.entries.iter().map(|((c, k), hs)| json!({ "collection": c, "rkey": k, "hash": h(hs) })).collect::<Vec<_>>(),
        "bytes": h(&index.to_bytes()), "hash": h(&index.hash()),
    })];

    let d = Delivery { keys: vec![(kind::CIRCLE, keys[0]), (kind::APP, keys[1])] };
    let (drkey, drec) = d.seal(SUITE_1, &pk, &owner, &mut r).unwrap();
    let delivery_open = vec![json!({ "record": Record::Delivery(drec).to_json(), "rkey": drkey, "pair_key": h(&*pk), "owner": h(&owner.0),
        "keys": d.keys.iter().map(|(k, key)| json!({ "kind": k, "key": h(key) })).collect::<Vec<_>>() })];

    let l = lock(SUITE_1, &[&keys[0], &keys[1]]).unwrap();
    let coll = nsid::sealed();
    let pos = Position { suite: SUITE_1, author: &owner, collection: &coll, rkey: "3jzfcijpj2z2a", part: Part::Record };
    let content = br#"{"$type":"app.example.post","text":"for two circles"}"#;
    let sealed = SealedRecord { suite: SUITE_1, sealed: seal_content(&l, &pos, content, &mut r).unwrap(), blobs: vec![] };
    let sealed_open = vec![json!({ "record": Record::Sealed(sealed.clone()).to_json(), "rkey": "3jzfcijpj2z2a", "author": h(&owner.0), "lock": h(&*l), "content": h(content) })];

    let mut kr = Keyring::new();
    kr.counter = 1;
    kr.own = Some(OwnKeys {
        signing_seed: Bytes(*sk.seed()),
        decryption_seed: dk.seed().to_vec(),
        pair_root: Bytes(root),
        key_seq: 3,
        head_counter: 9,
        locator: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".into(),
        retired_decryption_seeds: vec![],
    });
    let kdf = KdfParams { mem_kib: 1024, iterations: 2, parallelism: 1, salt: r.array() };
    let kkey = kdf.derive(b"correct horse battery staple").unwrap();
    let krec = KeyringRecord::seal(&kr, &kkey, kdf, &owner, &mut r).unwrap();
    let keyring_open = vec![json!({ "record": Record::Keyring(krec).to_json(), "passphrase": "correct horse battery staple", "owner": h(&owner.0),
        "keyring_key": h(&*kkey), "cbor": h(&kr.to_cbor()) })];

    let page = {
        let mut p = GrantPage::random(SUITE_1, &mut r);
        p.set_entry(5, &entry);
        p
    };
    let records: Vec<Value> = [
        (Record::Key(key_rec), "self"),
        (Record::Key(succ), "self"),
        (Record::Head(head), "self"),
        (Record::Grant(page), "2222222222222222222222222a"),
        (Record::Sealed(sealed), "3jzfcijpj2z2a"),
        (Record::Link(veil_core::link::LinkRecord::Acknowledgement { account: "did:plc:abc".into() }), "x"),
    ]
    .iter()
    .map(|(rec, rkey)| json!({ "collection": rec.collection(), "rkey": rkey, "record": rec.to_json(), "canonical": h(&rec.canonical()), "hash": h(&rec.hash()) }))
    .collect();

    json!({
        "description": "Veil suite 1 test vectors. Unreviewed: generated by the reference implementation for the security review. All byte strings are hex; record bodies are atproto JSON.",
        "suite": SUITE_1,
        "namespace": nsid::NAMESPACE,
        "identity": identity,
        "kem": kem,
        "derive": { "pair": pair, "matched": matched, "delivery": delivery, "lock": locks, "lock_candidates": { "keys": 32, "count": candidate_locks(SUITE_1, &(0..32u8).map(|i| [i; 32]).collect::<Vec<_>>()).len() } },
        "seal": seal,
        "grant": grant,
        "key_record": key_records,
        "head": heads,
        "index": index_v,
        "delivery_open": delivery_open,
        "sealed_open": sealed_open,
        "keyring_open": keyring_open,
        "records": records,
    })
}

struct Checker {
    ok: usize,
    failed: Vec<String>,
}

impl Checker {
    fn check(&mut self, name: impl Into<String>, cond: bool) {
        if cond {
            self.ok += 1
        } else {
            self.failed.push(name.into())
        }
    }
}

fn expect_fail(v: &Value) -> bool {
    v["expect"].as_str() == Some("fail")
}

fn check(v: &Value) -> Checker {
    let mut c = Checker { ok: 0, failed: vec![] };
    assert_eq!(v["suite"], 1);
    for (i, t) in v["identity"].as_array().unwrap().iter().enumerate() {
        let sk = SigningKey::from_seed(arr(&t["signing_seed"]));
        c.check(format!("identity[{i}].vk"), sk.verification_key().0 == unh(&t["verification_key"]));
        c.check(format!("identity[{i}].id"), sk.identity().0.to_vec() == unh(&t["identity"]));
        let a = Address::parse(t["address"].as_str().unwrap()).unwrap();
        c.check(format!("identity[{i}].address"), a.identity == sk.identity() && a.to_string() == t["address"]);
        let a = Address::parse(t["address_with_locator"].as_str().unwrap()).unwrap();
        c.check(format!("identity[{i}].locator"), a.locator.as_deref() == t["locator"].as_str());
    }
    for (i, t) in v["kem"].as_array().unwrap().iter().enumerate() {
        let dk = DecryptionKey::from_seed(arr(&t["seed"]));
        c.check(format!("kem[{i}]"), dk.encryption_key().0 == unh(&t["encryption_key"]));
    }
    let d = &v["derive"];
    for (i, t) in d["pair"].as_array().unwrap().iter().enumerate() {
        let k = granted_pair_key(SUITE_1, &arr(&t["pair_root"]), &ident(&t["owner"]), &ident(&t["reader"]), t["epoch"].as_u64().unwrap() as u32);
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
    c.check("lock_candidates", candidate_locks(SUITE_1, &(0..n).map(|i| [i; 32]).collect::<Vec<_>>()).len() as u64 == d["lock_candidates"]["count"]);
    for (i, t) in v["seal"].as_array().unwrap().iter().enumerate() {
        let author = ident(&t["author"]);
        let coll = t["collection"].as_str().unwrap();
        let pos = Position { suite: SUITE_1, author: &author, collection: coll, rkey: t["rkey"].as_str().unwrap(), part: part_of(&t["part"]) };
        c.check(format!("seal[{i}].aad"), pos.aad() == unh(&t["aad"]));
        let b = SealedBox::seal_with_salt(SUITE_1, &arr(&t["key"]), &arr(&t["salt"]), &pos.aad(), &unh(&t["plaintext"]));
        c.check(format!("seal[{i}].commitment"), b.commitment.to_vec() == unh(&t["commitment"]));
        c.check(format!("seal[{i}].ciphertext"), b.ciphertext == unh(&t["ciphertext"]));
    }
    for (i, t) in v["grant"].as_array().unwrap().iter().enumerate() {
        let dk = DecryptionKey::from_seed(arr(&t["reader_kem_seed"]));
        let r = open_entry(SUITE_1, &unh(&t["entry"]), &dk, &ident(&t["owner"]), &ident(&t["reader"]));
        c.check(format!("grant[{i}]"), if expect_fail(t) { r.is_err() } else { r.map(|k| k.to_vec()).ok() == Some(unh(&t["expect"])) });
    }
    for (i, t) in v["key_record"].as_array().unwrap().iter().enumerate() {
        let r = Record::from_json(&nsid::key(), &t["record"]);
        let res = r.ok().and_then(|r| match r {
            Record::Key(k) => k.verify_against(&ident(&t["pinned"])).ok(),
            _ => None,
        });
        let ok = match (&res, expect_fail(t)) {
            (None, true) => true,
            (Some(vk), false) => {
                let e = &t["expect"];
                vk.identity.0.to_vec() == unh(&e["identity"])
                    && vk.root.0.to_vec() == unh(&e["root"])
                    && vk.successions.len() == e["successions"].as_array().unwrap().len()
                    && vk.successions.iter().zip(e["successions"].as_array().unwrap()).all(|((f, to), s)| f.0.to_vec() == unh(&s[0]) && to.0.to_vec() == unh(&s[1]))
            }
            _ => false,
        };
        c.check(format!("key_record[{i}]"), ok);
    }
    for (i, t) in v["head"].as_array().unwrap().iter().enumerate() {
        let vk = VerificationKey::from_bytes(&unh(&t["verification_key"])).unwrap();
        let ok = match Record::from_json(&nsid::head(), &t["record"]) {
            Ok(Record::Head(hd)) => hd.verify(&vk, t["highest_seen"].as_u64().unwrap()).is_ok() && hd.check_index(&unh(&t["index"])).is_ok(),
            _ => false,
        };
        c.check(format!("head[{i}]"), ok != expect_fail(t));
    }
    for (i, t) in v["index"].as_array().unwrap().iter().enumerate() {
        let mut idx = Index::default();
        for e in t["entries"].as_array().unwrap() {
            idx.put(e["collection"].as_str().unwrap(), e["rkey"].as_str().unwrap(), arr(&e["hash"]));
        }
        c.check(format!("index[{i}].bytes"), idx.to_bytes() == unh(&t["bytes"]));
        c.check(format!("index[{i}].hash"), idx.hash().to_vec() == unh(&t["hash"]));
    }
    for (i, t) in v["delivery_open"].as_array().unwrap().iter().enumerate() {
        let ok = match Record::from_json(&nsid::delivery(), &t["record"]) {
            Ok(Record::Delivery(dr)) => Delivery::open(&dr, &arr(&t["pair_key"]), &ident(&t["owner"]), t["rkey"].as_str().unwrap())
                .map(|d| {
                    d.keys.len() == t["keys"].as_array().unwrap().len()
                        && d.keys.iter().zip(t["keys"].as_array().unwrap()).all(|((k, key), e)| *k as u64 == e["kind"].as_u64().unwrap() && key.to_vec() == unh(&e["key"]))
                })
                .unwrap_or(false),
            _ => false,
        };
        c.check(format!("delivery_open[{i}]"), ok);
    }
    for (i, t) in v["sealed_open"].as_array().unwrap().iter().enumerate() {
        let author = ident(&t["author"]);
        let coll = nsid::sealed();
        let pos = Position { suite: SUITE_1, author: &author, collection: &coll, rkey: t["rkey"].as_str().unwrap(), part: Part::Record };
        let ok = match Record::from_json(&coll, &t["record"]) {
            Ok(Record::Sealed(s)) => open_content(&arr(&t["lock"]), &pos, &s.sealed).map(|p| p.to_vec() == unh(&t["content"])).unwrap_or(false),
            _ => false,
        };
        c.check(format!("sealed_open[{i}]"), ok);
    }
    for (i, t) in v["keyring_open"].as_array().unwrap().iter().enumerate() {
        let ok = match Record::from_json(&nsid::keyring(), &t["record"]) {
            Ok(Record::Keyring(k)) => {
                let key = k.kdf.derive(t["passphrase"].as_str().unwrap().as_bytes()).unwrap();
                key.to_vec() == unh(&t["keyring_key"]) && k.open(&key, &ident(&t["owner"])).map(|kr| kr.to_cbor().to_vec() == unh(&t["cbor"])).unwrap_or(false)
            }
            _ => false,
        };
        c.check(format!("keyring_open[{i}]"), ok);
    }
    for (i, t) in v["records"].as_array().unwrap().iter().enumerate() {
        let coll = t["collection"].as_str().unwrap();
        match Record::from_json(coll, &t["record"]) {
            Ok(r) => {
                c.check(format!("records[{i}].canonical"), r.canonical() == unh(&t["canonical"]));
                c.check(format!("records[{i}].hash"), r.hash().to_vec() == unh(&t["hash"]));
                c.check(format!("records[{i}].json"), r.to_json() == t["record"]);
            }
            Err(_) => c.check(format!("records[{i}].parse"), false),
        }
    }
    let _ = EncryptionKey::from_bytes;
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
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/vectors/suite1.json");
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
