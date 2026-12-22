//! Veil records as atproto records.
//!
//! Each record has two forms. The atproto form is JSON (and DAG-CBOR in the
//! repository), with ciphertext and keys in the Lexicon `bytes` type. The
//! canonical form is Veil's own byte encoding (see `codec`), which is what the
//! index hashes. Clients rebuild the canonical form from the fields they
//! receive, so nothing Veil checks depends on how a host encodes records.

use crate::codec::Writer;
use crate::delivery::DeliveryRecord;
use crate::grant::GrantPage;
use crate::head::Head;
use crate::kdf::hash;
use crate::keyrecord::{KeyRecord, Predecessor};
use crate::keyring::{KdfParams, KeyringRecord};
use crate::link::LinkRecord;
use crate::seal::SealedBox;
use crate::sealed::{BlobRef, SealedBlobRef, SealedRecord};
use crate::suite::backends::password::ARGON2ID as KEYRING_KDF;
use crate::suite::{HASH_LEN, SuiteId};
use crate::{Error, Identity, Namespace, Result};
use data_encoding::BASE64_NOPAD;
use serde_json::{Map, Value, json};

/// The only keyring KDF suite 1 defines. It is named in the record so a later
/// suite can change it.
/// Any Veil record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// The key record.
    Key(KeyRecord),
    /// The head.
    Head(Head),
    /// A page of grant entries.
    Grant(GrantPage),
    /// A delivery of audience keys to one reader.
    Delivery(DeliveryRecord),
    /// A sealed record: content, and references to its blobs.
    Sealed(SealedRecord),
    /// The holder's keyring, sealed.
    Keyring(KeyringRecord),
    /// A link between an account and a Veil.
    Link(LinkRecord),
}

fn sealed_box_canonical(w: &mut Writer, b: &SealedBox) {
    w.raw(&b.salt).raw(&b.commitment).bytes(&b.ciphertext);
}

impl Record {
    /// The collection this kind of record lives in, in namespace `ns`.
    pub fn collection(&self, ns: &Namespace) -> String {
        match self {
            Record::Key(_) => ns.key(),
            Record::Head(_) => ns.head(),
            Record::Grant(_) => ns.grant(),
            Record::Delivery(_) => ns.delivery(),
            Record::Sealed(_) => ns.sealed(),
            Record::Keyring(_) => ns.keyring(),
            Record::Link(_) => ns.link(),
        }
    }

    /// The canonical bytes: what [`hash`](Self::hash) hashes.
    pub fn canonical(&self) -> Vec<u8> {
        match self {
            Record::Key(k) => k.canonical(),
            Record::Head(h) => h.canonical(),
            Record::Grant(g) => {
                let mut w = Writer::tagged("veil/grant-record/v1");
                w.u8(g.suite.byte()).bytes(&g.entries);
                w.finish()
            }
            Record::Delivery(d) => {
                let mut w = Writer::tagged("veil/delivery-record/v1");
                w.u8(d.suite.byte());
                sealed_box_canonical(&mut w, &d.sealed);
                w.finish()
            }
            Record::Sealed(s) => {
                let mut w = Writer::tagged("veil/sealed-record/v1");
                w.u8(s.suite.byte());
                sealed_box_canonical(&mut w, &s.sealed);
                w.u32(s.blobs.len() as u32);
                for b in &s.blobs {
                    w.str(&b.blob.cid).u64(b.blob.size).raw(&b.salt).raw(&b.commitment);
                }
                w.finish()
            }
            Record::Keyring(k) => {
                let mut w = Writer::tagged("veil/keyring-record/v1");
                w.u8(k.suite.byte()).str(KEYRING_KDF);
                w.u32(k.kdf.mem_kib).u32(k.kdf.iterations).u32(k.kdf.parallelism).raw(&k.kdf.salt);
                sealed_box_canonical(&mut w, &k.sealed);
                w.finish()
            }
            Record::Link(l) => l.canonical(),
        }
    }

    /// SHA-384 of the canonical bytes: what the index lists.
    pub fn hash(&self, suite: SuiteId) -> [u8; HASH_LEN] {
        hash(suite, &[&self.canonical()])
    }

    /// Blobs this record references, which the host must keep.
    pub fn blob_refs(&self) -> Vec<BlobRef> {
        match self {
            Record::Sealed(s) => s.blobs.iter().map(|b| b.blob.clone()).collect(),
            Record::Head(h) => h.index_blob.iter().cloned().collect(),
            _ => vec![],
        }
    }

    /// The atproto JSON form, with `$type` set to the record's collection in
    /// namespace `ns`.
    pub fn to_json(&self, ns: &Namespace) -> Value {
        let mut m = match self {
            Record::Key(k) => json!({
                "suite": k.suite.byte(),
                "verificationKey": bytes(&k.verification_key),
                "encryptionKey": bytes(&k.encryption_key),
                "seq": k.seq,
                "predecessors": k.predecessors.iter().map(|p| json!({
                    "suite": p.suite.byte(),
                    "verificationKey": bytes(&p.verification_key),
                    "signature": bytes(&p.signature),
                })).collect::<Vec<_>>(),
                "signature": bytes(&k.signature),
            }),
            Record::Head(h) => {
                let mut v = json!({
                    "suite": h.suite.byte(),
                    "identity": bytes(&h.identity.0),
                    "counter": h.counter,
                    "locator": h.locator,
                    "indexHash": bytes(&h.index_hash),
                    "signature": bytes(&h.signature),
                });
                if let Some(b) = &h.index_blob {
                    v["index"] = blob(b);
                }
                v
            }
            Record::Grant(g) => json!({ "suite": g.suite.byte(), "entries": bytes(&g.entries) }),
            Record::Delivery(d) => {
                let mut v = json!({ "suite": d.suite.byte() });
                put_box(&mut v, &d.sealed);
                v
            }
            Record::Sealed(s) => {
                let mut v = json!({ "suite": s.suite.byte() });
                put_box(&mut v, &s.sealed);
                v["blobs"] = s
                    .blobs
                    .iter()
                    .map(|b| json!({ "blob": blob(&b.blob), "salt": bytes(&b.salt), "commitment": bytes(&b.commitment) }))
                    .collect();
                v
            }
            Record::Keyring(k) => {
                let mut v = json!({
                    "suite": k.suite.byte(),
                    "kdf": {
                        "alg": KEYRING_KDF,
                        "memKib": k.kdf.mem_kib,
                        "iterations": k.kdf.iterations,
                        "parallelism": k.kdf.parallelism,
                        "salt": bytes(&k.kdf.salt),
                    },
                });
                put_box(&mut v, &k.sealed);
                v
            }
            Record::Link(l) => match l {
                LinkRecord::PublicPointer { veil } => json!({ "veil": veil }),
                LinkRecord::PrivatePointer { pointer } => json!({ "pointer": bytes(pointer) }),
                LinkRecord::Acknowledgement { account } => json!({ "account": account }),
            },
        };
        m["$type"] = Value::String(self.collection(ns));
        m
    }

    /// Parses the atproto JSON form of a record from `collection`, which must
    /// be one of the Veil collections of namespace `ns`. A `$type`, if
    /// present, must match `collection`.
    pub fn from_json(ns: &Namespace, collection: &str, v: &Value) -> Result<Record> {
        let o = v.as_object().ok_or(Error::Malformed("record is not an object"))?;
        if let Some(t) = o.get("$type")
            && t.as_str() != Some(collection)
        {
            return Err(Error::Malformed("record $type"));
        }
        let r = if collection == ns.key() {
            Record::Key(KeyRecord {
                suite: suite(o)?,
                verification_key: get_bytes(o, "verificationKey")?,
                encryption_key: get_bytes(o, "encryptionKey")?,
                seq: get_u64(o, "seq")?,
                predecessors: get_arr(o, "predecessors")?
                    .iter()
                    .map(|p| {
                        let p = p.as_object().ok_or(Error::Malformed("predecessor"))?;
                        Ok(Predecessor {
                            suite: suite(p)?,
                            verification_key: get_bytes(p, "verificationKey")?,
                            signature: get_bytes(p, "signature")?,
                        })
                    })
                    .collect::<Result<_>>()?,
                signature: get_bytes(o, "signature")?,
            })
        } else if collection == ns.head() {
            Record::Head(Head {
                suite: suite(o)?,
                identity: Identity(fixed(o, "identity")?),
                counter: get_u64(o, "counter")?,
                locator: get_str(o, "locator")?,
                index_hash: fixed(o, "indexHash")?,
                index_blob: o.get("index").map(parse_blob).transpose()?,
                signature: get_bytes(o, "signature")?,
            })
        } else if collection == ns.grant() {
            let g = GrantPage { suite: suite(o)?, entries: get_bytes(o, "entries")? };
            g.validate()?;
            Record::Grant(g)
        } else if collection == ns.delivery() {
            Record::Delivery(DeliveryRecord { suite: suite(o)?, sealed: get_box(o)? })
        } else if collection == ns.sealed() {
            Record::Sealed(SealedRecord {
                suite: suite(o)?,
                sealed: get_box(o)?,
                blobs: get_arr(o, "blobs")?
                    .iter()
                    .map(|b| {
                        let b = b.as_object().ok_or(Error::Malformed("sealed blob"))?;
                        Ok(SealedBlobRef {
                            blob: parse_blob(b.get("blob").ok_or(Error::Malformed("sealed blob"))?)?,
                            salt: fixed(b, "salt")?,
                            commitment: fixed(b, "commitment")?,
                        })
                    })
                    .collect::<Result<_>>()?,
            })
        } else if collection == ns.keyring() {
            let k = o.get("kdf").and_then(|k| k.as_object()).ok_or(Error::Malformed("keyring kdf"))?;
            if get_str(k, "alg")? != KEYRING_KDF {
                return Err(Error::Malformed("keyring kdf alg"));
            }
            Record::Keyring(KeyringRecord {
                suite: suite(o)?,
                kdf: KdfParams {
                    mem_kib: get_u32(k, "memKib")?,
                    iterations: get_u32(k, "iterations")?,
                    parallelism: get_u32(k, "parallelism")?,
                    salt: fixed(k, "salt")?,
                },
                sealed: get_box(o)?,
            })
        } else if collection == ns.link() {
            let l = match (o.get("veil"), o.get("pointer"), o.get("account")) {
                (Some(_), None, None) => LinkRecord::PublicPointer { veil: get_str(o, "veil")? },
                (None, Some(_), None) => LinkRecord::PrivatePointer { pointer: fixed(o, "pointer")? },
                (None, None, Some(_)) => LinkRecord::Acknowledgement { account: get_str(o, "account")? },
                _ => return Err(Error::Malformed("link record needs exactly one of veil, pointer, account")),
            };
            Record::Link(l)
        } else {
            return Err(Error::Malformed("not a Veil collection"));
        };
        Ok(r)
    }
}

/// Lexicon `bytes`: `{"$bytes": <base64>}`.
pub fn bytes(b: &[u8]) -> Value {
    json!({ "$bytes": BASE64_NOPAD.encode(b) })
}

/// A Lexicon blob reference.
pub fn blob(b: &BlobRef) -> Value {
    json!({ "$type": "blob", "ref": { "$link": b.cid }, "mimeType": "application/octet-stream", "size": b.size })
}

fn put_box(v: &mut Value, b: &SealedBox) {
    v["salt"] = bytes(&b.salt);
    v["commitment"] = bytes(&b.commitment);
    v["ciphertext"] = bytes(&b.ciphertext);
}

fn get_box(o: &Map<String, Value>) -> Result<SealedBox> {
    Ok(SealedBox {
        salt: fixed(o, "salt")?,
        commitment: fixed(o, "commitment")?,
        ciphertext: get_bytes(o, "ciphertext")?,
    })
}

fn parse_blob(v: &Value) -> Result<BlobRef> {
    let e = Error::Malformed("blob ref");
    let o = v.as_object().ok_or(e.clone())?;
    if o.get("$type").and_then(|t| t.as_str()) != Some("blob") {
        return Err(e);
    }
    let cid = o.get("ref").and_then(|r| r.get("$link")).and_then(|l| l.as_str()).ok_or(e.clone())?;
    let size = o.get("size").and_then(|s| s.as_u64()).ok_or(e)?;
    Ok(BlobRef { cid: cid.to_string(), size })
}

/// Reads Lexicon `bytes`. Accepts base64 with or without padding.
pub fn decode_bytes(v: &Value) -> Option<Vec<u8>> {
    let s = v.get("$bytes")?.as_str()?;
    BASE64_NOPAD.decode(s.trim_end_matches('=').as_bytes()).ok()
}

fn get_bytes(o: &Map<String, Value>, k: &'static str) -> Result<Vec<u8>> {
    o.get(k).and_then(decode_bytes).ok_or(Error::Malformed(k))
}

fn fixed<const N: usize>(o: &Map<String, Value>, k: &'static str) -> Result<[u8; N]> {
    get_bytes(o, k)?.try_into().map_err(|_| Error::Malformed(k))
}

fn get_u64(o: &Map<String, Value>, k: &'static str) -> Result<u64> {
    o.get(k).and_then(|v| v.as_u64()).ok_or(Error::Malformed(k))
}

fn get_u32(o: &Map<String, Value>, k: &'static str) -> Result<u32> {
    u32::try_from(get_u64(o, k)?).map_err(|_| Error::Malformed(k))
}

fn get_str(o: &Map<String, Value>, k: &'static str) -> Result<String> {
    o.get(k).and_then(|v| v.as_str()).map(String::from).ok_or(Error::Malformed(k))
}

fn get_arr<'a>(o: &'a Map<String, Value>, k: &'static str) -> Result<&'a Vec<Value>> {
    o.get(k).and_then(|v| v.as_array()).ok_or(Error::Malformed(k))
}

/// Reads a record's suite byte. Fails with `UnsupportedSuite` for a suite
/// this build does not have, so every record in memory names one it does.
fn suite(o: &Map<String, Value>) -> Result<SuiteId> {
    let s = u8::try_from(get_u64(o, "suite")?).map_err(|_| Error::Malformed("suite"))?;
    SuiteId::new(s)
}
