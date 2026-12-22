//! The signed head and the index.
//!
//! The index is a blob listing every Veil record except the head: collection,
//! record key and hash of the record's canonical bytes, sorted. The head
//! carries the suite, the identity, a counter that only rises, the locator of
//! the home repository and the hash of the index, and is signed.
//!
//! Every hash here is the hash of the head's suite, whatever suite byte a
//! listed record carries itself. What the head's signature covers is then
//! never weaker than the head's own suite.

use crate::codec::{Reader, Writer};
use crate::kdf::{hash, label};
use crate::keys::{SigningKey, VerificationKey};
use crate::sealed::BlobRef;
use crate::suite::{HASH_LEN, SUITE, SuiteId};
use crate::{Error, Identity, Result, Rng};
use std::collections::BTreeMap;

/// The list of every record in a Veil except the head, with each record's hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    /// Record hashes, keyed by where each record is.
    pub entries: BTreeMap<RecordPath, [u8; HASH_LEN]>,
}

/// Where a record is in a repository. Ordered by collection, then record
/// key, which is the order the index lists records in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordPath {
    /// The collection's full name.
    pub collection: String,
    /// The record key.
    pub rkey: String,
}

impl RecordPath {
    /// The path of the record at `rkey` in `collection`.
    pub fn new(collection: &str, rkey: &str) -> Self {
        RecordPath { collection: collection.to_string(), rkey: rkey.to_string() }
    }
}

impl Index {
    /// The canonical bytes, which a head's `index_hash` is the hash of.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::tagged("veil/index/v1");
        w.u32(self.entries.len() as u32);
        for (path, hash) in &self.entries {
            w.str(&path.collection).str(&path.rkey).raw(hash);
        }
        w.finish()
    }

    /// Parses an index. Entries must be in strictly ascending order, so each
    /// index has exactly one encoding.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b, "index");
        r.expect_tag("veil/index/v1")?;
        let n = r.u32()?;
        let mut entries = BTreeMap::new();
        for _ in 0..n {
            let path = RecordPath { collection: r.string()?, rkey: r.string()? };
            if entries.last_key_value().is_some_and(|(last, _)| last >= &path) {
                return Err(Error::Malformed("index order"));
            }
            entries.insert(path, r.array()?);
        }
        r.end()?;
        Ok(Index { entries })
    }

    /// The index hash a head of `suite` signs.
    pub fn hash(&self, suite: SuiteId) -> [u8; HASH_LEN] {
        hash(suite, &[&self.to_bytes()])
    }

    /// Lists a record, in place of any entry already at its path.
    pub fn put(&mut self, collection: &str, rkey: &str, record_hash: [u8; HASH_LEN]) {
        self.entries.insert(RecordPath::new(collection, rkey), record_hash);
    }

    /// Removes a record's entry, if it has one.
    pub fn remove(&mut self, collection: &str, rkey: &str) {
        self.entries.remove(&RecordPath::new(collection, rkey));
    }

    /// The hash listed for a record.
    pub fn get(&self, collection: &str, rkey: &str) -> Option<&[u8; HASH_LEN]> {
        self.entries.get(&RecordPath::new(collection, rkey))
    }

    /// Record keys listed in `collection`.
    pub fn rkeys<'a>(&'a self, collection: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.entries.keys().filter(move |path| path.collection == collection).map(|path| path.rkey.as_str())
    }
}

/// A `<ns>.head` record: the signed statement of what the Veil holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// The suite of the signature and of `index_hash`. A reader requires it to
    /// be the key record's.
    pub suite: SuiteId,
    /// The Veil's current identity: the hash of the key that signed this head.
    pub identity: Identity,
    /// Rises with every head. A reader refuses a head lower than one it has seen.
    pub counter: u64,
    /// The DID of the repository the owner writes to. A copy served from any
    /// other repository is a mirror.
    pub locator: String,
    /// The hash of the index.
    pub index_hash: [u8; HASH_LEN],
    /// Where the index is stored. Not signed: the hash is.
    pub index_blob: Option<BlobRef>,
    /// The current signing key's signature over every field above except
    /// `index_blob`.
    pub signature: Vec<u8>,
}

impl Head {
    fn signed_bytes(&self) -> Vec<u8> {
        let mut w = Writer::tagged("veil/head/v1");
        w.u8(self.suite.byte()).raw(&self.identity.0).u64(self.counter).str(&self.locator).raw(&self.index_hash);
        w.finish()
    }

    /// Canonical bytes. The head is not in the index, but the conformance
    /// suite pins its encoding.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer(self.signed_bytes());
        w.bytes(&self.signature);
        w.finish()
    }

    /// Builds and signs a head over `index`.
    pub fn create(
        sk: &SigningKey,
        counter: u64,
        locator: &str,
        index: &Index,
        index_blob: Option<BlobRef>,
        rng: &mut impl Rng,
    ) -> Self {
        let mut h = Head {
            suite: SUITE,
            identity: sk.identity(),
            counter,
            locator: locator.to_string(),
            index_hash: index.hash(SUITE),
            index_blob,
            signature: Vec::new(),
        };
        h.signature = sk.sign(label::SIG_HEAD, &h.signed_bytes(), rng);
        h
    }

    /// Steps 1 and 2 of checking: the signature against the verification key
    /// of the pinned identity, and the counter against the highest seen.
    pub fn verify(&self, vk: &VerificationKey, highest_seen: u64) -> Result<()> {
        if vk.identity(self.suite) != self.identity {
            return Err(Error::IdentityMismatch);
        }
        vk.verify(self.suite, label::SIG_HEAD, &self.signed_bytes(), &self.signature)?;
        if self.counter < highest_seen {
            return Err(Error::Rollback { got: self.counter, seen: highest_seen });
        }
        Ok(())
    }

    /// Step 3: the fetched index must hash to the signed value.
    pub fn check_index(&self, index_bytes: &[u8]) -> Result<Index> {
        if hash(self.suite, &[index_bytes]) != self.index_hash {
            return Err(Error::IndexMismatch);
        }
        Index::from_bytes(index_bytes)
    }
}
