//! An in-memory host. It enforces the reference PDS's limits on a commit,
//! applies writes atomically, deletes blobs no record references, and can be
//! told to misbehave: withhold a record, serve an old snapshot, or alter a
//! record. Veil's guarantees must hold against all three.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use veil_pds_client::host::{Host, MAX_JSON_BODY, MAX_WRITES_PER_COMMIT, Repo, Write};
use veil_pds_client::{ClientError, Result};
use veil_pds_core::sealed::BlobRef;

/// One repository's contents.
#[derive(Clone, Default, Debug)]
pub struct RepoState {
    pub records: BTreeMap<(String, String), Value>,
    /// Blobs by CID.
    pub blobs: HashMap<String, Vec<u8>>,
    /// Counts applied writes. The current commit is `commit-{commit}`.
    pub commit: u64,
}

#[derive(Default)]
struct State {
    repos: HashMap<String, RepoState>,
    /// Records the host pretends not to have.
    withheld: BTreeSet<(String, String, String)>,
    /// If set for a DID, reads are served from this snapshot.
    stale: HashMap<String, RepoState>,
    /// Every read request served, as (DID, collection), in order.
    reads: Vec<(String, String)>,
}

/// A set of repositories held in memory. Clones share the same state.
#[derive(Clone, Default)]
pub struct MemoryHost {
    state: Arc<Mutex<State>>,
}

/// Returns the CID a PDS would give a blob with these bytes.
pub fn blob_cid(bytes: &[u8]) -> String {
    // CIDv1, raw codec (0x55), sha2-256 multihash, base32 multibase.
    let mut raw = vec![0x01, 0x55, 0x12, 0x20];
    raw.extend_from_slice(&Sha256::digest(bytes));
    format!("b{}", data_encoding::BASE32_NOPAD.encode(&raw).to_ascii_lowercase())
}

/// Adds the CID of every blob that a record's JSON refers to, at any depth.
fn referenced_blobs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            if o.get("$type").and_then(|t| t.as_str()) == Some("blob")
                && let Some(c) = o.get("ref").and_then(|r| r.get("$link")).and_then(|l| l.as_str())
            {
                out.insert(c.to_string());
            }
            o.values().for_each(|x| referenced_blobs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| referenced_blobs(x, out)),
        _ => {}
    }
}

impl MemoryHost {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty repository and returns write access to it.
    pub fn create_repo(&self, did: &str) -> MemoryRepo {
        self.state.lock().unwrap().repos.entry(did.to_string()).or_default();
        MemoryRepo { host: self.clone(), did: did.to_string() }
    }

    /// Returns write access to a repository, which need not exist yet.
    pub fn repo(&self, did: &str) -> MemoryRepo {
        MemoryRepo { host: self.clone(), did: did.to_string() }
    }

    /// Returns a copy of a repository's contents, ignoring any stale snapshot
    /// being served for it.
    pub fn snapshot(&self, did: &str) -> RepoState {
        self.state.lock().unwrap().repos.get(did).cloned().unwrap_or_default()
    }

    /// Copies one repository's records and blobs into another DID: a mirror.
    pub fn mirror(&self, from: &str, to: &str) {
        let s = self.snapshot(from);
        self.state.lock().unwrap().repos.insert(to.to_string(), s);
    }

    /// Replaces a repository's contents, for reads and writes alike.
    pub fn replace(&self, did: &str, state: RepoState) {
        self.state.lock().unwrap().repos.insert(did.to_string(), state);
    }

    /// Hostile host: serve `snapshot` for reads of `did` until cleared.
    pub fn serve_stale(&self, did: &str, snapshot: Option<RepoState>) {
        let mut st = self.state.lock().unwrap();
        match snapshot {
            Some(s) => st.stale.insert(did.to_string(), s),
            None => st.stale.remove(did),
        };
    }

    /// Hostile host: pretend a record does not exist.
    pub fn withhold(&self, did: &str, collection: &str, rkey: &str) {
        self.state.lock().unwrap().withheld.insert((did.into(), collection.into(), rkey.into()));
    }

    /// Hostile host: change a stored record in place.
    pub fn tamper(&self, did: &str, collection: &str, rkey: &str, f: impl FnOnce(&mut Value)) {
        let mut st = self.state.lock().unwrap();
        if let Some(v) = st.repos.get_mut(did).and_then(|r| r.records.get_mut(&(collection.into(), rkey.into()))) {
            f(v);
        }
    }

    /// Returns how many records a collection holds.
    pub fn record_count(&self, did: &str, collection: &str) -> usize {
        self.snapshot(did).records.keys().filter(|(c, _)| c == collection).count()
    }

    /// Returns every read request served so far, as (DID, collection).
    pub fn reads(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().reads.clone()
    }

    /// Runs `f` on the repository that reads of `did` see (a stale snapshot,
    /// if one is set), along with the set of withheld records.
    fn view<T>(&self, did: &str, f: impl FnOnce(&RepoState, &BTreeSet<(String, String, String)>) -> T) -> Result<T> {
        let st = self.state.lock().unwrap();
        let repo =
            st.stale.get(did).or_else(|| st.repos.get(did)).ok_or_else(|| ClientError::NotFound(did.to_string()))?;
        Ok(f(repo, &st.withheld))
    }
}

impl Host for MemoryHost {
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<Value>> {
        self.state.lock().unwrap().reads.push((did.into(), collection.into()));
        self.view(did, |r, w| {
            if w.contains(&(did.into(), collection.into(), rkey.into())) {
                return None;
            }
            r.records.get(&(collection.into(), rkey.into())).cloned()
        })
    }

    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, Value)>> {
        self.state.lock().unwrap().reads.push((did.into(), collection.into()));
        self.view(did, |r, w| {
            r.records
                .iter()
                .filter(|((c, k), _)| c == collection && !w.contains(&(did.into(), c.clone(), k.clone())))
                .map(|((_, k), v)| (k.clone(), v.clone()))
                .collect()
        })
    }

    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>> {
        self.view(did, |r, _| r.blobs.get(cid).cloned())?.ok_or_else(|| ClientError::NotFound(format!("blob {cid}")))
    }
}

/// Write access to one repository of a [`MemoryHost`].
#[derive(Clone)]
pub struct MemoryRepo {
    host: MemoryHost,
    did: String,
}

impl MemoryRepo {
    pub fn host(&self) -> &MemoryHost {
        &self.host
    }
}

impl Host for MemoryRepo {
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<Value>> {
        self.host.get_record(did, collection, rkey)
    }
    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, Value)>> {
        self.host.list_records(did, collection)
    }
    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>> {
        self.host.get_blob(did, cid)
    }
}

impl Repo for MemoryRepo {
    fn did(&self) -> String {
        self.did.clone()
    }

    fn upload_blob(&self, bytes: &[u8]) -> Result<BlobRef> {
        let cid = blob_cid(bytes);
        let mut st = self.host.state.lock().unwrap();
        let repo = st.repos.get_mut(&self.did).ok_or(ClientError::NotFound(self.did.clone()))?;
        repo.blobs.insert(cid.clone(), bytes.to_vec());
        Ok(BlobRef { cid, size: bytes.len() as u64 })
    }

    fn latest_commit(&self) -> Result<Option<String>> {
        let st = self.host.state.lock().unwrap();
        Ok(st.repos.get(&self.did).map(|r| format!("commit-{}", r.commit)))
    }

    fn apply_writes(&self, writes: &[Write], swap_commit: Option<&str>) -> Result<Option<String>> {
        if writes.len() > MAX_WRITES_PER_COMMIT {
            return Err(ClientError::Host("Too many writes. Max: 200".into()));
        }
        let body: Vec<Value> = writes
            .iter()
            .map(|w| match w {
                Write::Create { value, .. } | Write::Update { value, .. } => value.clone(),
                Write::Delete { .. } => Value::Null,
            })
            .collect();
        let size = serde_json::to_vec(&body).unwrap().len();
        if size > MAX_JSON_BODY {
            return Err(ClientError::Host(format!("request entity too large: {size} bytes")));
        }
        let mut st = self.host.state.lock().unwrap();
        let repo = st.repos.get_mut(&self.did).ok_or(ClientError::NotFound(self.did.clone()))?;
        if let Some(s) = swap_commit
            && s != format!("commit-{}", repo.commit)
        {
            return Err(ClientError::Conflict);
        }
        // Apply the writes to a copy and check the result, so that a failure
        // leaves the repository unchanged.
        let mut next = repo.records.clone();
        for w in writes {
            let key = (w.collection().to_string(), w.rkey().to_string());
            match w {
                Write::Create { value, .. } => {
                    if next.insert(key.clone(), value.clone()).is_some() {
                        return Err(ClientError::Host(format!("record already exists: {}/{}", key.0, key.1)));
                    }
                }
                Write::Update { value, .. } => {
                    next.insert(key, value.clone());
                }
                Write::Delete { .. } => {
                    if next.remove(&key).is_none() {
                        return Err(ClientError::Host(format!("could not find record: {}/{}", key.0, key.1)));
                    }
                }
            }
        }
        let mut refs = BTreeSet::new();
        next.values().for_each(|v| referenced_blobs(v, &mut refs));
        // Every blob a record refers to must have been uploaded.
        for v in next.values() {
            let mut record_refs = BTreeSet::new();
            referenced_blobs(v, &mut record_refs);
            if let Some(missing) = record_refs.iter().find(|c| !repo.blobs.contains_key(*c)) {
                return Err(ClientError::Host(format!("blob not found: {missing}")));
            }
        }
        // Blobs that were referenced before these writes and are not referenced
        // after them are deleted, as the reference PDS does.
        let mut before = BTreeSet::new();
        repo.records.values().for_each(|v| referenced_blobs(v, &mut before));
        for gone in before.difference(&refs) {
            repo.blobs.remove(gone);
        }
        repo.records = next;
        repo.commit += 1;
        Ok(Some(format!("commit-{}", repo.commit)))
    }
}
