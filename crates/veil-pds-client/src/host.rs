//! What Veil needs from a host: store records and blobs, serve them back,
//! and apply a batch of writes atomically. Nothing else.

use crate::Result;
use serde_json::Value;
use veil_pds_core::sealed::BlobRef;

/// Read access to any repository.
pub trait Host {
    /// Returns a record's value, or `None` if the repository has no record
    /// at that collection and record key.
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<Value>>;
    /// Every record in a collection, as (record key, value).
    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, Value)>>;
    /// Returns a blob's bytes. A blob that does not exist is an error.
    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>>;
}

/// One write in an atomic batch. `Create` fails if the record exists, and
/// `Update` replaces it.
#[derive(Clone, Debug)]
pub enum Write {
    /// Writes a record that must not exist yet.
    Create {
        /// The collection.
        collection: String,
        /// The record key.
        rkey: String,
        /// The record, as atproto JSON.
        value: Value,
    },
    /// Replaces a record.
    Update {
        /// The collection.
        collection: String,
        /// The record key.
        rkey: String,
        /// The record, as atproto JSON.
        value: Value,
    },
    /// Deletes a record.
    Delete {
        /// The collection.
        collection: String,
        /// The record key.
        rkey: String,
    },
}

impl Write {
    /// The collection the write is to.
    pub fn collection(&self) -> &str {
        match self {
            Write::Create { collection, .. } | Write::Update { collection, .. } | Write::Delete { collection, .. } => {
                collection
            }
        }
    }
    /// The record key the write is to.
    pub fn rkey(&self) -> &str {
        match self {
            Write::Create { rkey, .. } | Write::Update { rkey, .. } | Write::Delete { rkey, .. } => rkey,
        }
    }
}

/// Write access to one repository, with that repository's own credentials.
pub trait Repo: Host {
    /// The repository's DID.
    fn did(&self) -> String;
    /// Stores a blob and returns its reference. The host keeps it only once a
    /// record refers to it.
    fn upload_blob(&self, bytes: &[u8]) -> Result<BlobRef>;
    /// Returns the CID of the repository's current commit, or `None` if the
    /// repository has no commits yet. A host that cannot answer returns an
    /// error, never `None`, because the owner writes without `swapCommit`
    /// when there is no commit to swap.
    fn latest_commit(&self) -> Result<Option<String>>;
    /// Applies every write or none. Fails with `Conflict` if `swap_commit` is
    /// given and is no longer the current commit.
    ///
    /// Returns the CID of the commit these writes produced, if the host
    /// reports it. The owner prefers it to asking for the latest commit
    /// afterwards, which could be another device's.
    fn apply_writes(&self, writes: &[Write], swap_commit: Option<&str>) -> Result<Option<String>>;
}

// Limits of the reference PDS host's `com.atproto.repo.applyWrites`.

/// Most writes the reference PDS host accepts in one `applyWrites` call.
pub const MAX_WRITES_PER_COMMIT: usize = 200;
/// Largest JSON request body, in bytes, the reference PDS host accepts.
pub const MAX_JSON_BODY: usize = 1_000_000;
