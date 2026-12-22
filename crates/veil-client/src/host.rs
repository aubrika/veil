//! What Veil needs from a host: store records and blobs, serve them back,
//! and apply a batch of writes atomically. Nothing else.

use crate::Result;
use serde_json::Value;
use veil_core::sealed::BlobRef;

/// Read access to any repository.
pub trait Host {
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<Value>>;
    /// Every record in a collection, as (record key, value).
    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, Value)>>;
    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>>;
}

#[derive(Clone, Debug)]
pub enum Write {
    Create { collection: String, rkey: String, value: Value },
    Update { collection: String, rkey: String, value: Value },
    Delete { collection: String, rkey: String },
}

impl Write {
    pub fn collection(&self) -> &str {
        match self {
            Write::Create { collection, .. } | Write::Update { collection, .. } | Write::Delete { collection, .. } => collection,
        }
    }
    pub fn rkey(&self) -> &str {
        match self {
            Write::Create { rkey, .. } | Write::Update { rkey, .. } | Write::Delete { rkey, .. } => rkey,
        }
    }
}

/// Write access to one repository, with that repository's own credentials.
pub trait Repo: Host {
    fn did(&self) -> String;
    fn upload_blob(&self, bytes: &[u8]) -> Result<BlobRef>;
    /// The CID of the repository's current commit.
    fn latest_commit(&self) -> Result<Option<String>>;
    /// Applies every write or none. Fails with `Conflict` if `swap_commit` is
    /// given and is no longer the current commit.
    fn apply_writes(&self, writes: &[Write], swap_commit: Option<&str>) -> Result<()>;
}

/// Limits of the reference PDS's `com.atproto.repo.applyWrites`.
pub const MAX_WRITES_PER_COMMIT: usize = 200;
pub const MAX_JSON_BODY: usize = 1_000_000;
