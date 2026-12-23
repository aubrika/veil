//! A host reached over atproto XRPC: any unmodified PDS host.

use crate::host::{Host, Repo, Write};
use crate::{ClientError, Result};
use serde_json::{Value, json};
use veil_pds_core::sealed::BlobRef;

/// Read access to the repositories on one PDS host.
pub struct XrpcHost {
    base: String,
    agent: ureq::Agent,
    max_listing: u64,
}

/// The largest response body we read: 64 MiB.
const MAX_RESPONSE_BYTES: u64 = 64 << 20;

/// The largest listing of one collection we read, over all its pages, unless
/// [`XrpcHost::with_max_listing`] says otherwise: 256 MiB.
pub const DEFAULT_MAX_LISTING_BYTES: u64 = 256 << 20;

/// What a page of a listing counts for at least. It bounds how many requests
/// a host that serves tiny pages for ever can draw out of us.
const MIN_PAGE_CHARGE: u64 = 64 << 10;

fn host_error(e: impl std::fmt::Display) -> ClientError {
    ClientError::Host(e.to_string())
}

impl XrpcHost {
    /// Returns a connection to the PDS host at `base_url`. Nothing is sent until the
    /// first request.
    pub fn new(base_url: &str) -> Self {
        let agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        XrpcHost { base: base_url.trim_end_matches('/').to_string(), agent, max_listing: DEFAULT_MAX_LISTING_BYTES }
    }

    /// Sets the most bytes read for one listing of a collection. A host that
    /// serves more gets an error. Each page counts for at least 64 KiB, so
    /// this also limits the number of requests. Raise it to read a very large
    /// Veil, and lower it on a small device.
    pub fn with_max_listing(mut self, bytes: u64) -> Self {
        self.max_listing = bytes;
        self
    }

    fn url(&self, method: &str) -> String {
        format!("{}/xrpc/{method}", self.base)
    }

    /// Calls an XRPC query and returns the HTTP status and the JSON body. A
    /// body that is not JSON comes back as `Value::Null`.
    fn get_json(&self, method: &str, query: &[(&str, &str)], auth: Option<&str>) -> Result<(u16, Value)> {
        let (status, body) = self.get_bytes(method, query, auth, MAX_RESPONSE_BYTES)?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    /// Calls an XRPC query and returns the HTTP status and the body, which
    /// may be at most `limit` bytes.
    fn get_bytes(
        &self,
        method: &str,
        query: &[(&str, &str)],
        auth: Option<&str>,
        limit: u64,
    ) -> Result<(u16, Vec<u8>)> {
        let mut request = self.agent.get(&self.url(method));
        for (name, value) in query {
            request = request.query(name, value);
        }
        if let Some(token) = auth {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        let mut resp = request.call().map_err(host_error)?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().with_config().limit(limit).read_to_vec().map_err(host_error)?;
        Ok((status, body))
    }

    /// Calls an XRPC procedure and returns the HTTP status and the JSON body.
    /// A body that is not JSON comes back as `Value::Null`.
    fn post_json(&self, method: &str, body: &Value, auth: Option<&str>) -> Result<(u16, Value)> {
        let mut request = self.agent.post(&self.url(method));
        if let Some(token) = auth {
            request = request.header("Authorization", &format!("Bearer {token}"));
        }
        let mut resp = request.send_json(body).map_err(host_error)?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_to_vec().map_err(host_error)?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    /// Signs in to an existing account and returns write access to its repository.
    pub fn login(self, identifier: &str, password: &str) -> Result<XrpcRepo> {
        let request = json!({ "identifier": identifier, "password": password });
        let (status, body) = self.post_json("com.atproto.server.createSession", &request, None)?;
        if status != 200 {
            return Err(ClientError::Host(format!("createSession {status}: {body}")));
        }
        session(self, &body)
    }

    /// Creates an account. A Veil gets an atproto identity of its own, linked
    /// to nothing; [`random_handle`] makes a handle that says nothing.
    pub fn create_account(self, handle: &str, email: &str, password: &str, invite: Option<&str>) -> Result<XrpcRepo> {
        let mut body = json!({ "handle": handle, "email": email, "password": password });
        if let Some(i) = invite {
            body["inviteCode"] = json!(i);
        }
        let (status, resp) = self.post_json("com.atproto.server.createAccount", &body, None)?;
        if status != 200 {
            return Err(ClientError::Host(format!("createAccount {status}: {resp}")));
        }
        session(self, &resp)
    }
}

/// Builds write access from a `createSession` or `createAccount` response.
fn session(host: XrpcHost, resp: &Value) -> Result<XrpcRepo> {
    Ok(XrpcRepo {
        did: resp["did"].as_str().ok_or_else(|| host_error("no did"))?.to_string(),
        token: resp["accessJwt"].as_str().ok_or_else(|| host_error("no token"))?.to_string(),
        host,
    })
}

/// A handle made of random characters under the host's domain.
pub fn random_handle(rng: &mut impl veil_pds_core::Rng, domain: &str) -> String {
    let b: [u8; 10] = rng.array();
    format!("v{}.{}", data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase(), domain.trim_start_matches('.'))
}

/// Returns the record key at the end of an `at://` URI.
fn rkey_of(uri: &str) -> String {
    uri.rsplit('/').next().unwrap_or_default().to_string()
}

impl Host for XrpcHost {
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<Value>> {
        let query = [("repo", did), ("collection", collection), ("rkey", rkey)];
        let (status, body) = self.get_json("com.atproto.repo.getRecord", &query, None)?;
        match status {
            200 => Ok(Some(body["value"].clone())),
            // Hosts report a missing record either as 400 with the error
            // `RecordNotFound`, or as a plain 404.
            400 if body["error"] == "RecordNotFound" => Ok(None),
            404 => Ok(None),
            _ => Err(ClientError::Host(format!("getRecord {status}: {body}"))),
        }
    }

    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, Value)>> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        let mut left = self.max_listing;
        loop {
            if left == 0 {
                return Err(ClientError::Host(format!(
                    "listRecords: {collection} is larger than the limit of {} bytes",
                    self.max_listing
                )));
            }
            let mut q = vec![("repo", did), ("collection", collection), ("limit", "100")];
            if let Some(c) = &cursor {
                q.push(("cursor", c));
            }
            let (status, bytes) =
                self.get_bytes("com.atproto.repo.listRecords", &q, None, left.min(MAX_RESPONSE_BYTES))?;
            left = left.saturating_sub(MIN_PAGE_CHARGE.max(bytes.len() as u64));
            let mut body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            if status != 200 {
                return Err(ClientError::Host(format!("listRecords {status}: {body}")));
            }
            let Value::Array(mut recs) = body["records"].take() else { break };
            for r in &mut recs {
                out.push((rkey_of(r["uri"].as_str().unwrap_or_default()), r["value"].take()));
            }
            // An empty page ends the listing even if it carries a cursor. A
            // host that never runs out of records runs into `max_listing`.
            match body["cursor"].as_str() {
                Some(c) if !recs.is_empty() => cursor = Some(c.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>> {
        let mut resp = self
            .agent
            .get(&self.url("com.atproto.sync.getBlob"))
            .query("did", did)
            .query("cid", cid)
            .call()
            .map_err(host_error)?;
        if resp.status().as_u16() != 200 {
            return Err(ClientError::NotFound(format!("blob {cid}")));
        }
        resp.body_mut().with_config().limit(MAX_RESPONSE_BYTES).read_to_vec().map_err(host_error)
    }
}

/// Write access to one repository on a PDS host, signed in as its account.
pub struct XrpcRepo {
    host: XrpcHost,
    did: String,
    token: String,
}

impl Host for XrpcRepo {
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

impl Repo for XrpcRepo {
    fn did(&self) -> String {
        self.did.clone()
    }

    fn upload_blob(&self, bytes: &[u8]) -> Result<BlobRef> {
        let mut resp = self
            .host
            .agent
            .post(&self.host.url("com.atproto.repo.uploadBlob"))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("Content-Type", "application/octet-stream")
            .send(bytes)
            .map_err(host_error)?;
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().map_err(host_error)?;
        if status != 200 {
            return Err(ClientError::Host(format!("uploadBlob {status}: {body}")));
        }
        let blob = &body["blob"];
        Ok(BlobRef {
            cid: blob["ref"]["$link"].as_str().ok_or_else(|| host_error("no blob cid"))?.to_string(),
            size: blob["size"].as_u64().ok_or_else(|| host_error("no blob size"))?,
        })
    }

    fn latest_commit(&self) -> Result<Option<String>> {
        let (status, body) = self.host.get_json("com.atproto.sync.getLatestCommit", &[("did", &self.did)], None)?;
        // A repository on a PDS host always has a commit, so any failure here is an
        // error. Reporting it as "no commit" would make the next write go out
        // without `swapCommit`, and a second writer would go undetected.
        if status != 200 {
            return Err(ClientError::Host(format!("getLatestCommit {status}: {body}")));
        }
        let cid = body["cid"].as_str().ok_or_else(|| host_error(format!("getLatestCommit returned no cid: {body}")))?;
        Ok(Some(cid.to_string()))
    }

    fn apply_writes(&self, writes: &[Write], swap_commit: Option<&str>) -> Result<Option<String>> {
        let writes: Vec<Value> = writes
            .iter()
            .map(|w| match w {
                Write::Create { collection, rkey, value } => {
                    json!({ "$type": "com.atproto.repo.applyWrites#create", "collection": collection, "rkey": rkey, "value": value })
                }
                Write::Update { collection, rkey, value } => {
                    json!({ "$type": "com.atproto.repo.applyWrites#update", "collection": collection, "rkey": rkey, "value": value })
                }
                Write::Delete { collection, rkey } => {
                    json!({ "$type": "com.atproto.repo.applyWrites#delete", "collection": collection, "rkey": rkey })
                }
            })
            .collect();
        let mut request = json!({ "repo": self.did, "writes": writes });
        if let Some(commit) = swap_commit {
            request["swapCommit"] = json!(commit);
        }
        let (status, body) = self.host.post_json("com.atproto.repo.applyWrites", &request, Some(&self.token))?;
        match status {
            // `applyWrites` answers with the commit it made.
            200 => Ok(body["commit"]["cid"].as_str().map(String::from)),
            400 if body["error"] == "InvalidSwap" => Err(ClientError::Conflict),
            _ => Err(ClientError::Host(format!("applyWrites {status}: {body}"))),
        }
    }
}
