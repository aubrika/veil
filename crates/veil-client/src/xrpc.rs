//! A host reached over atproto XRPC: any unmodified PDS.

use crate::host::{Host, Repo, Write};
use crate::{ClientError, Result};
use serde_json::{json, Value};
use veil_core::sealed::BlobRef;

pub struct XrpcHost {
    base: String,
    agent: ureq::Agent,
}

fn err(e: impl std::fmt::Display) -> ClientError {
    ClientError::Host(e.to_string())
}

impl XrpcHost {
    pub fn new(base_url: &str) -> Self {
        let agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
        XrpcHost { base: base_url.trim_end_matches('/').to_string(), agent }
    }

    fn url(&self, method: &str) -> String {
        format!("{}/xrpc/{method}", self.base)
    }

    fn get_json(&self, method: &str, q: &[(&str, &str)], auth: Option<&str>) -> Result<(u16, Value)> {
        let mut r = self.agent.get(&self.url(method));
        for (k, v) in q {
            r = r.query(k, v);
        }
        if let Some(t) = auth {
            r = r.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = r.call().map_err(err)?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().with_config().limit(64 << 20).read_to_vec().map_err(err)?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    fn post_json(&self, method: &str, body: &Value, auth: Option<&str>) -> Result<(u16, Value)> {
        let mut r = self.agent.post(&self.url(method));
        if let Some(t) = auth {
            r = r.header("Authorization", &format!("Bearer {t}"));
        }
        let mut resp = r.send_json(body).map_err(err)?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().with_config().limit(64 << 20).read_to_vec().map_err(err)?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    /// Signs in to an existing account and returns write access to its repository.
    pub fn login(self, identifier: &str, password: &str) -> Result<XrpcRepo> {
        let (s, v) = self.post_json("com.atproto.server.createSession", &json!({ "identifier": identifier, "password": password }), None)?;
        if s != 200 {
            return Err(ClientError::Host(format!("createSession {s}: {v}")));
        }
        session(self, &v)
    }

    /// Creates an account. A Veil gets an atproto identity of its own, linked
    /// to nothing; [`random_handle`] makes a handle that says nothing.
    pub fn create_account(self, handle: &str, email: &str, password: &str, invite: Option<&str>) -> Result<XrpcRepo> {
        let mut body = json!({ "handle": handle, "email": email, "password": password });
        if let Some(i) = invite {
            body["inviteCode"] = json!(i);
        }
        let (s, v) = self.post_json("com.atproto.server.createAccount", &body, None)?;
        if s != 200 {
            return Err(ClientError::Host(format!("createAccount {s}: {v}")));
        }
        session(self, &v)
    }
}

fn session(host: XrpcHost, v: &Value) -> Result<XrpcRepo> {
    Ok(XrpcRepo {
        did: v["did"].as_str().ok_or_else(|| err("no did"))?.to_string(),
        token: v["accessJwt"].as_str().ok_or_else(|| err("no token"))?.to_string(),
        host,
    })
}

/// A handle made of random characters under the host's domain.
pub fn random_handle(rng: &mut impl veil_core::Rng, domain: &str) -> String {
    let b: [u8; 10] = rng.array();
    format!("v{}.{}", data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase(), domain.trim_start_matches('.'))
}

fn rkey_of(uri: &str) -> String {
    uri.rsplit('/').next().unwrap_or_default().to_string()
}

impl Host for XrpcHost {
    fn get_record(&self, did: &str, collection: &str, rkey: &str) -> Result<Option<Value>> {
        let (s, v) = self.get_json("com.atproto.repo.getRecord", &[("repo", did), ("collection", collection), ("rkey", rkey)], None)?;
        match s {
            200 => Ok(Some(v["value"].clone())),
            400 | 404 if v["error"] == "RecordNotFound" || s == 404 => Ok(None),
            _ => Err(ClientError::Host(format!("getRecord {s}: {v}"))),
        }
    }

    fn list_records(&self, did: &str, collection: &str) -> Result<Vec<(String, Value)>> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut q = vec![("repo", did), ("collection", collection), ("limit", "100")];
            if let Some(c) = &cursor {
                q.push(("cursor", c));
            }
            let (s, v) = self.get_json("com.atproto.repo.listRecords", &q, None)?;
            if s != 200 {
                return Err(ClientError::Host(format!("listRecords {s}: {v}")));
            }
            let recs = v["records"].as_array().cloned().unwrap_or_default();
            for r in &recs {
                out.push((rkey_of(r["uri"].as_str().unwrap_or_default()), r["value"].clone()));
            }
            match v["cursor"].as_str() {
                Some(c) if !recs.is_empty() => cursor = Some(c.to_string()),
                _ => break,
            }
        }
        Ok(out)
    }

    fn get_blob(&self, did: &str, cid: &str) -> Result<Vec<u8>> {
        let mut resp = self.agent.get(&self.url("com.atproto.sync.getBlob")).query("did", did).query("cid", cid).call().map_err(err)?;
        if resp.status().as_u16() != 200 {
            return Err(ClientError::NotFound(format!("blob {cid}")));
        }
        resp.body_mut().with_config().limit(64 << 20).read_to_vec().map_err(err)
    }
}

pub struct XrpcRepo {
    host: XrpcHost,
    did: String,
    token: String,
}

impl Host for XrpcRepo {
    fn get_record(&self, did: &str, c: &str, r: &str) -> Result<Option<Value>> {
        self.host.get_record(did, c, r)
    }
    fn list_records(&self, did: &str, c: &str) -> Result<Vec<(String, Value)>> {
        self.host.list_records(did, c)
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
            .map_err(err)?;
        let s = resp.status().as_u16();
        let v: Value = resp.body_mut().read_json().map_err(err)?;
        if s != 200 {
            return Err(ClientError::Host(format!("uploadBlob {s}: {v}")));
        }
        let b = &v["blob"];
        Ok(BlobRef {
            cid: b["ref"]["$link"].as_str().ok_or_else(|| err("no blob cid"))?.to_string(),
            size: b["size"].as_u64().ok_or_else(|| err("no blob size"))?,
        })
    }

    fn latest_commit(&self) -> Result<Option<String>> {
        let (s, v) = self.host.get_json("com.atproto.sync.getLatestCommit", &[("did", &self.did)], None)?;
        match s {
            200 => Ok(v["cid"].as_str().map(String::from)),
            _ => Ok(None),
        }
    }

    fn apply_writes(&self, writes: &[Write], swap_commit: Option<&str>) -> Result<()> {
        let ws: Vec<Value> = writes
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
        let mut body = json!({ "repo": self.did, "writes": ws });
        if let Some(s) = swap_commit {
            body["swapCommit"] = json!(s);
        }
        let (s, v) = self.host.post_json("com.atproto.repo.applyWrites", &body, Some(&self.token))?;
        match s {
            200 => Ok(()),
            400 if v["error"] == "InvalidSwap" => Err(ClientError::Conflict),
            _ => Err(ClientError::Host(format!("applyWrites {s}: {v}"))),
        }
    }
}
