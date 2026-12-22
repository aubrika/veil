//! The XRPC host against a fake PDS that answers with canned responses.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;
use veil_pds_client::ClientError;
use veil_pds_client::host::Repo;
use veil_pds_client::xrpc::XrpcHost;

/// Serves one canned HTTP response per connection, in order, then stops.
/// Returns the server's base URL.
fn fake_pds(responses: Vec<(u16, &'static str)>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for (status, body) in responses {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            // Read the request headers, then the body if there is one, so the
            // client sees a complete exchange.
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap();
                }
            }
            reader.by_ref().take(content_length).read_to_end(&mut Vec::new()).unwrap();
            let response = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            reader.into_inner().write_all(response.as_bytes()).unwrap();
        }
    });
    url
}

const SESSION: &str = r#"{"did":"did:plc:fake","accessJwt":"fake-token"}"#;

#[test]
fn latest_commit_reports_a_server_error_instead_of_no_commit() {
    let url = fake_pds(vec![(200, SESSION), (500, r#"{"error":"InternalServerError"}"#)]);
    let repo = XrpcHost::new(&url).login("fake", "fake").unwrap();
    // If this returned `Ok(None)`, the owner would write without `swapCommit`.
    let err = repo.latest_commit().unwrap_err();
    assert!(err.to_string().contains("getLatestCommit 500"), "{err}");
}

#[test]
fn latest_commit_rejects_an_answer_without_a_cid() {
    let url = fake_pds(vec![(200, SESSION), (200, r#"{"rev":"3k"}"#)]);
    let repo = XrpcHost::new(&url).login("fake", "fake").unwrap();
    assert!(repo.latest_commit().is_err());
}

#[test]
fn latest_commit_returns_the_cid() {
    let url = fake_pds(vec![(200, SESSION), (200, r#"{"cid":"bafyfake","rev":"3k"}"#)]);
    let repo = XrpcHost::new(&url).login("fake", "fake").unwrap();
    assert_eq!(repo.latest_commit().unwrap().as_deref(), Some("bafyfake"));
}

#[test]
fn apply_writes_returns_the_commit_the_write_made() {
    let answer = r#"{"commit":{"cid":"bafynew","rev":"3l"},"results":[]}"#;
    let url = fake_pds(vec![(200, SESSION), (200, answer)]);
    let repo = XrpcHost::new(&url).login("fake", "fake").unwrap();
    // The owner sends this commit as the next write's `swapCommit`.
    assert_eq!(repo.apply_writes(&[], None).unwrap().as_deref(), Some("bafynew"));
}

#[test]
fn apply_writes_reports_no_commit_if_the_answer_names_none() {
    let url = fake_pds(vec![(200, SESSION), (200, r#"{"results":[]}"#)]);
    let repo = XrpcHost::new(&url).login("fake", "fake").unwrap();
    // The owner then asks for the latest commit, as it did before.
    assert_eq!(repo.apply_writes(&[], None).unwrap(), None);
}

#[test]
fn apply_writes_reports_another_writer_as_a_conflict() {
    let url = fake_pds(vec![(200, SESSION), (400, r#"{"error":"InvalidSwap","message":"x"}"#)]);
    let repo = XrpcHost::new(&url).login("fake", "fake").unwrap();
    assert!(matches!(repo.apply_writes(&[], Some("bafyold")), Err(ClientError::Conflict)));
}
