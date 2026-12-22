//! Collection names.
//!
//! A Veil's records live in seven atproto collections that share a namespace:
//! `<ns>.key`, `<ns>.head`, `<ns>.grant`, `<ns>.delivery`, `<ns>.sealed`,
//! `<ns>.keyring` and `<ns>.link`. The namespace is the caller's choice, as a
//! [`Namespace`] value that the owner and every reader of a Veil must agree
//! on. Nothing in this crate reads one from anywhere else.
//!
//! Collection names are bound into the associated data of everything sealed
//! and into the index the head signs, so a Veil written in one namespace
//! neither opens nor verifies in another.

use crate::{Error, Result};
use std::fmt;
use std::str::FromStr;

/// The namespace used when none has been chosen: [`Namespace::placeholder`].
///
/// `dev.example` is not a name anyone holds. It is right for tests, trials
/// and private networks. Records for other people to rely on belong in a
/// namespace under a domain their publisher controls, as atproto expects.
pub const PLACEHOLDER: &str = "dev.example";

/// Record key used by singleton records (key, head, keyring).
pub const SELF: &str = "self";

/// The longest namespace accepted: an atproto NSID's domain authority is at
/// most 253 characters.
pub const MAX_NAMESPACE_LEN: usize = 253;

/// The namespace of a Veil's collections: an atproto NSID without its last
/// segment, such as `dev.example`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace(String);

impl Namespace {
    /// Checks and wraps a namespace.
    ///
    /// It must be a domain authority as atproto's NSID syntax defines one, in
    /// lowercase: two or more segments separated by `.`, each of 1 to 63
    /// characters from `a-z`, `0-9` and `-`, none starting or ending with
    /// `-`, the first not starting with a digit, and at most 253 characters
    /// in all. Uppercase is refused, not folded: the name goes byte for byte
    /// into associated data, so there must be one way to write it.
    pub fn new(name: &str) -> Result<Self> {
        let segments: Vec<&str> = name.split('.').collect();
        let segment_ok = |s: &&str| {
            (1..=63).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !s.starts_with('-')
                && !s.ends_with('-')
        };
        let ok = name.len() <= MAX_NAMESPACE_LEN
            && segments.len() >= 2
            && segments.iter().all(segment_ok)
            && !segments[0].starts_with(|c: char| c.is_ascii_digit());
        if ok { Ok(Namespace(name.to_string())) } else { Err(Error::Malformed("namespace")) }
    }

    /// The placeholder namespace, [`PLACEHOLDER`]. This is also the default.
    pub fn placeholder() -> Self {
        Namespace(PLACEHOLDER.to_string())
    }

    /// The namespace as written, without a trailing `.`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn collection(&self, name: &str) -> String {
        format!("{}.{name}", self.0)
    }

    /// The collection of the key record.
    pub fn key(&self) -> String {
        self.collection("key")
    }
    /// The collection of the head.
    pub fn head(&self) -> String {
        self.collection("head")
    }
    /// The collection of grant pages.
    pub fn grant(&self) -> String {
        self.collection("grant")
    }
    /// The collection of delivery records.
    pub fn delivery(&self) -> String {
        self.collection("delivery")
    }
    /// The collection of sealed records.
    pub fn sealed(&self) -> String {
        self.collection("sealed")
    }
    /// The collection of the keyring record.
    pub fn keyring(&self) -> String {
        self.collection("keyring")
    }
    /// The collection of link records.
    pub fn link(&self) -> String {
        self.collection("link")
    }

    /// Every Veil collection, in a fixed order.
    pub fn all(&self) -> Vec<String> {
        vec![self.key(), self.head(), self.grant(), self.delivery(), self.sealed(), self.keyring(), self.link()]
    }
}

impl Default for Namespace {
    fn default() -> Self {
        Self::placeholder()
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Namespace {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_placeholder_is_a_valid_namespace() {
        assert_eq!(Namespace::new(PLACEHOLDER).unwrap(), Namespace::placeholder());
        assert_eq!(Namespace::default().key(), "dev.example.key");
        assert_eq!(Namespace::default().all().len(), 7);
    }

    #[test]
    fn a_namespace_is_a_lowercase_domain_authority() {
        for good in ["dev.example", "social.example-app.veil", "a.b", "x1.y2.z3"] {
            assert_eq!(good.parse::<Namespace>().unwrap().as_str(), good);
        }
        let long_segment = format!("dev.{}", "a".repeat(64));
        let long_name = format!("dev.{}", ["abcdefgh"; 28].join("."));
        assert!(long_name.len() > MAX_NAMESPACE_LEN);
        for bad in [
            "",
            "example",
            "dev.",
            ".example",
            "dev..example",
            "Dev.Example",
            "dev.exa_mple",
            "dev.-example",
            "dev.example-",
            "1dev.example",
            "dev.example.key ",
            "dev.exämple",
            long_segment.as_str(),
            long_name.as_str(),
        ] {
            assert_eq!(Namespace::new(bad), Err(Error::Malformed("namespace")), "{bad:?}");
        }
    }
}
