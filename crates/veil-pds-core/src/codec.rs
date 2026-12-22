//! The canonical binary encoding Veil hashes and signs.
//!
//! Records travel as atproto JSON/DAG-CBOR, but nothing Veil checks depends on
//! that encoding. Each record has a canonical byte form built from its fields:
//! a domain tag, then fields in a fixed order. Integers are big-endian;
//! variable-length fields carry a u32 big-endian length prefix.

use crate::{Error, Result};

/// Builds a canonical encoding. Each method appends one field.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    /// Starts an encoding with a length-prefixed domain tag.
    pub fn tagged(tag: &str) -> Self {
        let mut w = Writer(Vec::new());
        w.bytes(tag.as_bytes());
        w
    }
    /// One byte.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    /// A 32-bit integer, big-endian.
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    /// A 64-bit integer, big-endian.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    /// Length-prefixed bytes.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(u32::try_from(b.len()).expect("field over 4 GiB"));
        self.0.extend_from_slice(b);
        self
    }
    /// A string: its UTF-8 bytes, length-prefixed.
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }
    /// Raw bytes with no prefix, for fixed-length fields.
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// The bytes written.
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads a canonical encoding field by field. Every failure is
/// `Error::Malformed(what)`, where `what` names the object being decoded.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    /// Starts reading `b`. `what` names what is being read, for the error.
    pub fn new(b: &'a [u8], what: &'static str) -> Self {
        Reader { buf: b, pos: 0, what }
    }
    fn err(&self) -> Error {
        Error::Malformed(self.what)
    }
    /// Fails unless the next field is the domain tag `tag`.
    pub fn expect_tag(&mut self, tag: &str) -> Result<()> {
        if self.bytes()? == tag.as_bytes() { Ok(()) } else { Err(self.err()) }
    }
    /// The next `n` bytes.
    pub fn raw(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(self.err())?;
        let s = self.buf.get(self.pos..end).ok_or(self.err())?;
        self.pos = end;
        Ok(s)
    }
    /// The next `N` bytes, as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        // unwrap(): `raw(N)` returns exactly N bytes or an error.
        Ok(self.raw(N)?.try_into().unwrap())
    }
    /// One byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.raw(1)?[0])
    }
    /// A 32-bit integer, big-endian.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    /// A 64-bit integer, big-endian.
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    /// Length-prefixed bytes.
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.raw(n)
    }
    /// A length-prefixed UTF-8 string.
    pub fn string(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| self.err())
    }
    /// Everything not yet read.
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
    /// Returns an error if any bytes are left unread.
    pub fn end(&self) -> Result<()> {
        if self.pos == self.buf.len() { Ok(()) } else { Err(self.err()) }
    }
}
