//! The canonical binary encoding Veil hashes and signs.
//!
//! Records travel as atproto JSON/DAG-CBOR, but nothing Veil checks depends on
//! that encoding. Each record has a canonical byte form built from its fields:
//! a domain tag, then fields in a fixed order. Integers are big-endian;
//! variable-length fields carry a u32 big-endian length prefix.

use crate::{Error, Result};

#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    /// Starts an encoding with a length-prefixed domain tag.
    pub fn tagged(tag: &str) -> Self {
        let mut w = Writer(Vec::new());
        w.bytes(tag.as_bytes());
        w
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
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
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }
    /// Raw bytes with no prefix, for fixed-length fields.
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub struct Reader<'a> {
    b: &'a [u8],
    p: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8], what: &'static str) -> Self {
        Reader { b, p: 0, what }
    }
    fn err(&self) -> Error {
        Error::Malformed(self.what)
    }
    pub fn expect_tag(&mut self, tag: &str) -> Result<()> {
        if self.bytes()? == tag.as_bytes() { Ok(()) } else { Err(self.err()) }
    }
    pub fn raw(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or(self.err())?;
        let s = self.b.get(self.p..end).ok_or(self.err())?;
        self.p = end;
        Ok(s)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.raw(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.raw(1)?[0])
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.raw(n)
    }
    pub fn string(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| self.err())
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.b[self.p..]
    }
    pub fn end(&self) -> Result<()> {
        if self.p == self.b.len() { Ok(()) } else { Err(self.err()) }
    }
}
