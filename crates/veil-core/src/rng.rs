//! Randomness. Every function that needs randomness takes `&mut impl Rng`, so
//! tests and test vectors can be made deterministic.

use sha2::{Digest, Sha384};

pub trait Rng {
    /// Fills `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);
    /// Returns `N` random bytes.
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }
    /// Returns `n` random bytes.
    fn vec(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }
}

impl<R: Rng + ?Sized> Rng for &mut R {
    fn fill(&mut self, out: &mut [u8]) {
        (**self).fill(out)
    }
}

/// The operating system's generator. Use this for everything real.
#[derive(Default, Clone, Copy)]
pub struct OsRng;

impl Rng for OsRng {
    fn fill(&mut self, out: &mut [u8]) {
        getrandom::fill(out).expect("operating system randomness unavailable");
    }
}

/// A deterministic generator for tests and test vectors only:
/// block i = SHA-384(seed || i as u64 big-endian). Not for real keys.
#[derive(Clone)]
pub struct TestRng {
    seed: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
}

impl TestRng {
    pub fn new(seed: &[u8]) -> Self {
        Self { seed: seed.to_vec(), counter: 0, buf: Vec::new() }
    }
}

impl Rng for TestRng {
    fn fill(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            if self.buf.is_empty() {
                let mut h = Sha384::new();
                h.update(&self.seed);
                h.update(self.counter.to_be_bytes());
                self.counter += 1;
                self.buf = h.finalize().to_vec();
            }
            let n = (out.len() - i).min(self.buf.len());
            out[i..i + n].copy_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
            i += n;
        }
    }
}
