//! Randomness. Every function that needs randomness takes `&mut impl Rng`, so
//! tests and test vectors can supply a deterministic generator.

/// A source of random bytes. [`OsRng`] is the one to use.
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
