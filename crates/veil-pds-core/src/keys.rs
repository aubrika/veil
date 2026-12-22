//! The holder's asymmetric keys: one that signs the key record and the head,
//! and one that receives grants. Secrets are kept as seeds and expanded when
//! used.
//!
//! A holder's own keys ([`SigningKey`], [`DecryptionKey`]) belong to the
//! suite this build writes. Other people's ([`VerificationKey`],
//! [`EncryptionKey`]) are bytes read from a record, and are checked and used
//! under that record's suite.

use crate::address::Identity;
use crate::suite::fusebox::{Kem, Sig};
use crate::suite::{KEM_SEED_LEN, KemAlg, SIGNING_SEED_LEN, SUITE, SigAlg, Suite, SuiteId, with_suite};
use crate::{Error, Result, Rng};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The key that signs the key record and the head.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    seed: [u8; SIGNING_SEED_LEN],
    #[zeroize(skip)]
    vk: VerificationKey,
}

impl SigningKey {
    /// A new signing key.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self::from_seed(rng.array())
    }
    /// The signing key that `seed` generates.
    pub fn from_seed(seed: [u8; SIGNING_SEED_LEN]) -> Self {
        // expect(): the seed has the length the scheme takes.
        let vk = Sig::verification_key(&seed).expect("key generation from a seed of the right length");
        SigningKey { seed, vk: VerificationKey(vk) }
    }
    /// The seed: the form a keyring stores the key in.
    pub fn seed(&self) -> &[u8; SIGNING_SEED_LEN] {
        &self.seed
    }
    /// The suite this key signs under: the one this build writes.
    pub fn suite(&self) -> SuiteId {
        SUITE
    }
    /// The verification key.
    pub fn verification_key(&self) -> &VerificationKey {
        &self.vk
    }
    /// The identity of this key under the suite this build writes.
    pub fn identity(&self) -> Identity {
        self.vk.identity(SUITE)
    }
    /// Hedged signing with a context string.
    pub fn sign(&self, ctx: &str, msg: &[u8], rng: &mut impl Rng) -> Vec<u8> {
        Sig::sign(&self.seed, ctx.as_bytes(), msg, rng.array()).expect("signing with a short context cannot fail")
    }
}

/// A verification key, as a key record carries it. Its hash is the Veil's
/// [`Identity`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerificationKey(pub Vec<u8>);

impl VerificationKey {
    /// Checks the length a verification key has under `suite`.
    pub fn from_bytes(suite: SuiteId, b: &[u8]) -> Result<Self> {
        if b.len() != suite.sizes().verification_key {
            return Err(Error::Malformed("verification key length"));
        }
        Ok(VerificationKey(b.to_vec()))
    }
    /// The identity of this key as a key of `suite`.
    pub fn identity(&self, suite: SuiteId) -> Identity {
        Identity::of_verification_key(suite, &self.0)
    }
    /// Checks `sig` over `msg` under the context string `ctx`.
    pub fn verify(&self, suite: SuiteId, ctx: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
        with_suite!(suite, S => <<S as Suite>::Sig as SigAlg>::verify(&self.0, ctx.as_bytes(), msg, sig))
    }
}

/// The key that opens grants addressed to its holder.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptionKey {
    seed: [u8; KEM_SEED_LEN],
    #[zeroize(skip)]
    public: EncryptionKey,
}

impl DecryptionKey {
    /// A new decryption key.
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self::from_seed(rng.array())
    }
    /// The decryption key that `seed` generates.
    pub fn from_seed(seed: [u8; KEM_SEED_LEN]) -> Self {
        // expect(): the seed has the length the KEM takes.
        let public = Kem::encryption_key(&seed).expect("key generation from a seed of the right length");
        DecryptionKey { seed, public: EncryptionKey(public) }
    }
    /// The seed: the form a keyring stores the key in.
    pub fn seed(&self) -> &[u8; KEM_SEED_LEN] {
        &self.seed
    }
    /// The suite this key decrypts under: the one this build writes.
    pub fn suite(&self) -> SuiteId {
        SUITE
    }
    /// The encryption key, which others seal grants to.
    pub fn encryption_key(&self) -> &EncryptionKey {
        &self.public
    }
}

/// An encryption key, as a key record carries it. Grants to its holder are
/// sealed to it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EncryptionKey(pub Vec<u8>);

impl EncryptionKey {
    /// Checks the key as `suite`'s KEM requires of a key received from
    /// someone else.
    pub fn from_bytes(suite: SuiteId, b: &[u8]) -> Result<Self> {
        with_suite!(suite, S => <<S as Suite>::Kem as KemAlg>::validate(b))?;
        Ok(EncryptionKey(b.to_vec()))
    }
}
