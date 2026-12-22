//! The holder's asymmetric keys: ML-DSA-87 for signing, ML-KEM-1024 for
//! receiving grants. Secrets are kept as seeds (32 bytes for ML-DSA's xi, 64
//! bytes for ML-KEM's (d, z)) and expanded when used.

use crate::address::Identity;
use crate::suite::*;
use crate::{Error, Result, Rng};
use libcrux_ml_dsa::ml_dsa_87;
use libcrux_ml_dsa::{MLDSASignature, MLDSAVerificationKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The ML-DSA-87 key that signs the key record and the head.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey {
    seed: [u8; SIGNING_SEED_LEN],
    #[zeroize(skip)]
    vk: VerificationKey,
}

impl SigningKey {
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self::from_seed(rng.array())
    }
    pub fn from_seed(seed: [u8; SIGNING_SEED_LEN]) -> Self {
        let kp = ml_dsa_87::generate_key_pair(seed);
        let vk = VerificationKey(kp.verification_key.as_slice().to_vec());
        SigningKey { seed, vk }
    }
    pub fn seed(&self) -> &[u8; SIGNING_SEED_LEN] {
        &self.seed
    }
    pub fn verification_key(&self) -> &VerificationKey {
        &self.vk
    }
    pub fn identity(&self) -> Identity {
        self.vk.identity()
    }
    /// Hedged ML-DSA signing (FIPS 204) with a context string. The key pair is
    /// expanded from the seed on every call, so only the seed stays in memory.
    pub fn sign(&self, ctx: &str, msg: &[u8], rng: &mut impl Rng) -> Vec<u8> {
        let kp = ml_dsa_87::generate_key_pair(self.seed);
        ml_dsa_87::sign(&kp.signing_key, msg, ctx.as_bytes(), rng.array())
            .expect("ML-DSA signing with a short context cannot fail")
            .as_slice()
            .to_vec()
    }
}

/// An ML-DSA-87 verification key. Its hash is the Veil's [`Identity`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerificationKey(pub Vec<u8>);

impl VerificationKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != VERIFICATION_KEY_LEN {
            return Err(Error::Malformed("verification key length"));
        }
        Ok(VerificationKey(b.to_vec()))
    }
    pub fn identity(&self) -> Identity {
        Identity::of_verification_key(SUITE_1, &self.0)
    }
    /// Checks `sig` over `msg` under the context string `ctx`.
    pub fn verify(&self, ctx: &str, msg: &[u8], sig: &[u8]) -> Result<()> {
        let vk: [u8; VERIFICATION_KEY_LEN] =
            self.0.as_slice().try_into().map_err(|_| Error::Malformed("verification key length"))?;
        let sig: [u8; SIGNATURE_LEN] = sig.try_into().map_err(|_| Error::BadSignature)?;
        let vk = MLDSAVerificationKey::new(vk);
        let sig = MLDSASignature::new(sig);
        ml_dsa_87::verify(&vk, msg, ctx.as_bytes(), &sig).map_err(|_| Error::BadSignature)
    }
}

/// The ML-KEM-1024 decapsulation key that opens grants addressed to its holder.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptionKey {
    seed: [u8; KEM_SEED_LEN],
    #[zeroize(skip)]
    public: EncryptionKey,
}

impl DecryptionKey {
    pub fn generate(rng: &mut impl Rng) -> Self {
        Self::from_seed(rng.array())
    }
    pub fn from_seed(seed: [u8; KEM_SEED_LEN]) -> Self {
        let kp = libcrux_ml_kem::mlkem1024::generate_key_pair(seed);
        DecryptionKey { seed, public: EncryptionKey(kp.public_key().as_slice().to_vec()) }
    }
    pub fn seed(&self) -> &[u8; KEM_SEED_LEN] {
        &self.seed
    }
    pub fn encryption_key(&self) -> &EncryptionKey {
        &self.public
    }
}

/// An ML-KEM-1024 encapsulation key, published in the key record. Grants to
/// its holder are sealed to it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EncryptionKey(pub Vec<u8>);

impl EncryptionKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != KEM_PUBLIC_KEY_LEN {
            return Err(Error::Malformed("encryption key length"));
        }
        // FIPS 203 section 7.2 input check: the key must re-encode to itself.
        // unwrap(): the length was checked above.
        let arr: [u8; KEM_PUBLIC_KEY_LEN] = b.try_into().unwrap();
        let pk = libcrux_ml_kem::mlkem1024::MlKem1024PublicKey::from(arr);
        if !libcrux_ml_kem::mlkem1024::validate_public_key(&pk) {
            return Err(Error::Malformed("encryption key fails FIPS 203 check"));
        }
        Ok(EncryptionKey(b.to_vec()))
    }
}
