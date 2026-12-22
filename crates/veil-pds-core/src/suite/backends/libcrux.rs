//! libcrux's ML-DSA-87 (FIPS 204) and ML-KEM-1024 (FIPS 203).

use crate::suite::traits::{KemAlg, SigAlg};
use crate::{Error, Result};
use libcrux_ml_dsa::{MLDSASignature, MLDSAVerificationKey, ml_dsa_87};
use libcrux_ml_kem::mlkem1024;

/// ML-DSA-87. The seed is FIPS 204's ξ, the input of `KeyGen_internal`.
#[derive(Clone, Copy, Debug)]
pub struct MlDsa87;

impl SigAlg for MlDsa87 {
    const SEED_LEN: usize = 32;
    const VK_LEN: usize = 2592;
    const SIG_LEN: usize = 4627;
    fn verification_key(seed: &[u8]) -> Result<Vec<u8>> {
        let seed: [u8; Self::SEED_LEN] = seed.try_into().map_err(|_| Error::Malformed("signing seed length"))?;
        Ok(ml_dsa_87::generate_key_pair(seed).verification_key.as_slice().to_vec())
    }
    /// The key pair is expanded from the seed on every call, so only the seed
    /// stays in memory between calls.
    fn sign(seed: &[u8], ctx: &[u8], msg: &[u8], randomness: [u8; 32]) -> Result<Vec<u8>> {
        let seed: [u8; Self::SEED_LEN] = seed.try_into().map_err(|_| Error::Malformed("signing seed length"))?;
        let key_pair = ml_dsa_87::generate_key_pair(seed);
        let signature = ml_dsa_87::sign(&key_pair.signing_key, msg, ctx, randomness)
            .map_err(|e| Error::Crypto(format!("ML-DSA signing failed: {e:?}")))?;
        Ok(signature.as_slice().to_vec())
    }
    fn verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let vk: [u8; Self::VK_LEN] = vk.try_into().map_err(|_| Error::Malformed("verification key length"))?;
        let sig: [u8; Self::SIG_LEN] = sig.try_into().map_err(|_| Error::BadSignature)?;
        ml_dsa_87::verify(&MLDSAVerificationKey::new(vk), msg, ctx, &MLDSASignature::new(sig))
            .map_err(|_| Error::BadSignature)
    }
}

/// ML-KEM-1024. The seed is FIPS 203's `d‖z`, which is also the private key
/// HPKE uses under draft-ietf-hpke-pq.
#[derive(Clone, Copy, Debug)]
pub struct MlKem1024;

impl KemAlg for MlKem1024 {
    const SEED_LEN: usize = 64;
    const EK_LEN: usize = 1568;
    const CT_LEN: usize = 1568;
    fn encryption_key(seed: &[u8]) -> Result<Vec<u8>> {
        let seed: [u8; Self::SEED_LEN] = seed.try_into().map_err(|_| Error::Malformed("decryption seed length"))?;
        Ok(mlkem1024::generate_key_pair(seed).public_key().as_slice().to_vec())
    }
    /// FIPS 203 section 7.2: the key must re-encode to itself.
    fn validate(ek: &[u8]) -> Result<()> {
        let ek: [u8; Self::EK_LEN] = ek.try_into().map_err(|_| Error::Malformed("encryption key length"))?;
        if mlkem1024::validate_public_key(&mlkem1024::MlKem1024PublicKey::from(ek)) {
            Ok(())
        } else {
            Err(Error::Malformed("encryption key fails FIPS 203 check"))
        }
    }
}
