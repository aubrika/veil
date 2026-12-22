//! HPKE base mode (RFC 9180, draft-ietf-hpke-pq) through `hpke-rs`.

use crate::suite::TAG_LEN;
use crate::suite::traits::{HpkeAlg, KemAlg};
use crate::{Error, Result};
use core::marker::PhantomData;
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::{HpkeCrypto, HpkeDefaultPrng};

/// HPKE with the IANA code points `KEM`, `KDF` and `AEAD`, computed by the
/// `hpke-rs` provider `P`. `K` is the same KEM as a [`KemAlg`], which says how
/// long its ciphertext is.
///
/// Encapsulation randomness comes from the provider's own generator, so a
/// sealed entry is never deterministic.
#[derive(Clone, Copy, Debug)]
pub struct HpkeRs<P, K, const KEM: u16, const KDF: u16, const AEAD: u16>(PhantomData<(P, K)>);

impl<P, K, const KEM: u16, const KDF: u16, const AEAD: u16> HpkeRs<P, K, KEM, KDF, AEAD>
where
    P: HpkeCrypto + HpkeDefaultPrng + 'static,
    K: KemAlg,
{
    fn hpke() -> Result<Hpke<P>> {
        let unknown = |what: &str| Error::Crypto(format!("HPKE {what} code point not supported"));
        Ok(Hpke::new(
            Mode::Base,
            KemAlgorithm::try_from(KEM).map_err(|_| unknown("KEM"))?,
            KdfAlgorithm::try_from(KDF).map_err(|_| unknown("KDF"))?,
            AeadAlgorithm::try_from(AEAD).map_err(|_| unknown("AEAD"))?,
        ))
    }
}

impl<P, K, const KEM: u16, const KDF: u16, const AEAD: u16> HpkeAlg for HpkeRs<P, K, KEM, KDF, AEAD>
where
    P: HpkeCrypto + HpkeDefaultPrng + 'static,
    K: KemAlg,
{
    const OVERHEAD: usize = K::CT_LEN + TAG_LEN;

    fn seal(ek: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let (mut sealed, ciphertext) = Self::hpke()?
            .seal(&HpkePublicKey::new(ek.to_vec()), info, &[], plaintext, None, None, None)
            .map_err(|e| Error::Crypto(format!("HPKE seal failed: {e:?}")))?;
        if sealed.len() != K::CT_LEN || ciphertext.len() != plaintext.len() + TAG_LEN {
            return Err(Error::Crypto(format!(
                "HPKE seal returned {} + {} bytes; expected {} + {}",
                sealed.len(),
                ciphertext.len(),
                K::CT_LEN,
                plaintext.len() + TAG_LEN
            )));
        }
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    fn open(kem_seed: &[u8], info: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < Self::OVERHEAD {
            return Err(Error::Decrypt);
        }
        let (enc, ciphertext) = sealed.split_at(K::CT_LEN);
        Self::hpke()?
            .open(enc, &HpkePrivateKey::new(kem_seed.to_vec()), info, &[], ciphertext, None, None, None)
            .map_err(|_| Error::Decrypt)
    }
}
