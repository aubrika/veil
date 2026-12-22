//! RustCrypto's own traits already describe hashes, HKDF and AEADs. Any type
//! that implements them is a Veil primitive, with no adapter per algorithm:
//! the fusebox can name `sha2::Sha384` or `aes_gcm::Aes256Gcm` directly.

use crate::suite::traits::{AeadAlg, HashAlg, KdfAlg};
use crate::{Error, Result};
use aes_gcm::aead::array::typenum::Unsigned;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, KeySizeUser, Nonce, Payload};
use hkdf::{GenericHkdf, HmacImpl};
use sha2::digest::{Digest, Output, OutputSizeUser};

impl<D: Digest> HashAlg for D {
    const LEN: usize = <D as OutputSizeUser>::OutputSize::USIZE;
    type Out = Output<D>;
    fn hash(parts: &[&[u8]]) -> Self::Out {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize()
    }
}

impl<H: HmacImpl> KdfAlg for GenericHkdf<H> {
    fn derive(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) {
        GenericHkdf::<H>::new(salt, ikm).expand(info, out).expect("HKDF output length within limit");
    }
}

impl<A: Aead + AeadCore + KeyInit> AeadAlg for A {
    const KEY_LEN: usize = <A as KeySizeUser>::KeySize::USIZE;
    const NONCE_LEN: usize = <A as AeadCore>::NonceSize::USIZE;
    const TAG_LEN: usize = <A as AeadCore>::TagSize::USIZE;
    fn seal(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        // expect(): the caller derives a key and nonce of this AEAD's lengths.
        let cipher = A::new_from_slice(key).expect("key has the AEAD's key length");
        let nonce = Nonce::<A>::try_from(nonce).expect("nonce has the AEAD's nonce length");
        cipher.encrypt(&nonce, Payload { msg: plaintext, aad }).expect("AEAD encryption of a bounded message")
    }
    fn open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let cipher = A::new_from_slice(key).map_err(|_| Error::Decrypt)?;
        let nonce = Nonce::<A>::try_from(nonce).map_err(|_| Error::Decrypt)?;
        cipher.decrypt(&nonce, Payload { msg: ciphertext, aad }).map_err(|_| Error::Decrypt)
    }
}
