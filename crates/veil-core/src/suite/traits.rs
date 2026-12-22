//! What Veil asks of a suite: six algorithms, each behind one small trait.
//!
//! The traits take and return byte slices. Key and signature types differ
//! from one library to the next, and bytes are what the record formats carry.

use crate::Result;

/// One complete set of algorithms. The suite byte at the start of every
/// record names one.
pub trait Suite: Copy + Send + Sync + 'static {
    /// The suite byte.
    const ID: u8;
    /// The hash.
    type Hash: HashAlg;
    /// The key derivation function.
    type Kdf: KdfAlg;
    /// The authenticated encryption.
    type Aead: AeadAlg;
    /// The signature scheme.
    type Sig: SigAlg;
    /// The key encapsulation mechanism.
    type Kem: KemAlg;
    /// HPKE with this suite's KEM, KDF and AEAD, which grants are sealed with.
    type Hpke: HpkeAlg;
}

/// A hash function.
pub trait HashAlg {
    /// The output length in bytes.
    const LEN: usize;
    /// The output: a fixed-size array of [`LEN`](Self::LEN) bytes.
    type Out: AsRef<[u8]>;
    /// Hashes the concatenation of `parts`.
    fn hash(parts: &[&[u8]]) -> Self::Out;
}

/// A key derivation function with extract and expand steps.
pub trait KdfAlg {
    /// Fills `out`. `salt = None` means the algorithm's default salt.
    fn derive(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]);
}

/// Authenticated encryption with associated data. Veil derives a fresh key
/// and nonce for every ciphertext, so a nonce is never used twice with a key.
pub trait AeadAlg {
    /// The key length in bytes.
    const KEY_LEN: usize;
    /// The nonce length in bytes.
    const NONCE_LEN: usize;
    /// The tag length in bytes.
    const TAG_LEN: usize;
    /// Returns the ciphertext with its tag. `key` and `nonce` have the
    /// lengths above.
    fn seal(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Vec<u8>;
    /// Fails with `Decrypt` if the tag does not verify.
    fn open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;
}

/// A signature scheme with context strings. Secret keys are kept as seeds and
/// expanded when used.
pub trait SigAlg {
    /// The length of the seed a key pair is generated from.
    const SEED_LEN: usize;
    /// The length of a verification key.
    const VK_LEN: usize;
    /// The length of a signature.
    const SIG_LEN: usize;
    /// The verification key of the key pair `seed` generates.
    fn verification_key(seed: &[u8]) -> Result<Vec<u8>>;
    /// Hedged signing: `randomness` is fresh, and the signature also depends
    /// on the secret key and the message.
    fn sign(seed: &[u8], ctx: &[u8], msg: &[u8], randomness: [u8; 32]) -> Result<Vec<u8>>;
    /// Fails with `BadSignature` if `sig` is not a signature of `msg` under
    /// `ctx` by `vk`.
    fn verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()>;
}

/// A key encapsulation mechanism. Secret keys are kept as seeds.
pub trait KemAlg {
    /// The length of the seed a key pair is generated from.
    const SEED_LEN: usize;
    /// The length of an encryption (encapsulation) key.
    const EK_LEN: usize;
    /// The length of a KEM ciphertext.
    const CT_LEN: usize;
    /// The encryption key of the key pair `seed` generates.
    fn encryption_key(seed: &[u8]) -> Result<Vec<u8>>;
    /// The check an encryption key received from someone else must pass
    /// before anything is encrypted to it.
    fn validate(ek: &[u8]) -> Result<()>;
}

/// Public-key encryption of a short secret to one reader, which is what a
/// grant is.
pub trait HpkeAlg {
    /// How much longer the sealed form is than the plaintext: the KEM
    /// ciphertext and the AEAD tag.
    const OVERHEAD: usize;
    /// Seals `plaintext` to `ek`. Returns the KEM ciphertext followed by the
    /// AEAD ciphertext.
    fn seal(ek: &[u8], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;
    /// Opens what [`seal`](Self::seal) returned, with the KEM seed of the key
    /// it was sealed to. Fails with `Decrypt` for anyone else's.
    fn open(kem_seed: &[u8], info: &[u8], sealed: &[u8]) -> Result<Vec<u8>>;
}
