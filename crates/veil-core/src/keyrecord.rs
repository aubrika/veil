//! The key record: suite, verification key, encryption key, sequence number,
//! and a self-signature over all of them. Readable by everyone.
//!
//! Succession: when the signing key is replaced, the new record carries the
//! chain of previous verification keys, oldest first, each with that key's
//! signature over the next key. A reader who pinned any identity in the chain
//! can follow it to the current one.
//!
//! Each key in the chain has its own suite byte, so a succession can lead
//! from a key of one suite to a key of another. That is how a Veil moves to
//! a new suite and keeps the readers who pinned it under the old one.

use crate::codec::Writer;
use crate::kdf::label;
use crate::keys::{EncryptionKey, SigningKey, VerificationKey};
use crate::suite::{SUITE, SuiteId};
use crate::{Error, Identity, Result, Rng};

/// A previous signing key in the succession chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Predecessor {
    /// The suite this key belongs to. Its identity is that suite's hash, and
    /// its signature is checked with that suite's scheme.
    pub suite: SuiteId,
    /// The key.
    pub verification_key: Vec<u8>,
    /// This key's signature over the key that followed it.
    pub signature: Vec<u8>,
}

/// A `<ns>.key` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// The suite of the current keys.
    pub suite: SuiteId,
    /// The current verification key. Its hash is the Veil's current identity.
    pub verification_key: Vec<u8>,
    /// The key that grants to this Veil's holder are sealed to.
    pub encryption_key: Vec<u8>,
    /// Rises each time the encryption key is replaced.
    pub seq: u64,
    /// Earlier signing keys, oldest first.
    pub predecessors: Vec<Predecessor>,
    /// The current signing key's signature over every other field.
    pub signature: Vec<u8>,
}

/// What a reader learns from checking a key record against a pinned identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKey {
    /// The current identity, and the suite it belongs to.
    pub identity: Identity,
    /// The suite of the current identity and keys.
    pub suite: SuiteId,
    /// The first identity in the succession chain.
    pub root: Identity,
    /// The current verification key.
    pub verification_key: VerificationKey,
    /// The current encryption key.
    pub encryption_key: EncryptionKey,
    /// The key record's sequence number.
    pub seq: u64,
    /// The successions from the pinned identity to the current one.
    pub successions: Vec<Succession>,
}

/// One signing-key succession: the holder of `from` signed over to `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Succession {
    /// The identity that signed.
    pub from: Identity,
    /// The identity it signed over to.
    pub to: Identity,
}

/// What a key signs to name its successor: its own suite, and the successor's
/// suite and verification key.
pub fn succession_message(suite: SuiteId, next_suite: SuiteId, next_vk: &[u8]) -> Vec<u8> {
    let mut w = Writer::tagged("veil/succession-message/v1");
    w.u8(suite.byte()).u8(next_suite.byte()).bytes(next_vk);
    w.finish()
}

impl KeyRecord {
    /// The current identity: the hash of this record's suite and verification key.
    pub fn identity(&self) -> Identity {
        Identity::of_verification_key(self.suite, &self.verification_key)
    }

    /// Every key in the record, oldest first and ending with the current one:
    /// its suite, its identity and its verification key.
    fn chain(&self) -> Vec<(SuiteId, Identity, &[u8])> {
        self.predecessors
            .iter()
            .map(|p| (p.suite, p.verification_key.as_slice()))
            .chain([(self.suite, self.verification_key.as_slice())])
            .map(|(suite, vk)| (suite, Identity::of_verification_key(suite, vk), vk))
            .collect()
    }

    /// The first identity in the succession chain. Derivations and associated
    /// data bind this, not the current identity, so a planned succession
    /// changes signatures only and does not require rewriting the Veil.
    ///
    /// This reads the record as written. Only a record that has passed
    /// [`verify_self`](Self::verify_self) proves the root it names.
    pub fn root_identity(&self) -> Identity {
        self.chain()[0].1
    }

    /// The bytes the record's own signature covers.
    fn signed_bytes(&self) -> Vec<u8> {
        let mut w = Writer::tagged("veil/key-record/v1");
        w.u8(self.suite.byte()).bytes(&self.verification_key).bytes(&self.encryption_key).u64(self.seq);
        w.u32(self.predecessors.len() as u32);
        for p in &self.predecessors {
            w.u8(p.suite.byte()).bytes(&p.verification_key).bytes(&p.signature);
        }
        w.finish()
    }

    /// The canonical bytes: what is signed, then the signature.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer(self.signed_bytes());
        w.bytes(&self.signature);
        w.finish()
    }

    /// Makes and signs a key record of the suite this build writes.
    pub fn create(
        sk: &SigningKey,
        ek: &EncryptionKey,
        seq: u64,
        predecessors: Vec<Predecessor>,
        rng: &mut impl Rng,
    ) -> Self {
        let mut r = KeyRecord {
            suite: SUITE,
            verification_key: sk.verification_key().0.clone(),
            encryption_key: ek.0.clone(),
            seq,
            predecessors,
            signature: Vec::new(),
        };
        r.signature = sk.sign(label::SIG_KEY_RECORD, &r.signed_bytes(), rng);
        r
    }

    /// The record that follows `old` when its signing key is replaced by
    /// `new_sk`: `old_sk` signs the new key, and the chain grows by one.
    ///
    /// Both keys are of the suite this build writes. The format lets a
    /// succession cross suites, and readers follow one, but making one is not
    /// built yet.
    pub fn succeed(
        old: &KeyRecord,
        old_sk: &SigningKey,
        new_sk: &SigningKey,
        ek: &EncryptionKey,
        rng: &mut impl Rng,
    ) -> Result<Self> {
        // The identity includes the suite, so this also checks that `old` is
        // of the suite `old_sk` signs under.
        if old.identity() != old_sk.identity() {
            return Err(Error::IdentityMismatch);
        }
        let message = succession_message(old.suite, SUITE, &new_sk.verification_key().0);
        let mut chain = old.predecessors.clone();
        chain.push(Predecessor {
            suite: old.suite,
            verification_key: old.verification_key.clone(),
            signature: old_sk.sign(label::SIG_SUCCESSION, &message, rng),
        });
        Ok(Self::create(new_sk, ek, 0, chain, rng))
    }

    /// Checks sizes, the self-signature and every link of the succession
    /// chain. Does not check any identity.
    ///
    /// The whole chain is checked, not only the part a reader has pinned. The
    /// first identity in it is the root that derivations and associated data
    /// bind, so a record must not be able to name a root that never signed a
    /// succession to it.
    pub fn verify_self(&self) -> Result<()> {
        let vk = VerificationKey::from_bytes(self.suite, &self.verification_key)?;
        EncryptionKey::from_bytes(self.suite, &self.encryption_key)?;
        vk.verify(self.suite, label::SIG_KEY_RECORD, &self.signed_bytes(), &self.signature)?;
        let chain = self.chain();
        for (i, (suite, id, vk)) in chain.iter().enumerate() {
            // A key that appears twice would make "the identity pinned" ambiguous.
            if chain[..i].iter().any(|(_, earlier, _)| earlier == id) {
                return Err(Error::Malformed("succession chain repeats a key"));
            }
            // Each key but the last must have signed the key that comes after
            // it, under its own suite's scheme.
            let Some((next_suite, _, next_vk)) = chain.get(i + 1) else { break };
            let message = succession_message(*suite, *next_suite, next_vk);
            let signature = &self.predecessors[i].signature;
            VerificationKey::from_bytes(*suite, vk)?.verify(*suite, label::SIG_SUCCESSION, &message, signature)?;
        }
        Ok(())
    }

    /// Accepts the record only if its verification key hashes to `pinned`, or
    /// if its succession chain leads from `pinned` to it. Every link of the
    /// chain has been checked by [`verify_self`](Self::verify_self), so the
    /// root this returns is one the chain proves.
    ///
    /// `suite` is the suite `pinned` belongs to, if the caller knows it (from
    /// an address, or from an earlier visit). The key with that identity must
    /// then be of that suite, or this fails with `SuiteMismatch`. A suite's
    /// byte is hashed into its identities, so the same identity under another
    /// suite can only be a forgery made with that suite's hash.
    pub fn verify_against(&self, pinned: &Identity, suite: Option<SuiteId>) -> Result<VerifiedKey> {
        self.verify_self()?;
        let chain = self.chain();
        let start = chain.iter().position(|(_, id, _)| id == pinned).ok_or(Error::IdentityMismatch)?;
        if let Some(expected) = suite
            && chain[start].0 != expected
        {
            return Err(Error::SuiteMismatch { expected: expected.byte(), found: chain[start].0.byte() });
        }
        let successions = chain[start..].windows(2).map(|pair| Succession { from: pair[0].1, to: pair[1].1 }).collect();
        Ok(VerifiedKey {
            identity: self.identity(),
            suite: self.suite,
            root: chain[0].1,
            verification_key: VerificationKey(self.verification_key.clone()),
            encryption_key: EncryptionKey(self.encryption_key.clone()),
            seq: self.seq,
            successions,
        })
    }
}
