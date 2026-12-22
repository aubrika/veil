//! The key record: suite, verification key, encryption key, sequence number,
//! and a self-signature over all of them. Readable by everyone.
//!
//! Succession: when the signing key is replaced, the new record carries the
//! chain of previous verification keys, oldest first, each with that key's
//! signature over the next key. A reader who pinned any identity in the chain
//! can follow it to the current one.

use crate::codec::Writer;
use crate::kdf::label;
use crate::keys::{EncryptionKey, SigningKey, VerificationKey};
use crate::suite::{SUITE, SuiteId};
use crate::{Error, Identity, Result, Rng};

/// A previous signing key in the succession chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Predecessor {
    pub verification_key: Vec<u8>,
    /// Signature by this predecessor over the next key in the chain.
    pub signature: Vec<u8>,
}

/// A `<ns>.key` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub suite: SuiteId,
    pub verification_key: Vec<u8>,
    pub encryption_key: Vec<u8>,
    /// Rises when the encryption key is replaced. Starts at 0 for each new
    /// signing key.
    pub seq: u64,
    /// Previous signing keys, oldest first.
    pub predecessors: Vec<Predecessor>,
    pub signature: Vec<u8>,
}

/// What a reader learns from checking a key record against a pinned identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKey {
    pub identity: Identity,
    /// See [`KeyRecord::root_identity`].
    pub root: Identity,
    pub verification_key: VerificationKey,
    pub encryption_key: EncryptionKey,
    pub seq: u64,
    /// Successions followed from the pinned identity, in order.
    pub successions: Vec<Succession>,
}

/// One signing-key succession: the holder of `from` signed over to `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Succession {
    pub from: Identity,
    pub to: Identity,
}

fn succession_message(suite: SuiteId, next_vk: &[u8]) -> Vec<u8> {
    let mut w = Writer::tagged("veil/succession-message/v1");
    w.u8(suite.byte()).bytes(next_vk);
    w.finish()
}

impl KeyRecord {
    /// The identity of the current signing key.
    pub fn identity(&self) -> Identity {
        Identity::of_verification_key(self.suite, &self.verification_key)
    }

    /// The first identity in the succession chain. Derivations and associated
    /// data bind this, not the current identity, so a planned succession
    /// changes signatures only and does not require rewriting the Veil.
    ///
    /// This reads the record as written. Only a record that has passed
    /// [`verify_self`](Self::verify_self) proves the root it names.
    pub fn root_identity(&self) -> Identity {
        self.predecessors
            .first()
            .map(|p| Identity::of_verification_key(self.suite, &p.verification_key))
            .unwrap_or_else(|| self.identity())
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut w = Writer::tagged("veil/key-record/v1");
        w.u8(self.suite.byte()).bytes(&self.verification_key).bytes(&self.encryption_key).u64(self.seq);
        w.u32(self.predecessors.len() as u32);
        for p in &self.predecessors {
            w.bytes(&p.verification_key).bytes(&p.signature);
        }
        w.finish()
    }

    /// Canonical bytes: everything, including the signature. Hashed into the index.
    pub fn canonical(&self) -> Vec<u8> {
        let mut w = Writer(self.signed_bytes());
        w.bytes(&self.signature);
        w.finish()
    }

    /// Builds and self-signs a key record.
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

    /// A key record for `new_sk` that succeeds `old_sk`, whose current record is `old`.
    pub fn succeed(
        old: &KeyRecord,
        old_sk: &SigningKey,
        new_sk: &SigningKey,
        ek: &EncryptionKey,
        rng: &mut impl Rng,
    ) -> Result<Self> {
        if old.identity() != old_sk.identity() {
            return Err(Error::IdentityMismatch);
        }
        let message = succession_message(SUITE, &new_sk.verification_key().0);
        let mut chain = old.predecessors.clone();
        chain.push(Predecessor {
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
        let mut seen = vec![self.identity()];
        for (i, p) in self.predecessors.iter().enumerate() {
            // A key that appears twice would make "the identity pinned" ambiguous.
            let id = Identity::of_verification_key(self.suite, &p.verification_key);
            if seen.contains(&id) {
                return Err(Error::Malformed("succession chain repeats a key"));
            }
            seen.push(id);
            // Predecessor `i` must have signed the verification key that
            // comes after it.
            let next_vk = match self.predecessors.get(i + 1) {
                Some(next) => &next.verification_key,
                None => &self.verification_key,
            };
            let vk = VerificationKey::from_bytes(self.suite, &p.verification_key)?;
            vk.verify(self.suite, label::SIG_SUCCESSION, &succession_message(self.suite, next_vk), &p.signature)?;
        }
        Ok(())
    }

    /// Accepts the record only if its verification key hashes to `pinned`, or
    /// if its succession chain leads from `pinned` to it. Every link of the
    /// chain has been checked by [`verify_self`](Self::verify_self), so the
    /// root this returns is one the chain proves.
    pub fn verify_against(&self, pinned: &Identity) -> Result<VerifiedKey> {
        self.verify_self()?;
        // Every identity in the chain, oldest first, ending with the current one.
        let mut ids: Vec<Identity> =
            self.predecessors.iter().map(|p| Identity::of_verification_key(self.suite, &p.verification_key)).collect();
        ids.push(self.identity());
        let start = ids.iter().position(|i| i == pinned).ok_or(Error::IdentityMismatch)?;
        let successions = ids[start..].windows(2).map(|pair| Succession { from: pair[0], to: pair[1] }).collect();
        Ok(VerifiedKey {
            identity: self.identity(),
            root: self.root_identity(),
            verification_key: VerificationKey(self.verification_key.clone()),
            encryption_key: EncryptionKey(self.encryption_key.clone()),
            seq: self.seq,
            successions,
        })
    }
}
