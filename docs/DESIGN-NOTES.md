# Veil reference build: notes for the security review

The Veil specification (21 December 2026) says that changes touching keys,
grants, sealing or the head go to the security reviewer and then to Aubrey
before they are built. Those parts make up most of Veil. This repository is a
**reference build made for that review**: code, test vectors and this list. It
has not been reviewed, and it must not protect real data until it is.

The notes are in four parts:

1. What the specification's first build tasks found.
2. Every choice the specification left open, and what this build chose.
3. Where this build departs from the specification, or adds to it.
4. What is not done.

Section numbers in parentheses refer to the specification.

## 1. First build tasks

### HPKE with ML-KEM-1024 ("HPKE", Suite 1)

- **The draft.** `draft-ietf-hpke-pq-05` (July 2026) defines pure ML-KEM-1024 as
  HPKE KEM `0x0042`. It is a working-group document, its IESG state is "I-D
  Exists", and it is not an RFC. Its IANA section *requests* the code points.
- **The HPKE private key.** Under the draft, the private key is the 64-byte ML-KEM
  seed `(d, z)`.
- **Rust library.** `hpke-rs` 0.8.3 with feature `draft-ietf-hpke-pq`, on the
  libcrux backend (formally verified ML-KEM).
- **JavaScript library.** `hpke` 1.1.10 (panva) with `@panva/hpke-noble`. Node
  22's WebCrypto has no ML-KEM, and Node 24's does.
- **Interoperability.** Confirmed: grant entries sealed in Rust open in
  JavaScript (`conformance/js`). A grant entry is 1,568 + 48 = 1,616 bytes, as
  the specification says.

### Atomic repository writes ("Writing", The signed head)

This was checked in the source of `@atproto/pds` 0.7.2 and by test against a
running PDS (`crates/veil-client/tests/pds.rs`).

- **Atomicity.** `com.atproto.repo.applyWrites` runs inside one SQLite
  transaction. A batch whose second write fails leaves no trace of the first.
- **Limits.** At most 200 writes, a 2,000,000-byte commit, a 1,000,000-byte JSON
  body (bytes travel as base64, so about 750 KB of raw bytes), and 5 MB per blob
  by default.
- **Concurrency.** `swapCommit` is honoured and returns `InvalidSwap`. A web
  search turned up one alternative PDS (cocoon) whose source has a TODO for
  `swapCommit`. **Other PDS implementations may not be atomic or may ignore
  swaps. This build has been checked against the reference PDS only.**
- **Blob deletion.** A blob that no record references is deleted
  (`deleteDereferencedBlobs`), which the specification assumed. The test sees
  it happen.
- **Spaces.** The PDS source now contains atproto "spaces" (`space_record_blob`,
  and a maximum record size for space records). That bears on decision 12. It
  was not looked into further.

## 2. Choices the specification left open

### Libraries

| Function | Rust | Notes |
|---|---|---|
| ML-KEM-1024 | `libcrux-ml-kem` 0.0.13, through `hpke-rs` | Formally verified. **The crate is pre-1.0** |
| ML-DSA-87 | `libcrux-ml-dsa` 0.0.13 | Hedged signing with a context string. **The crate is pre-1.0** |
| AES-256-GCM, HKDF, SHA-384, Argon2id | RustCrypto `aes-gcm` 0.11, `hkdf` 0.13, `sha2` 0.11, `argon2` 0.6 | |

### Encodings

- **What gets hashed and signed.** Veil hashes and signs its own canonical
  encoding of each record (`docs/FORMATS.md`), not atproto's DAG-CBOR. The host's
  encoding is transport only. This matches "Nothing rests on an atproto
  signature" and lets a Veil live on non-atproto storage. The real-PDS test
  shows that every record survives JSON → DAG-CBOR → JSON intact.
- **Domain separation.** Every derivation uses a distinct `veil/<use>/v1` label
  plus the suite byte. Every signature uses a distinct FIPS 204 context string.
- **Address.** `veil:` + base32(identity ‖ 4-byte checksum) = 89 characters
  (the specification estimated 77 for the identity alone), optionally followed
  by `@` and a DID. Decision 2 settled the form, not the details.

### Constructions

| Construction | Choice | For the reviewer |
|---|---|---|
| One key, one ciphertext | HKDF-SHA384(salt = 32 random bytes, ikm = key) → 32-byte key, 12-byte nonce, 32-byte commitment | Is the commitment enough to make AES-GCM key-committing here? Collisions need two keys with equal HKDF output under one salt |
| Lock | HKDF over the sorted concatenation of the keys, with the count in `info` | A one-key lock differs from the key itself |
| Delivery key and record key | Derived from the pair key under separate labels | A delivery is never sealed under the pair key or a lock of it |
| Grant HPKE `info` | Binds suite, owner root and reader id. `aad` is empty | |
| Random filler grant entries | Uniform random bytes | **Are real ML-KEM ciphertexts distinguishable from uniform bytes?** If they are, the filler reveals how full a page is. The compressed coefficients (du = 11, dv = 5) are close to uniform, but nobody has checked |
| Trial decryption | Relies on ML-KEM's implicit rejection: a wrong key yields a pseudorandom secret and the AEAD fails | Key privacy inside HPKE remains the reviewer's question (Grants) |
| Blob sizes | 64 KiB, 256 KiB, 1 MiB, 4 MiB | The specification said only "a small set of sizes" |
| Delivery | 32 slots of (kind, key), version byte, zero padding to a 2,048-byte box | Kind 0 marks an unused slot, which carries a random key. A delivery is authoritative: the reader replaces its keys from that owner |
| Keyring KDF | Argon2id v1.3 with RFC 9106's second recommended setting (64 MiB, t = 3, p = 4). Parameters are stored in the clear in the record | Specification: "the choice of function goes to the security reviewer" |
| Keyring plaintext | CBOR, maps in field order, padded to 64 KiB steps | Never hashed or signed, so no canonical form |
| ML-DSA signing | Hedged (random) | |

## 3. Departures and additions

1. **Derivations bind the root identity.** The specification makes the identity
   change on succession, and every grant, delivery and AAD binds an identity. If
   they bound the *current* identity, each succession would force rewriting
   every record and grant. This build binds the *root* identity, the first in the
   chain, and uses the current identity only for signatures and for what readers
   pin. **Does anything need the current identity in the AAD?**

2. **Succession carries previous verification keys.** The specification says the
   new key record carries "the previous identity and a signature by the previous
   signing key". A reader cannot check that signature with an identity, which is
   only a hash. So each key record carries the whole chain of previous
   verification keys and succession signatures, oldest first, about 7.2 KB per
   succession. The sequence number restarts at 0 for a new signing key.

3. **The keyring has fields the specification's table lacks.**
   - `catalog`: the lock recipe of every sealed record the holder wrote. Re-sealing
     after a key change needs it.
   - `matched_root`: the root identity of a matched Veil.
   - `retired_decryption_seeds`: so grants addressed to a replaced encryption key
     still open.

   The keyring also differs from the table in two ways:
   - Epochs are kept per reader, not per audience member. A pair key is per reader.
   - **Readers' encryption keys are not stored.** At 1.5 KB each they pushed a
     400-reader keyring past the PDS's 1 MB body limit. They are only needed when
     writing a grant.

4. **Keyring size limit.** A keyring stored as a record must fit one write: about
   700 KB of plaintext. Past that, `commit` fails with a message saying to keep
   the keyring elsewhere. A keyring blob would lift the limit.

5. **Large changes are several commits.** A change of more than about 180 writes
   or 600 KB is split. Each part has its own head, so every intermediate state is
   signed and covered. Writes are ordered by collection name, so deliveries come
   before sealed records. During a large removal, a reader can therefore briefly
   hold a new audience key while some records are still sealed under the old
   one.

6. **Revocation deletes some records.** Records locked with a revoked reader's
   pair key, or with a matched key whose match ended, cannot be sealed again, so
   they are deleted. The specification is silent on this.

7. **Restore takes two steps.** `Owner::restore` returns the member lists. The
   holder confirms them, and then `finish_restore` replaces every audience key,
   re-seals, and rewrites every delivery. Keys are replaced *after* confirmation,
   so a reader removed in an old copy is not re-admitted by accident.

8. **A device adopts a newer stored keyring.** `Owner::load` adopts the stored
   keyring if its counter is higher than the local one, and refuses a head older
   than the local keyring's counter. Two devices that both use
   `KeyringStore::Elsewhere` can drift apart. Multi-device use needs a shared
   store.

9. **Reader details.**
   - If a granted pair key opens no delivery (the epoch was raised), the reader
     scans the grants again, once per visit.
   - A revoked reader rescans on every visit, which costs a download.
   - The specification's step 2 "stop if the counter has not changed" is the
     `stop_if_unchanged` option, off by default.
   - Its step 5 "only records whose hash changed" is **not implemented**. Every
     visit opens every record, because the library keeps no cache of opened
     content.

10. **A key record must lead from the last pinned identity.** Given an older
    address, the reader checks the key record against that address and also
    against the identity it pinned most recently. This catches a host serving a
    key record from before a succession.

## 4. Not done

- **Review.** Nothing here has been reviewed. The libcrux ML-DSA and ML-KEM crates
  are pre-1.0.
- **Zeroization.** It is partial. Keyring structures wipe on drop, but copies pass
  through `Vec`s, JSON and CBOR buffers that do not.
- **App collections in the index** (The signed head, "App collections") are not
  supported. The index covers `dev.example.*` only.
- **A paged index** (decision 9) is not built. The whole index is uploaded on
  every commit.
- **Group keys.** They exist only as a keyring entry and a lock part. Admission
  and removal are not designed (decision 13).
- **The deterministic generator.** `TestRng` is in the public API for test
  vectors. It should sit behind a feature flag.
- **Post-quantum TLS.** It is not configured. `ureq` uses its default TLS
  configuration.
- **Creating the Veil's own DID and handle.** `XrpcHost::create_account` and
  `random_handle` exist. Nothing enforces "Veil records are never placed in a
  repository that serves another app".
- **The lexicon namespace** is the placeholder `dev.example`, set in one constant
  (`crates/veil-core/src/nsid.rs`). Decision 1 is still open.
- **Other PDS implementations.** Only the reference PDS has been tested.

## Questions for the reviewer, in short

1. Does the HKDF commitment make AES-256-GCM safe to use with one key per
   ciphertext as described?
2. Is ML-KEM-1024 key-private inside HPKE, so that trial decryption hides who a
   grant is for?
3. Are random filler grant entries indistinguishable from real ones?
4. Is it sound to bind derivations to the root identity rather than the current
   one?
5. Which memory-hard KDF should the keyring use, and with what parameters?
6. Does anything in the commit-splitting order leak more than a single write
   would?
