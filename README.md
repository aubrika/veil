# Veil

Veil is a record format and client library that turns an atproto repository
into storage only chosen readers can open. This is the **reference build of the
21 December 2026 specification**, in Rust.

> **Unreviewed.** The specification requires a security review of keys, grants,
> sealing and the head before they are built for use. This build exists so that
> review has code and test vectors to work from. Do not use it to protect real
> data. See [`docs/DESIGN-NOTES.md`](docs/DESIGN-NOTES.md).

## Layout

What a client needs:

| Path | What it is |
|---|---|
| `crates/veil-core` | Record formats and cryptography for suite 1 (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384). No I/O |
| `crates/veil-client` | Owner and reader flows over any host, and an XRPC host for any PDS |
| `lexicons/dev/example` | The seven record lexicons, under the placeholder namespace `dev.example` |
| `docs/FORMATS.md` | Byte-level encodings |

Testing and verification, under `tests/`:

| Path | What it is |
|---|---|
| `tests/veil-tests` | Test helpers (a deterministic `TestRng`, an in-memory host that can be made hostile) and the core, flow and real-PDS tests |
| `tests/conformance` | Generates and checks the test vectors |
| `tests/vectors/suite1.json` | Suite 1 test vectors |
| `tests/conformance-ts` | A second, independent check of the vectors in strict TypeScript (noble, panva/hpke) |
| `tests/pds` | A local reference PDS for the real-PDS tests |
| `docs/DESIGN-NOTES.md` | Choices made, departures from the specification, open questions |

## Build and test

```sh
cargo test                                                # core, flow and vector tests
cargo run -p veil-conformance -- check tests/vectors/suite1.json
(cd tests/conformance-ts && npm install && npm run check) # independent check (Node 22.18+)
```

To test against a real PDS, see [`tests/pds/README.md`](tests/pds/README.md).

## A sketch of the API

```rust
use veil_client::{Owner, KeyRef, KeyringStore, open_veil, Target, OpenOptions};
use veil_client::reader::fetch_reader_key;

// Owner: create a Veil, a circle, grant a reader, publish under the circle.
let mut alice = Owner::create(repo, OsRng, KeyringStore::from_passphrase(pass, kdf)?)?;
let friends = alice.create_audience(kind::CIRCLE, "friends");
let bob = fetch_reader_key(&host, &bob_address)?;
alice.add_reader(&bob)?;
alice.admit(&bob.id, friends)?;
alice.publish(&[KeyRef::Audience(friends)], b"hello", &[])?;
alice.commit()?;

// Reader: open Alice's Veil by address.
let opened = open_veil(&host, &mut keyring, &me, &Target::Address(alice_address), &OpenOptions::default())?;
```

## What the tests cover

- **Core.** Addresses, sealing and its associated data, locks, grants by trial
  decryption, directional pair keys, deliveries, padding, blobs, nested slots,
  succession chains, the head and the index, the keyring, and JSON round trips.
- **Flows.** Circles, two-key locks, records for one reader, removal and
  revocation (with blobs re-sealed and old blobs deleted), bare-key readers,
  matched keys, requiring a match, ending a match, mirrors, unverified DIDs,
  succession, encryption key rotation, restore with member confirmation,
  multi-device keyrings, concurrent writers, 400 readers split across commits,
  and public and private links.
- **Hostile host.** Withholding, tampering, rollback (detected by a returning
  reader and, as the specification says, not by a first-time one), a locator that
  leads to another Veil, a forged head, and a second successor signed with a
  stolen key.
- **Real PDS.** Atomic writes, `swapCommit`, blob deletion, more than 200 writes,
  restore, and byte-exact round trips.
