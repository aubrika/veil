# Veil

Veil is a record format and client library that turns an atproto repository
into storage only chosen readers can open. This is the **reference build of the
21 December 2026 specification**, in Rust.

## Layout

What a client needs:

| Path | What it is |
|---|---|
| `crates/veil-core` | Record formats and cryptography. No I/O |
| `crates/veil-core/src/suite` | The only directory that names an algorithm. `fusebox.rs` defines suite 1 (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384) and picks the suite a build writes |
| `crates/veil-client` | Owner and reader flows over any host, and an XRPC host for any PDS |
| `lexicons` | The seven record lexicons, written for the placeholder namespace `dev.example` (see [`lexicons/README.md`](lexicons/README.md)) |
| `docs/FORMATS.md` | Byte-level encodings |

Testing and verification, under `tests/`:

| Path | What it is |
|---|---|
| `tests/veil-tests` | Test helpers (a deterministic `TestRng`, an in-memory host that can be made hostile) and the core, flow and real-PDS tests |
| `tests/conformance` | Generates and checks the test vectors |
| `tests/vectors/suite1.json` | Suite 1 test vectors |
| `tests/conformance-ts` | A second, independent check of the vectors in strict TypeScript (noble, panva/hpke) |
| `tests/pds` | A local reference PDS for the real-PDS tests |

## Build and test

```sh
cargo test                                                # core, flow and vector tests
cargo run -p veil-conformance -- check tests/vectors/suite1.json
(cd tests/conformance-ts && npm install && npm run check) # independent check (Node 22.18+)
```

To test against a real PDS, see [`tests/pds/README.md`](tests/pds/README.md).

## Changing an algorithm

Every algorithm is named in `crates/veil-core/src/suite/fusebox.rs` and nowhere
else. A suite is one `impl Suite` there, with six `type` lines. `Active` is the
suite a build writes. Records are read under the suite their own suite byte
names, so a build can read several suites while it writes one.

A test-only second suite (SHA3-384, XChaCha20-Poly1305) checks that this holds:

```sh
cargo test -p veil-tests --features swap-read --test swap                   # one build reads two suites
cargo test -p veil-tests --features swap --test swap --test flows --test review --test slots --test namespace --test hostile   # every flow on the other suite
```

A swap does not move a holder's existing keys or records to the new suite.
The format has what that move needs: an address says which suite its identity
belongs to, and each key in a key record's succession chain carries its own
suite, so a key of one suite can sign over to a key of another. Readers follow
such a succession. Nothing makes one yet.

## A sketch of the API

```rust
use veil_client::{Namespace, Owner, KeyRef, KeyringStore, Tie, open_veil, Target, OpenOptions};
use veil_client::reader::fetch_reader_key;

// The namespace of the Veil's collections. An owner and its readers use the same one.
let ns = Namespace::placeholder();

// Owner: create a Veil, a circle, grant a reader, publish under the circle.
let mut alice = Owner::create(&ns, repo, OsRng, KeyringStore::from_passphrase(pass, kdf)?)?;
let friends = alice.create_audience(kind::CIRCLE, "friends");
let bob = fetch_reader_key(&host, &ns, &bob_address)?;
alice.add_reader(&bob)?;
alice.admit(&bob.id, friends, Tie::Grant)?;
alice.publish(&[KeyRef::Audience(friends)], b"hello", &[])?;
alice.commit()?;

// Reader: open Alice's Veil by address.
let opened = open_veil(&host, &mut keyring, &me, &Target::Address(alice_address), &OpenOptions::in_namespace(&ns))?;
```

## The namespace

A Veil's records live in seven collections, `<ns>.key`, `<ns>.head` and so on.
`<ns>` is a value the caller gives: a `Namespace`, passed to the owner's
constructors, to `fetch_reader_key` and `check_link`, and in `OpenOptions`.
Nothing is read from a global or from the environment.

`Namespace::placeholder()` is `dev.example`, which nobody holds. It suits
tests, trials and private networks. Records for other people to rely on belong
under a domain their publisher controls, as atproto expects of any lexicon:
`Namespace::new("com.yourdomain.veil")`.

Collection names are signed into the head's index and bound into the
associated data of everything sealed. A Veil written in one namespace does not
open or verify in another, and a host cannot present it under another. An
owner can grant to a reader whose own Veil is in a different namespace.

One record can hold parts under different locks. The record's own lock is
outermost, and each nested slot has a lock of its own inside it:

```rust
use veil_client::{Slot, Slots};

// A profile for members, with a section only the friends circle can open.
// The record always has four slots, used or not, so its shape says nothing.
let slots = [Some(Slot { lock: &[KeyRef::Audience(friends)], content: b"for friends" }), None, None, None];
alice.publish_slotted(&[KeyRef::Audience(members)], b"for members", &Slots { size: 1024, slots: &slots }, &[])?;

// A reader gets the content, and whichever slots their keys open.
for slot in &opened.records[0].slots { /* slot.index, slot.content */ }
```

## What the tests cover

- **Core.** Addresses, sealing and its associated data, locks, grants by trial
  decryption, directional pair keys, deliveries, padding, blobs, nested slots,
  succession chains, the head and the index, the keyring, and JSON round trips.
- **Flows.** Circles, two-key locks, records for one reader, removal and
  revocation (with blobs re-sealed and old blobs deleted), bare-key readers,
  matched keys, requiring a match, ending a match (which replaces the
  audience keys the match admitted the member to, as recorded at
  admission), matching again with a new key, a key replacement that fails
  changing nothing, mirrors, unverified DIDs,
  succession, encryption key rotation, restore with member confirmation,
  multi-device keyrings, concurrent writers, 400 readers split across commits,
  and public and private links.
- **Hostile host.** Withholding, tampering, rollback (detected by a returning
  reader and, as the specification says, not by a first-time one), a locator that
  leads to another Veil, a forged head, and a second successor signed with a
  stolen key.
- **Slots.** One sealed record with parts under different locks: each reader
  opens the parts their keys allow; from outside it looks like any other
  record; a reader removed from a circle cannot open the circle's slot
  afterwards; revoking a reader empties each slot whose lock includes that
  reader's own pair key or matched key, which no one else could open, and
  keeps the rest of the record;
  slots come through a restore; every rewrite replaces every slot; every key
  replacement rewrites every record with slots, so which records hold a used
  slot does not show; and a slot is bound to its layout, record and position.
- **Swap.** No algorithm crate is used outside `suite/`; every record written
  carries the active suite; a suite a build lacks is refused, in a record, an
  address or a keyring's pin; with a second
  suite compiled in, each suite opens only its own ciphertexts, a reader opens
  one Veil's records of two suites, a head of another suite than its key
  record is refused, an identity is refused as a key of another suite than
  its address or the keyring gives, and a succession chain that crosses
  suites verifies key by key; and every flow and review test passes with the second
  suite active.
- **Namespace.** A Veil in a namespace of its own, read by a reader whose own
  Veil is in another: every record is in that namespace's collections, and
  loading, restoring and links work there; nothing is found in the wrong
  namespace; a host's copy of a Veil under another namespace's collection
  names is refused; and nothing sealed for one namespace opens in another.
- **Hostile input.** Nothing a host or another Veil's owner can serve makes
  the library panic: text and bytes given to every parser; a repository with
  any field of any record or any blob changed; and Veils written by a hostile
  owner, signed and sealed correctly, with delivery, grant, record, slot,
  blob, index, head and key record contents no honest owner writes. Each is
  read every way a reader reads, and loaded, restored and written to as its
  holder would. All from a seeded generator, so a failure repeats.
- **Review.** One group of tests for each finding of the December 2026 review:
  a key record that claims a root it has no signed succession from, a keyring
  older than the head, a keyring record or key record the head does not cover,
  Argon2id parameters changed by the host, imported audience keys, a write from
  another device between two of this one's, and the 32-key delivery limit.
- **Real PDS.** Atomic writes, `swapCommit`, blob deletion, more than 200 writes,
  restore, and byte-exact round trips.

## Licence

Code, lexicons and test vectors are under MPL-2.0 (`LICENSE`). This README and
the documents in `docs/` are under CC BY-SA 4.0 (`docs/LICENSE.md`).
