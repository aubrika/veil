# Veil: what it protects, and what it does not

Read this before relying on Veil for anything. `DESIGN.md` explains the parts
named here.

## Status

Veil 1.0 has **not been reviewed by an independent cryptographer or
auditor**. It is new: designed and built in December 2026. Work on it in that
time found and fixed serious mistakes, including one that let a key record
claim another Veil's root identity, and the tests written for this release
found two more. There is no reason to think they were the last. Treat Veil as
a foundation to build and test on. Do not yet put anything in it whose
exposure would hurt someone.

## Who is trusted with what

| Party | Trusted to | Not trusted to |
|---|---|---|
| The PDS host | Store and serve records, when it chooses to | Keep anything secret, serve the latest state, or serve anything at all |
| The owner | Decide who reads what in their own Veil | Tell their readers the truth, or write well-formed records |
| A reader | Keep the keys they are given | Forget what they have read |
| The atproto account | Locate the Veil | Identify it. A Veil's identity is its own key |
| Everyone else | Nothing | |

## What holds

Against a host, or anyone who can read or change the repository, and who
does not hold the relevant keys:

- **Content is secret.** A sealed record, blob or slot opens only with the
  keys of its lock. A delivery opens only for its reader, and a grant entry
  only for the holder of the key it was sealed to.
- **Nothing can be forged or changed.** Every record is covered by a head
  signed with the Veil's own key. A record the head does not cover is
  reported as such and not used.
- **Nothing can be moved.** A ciphertext is bound to its Veil, collection,
  record key, part and suite. It does not open anywhere else: in another
  Veil, another record, another slot or another namespace.
- **No going back, for a reader who has been here.** A reader refuses a head
  or key record older than the newest it has seen for that Veil.
- **Taking over the atproto account is not taking over the Veil.** Whoever
  controls the account or the host can delete or withhold the Veil. They
  cannot read it or write to it.
- **A removed reader is locked out of what comes after.** Removing a reader
  from an audience, revoking them or ending a match replaces the keys they
  held and seals what was under them again.

Against a hostile owner or host, a reader's client:

- does not crash on anything they serve (`tests/veil-tests/tests/hostile.rs`);
- accepts an identity only as a key of the suite it was pinned or addressed
  under, so a Veil is not weakened by a weaker suite the reader can still
  read;
- reports what the host withheld, and what it served that the head does not
  cover.

## What does not hold

**Metadata is visible.** The host, and anyone who can list the repository,
sees: that the repository is a Veil; how many sealed records it has and the
size class of each; how many delivery records, which is about how many readers
the Veil has, granted or matched; how many grant pages, which bounds the
number of readers granted; when each record was written or rewritten; and
which records were rewritten together when a key was replaced, which hints at
which records share an audience. The host also sees who fetches the Veil and
when. A reader who uses `fetch_one_delivery` shows the host which delivery is
theirs.

**A host can withhold and can serve old states to newcomers.** It can refuse
to serve, or leave records out, and a reader sees that records are missing.
To a reader who has never opened the Veil it can serve any earlier state
that the owner once signed, complete and consistent. Only a reader's own
memory of the counter prevents this.

**Removal is not retroactive.** A removed reader keeps everything they
already opened, and can still open old ciphertexts that they or the host
kept, with the old keys. Removal protects what is written or sealed again
afterwards.

**There is no forward secrecy.** Records are stored ciphertext under
long-lived keys. Whoever obtains a reader's decryption key and the grant
entry sealed to it obtains that reader's pair key, and through it the
audience keys delivered to them. Replacing the encryption key protects later
grants only.

**A passphrase-sealed keyring can be guessed offline.** The sealed keyring
is a public record. Anyone can copy it and try passphrases for as long as
they like, slowed only by Argon2id. Use a generated recovery key unless the
secret must be memorable. Whoever opens the keyring has the whole Veil.

**A stolen signing key is a stolen Veil.** Its holder can write anything,
sign a succession to a key of their own, or set the head counter so high
that the Veil can never be written again. A reader notices a theft only if
they see two different successors of one identity.

**An owner can lie to their readers.** They can give different readers
different content, and deliver keys that open nothing. Veil authenticates
that a record is the owner's, not that it is the same for everyone.

**A first address is taken on trust.** Veil checks that what a host serves
matches an address. It does not check that the address belongs to the person
you think it does. Opening by DID alone trusts the host for the first
visit.

**A reader's work grows with the keys they hold.** A reader holding 32 keys
for one Veil tries 5,488 candidate locks against each record that none of
them opens, which takes tens of milliseconds a record on one ordinary core.
An owner can make a Veil slow to open by filling it with records.

## Cryptographic caveats

- **Suite 1** is ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and
  HKDF-SHA384, with HPKE in base mode for grants and Argon2id for the keyring.
- **The HPKE code point is from a draft.** ML-KEM-1024 in HPKE (KEM id
  `0x0042`) follows `draft-ietf-hpke-pq`, which is not yet an RFC. If the
  final document differs, suite 1 stays as built here and the final version
  would be a new suite.
- **The post-quantum implementations are young.** ML-KEM and ML-DSA come
  from `libcrux`, at versions before 1.0.
- **Timing.** Nothing here claims more resistance to timing attacks than
  those libraries give. Which entry of a grant page or which candidate lock
  succeeds is not hidden from an observer of the reader's own machine.
- **Memory.** Keys, keyrings and opened content are wiped when this code
  drops them. Copies made inside the JSON, CBOR, HTTP and cryptographic
  libraries are not.
- **Signing is hedged.** It needs the operating system's random generator
  to work, as key generation and sealing do.

## Not built

- Moving a Veil to another suite. The formats allow it: each key in a
  succession chain carries its own suite. Nothing makes such a succession.
- A second family of algorithms, beside suite 1.
- Resolving a handle or DID to a PDS host. The caller gives the client the
  host's address.
- An asynchronous client. The XRPC client blocks.
- WebAssembly. It has not been tried.
- Managing group keys. A holder can add one they were given, and nothing
  distributes them.
- Keeping two devices in step. A second device that writes is detected and
  refused, and the holder reloads. A keyring kept outside the Veil is the
  caller's to synchronise.
