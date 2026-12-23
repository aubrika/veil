# Veil suite 1: byte formats

This is the encoding a second implementation needs. `DESIGN.md` says what
the parts are for, and this document says what their bytes are. It describes
Veil 1.0 as the reference implementation writes and reads it.
`tests/vectors/suite1.json` has worked examples, and
`tests/conformance-ts/check.ts` is a second implementation of everything here.

## Notation

- `u8`, `u32`, `u64`: unsigned integers, big-endian.
- `bytes(x)`: `u32(len(x)) || x`.
- `str(s)`: `bytes(UTF-8 of s)`.
- `tag(t)`: `str(t)`, the first field of every encoding.
- `||`: concatenation. Fixed-length fields are written raw, with no prefix.
- `H(x)`: the suite's hash. SHA-384 in suite 1.
- `HKDF(salt, ikm, info, L)`: the suite's KDF. HKDF-SHA384 (RFC 5869) in suite
  1. With no salt it uses the RFC's default, 48 zero bytes.
- `FH(x)`: the format hash, SHA-384, used where no suite byte is in reach.
- `info(label, f1, …, fn) = tag(label) || u8(suite) || bytes(f1) || … || bytes(fn)`.
- `base32`: RFC 4648 alphabet, lowercase, no padding.
- Suite 1 is `0x01`.
- `<ns>`: the namespace of a Veil's collections. See below.

## Namespace

A Veil's records are in seven collections: `<ns>.key`, `<ns>.head`,
`<ns>.grant`, `<ns>.delivery`, `<ns>.sealed`, `<ns>.keyring` and `<ns>.link`.
`<ns>` is chosen by whoever deploys Veil, and an owner and its readers must
use the same one. It is a lowercase atproto NSID domain authority: two or more
segments separated by `.`, each of 1 to 63 characters from `a-z`, `0-9` and
`-`, none starting or ending with `-`, the first not starting with a digit,
and at most 253 characters in all. The test vectors use `dev.example`, which
is a placeholder.

The full collection name, as UTF-8, is what appears wherever this document
says `collection`: in associated data and in the index. So the namespace is
bound into everything sealed and into what the head signs, and no record
carries it in any other way.

## Suites

A suite is six algorithms. Suite 1 is:

| Part | Suite 1 |
|---|---|
| Hash | SHA-384 |
| KDF | HKDF-SHA384 |
| AEAD | AES-256-GCM |
| Signature | ML-DSA-87 (FIPS 204), hedged, with a context string |
| KEM | ML-KEM-1024 (FIPS 203) |
| HPKE | base mode; KEM `0x0042` (draft-ietf-hpke-pq), KDF `0x0002`, AEAD `0x0002` |

The reference implementation names them in one file,
`crates/veil-pds-core/src/suite/fusebox.rs`.

**What every suite must share.** These lengths have no length prefix in the
formats, so a suite cannot change them: a hash is 48 bytes, an AEAD tag is 16
bytes, and symmetric keys, salts and commitments are 32 bytes. A suite's AEAD
key is at most 32 bytes and its nonce at most 24. Signature, verification key,
encryption key and KEM ciphertext lengths are the suite's own.

**Which suite applies where.**

| Object | Suite |
|---|---|
| Key record: its own signature, and the identity of its current key | The key record's suite byte |
| Each earlier key in a key record: its identity, and its signature over the key after it | That key's own suite byte |
| Head: its signature and `index_hash` | The head's suite byte, which must equal the key record's |
| Index entries: the hash of every listed record, whatever suite byte that record carries | The head's suite |
| Sealed, delivery and keyring records: KDF, AEAD, and the lock of a sealed record | The record's own suite byte |
| Grant page: HPKE and the entry length | The page's suite byte, which is the suite of the keys its entries are sealed to |
| Bare-key reader id | The suite of the bare key |
| Address | The address's suite byte says which suite its identity belongs to. Its checksum is `FH` |
| Address checksum, recovery key checksum, public ack record key, private link pointer | None: `FH`. Changing their hash needs a new version of the format |

A record with a suite byte the reader does not have is rejected when it is
parsed. Suite bytes `0xF0` to `0xFF` are for tests, and no release writes one.

The suite byte is hashed into the identity and written into every `info`,
every associated data and every signed message. Nothing made under one suite
verifies or opens under another.

**An identity is pinned with its suite.** An identity belongs to one suite:
the suite whose byte and hash made it. An address says which, and a reader
records it with the identity the first time it opens a Veil. From then on the
reader accepts a key record only if the key in it that has the expected
identity is a key of the expected suite. The same 48 bytes as the identity of
a key of another suite can only be a forgery made with that suite's hash, so
this keeps an identity as strong as its own suite, and not as weak as the
weakest suite a reader can still read.

**Moving to another suite.** A Veil moves by succession: a key of the old
suite signs over to a key of the new one. Each key in a key record's chain
carries its own suite byte for this. Readers follow such a succession, and
need every suite in the chain to check it. The reference implementation does
not make one yet; it writes one suite. Derivations and associated data bind
the root identity, so a move keeps it, and the root stays an identity of the
suite it was made under.

## Keys and identities

| Item | Encoding |
|---|---|
| Signing key | 32-byte ML-DSA-87 seed ξ (FIPS 204 `KeyGen_internal`) |
| Verification key | 2,592 bytes |
| Decryption key | 64-byte ML-KEM-1024 seed `d‖z` (FIPS 203), which is also HPKE's private key under draft-ietf-hpke-pq |
| Encryption key | 1,568 bytes, checked with FIPS 203's modulus check |
| Identity | `H(u8(suite) ‖ verification key)` |
| Bare-key reader id | `H(encryption key)` |
| Root identity | The first identity in a key record's succession chain, or its own identity if it has no predecessors |

All derivations and associated data use the **root** identity. Signatures and
the head's `identity` field use the **current** identity.

**Address:** `"veil:" ‖ base32(u8(suite) ‖ identity ‖ c)`, optionally followed
by `"@" ‖ DID`. `suite` is the suite the identity belongs to. `c` is the first
4 bytes of `FH("veil/address/v1" ‖ u8(suite) ‖ identity)`. The base32 is
lowercase without padding, and a parser accepts either case. An address is 90
characters without the locator.

A parser checks the checksum first, so that a mistyped address is reported as
mistyped whatever its first byte came out as, and then refuses a suite it does
not have.

**Record keys:** a random record key is 16 random bytes in base32 (26 characters).
`key`, `head` and `keyring` use the record key `self`.

## Derivations

| Value | Derivation |
|---|---|
| Granted pair key | `HKDF(-, pair_root, info("veil/pair/v1", owner_root, reader_id, u32(epoch)), 32)` |
| Matched pair key, from `author` to `reader` | `HKDF(-, shared, info("veil/matched/v1", author_root, reader_root), 32)` |
| Delivery key | `HKDF(-, pair_key, info("veil/delivery-key/v1", owner_root), 32)` |
| Delivery record key | `base32(HKDF(-, pair_key, info("veil/delivery-rkey/v1", owner_root), 16))` |
| Lock | `HKDF(-, k1 ‖ … ‖ kn, info("veil/lock/v1", u8(n)), 32)`, keys sorted ascending by bytes, 1 ≤ n ≤ 3, no duplicates |

Note that `u8(n)` in the lock's `info` is itself length-prefixed, like every
`info` field: `00 00 00 01 n`.

## Sealing (one key, one ciphertext)

```
okm        = HKDF(salt, key, info("veil/seal/v1"), 76)
enc_key    = okm[0..32]
nonce      = okm[32..44]
commitment = okm[44..76]
ciphertext = AES-256-GCM(enc_key, nonce, aad, plaintext)   // tag appended
```

`salt` is 32 fresh random bytes. Readers compare the commitment in constant time
before decrypting.

```
aad = tag("veil/aad/v1") ‖ u8(suite) ‖ author_root(48) ‖ str(collection) ‖ str(rkey) ‖ u8(part) ‖ u32(index)
```

`part` is 0 for the record itself (index 0), 1 for blob `index`, 2 for nested
slot `index`, and 3 for a record whose plaintext holds nested slots (index 0).

**Padding:** `u32(len(content)) ‖ content ‖ zeros`, up to the target plaintext
length. Readers reject nonzero padding.

| Object | Ciphertext length, tag included |
|---|---|
| Sealed record | Exactly 1,024, 4,096, 16,384 or 65,536 bytes |
| Nested slot | Exactly 256, 1,024, 4,096 or 16,384 bytes |
| Blob | Exactly 65,536, 262,144, 1,048,576 or 4,194,304 bytes |
| Delivery | 1,984 bytes (plaintext 1,968) |
| Keyring | A multiple of 65,536 bytes |

### Records with nested slots

A sealed record can hold parts under other locks than its own. Its padded
content is then this, and it is sealed with `part` 3 where a plain record uses
`part` 0:

```
body = u8(count) ‖ u32(slot_size) ‖ count × slot ‖ content
slot = salt(32) ‖ commitment(32) ‖ ciphertext(slot_size)
```

- `count` is 1 to 16. `slot_size` is one of the nested slot lengths above, and
  is the same for every slot of the record.
- A used slot is sealed under its own lock (one to three keys, like any lock),
  with `part` 2 and its position as `index`. Its plaintext is padded like any
  other.
- An unused slot is `64 + slot_size` random bytes.
- `content` is the rest of the body: the record's main content.

The record's JSON is the same as a plain sealed record's. Because the layout
is part of the associated data, a record of one layout does not open as the
other: a reader whose lock matches the commitment tries `part` 0, then `part` 3.

A slot is inside the record's ciphertext, so its readers need the record's lock
as well as the slot's. Whoever lacks the record's lock sees one padded
ciphertext. Whoever has it sees `count` and `slot_size`, and cannot tell a used
slot from an unused one or what locks any of them, in one version of the
record or across versions, as long as the writer seals every slot again on
every rewrite and rewrites every record with slots whenever it replaces a key,
whether or not that key is in one of the record's locks. A writer that
rewrote only the records under the replaced key would show a reader with only
the record's lock that the record has a used slot, and when its audience
changed. A record type should fix its `count` and `slot_size`, so that the
shape says nothing about what a record holds.

Blobs are sealed under the record's lock.

## Grants

The HPKE suite is base mode, KEM `0x0042` (ML-KEM-1024), KDF `0x0002`
(HKDF-SHA384) and AEAD `0x0002` (AES-256-GCM).

```
info  = info("veil/grant/v1", owner_root, reader_id)
aad   = empty
pt    = pair key (32)
entry = enc (1,568) ‖ ct (48)      = 1,616 bytes
page  = 16 entries                 = 25,856 bytes
```

Unused entries are random bytes.

## Delivery plaintext

```
u8(1) ‖ 32 × (u8(kind) ‖ key(32)) ‖ zeros to 1,968 bytes
```

The kinds are 0 (unused, with a random key), 1 (circle), 2 (app audience) and
3 (group).

## Signatures (ML-DSA-87, hedged, with a FIPS 204 context string)

| Object | Context | Message |
|---|---|---|
| Key record | `veil/key/v1` | `tag("veil/key-record/v1") ‖ u8(suite) ‖ bytes(vk) ‖ bytes(ek) ‖ u64(seq) ‖ u32(n) ‖ n × (u8(pred_suite) ‖ bytes(pred_vk) ‖ bytes(pred_sig))` |
| Succession | `veil/succession/v1` | `tag("veil/succession-message/v1") ‖ u8(suite) ‖ u8(next_suite) ‖ bytes(next_vk)` |
| Head | `veil/head/v1` | `tag("veil/head/v1") ‖ u8(suite) ‖ identity(48) ‖ u64(counter) ‖ str(locator) ‖ index_hash(48)` |

A key record's predecessors are listed oldest first, each with the suite byte
of its own key. Each one's signature is made with its own suite's scheme, over
its own suite byte and the suite byte and verification key of the next key in
the chain, which is the record's own key for the last predecessor. The
identity of each key is its own suite's hash of its own suite byte and key.

A key record is valid only if its own signature and **every** predecessor's
signature verify, and no identity appears in it twice. This holds whichever
identity a reader has pinned: the root identity is the first key in the chain,
and it is these signatures that prove it.

A reader then accepts the record for an identity it expects only if a key in
the chain has that identity and, where the reader knows the identity's suite
(from an address or from an earlier visit), that key's suite byte is that
suite.

## Index

```
tag("veil/index/v1") ‖ u32(n) ‖ n × (str(collection) ‖ str(rkey) ‖ hash(48))
```

Entries are sorted by (collection, rkey) as byte strings. `index_hash` is `H`
of these bytes. The index covers every Veil record except the head, and `hash`
is `H` of the record's canonical bytes. Both use the head's suite.

The index must list, at `(key, "self")`, the key record whose verification key
checked the head. An earlier key record is still validly signed, so without
this a host could serve one beside the current head. The same goes for the
keyring record: its Argon2id parameters are used only once the index is found
to list it.

## Canonical record bytes

The canonical bytes are built from the record's fields. The host's encoding
(JSON or DAG-CBOR) plays no part.

| Collection | Canonical bytes |
|---|---|
| `key` | The signed message above, then `bytes(signature)` |
| `head` | The signed message above, then `bytes(signature)` |
| `grant` | `tag("veil/grant-record/v1") ‖ u8(suite) ‖ bytes(entries)` |
| `delivery` | `tag("veil/delivery-record/v1") ‖ u8(suite) ‖ salt ‖ commitment ‖ bytes(ciphertext)` |
| `sealed` | `tag("veil/sealed-record/v1") ‖ u8(suite) ‖ salt ‖ commitment ‖ bytes(ciphertext) ‖ u32(n) ‖ n × (str(cid) ‖ u64(size) ‖ salt ‖ commitment)` |
| `keyring` | `tag("veil/keyring-record/v1") ‖ u8(suite) ‖ str("argon2id") ‖ u32(memKib) ‖ u32(iterations) ‖ u32(parallelism) ‖ kdf_salt ‖ salt ‖ commitment ‖ bytes(ciphertext)` |
| `link` | `tag("veil/link/v1") ‖ (u8(1) ‖ str(veil) \| u8(2) ‖ pointer(48) \| u8(3) ‖ str(account))` |

## Keyring

The keyring key is Argon2id v1.3 of the passphrase, with the record's salt and
parameters and a 32-byte output. The plaintext is the CBOR encoding of the
`Keyring` structure in `crates/veil-pds-core/src/keyring.rs`, with maps in field
order, sealed at `(keyring, "self")` with the owner's root identity as author.

A client refuses parameters above 1 GiB of memory (`memKib` 1,048,576), 16
iterations or 16 lanes.

A catalog entry's `slots` field lists the lock of each nested slot of that
record (`null` for an unused slot) and the slot size. It is left out of the
CBOR for a record without slots.

An audience's `imported` field is true for a key someone else controls. It is
left out of the CBOR when false.

Each of an audience's `members` records the admission reason, which is what
admitted the reader: a map of `id` (the 48-byte reader id) and `tie` (1 for a
grant, 2 for a match). `tie` is the stored name of the admission reason. A
member with no recorded reason is the reader id alone, as every member was
before reasons were recorded. When a match ends, the member leaves every audience whose
entry for them has `tie` 2 or no recorded reason. The keyring's `suite` field is the suite byte
of the holder's own keys. It is left out of the CBOR when it is 1.

**Recovery key.** In place of a passphrase, a holder can use 32 random bytes
`s`. Their written form is `"veil-recovery:" ‖ base32(s ‖ c)` in groups of four
characters joined by `-`, where `c` is the first 4 bytes of
`FH("veil/recovery/v1" ‖ s)`. Case, spaces and the dashes are ignored when
it is read. The Argon2id input is `s` itself, not the written form.

## Links

```
private pointer = FH("veil/link-pointer/v1" ‖ root ‖ nonce(32))
private ack     = tag("veil/link-ack/v1") ‖ str(did) ‖ nonce(32)    // plaintext of a sealed record
public ack rkey = base32(FH("veil/link-ack-rkey/v1" ‖ did)[0..16])
```

The pointer lives at `link/self` in the other account's repository.
