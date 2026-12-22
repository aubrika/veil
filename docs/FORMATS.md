# Veil suite 1: byte formats

This is the encoding a second implementation needs, in addition to the
specification. It describes what the reference implementation does.
`tests/vectors/suite1.json` has worked examples, and
`tests/conformance-ts/check.ts` is a second implementation of everything here.

## Notation

- `u8`, `u32`, `u64`: unsigned integers, big-endian.
- `bytes(x)`: `u32(len(x)) || x`.
- `str(s)`: `bytes(UTF-8 of s)`.
- `tag(t)`: `str(t)`, the first field of every encoding.
- `||`: concatenation. Fixed-length fields are written raw, with no prefix.
- `HKDF(salt, ikm, info, L)`: HKDF-SHA384 (RFC 5869). With no salt it uses the
  RFC's default, 48 zero bytes.
- `info(label, f1, …, fn) = tag(label) || u8(suite) || bytes(f1) || … || bytes(fn)`.
- `base32`: RFC 4648 alphabet, lowercase, no padding.
- Suite 1 is `0x01`.

## Keys and identities

| Item | Encoding |
|---|---|
| Signing key | 32-byte ML-DSA-87 seed ξ (FIPS 204 `KeyGen_internal`) |
| Verification key | 2,592 bytes |
| Decryption key | 64-byte ML-KEM-1024 seed `d‖z` (FIPS 203), which is also HPKE's private key under draft-ietf-hpke-pq |
| Encryption key | 1,568 bytes, checked with FIPS 203's modulus check |
| Identity | `SHA-384(u8(suite) ‖ verification key)` |
| Bare-key reader id | `SHA-384(encryption key)` |
| Root identity | The first identity in a key record's succession chain, or its own identity if it has no predecessors |

All derivations and associated data use the **root** identity. Signatures and
the head's `identity` field use the **current** identity.

**Address:** `"veil:" ‖ base32(identity ‖ c)`, optionally followed by `"@" ‖ DID`.
Here `c` is the first 4 bytes of `SHA-384("veil/address/v1" ‖ identity)`. An
address is 89 characters without the locator.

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

`part` is 0 for the record itself (index 0), 1 for blob `index`, and 2 for nested
slot `index`.

**Padding:** `u32(len(content)) ‖ content ‖ zeros`, up to the target plaintext
length. Readers reject nonzero padding.

| Object | Ciphertext length, tag included |
|---|---|
| Sealed record | Exactly 1,024, 4,096, 16,384 or 65,536 bytes |
| Blob | Exactly 65,536, 262,144, 1,048,576 or 4,194,304 bytes |
| Delivery | 1,984 bytes (plaintext 1,968) |
| Keyring | A multiple of 65,536 bytes |

A nested slot is `salt ‖ commitment ‖ ciphertext`, with the size chosen by the app.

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
| Key record | `veil/key/v1` | `tag("veil/key-record/v1") ‖ u8(suite) ‖ bytes(vk) ‖ bytes(ek) ‖ u64(seq) ‖ u32(n) ‖ n × (bytes(pred_vk) ‖ bytes(pred_sig))` |
| Succession | `veil/succession/v1` | `tag("veil/succession-message/v1") ‖ u8(suite) ‖ bytes(next_vk)` |
| Head | `veil/head/v1` | `tag("veil/head/v1") ‖ u8(suite) ‖ identity(48) ‖ u64(counter) ‖ str(locator) ‖ index_hash(48)` |

A key record's predecessors are listed oldest first. Each one's signature covers
the next verification key in the chain, which is the record's own key for the
last predecessor.

A key record is valid only if its own signature and **every** predecessor's
signature verify, and no verification key appears in it twice. This holds
whichever identity a reader has pinned: the root identity is the first key in
the chain, and it is these signatures that prove it.

## Index

```
tag("veil/index/v1") ‖ u32(n) ‖ n × (str(collection) ‖ str(rkey) ‖ hash(48))
```

Entries are sorted by (collection, rkey) as byte strings. `index_hash` is
SHA-384 of these bytes. The index covers every Veil record except the head, and
`hash` is SHA-384 of the record's canonical bytes.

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
`Keyring` structure in `crates/veil-core/src/keyring.rs`, with maps in field
order, sealed at `(keyring, "self")` with the owner's root identity as author.

A client refuses parameters above 1 GiB of memory (`memKib` 1,048,576), 16
iterations or 16 lanes.

An audience's `imported` field is true for a key someone else controls. It is
left out of the CBOR when false.

**Recovery key.** In place of a passphrase, a holder can use 32 random bytes
`s`. Their written form is `"veil-recovery:" ‖ base32(s ‖ c)` in groups of four
characters joined by `-`, where `c` is the first 4 bytes of
`SHA-384("veil/recovery/v1" ‖ s)`. Case, spaces and the dashes are ignored when
it is read. The Argon2id input is `s` itself, not the written form.

## Links

```
private pointer = SHA-384("veil/link-pointer/v1" ‖ root ‖ nonce(32))
private ack     = tag("veil/link-ack/v1") ‖ str(did) ‖ nonce(32)    // plaintext of a sealed record
public ack rkey = base32(SHA-384("veil/link-ack-rkey/v1" ‖ did)[0..16])
```

The pointer lives at `link/self` in the other account's repository.
