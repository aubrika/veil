# Veil: how it works

Veil is an encrypted personal data store (PDS): one person's records in an
atproto repository, which only the readers they choose can open. It is a
record format and a client library. The host is an ordinary, unmodified
atproto server, which stores and serves records it cannot read. These
documents call that server the PDS host, or the host.

This document says what the parts are and why. `FORMATS.md` gives every
encoding byte for byte, and `SECURITY-MODEL.md` says what all of this does and
does not protect.

## The parts

A Veil is seven kinds of record in one repository, under one namespace:

| Record | Who can read it | What it is |
|---|---|---|
| `key` | Anyone | The owner's two public keys, signed. One per Veil |
| `head` | Anyone | The owner's signed statement of everything the Veil holds. One per Veil |
| `grant` | Anyone can fetch it; each entry opens for one reader | Pages of pair keys, each sealed to one reader's public key |
| `delivery` | One reader each | The audience keys the owner gives that reader |
| `sealed` | Whoever holds the keys of its lock | Content, and references to sealed blobs |
| `keyring` | The owner | The owner's own secrets, sealed under a passphrase or recovery key |
| `link` | Anyone, or the readers of one audience | A connection between a Veil and another atproto account |

## Identity

A Veil's owner has a signing key and a decryption key. The **identity** of a
Veil is the hash of its signing key's public half and the suite byte.
Everything about a Veil is checked against that hash. The repository's DID is
only a **locator**: where to fetch the records from. A Veil does not depend
on the DID, the atproto account or the host's own signatures for anything it
protects, so taking over the account does not let anyone forge a Veil or read
it.

An **address** is the suite, the identity and a checksum, optionally with a
locator: `veil:…@did:plc:…`. Giving someone an address is how they come to
trust a Veil. A reader who has only a DID can open the Veil it finds there,
and the client marks that Veil unverified.

The **key record** carries the verification key, the encryption key, a
sequence number and a signature. When an owner replaces the signing key, the
old key signs the new one, and the key record carries the chain. A reader who
pinned any identity in the chain follows it to the current one. The first
identity in the chain is the Veil's **root**, which never changes, and which
every derivation and every ciphertext is bound to. So a succession changes
signatures and nothing else.

## The head

The **head** is signed by the current signing key over a counter, the
locator, and the hash of an **index**: the list of every other record in the
Veil with each record's hash. A reader checks the head, then accepts a record
only if the index lists its hash.

This is what stops a host from adding, changing or swapping records. The
counter stops it from serving an old state to a reader who has seen a newer
one: readers remember the highest counter they have seen for each Veil.

## Keys between two people

The owner has one secret, the **pair root**. For each reader it derives a
**pair key** from the pair root and the two identities. To hand it over, the
owner seals it to the reader's encryption key with HPKE and writes the result
as one entry of a **grant page**. Pages hold 16 entries, and unused entries
are random bytes, so a page does not show how many of its entries are real or
whom any is for. A reader finds their own by trying each entry.

A reader need not have a Veil. An owner can grant to a bare encryption key.

Two people who have established a shared secret some other way, such as by a
matching protocol, each derive a **matched pair key** from it. No grant is
written, and no record in either Veil names the other.

## Audiences

An **audience** is a key the owner shares with several readers: a circle of
friends, an application's members. The owner gives each reader their audience
keys in a **delivery**: one record per reader, sealed under a key derived from
that reader's pair key, at a record key also derived from it. Only the two of
them can tell whose delivery a record is. Every delivery has 32 slots, used or
not.

Removing a reader from an audience replaces its key, seals everything under
the old key again under the new one, and rewrites the deliveries of the
readers who remain.

## Locks

Every sealed record is under a **lock**: a key derived from one, two or three
other keys. Whoever holds all of them can derive it. A lock of two keys means
"in both of these audiences"; a lock of one reader's pair key means "for this
reader alone".

A sealed record does not say what its lock is. It carries a commitment that
lets a holder of the right lock recognise it. A reader derives every lock
their keys for this Veil could make and tests each against the record.

## Sealed records

Content is padded to one of four sizes (1, 4, 16 or 64 KiB) and encrypted. The
associated data names the Veil's root, the collection, the record key and
which part of the record this is, so a ciphertext cannot be moved anywhere
else. Larger content goes in **blobs**, sealed the same way under the
record's lock, in four sizes from 64 KiB to 4 MiB.

A record can hold **nested slots**: up to 16 parts of one fixed size, each
under a lock of its own, inside the record's ciphertext. A profile can so be
one record whose main part is for members and whose other parts are each for
a narrower audience. Readers of the record see how many slots it has. They
cannot tell which are in use, or under what.

## The keyring

The owner's secrets are the two key seeds, the pair root, the audience keys
and the list of which keys lock which record. They are one CBOR structure, the
**keyring**. It can be stored in the Veil, sealed under a key derived with
Argon2id from a passphrase or from a generated **recovery key**, so that a
Veil can be restored from nothing but the repository and that secret. Or the
caller keeps it wherever it likes.

A reader's keyring also remembers each Veil they read: the identity pinned,
its suite, the highest counters seen, and the keys its owner gave them.

## Links

A **link** connects a Veil to another atproto account, such as a public
social account. A public link is a pointer in that account's repository to
the Veil's address, and an acknowledgement in the Veil naming the account.
Both are needed, so neither side can claim the other alone. A private link
puts only a hash in the account's repository, and the acknowledgement is a
sealed record, so only readers of that audience can confirm it.

## Suites

Every record begins with a **suite byte** naming its algorithms. Suite 1 is
ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and HKDF-SHA384: the algorithms
of CNSA 2.0, with nothing that a quantum computer is known to break. The suite
byte is hashed into identities and written into every derivation, signature
and associated data, so nothing made under one suite verifies or opens under
another. In the reference implementation one file names the algorithms, and a
build can read several suites while writing one.

## The namespace

The seven collections share a namespace, `<ns>.key` and so on, which whoever
deploys Veil chooses. Collection names are signed into the index and bound
into associated data, so a Veil is tied to the namespace it was written in.
