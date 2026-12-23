# veil-pds-core

Record formats and cryptography for Veil, an encrypted personal data store
(PDS) for atproto: one person's records, which only the readers they choose
can open.

This crate does no I/O. It turns keys and plaintext into records and back.
[`veil-pds-client`](https://crates.io/crates/veil-pds-client) is the crate to
start with: it moves records to and from a host.

> **Status.** Veil has not been independently reviewed. It is a foundation to
> build and test on, not yet something to trust with secrets that matter. The
> HPKE code point it uses comes from an IETF draft, and its ML-KEM and ML-DSA
> implementations (`libcrux`) are at versions before 1.0.

The algorithms are those of CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256-GCM,
SHA-384 and HKDF-SHA384. The features `swap-test` and `swap-test-active` are
for this project's own tests. Do not enable them.

## Versions

Releases make no promise of compatibility: a later one may change the record
formats or the API, and may be unable to read what this one writes. A plain
version requirement lets Cargo move to a later 1.x release, so ask for an
exact one:

```toml
[dependencies]
veil-pds-client = "=1.0.2"
veil-pds-core = "=1.0.2"
```

Design, byte formats and security model:
[github.com/aubrika/veil](https://github.com/aubrika/veil). Licence: MPL-2.0.
