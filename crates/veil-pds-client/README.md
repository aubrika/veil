# veil-pds-client

The client library for Veil, an encrypted personal data store (PDS) for
atproto: one person's records, which only the readers they choose can open.

An owner creates a Veil, grants readers, puts them in circles, and publishes
records under locks that one or more keys open. A reader opens another
person's Veil and sees what their own keys fit. The records are kept on an
ordinary atproto server, which cannot read them. This crate does not include
a server, and does not resolve handles or DIDs. Its calls block.

> **Status.** Veil has not been independently reviewed. It is a foundation to
> build and test on, not yet something to trust with secrets that matter. The
> HPKE code point it uses comes from an IETF draft, and its ML-KEM and ML-DSA
> implementations (`libcrux`) are at versions before 1.0.

## Versions

Releases make no promise of compatibility: a later one may change the record
formats or the API, and may be unable to read what this one writes. A plain
version requirement lets Cargo move to a later 1.x release, so ask for an
exact one:

```toml
[dependencies]
veil-pds-client = "=1.0.1"
veil-pds-core = "=1.0.1"
```

Design, byte formats and security model:
[github.com/aubrika/veil](https://github.com/aubrika/veil). Licence: MPL-2.0.
