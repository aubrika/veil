# Changelog

## Unreleased

### API

- **`Tie` is renamed `AdmissionReason`**, and `Member::tie` is
  `Member::reason`. It is why a reader is in an audience: their grant, or a
  match. `Owner::admit` takes it as before.

No format or test vector changes. The stored field is still called `tie`, so
keyrings written by 1.0.1 read here, and the other way round.

## 1.0.1

Prepared for crates.io: package metadata, and a README and licence file in
each library crate. `veil-pds-client` requires exactly the same version of
`veil-pds-core`. No code, format or test vector changes.

## 1.0.0

The first tagged release. It makes no promise of compatibility: a later
release may change the formats or the API, and may be unable to read what
this one writes.

Before 1.0 the repository held a pre-release build, version 0.1.0. What
changed from it:

### Formats

An address written by 0.1.0 does not parse in 1.0.0, and a key record with
predecessors written by 0.1.0 is refused.

- **An address carries its suite.** It is now
  `veil:` + base32(suite ‖ identity ‖ checksum), 90 characters, and the
  checksum covers the suite. A reader accepts a key record for an identity
  only if the key with that identity is of the suite the address gives, or
  the suite its keyring pinned. Before, a first visit had nothing to compare
  with.
- **Each key in a succession chain carries its suite.** A predecessor in a
  key record has its own suite byte, its identity and signature are checked
  under that suite, and it signs its own suite and its successor's suite and
  key. A chain can so lead from a key of one suite to a key of another.
  Readers follow such a chain. Nothing makes one yet.

### API

- **The crates are renamed.** `veil-core` is `veil-pds-core` and
  `veil-client` is `veil-pds-client`.
- **The namespace is a value the caller gives.** A `Namespace` is passed to
  `Owner::create`, `load`, `load_stale` and `restore`, to
  `KeyringStore::from_repo`, `fetch_reader_key` and `check_link`, and set in
  `OpenOptions`. `Namespace::placeholder()` is `dev.example`, which used to
  be a constant in the core. In the core, `Record::collection`, `to_json` and
  `from_json`, `Delivery::seal` and `open`, and `KeyringRecord::seal` and
  `open` take it.
- `KeyRecord::verify_against` takes the suite the pinned identity belongs
  to, and `VerifiedKey` reports the current suite.
- `ClientError::SuiteChanged` is gone. The condition is
  `veil_pds_core::Error::SuiteMismatch`.
- `GrantPage::entry` returns `None`, and `set_entry` and `clear_entry` an
  error, for an entry the page does not have. They used to panic on a page
  of the wrong length.
- Every public item is documented, and both crates forbid `unsafe` code.

### Fixes

- A head counter or key record sequence number at its limit is an error for
  the Veil's holder. It used to overflow: a panic in a debug build, and a
  counter wrapped round to 0 in a release build. Only a holder of the
  signing key can put a counter there.

### Tests and documents

- `tests/veil-tests/tests/hostile.rs`: nothing a host or another Veil's
  owner can serve makes the library panic.
- `tests/veil-tests/tests/namespace.rs`: a Veil in a second namespace, and
  the ways a Veil cannot cross from one to another.
- `tests/veil-tests/examples/tour.rs`: a runnable tour, in memory or against
  a real PDS host.
- New vectors for addresses and for suites in key records.
- `docs/DESIGN.md`, `docs/SECURITY-MODEL.md`, `SECURITY.md` and this file.
- Licences: MPL-2.0 for code, CC BY-SA 4.0 for documents.
