# Security

## Status

Veil 1.0 has **not been independently reviewed**. It is a foundation to
build and test on, not yet something to trust with secrets that matter.
[`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) says what Veil is meant to
protect, what it does not, and what has not been built.

## Reporting a problem

Please report anything that looks like a security problem privately, and not
in a public issue: use **Report a vulnerability** on this repository's
Security tab on GitHub.

Useful in a report: what an attacker needs (the host, a reader's keys, an
owner's keys, nothing), what they gain, and a test or a changed test vector
that shows it. `tests/veil-tests/src/memory.rs` has an in-memory host with
hooks to withhold, roll back and change records, and most of the existing
tests of hostile behaviour are short.

## Versions

Fixes go into the latest 1.x release. A fix that has to change a format
comes as a new suite byte or a new format version, never as a different
reading of existing records.
