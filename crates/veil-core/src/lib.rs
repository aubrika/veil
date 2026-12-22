//! # veil-core
//!
//! Record formats and cryptography for Veil, suite 1 (CNSA 2.0: ML-KEM-1024,
//! ML-DSA-87, AES-256-GCM, SHA-384, HKDF-SHA384).
//!
//! **Unreviewed.** This is a reference implementation built for the security
//! review the specification requires. Do not use it to protect real data.
//! Every construction the specification left open is listed, with the choice
//! made here, in `docs/DESIGN-NOTES.md`.
//!
//! This crate does no I/O. It turns keys and plaintext into records and back.
//! `veil-client` moves records to and from a host.

pub mod address;
pub mod codec;
pub mod delivery;
pub mod error;
pub mod grant;
pub mod head;
pub mod kdf;
pub mod keyrecord;
pub mod keyring;
pub mod keys;
pub mod link;
pub mod lock;
pub mod nsid;
pub mod pair;
pub mod record;
pub mod rng;
pub mod seal;
pub mod sealed;
pub mod suite;

pub use address::{Address, Identity, ReaderId};
pub use error::{Error, Result};
pub use rng::{OsRng, Rng, TestRng};
