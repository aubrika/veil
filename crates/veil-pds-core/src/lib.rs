//! # veil-pds-core
//!
//! Record formats and cryptography for Veil.
//!
//! This crate does no I/O. It turns keys and plaintext into records and back.
//! `veil-pds-client` moves records to and from a host.
//!
//! The algorithms are chosen in one file, [`suite::fusebox`]. Suite 1 is
//! CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and HKDF-SHA384.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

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
pub use nsid::Namespace;
pub use rng::{OsRng, Rng};
pub use suite::{SUITE, SUITE_1, SuiteId};
