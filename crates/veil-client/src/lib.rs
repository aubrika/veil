//! # veil-client
//!
//! Owner and reader flows for Veil over any host that stores and serves
//! atproto records. **Unreviewed reference implementation.**
//!
//! - [`host`]: the interface a host must offer, and nothing more.
//! - [`memory`]: an in-memory host with the reference PDS's limits, and hooks
//!   to make it withhold, roll back or tamper with records for tests.
//! - [`xrpc`]: a host reached over atproto XRPC.
//! - [`owner`]: everything a holder does to their own Veil.
//! - [`reader`]: opening another holder's Veil.

pub mod error;
pub mod host;
pub mod memory;
pub mod owner;
pub mod reader;
pub mod xrpc;

pub use error::{ClientError, Result};
pub use owner::{AudienceId, KeyRef, KeyringStore, Owner, ReaderKey};
pub use reader::{open_veil, Me, OpenOptions, Opened, OpenedRecord, Target};
