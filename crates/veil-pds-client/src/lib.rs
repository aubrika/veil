//! # veil-pds-client
//!
//! Owner and reader flows for Veil over any host that stores and serves
//! atproto records.
//!
//! - [`host`]: the interface a host must offer, and nothing more.
//! - [`xrpc`]: a host reached over atproto XRPC.
//! - [`owner`]: everything a holder does to their own Veil.
//! - [`reader`]: opening another holder's Veil.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod host;
pub mod owner;
pub mod reader;
pub mod xrpc;

pub use error::{ClientError, Result};
pub use owner::{
    AudienceId, AudienceSummary, KeyRef, KeyringStore, OwnRecord, OwnSlot, OwnSlots, Owner, ReaderKey, RestoreReport,
    Slot, Slots,
};
pub use reader::{LockKey, Me, OpenOptions, Opened, OpenedRecord, OpenedSlot, Target, open_veil};
pub use veil_pds_core::Namespace;
pub use veil_pds_core::keyring::AdmissionReason;
