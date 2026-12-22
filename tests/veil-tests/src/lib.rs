//! # veil-tests
//!
//! Helpers for testing Veil, and the tests themselves (in `tests/`). Nothing
//! here is needed to use Veil.
//!
//! - [`TestRng`]: a deterministic random generator, for tests and test
//!   vectors. Never use it for real keys.
//! - [`memory`]: an in-memory host with the reference PDS's limits, and hooks
//!   to make it withhold, roll back or tamper with records.
//! - [`ns`] and [`nsid`]: the namespace the tests write in, and its
//!   collection names.

pub mod memory;
mod rng;

pub use memory::MemoryHost;
pub use rng::TestRng;

use veil_pds_core::Namespace;

/// The namespace the tests write in: the placeholder.
pub fn ns() -> Namespace {
    Namespace::placeholder()
}

/// The collection names of [`ns`].
pub mod nsid {
    use super::ns;
    pub use veil_pds_core::nsid::SELF;

    pub fn key() -> String {
        ns().key()
    }
    pub fn head() -> String {
        ns().head()
    }
    pub fn grant() -> String {
        ns().grant()
    }
    pub fn delivery() -> String {
        ns().delivery()
    }
    pub fn sealed() -> String {
        ns().sealed()
    }
    pub fn keyring() -> String {
        ns().keyring()
    }
    pub fn link() -> String {
        ns().link()
    }
}
