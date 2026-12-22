//! # veil-tests
//!
//! Helpers for testing Veil, and the tests themselves (in `tests/`). Nothing
//! here is needed to use Veil.
//!
//! - [`TestRng`]: a deterministic random generator, for tests and test
//!   vectors. Never use it for real keys.
//! - [`memory`]: an in-memory host with the reference PDS's limits, and hooks
//!   to make it withhold, roll back or tamper with records.

pub mod memory;
mod rng;

pub use memory::MemoryHost;
pub use rng::TestRng;
