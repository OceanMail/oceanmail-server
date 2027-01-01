//! Station key directory (ADR-016 §2, oceanmail-server #21).
//!
//! The Server signs a **Station key record** for each Station: its call sign,
//! public sealing key, the SHA-256 of its current client certificate, a
//! reserved slot for the OCP link key (ADR-026), a validity period and a
//! serial number. Records are public and Stations cache them; a Station
//! trusts a record only if it verifies against the directory key provisioned
//! at setup, so records may travel over any path.
//!
//! Built on ADR-027, which is **PROPOSED**: the Wharf (this service) serves the
//! directory. The directory signing key is a Server key on disk, lab and
//! development only (Q25), and it is used only by operator commands: the
//! serving process never loads it.
//!
//! Contract: `docs/KEY_DIRECTORY.md`.

pub mod api;
pub mod promotion;
pub mod record;
pub mod signer;
pub mod store;
pub mod wharf;

pub use record::{KeyRecord, RecordKind, SignedRecord};
pub use signer::DirectorySigner;
pub use wharf::WharfKeys;
