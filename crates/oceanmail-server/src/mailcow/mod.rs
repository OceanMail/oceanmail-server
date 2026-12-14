//! The Wharf's side of mailcow (ADR-027): mailcow is the Internet mailbox,
//! and the Wharf reaches it only through the interfaces decision 6 names.
//!
//! - [`api`]: the mailcow REST API, for provisioning only (server #40).

pub mod api;
