//! mailcow, the Wharf's mail edge (ADR-027).
//!
//! mailcow runs unmodified; the Wharf talks to it only over the interfaces
//! decision 6 names:
//!
//! - [`imap`] reads mailboxes as the Dovecot master user (#36);
//! - [`api`] is the mailcow REST API, for provisioning only (#40).

pub mod api;
pub mod imap;
