//! mailcow, the Wharf's mail edge (ADR-027).
//!
//! mailcow runs unmodified; the Wharf talks to it only over standard
//! protocols. `imap` reads mailboxes as the Dovecot master user (#36).

pub mod imap;
