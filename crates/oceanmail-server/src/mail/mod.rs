//! Internet mail conversion and handoff domain.
//!
//! mailcow is the public SMTP/MX edge (ADR-027, proposed). It files each
//! message in the user's mailcow mailbox, the never-deleted Server copy. New
//! user mail reaches the Wharf only over IMAP after mailcow has filed it
//! (project `DECISIONS.md`, 2026-12-17; `pickup`), and the Wharf
//! serves no stored mail to clients: owner Q63 removed the LMTP intake and
//! the client message API (server #120, ADR-029, proposed). `store` still
//! holds the account-home mailbox and the Station delivery queue (ADR-015),
//! and the queue follows later grant changes (`queue`, `fill`). Nothing in the
//! service writes that mailbox now; queue rows name the message in mailcow. Transfer to Stations is not
//! implemented; it will use a standard Internet protocol over the ADR-023
//! mutual-TLS identity, to be chosen (ADR-025 point 4), never OCP.
//! Outbound mail goes to mailcow by authenticated SMTP submission (`submit`,
//! #39, ADR-027); mailcow signs and relays it. The outbound queue
//! (`outbound`, Forgejo server #19) stores each message sealed and submits
//! it with per-recipient results; nothing enqueues to it yet (the
//! Station-facing transport is a later step). Conversion for HF (#47 D12) is
//! not implemented.

pub mod address;
pub mod api;
pub mod crypto;
pub mod fill;
pub mod outbound;
pub mod pickup;
pub mod queue;
pub mod store;
pub mod submit;
