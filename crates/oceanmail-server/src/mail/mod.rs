//! Internet mail conversion and handoff domain.
//!
//! First slice, lab only: mailcow is the public SMTP/MX edge (ADR-027,
//! proposed). It files each message in the user's mailcow mailbox, the
//! never-deleted Server copy, and its Postfix hands a copy to this service
//! over LMTP (`docs/examples/mailcow/`).
//! The service files each copy in the account-home mailbox and queues it
//! for every Station in the account's delivery set (ADR-015); the queue
//! follows later grant changes (`queue`). Transfer to Stations is not
//! implemented; it will use a standard Internet protocol over the ADR-023
//! mutual-TLS identity, to be chosen (ADR-025 point 4), never OCP.
//! Outbound mail goes to mailcow by authenticated SMTP submission (`submit`,
//! #39, ADR-027); mailcow signs and relays it. The outbound queue
//! (`outbound`, Forgejo server #19) stores each message sealed and submits
//! it with per-recipient results; nothing enqueues to it yet (the
//! Station-facing transport is a later step). Conversion for HF (#47 D12) is
//! not implemented.

pub mod address;
pub mod allow;
pub mod api;
pub mod crypto;
pub mod lmtp;
pub mod outbound;
pub mod queue;
pub mod store;
pub mod submit;
