//! Internet mail conversion and handoff domain.
//!
//! First slice, lab only: Postfix (the public SMTP/MX edge, oceanmail-project
//! #47 D8 option A) hands inbound Internet mail to this service over LMTP.
//! The service files each message in the account-home mailbox and queues it
//! for every Station in the account's delivery set (ADR-015); the queue
//! follows later grant changes (`queue`). Transfer to Stations is not
//! implemented; it will use a standard Internet protocol over the ADR-023
//! mutual-TLS identity, to be chosen (ADR-025 point 4), never OCP.
//! Outbound mail goes to mailcow by authenticated SMTP submission (`submit`,
//! #39, ADR-027); mailcow signs and relays it. Nothing queues outbound mail
//! for it yet. Conversion for HF (#47 D12) is not implemented.

pub mod address;
pub mod api;
pub mod crypto;
pub mod lmtp;
pub mod queue;
pub mod store;
pub mod submit;
