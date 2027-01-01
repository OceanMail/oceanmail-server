//! Gateway API 0.1 (PROPOSED, `docs/GATEWAY_API.md` in server PR 136): what Stations with
//! Internet and the Wharf exchange, besides the control routes.
//!
//! - [`request`]: the exchange request and its entries.
//! - [`log`]: what the Wharf has to tell a Station, until it is acknowledged.
//! - [`exchange`]: one exchange, and `POST /v0/station/exchange`.
//!
//! - [`items`]: mail that Stations push, and the receipts for it.
//! - [`headers`]: what changes in that mail before it goes to the Internet.
//!
//! Not here yet: `available` entries and pulling items, account limits
//! (Harbormaster) and signed directory deltas.

pub mod exchange;
pub mod headers;
pub mod items;
pub mod log;
pub mod request;
