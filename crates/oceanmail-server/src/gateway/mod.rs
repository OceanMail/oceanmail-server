//! Gateway API 0.1 (PROPOSED, `docs/GATEWAY_API.md` in server PR 136): what Stations with
//! Internet and the Wharf exchange, besides the control routes.
//!
//! - [`request`]: the exchange request and its entries.
//! - [`log`]: what the Wharf has to tell a Station, until it is acknowledged.
//! - [`exchange`]: one exchange, and `POST /v0/station/exchange`.
//!
//! Not here yet, because something they need is undecided: `available`
//! entries (the sealed summary), account limits (Harbormaster), signed
//! directory deltas, and pushing and pulling items.

pub mod exchange;
pub mod log;
pub mod request;
