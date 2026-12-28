//! Station registry and the Station ↔ Server mutual-TLS boundary.
//!
//! Provisional: implements option A of oceanmail-project #35 (and D1/D2 of
//! #47) until the owner decides. A Station generates its own key, sends a
//! certificate signing request with its call sign, an operator approves it,
//! and the Server's Station CA issues a client certificate. Every request on
//! the Station listener is then checked against the registry, so revocation
//! takes effect on the next request.

pub mod answer;
pub mod api;
pub mod ca;
pub mod limit;
pub mod renew;
pub mod store;
pub mod telemetry;
pub mod tls;
pub mod version;

pub use ca::StationCa;
