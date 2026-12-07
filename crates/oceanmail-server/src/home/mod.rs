//! Account home: which Stations an account is on (ADR-015).
//!
//! Stations report joins and departures on their next Server contact. The
//! Server delivers an account's inbound mail to every Station where the
//! account holds an **active** grant. Provisional verification rule
//! (oceanmail-server #11, option A): a Station's join notice creates a
//! *pending* grant that the account holder confirms with their own login;
//! departures apply at once. Nothing here grants a Station any reading
//! authority beyond receiving that account's mail.

pub mod api;
pub mod store;
