//! OceanMail Server.
//!
//! One binary for now. Modules map to the logical service domains in
//! `oceanmail-project/docs/architecture/backend-service-decomposition.md`
//! and are kept separable: each owns its tables and exposes its own router.
//! See `docs/ARCHITECTURE.md` in this repository.

pub mod accounts;
pub mod audit;
pub mod check;
pub mod config;
pub mod db;
pub mod gateway;
pub mod home;
pub mod http;
pub mod keyfile;
pub mod keys;
pub mod mail;
pub mod mailcow;
pub mod omail;
pub mod retention;
pub mod stations;

pub use config::Config;
