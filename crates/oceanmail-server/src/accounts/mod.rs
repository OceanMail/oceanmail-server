//! Accounts, identity and authentication domain.
//!
//! Provisional: implements option A of oceanmail-project #47 D3 (password
//! login with short-lived bearer sessions) until the owner decides #35/#7.
//! Optional TOTP second factor. Recovery and device keys are not
//! implemented yet.

pub mod api;
pub mod names;
pub mod password;
pub mod store;
pub mod token;
pub mod totp;

pub use store::{Account, AccountKind, AccountsError};
