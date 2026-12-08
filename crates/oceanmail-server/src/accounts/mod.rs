//! Accounts, identity and authentication domain.
//!
//! Provisional: implements option A of oceanmail-project #47 D3 (password
//! login with short-lived bearer sessions) until the owner decides #35/#7.
//! Optional TOTP second factor with one-time recovery codes. Device keys
//! are not implemented yet.

pub mod api;
pub mod names;
pub mod password;
pub mod recovery;
pub mod store;
pub mod token;
pub mod totp;

pub use store::{Account, AccountKind, AccountsError};
