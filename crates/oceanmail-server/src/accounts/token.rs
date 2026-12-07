//! Opaque bearer tokens. Only their SHA-256 is stored.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

pub const PREFIX: &str = "oms_";

/// A fresh 256-bit random token, `oms_` + base64url.
pub fn generate() -> Result<String, getrandom::Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b)?;
    Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(b)))
}

/// Digest used as the database key. Rejects anything not shaped like a token
/// so arbitrary header values are never looked up.
pub fn digest(token: &str) -> Option<[u8; 32]> {
    let body = token.strip_prefix(PREFIX)?;
    let raw = URL_SAFE_NO_PAD.decode(body).ok()?;
    if raw.len() != 32 {
        return None;
    }
    Some(Sha256::digest(token.as_bytes()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_shape() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(PREFIX));
        assert!(digest(&a).is_some());
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn rejects_malformed() {
        for bad in ["", "oms_", "abc", "oms_!!!!", "Bearer oms_x", "oms_AAAA"] {
            assert!(digest(bad).is_none(), "{bad}");
        }
    }
}
