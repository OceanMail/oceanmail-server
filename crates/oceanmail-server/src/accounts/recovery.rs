//! One-time recovery codes for accounts with TOTP: a way back in when the
//! authenticator is lost. Ten codes of ten base32 characters (50 random
//! bits each), shown once as `xxxxx-xxxxx`; only their SHA-256 is stored.

use sha2::{Digest, Sha256};

pub const COUNT: usize = 10;
const LEN: usize = 10;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Fresh codes, formatted for display.
pub fn generate() -> Result<Vec<String>, getrandom::Error> {
    let mut out = Vec::with_capacity(COUNT);
    for _ in 0..COUNT {
        let mut raw = [0u8; LEN];
        getrandom::fill(&mut raw)?;
        let s: String = raw
            .iter()
            .map(|b| ALPHABET[usize::from(b & 31)] as char)
            .collect();
        out.push(format!("{}-{}", &s[..LEN / 2], &s[LEN / 2..]));
    }
    Ok(out)
}

/// Canonical form of something a person typed: case, spaces and hyphens
/// ignored. `None` if it cannot be a recovery code.
pub fn normalize(input: &str) -> Option<String> {
    let s: String = input
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (s.len() == LEN && s.bytes().all(|b| ALPHABET.contains(&b))).then_some(s)
}

/// Database key of a normalized code.
pub fn digest(normalized: &str) -> [u8; 32] {
    Sha256::digest(normalized.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_normalize_and_differ() {
        let codes = generate().unwrap();
        assert_eq!(codes.len(), COUNT);
        for c in &codes {
            assert_eq!(c.len(), LEN + 1);
            let n = normalize(c).unwrap();
            assert_eq!(normalize(&c.to_ascii_uppercase()), Some(n.clone()));
            assert_eq!(normalize(&n), Some(n));
        }
        let mut uniq = codes.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), COUNT);
    }

    #[test]
    fn totp_codes_and_junk_are_not_recovery_codes() {
        for bad in [
            "123456",
            "",
            "abcde-fghi",
            "abcde-fghij1",
            "abcde-fgh1j",
            "abcde_fghij",
        ] {
            assert!(normalize(bad).is_none(), "{bad}");
        }
    }
}
