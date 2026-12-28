//! RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second steps), compatible with
//! common authenticator apps.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub const STEP_SECONDS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Accept codes from one step before or after the current one (clock drift).
pub const WINDOW: i64 = 1;

pub fn generate_secret() -> Result<[u8; 20], getrandom::Error> {
    let mut s = [0u8; 20];
    getrandom::fill(&mut s)?;
    Ok(s)
}

pub fn base32(secret: &[u8]) -> String {
    base32::RFC4648_NOPAD.encode(secret)
}

/// `otpauth://` URI for QR codes. `issuer` and `account` must be URL-safe
/// (account names are, by ADR-011 rules).
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        base32(secret)
    )
}

pub fn step_at(unix: i64) -> i64 {
    unix.div_euclid(STEP_SECONDS)
}

/// HOTP value for one counter (RFC 4226).
pub fn code_for_step(secret: &[u8], step: i64) -> u32 {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(secret) else {
        return u32::MAX; // unreachable: HMAC accepts any key length
    };
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[off]) & 0x7f) << 24
        | u32::from(h[off + 1]) << 16
        | u32::from(h[off + 2]) << 8
        | u32::from(h[off + 3]);
    bin % 10u32.pow(DIGITS)
}

/// If `code` matches a step within the window around `now_unix` that is
/// later than `last_used_step`, return that step.
pub fn verify(secret: &[u8], code: &str, now_unix: i64, last_used_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let now = step_at(now_unix);
    let mut found = None;
    // Check every candidate step so timing does not depend on which matched.
    for step in (now - WINDOW)..=(now + WINDOW) {
        if step > last_used_step && code_for_step(secret, step) == want {
            found.get_or_insert(step);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B test vectors (SHA-1, 8 digits) truncated to the
    /// 6 digits this implementation produces.
    #[test]
    fn rfc6238_vectors() {
        let secret = b"12345678901234567890";
        for (t, eight) in [
            (59_i64, 94_287_082_u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
        ] {
            assert_eq!(
                code_for_step(secret, step_at(t)),
                eight % 1_000_000,
                "t={t}"
            );
        }
    }

    #[test]
    fn window_and_replay() {
        let s = generate_secret().unwrap();
        let now = 1_700_000_000;
        let code = format!("{:06}", code_for_step(&s, step_at(now)));
        let step = verify(&s, &code, now, 0).unwrap();
        assert_eq!(step, step_at(now));
        assert_eq!(verify(&s, &code, now, step), None, "replay refused");
        assert!(
            verify(&s, &code, now + 30, 0).is_some(),
            "one step late is fine"
        );
        assert_eq!(verify(&s, &code, now + 90, 0), None, "too late");
        assert_eq!(verify(&s, "12345", now, 0), None);
        assert_eq!(verify(&s, "abcdef", now, 0), None);
    }

    /// RFC 4648 section 10 vectors without padding, and the RFC 6238 secret
    /// as authenticator apps show it: the text of an enrolment never changes
    /// with the base32 crate (server #160).
    #[test]
    fn base32_text_is_pinned() {
        for (data, text) in [
            (&b""[..], ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
            (b"12345678901234567890", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
        ] {
            assert_eq!(base32(data), text, "{data:?}");
        }
    }

    #[test]
    fn uri() {
        let u = otpauth_uri("OceanMail", "bob", &[0u8; 20]);
        assert!(u.starts_with("otpauth://totp/OceanMail:bob?secret=AAAA"));
    }
}
