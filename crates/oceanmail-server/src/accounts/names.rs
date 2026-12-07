//! Account name rules (ADR-011).
//!
//! Names are the local part of the public address `<name>@<maildomain>`.
//! Person and vessel accounts share one namespace; call-sign-shaped names are
//! reserved for vessels.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("name must be 1 to 32 characters")]
    Length,
    #[error(
        "name may contain only a-z, 0-9, '.', '-' and '_', and must start and end with a letter or digit"
    )]
    Characters,
    #[error("name may not contain two separators in a row")]
    Separators,
    #[error("name is reserved")]
    Reserved,
    #[error("call-sign-shaped names are reserved for vessels")]
    CallSignShaped,
    #[error("a vessel account name must be its call sign or interim Grid name")]
    NotVesselName,
}

/// Local parts that are never available to accounts.
const RESERVED: &[&str] = &[
    "abuse",
    "admin",
    "administrator",
    "hostmaster",
    "mailer-daemon",
    "noc",
    "noreply",
    "no-reply",
    "postmaster",
    "root",
    "security",
    "ship",
    "support",
    "webmaster",
];

/// A validated, normalized (lowercase) account name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccountName(String);

impl AccountName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validate a person account name.
    pub fn person(raw: &str) -> Result<Self, NameError> {
        let n = syntax(raw)?;
        if is_call_sign_shaped(&n) {
            return Err(NameError::CallSignShaped);
        }
        Ok(Self(n))
    }

    /// Validate a vessel account name: a call sign, or the interim
    /// `boatname-xxxx` Grid name for vessels without one (ADR-011 section 2).
    pub fn vessel(raw: &str) -> Result<Self, NameError> {
        let n = syntax(raw)?;
        if is_call_sign_shaped(&n) || is_four_letter_ship_call(&n) || is_interim_grid_name(&n) {
            Ok(Self(n))
        } else {
            Err(NameError::NotVesselName)
        }
    }

    /// Normalize for lookup without kind rules (login accepts any stored name).
    pub fn for_lookup(raw: &str) -> Result<Self, NameError> {
        syntax(raw).map(Self)
    }
}

impl fmt::Display for AccountName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn syntax(raw: &str) -> Result<String, NameError> {
    let n = raw.trim().to_ascii_lowercase();
    if n.is_empty() || n.len() > 32 {
        return Err(NameError::Length);
    }
    let ok_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let sep = |c: char| matches!(c, '.' | '-' | '_');
    if !n.chars().all(|c| ok_char(c) || sep(c)) || !n.starts_with(ok_char) || !n.ends_with(ok_char)
    {
        return Err(NameError::Characters);
    }
    if n.as_bytes()
        .windows(2)
        .any(|w| sep(w[0] as char) && sep(w[1] as char))
    {
        return Err(NameError::Separators);
    }
    if RESERVED.contains(&n.as_str()) {
        return Err(NameError::Reserved);
    }
    Ok(n)
}

/// Provisional "call-sign-shaped" test: an ITU-style call sign, 3 to 7
/// letters and digits, with a 1 to 3 character prefix, then a digit, then up
/// to 4 more characters, e.g. `wdc1234`, `kd7abc`, `9v1xx`.
///
/// ADR-011 does not define the shape. Four-letter ship call signs with no
/// digit (for example `wkrp`) are NOT matched, because a four-letter rule
/// would also reserve ordinary names such as `anna`. Whether persons may hold
/// four-letter names is an open owner decision (oceanmail-server#8); until then `vessel()` also
/// accepts four-letter names so such vessels can register.
pub fn is_call_sign_shaped(n: &str) -> bool {
    let b = n.as_bytes();
    if !(3..=7).contains(&b.len()) || !b.iter().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    // A digit at index 1..=3, preceded by a prefix containing a letter and
    // followed by at least one more letter or digit (suffix).
    (1..=3).any(|i| {
        i + 1 < b.len() && b[i].is_ascii_digit() && b[..i].iter().any(u8::is_ascii_alphabetic)
    })
}

/// Four letters, no digit: the common shape of a ship station call sign
/// (for example `wkrp`). Accepted for vessels; not reserved from persons.
pub fn is_four_letter_ship_call(n: &str) -> bool {
    n.len() == 4 && n.bytes().all(|c| c.is_ascii_lowercase())
}

/// ADR-011 interim Grid name: `[a-z0-9]+-xxxx`, suffix from the voice-safe
/// alphabet (no 0/o, 1/l/i).
pub fn is_interim_grid_name(n: &str) -> bool {
    const SAFE: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let Some((boat, suffix)) = n.rsplit_once('-') else {
        return false;
    };
    !boat.is_empty()
        && boat
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && suffix.len() == 4
        && suffix.bytes().all(|c| SAFE.contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn person_names() {
        assert_eq!(AccountName::person(" Bob ").unwrap().as_str(), "bob");
        for ok in ["anna", "mary.jones", "j_doe", "x", "a-b"] {
            assert!(AccountName::person(ok).is_ok(), "{ok}");
        }
        assert_eq!(AccountName::person(""), Err(NameError::Length));
        assert_eq!(AccountName::person(&"a".repeat(33)), Err(NameError::Length));
        for bad in [".bob", "bob.", "bo b", "bob+tag", "bøb", "bob@x"] {
            assert_eq!(
                AccountName::person(bad),
                Err(NameError::Characters),
                "{bad}"
            );
        }
        assert_eq!(AccountName::person("a..b"), Err(NameError::Separators));
        assert_eq!(AccountName::person("Postmaster"), Err(NameError::Reserved));
        assert_eq!(AccountName::person("ship"), Err(NameError::Reserved));
    }

    #[test]
    fn call_sign_shapes_are_reserved_for_vessels() {
        for cs in ["wdc1234", "kd7abc", "w1aw", "9v1xx", "vk2abc"] {
            assert!(is_call_sign_shaped(cs), "{cs}");
            assert_eq!(
                AccountName::person(cs),
                Err(NameError::CallSignShaped),
                "{cs}"
            );
            assert!(AccountName::vessel(cs).is_ok(), "{cs}");
        }
        for not in ["anna", "bob", "bob2", "r2d2x9q1", "123", "a1"] {
            assert!(!is_call_sign_shaped(not), "{not}");
        }
    }

    #[test]
    fn vessel_names() {
        assert!(AccountName::vessel("seawitch-7k2q").is_ok());
        assert!(AccountName::vessel("WKRP").is_ok());
        assert!(
            AccountName::person("wkrp").is_ok(),
            "four letters stay open to persons for now"
        );
        assert_eq!(
            AccountName::vessel("seawitch-7k2o"),
            Err(NameError::NotVesselName)
        );
        assert_eq!(AccountName::vessel("bob"), Err(NameError::NotVesselName));
        assert_eq!(AccountName::vessel("ship"), Err(NameError::Reserved));
    }
}
