//! Envelope address handling for inbound public mail (ADR-011).

use crate::accounts::names::AccountName;

/// Extract the address from an LMTP/SMTP path argument such as
/// `FROM:<bob@example.org> SIZE=123`. Returns the address (possibly empty for
/// the null sender `<>`) and the remaining parameters.
pub fn parse_path<'a>(arg: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let rest = arg.get(..keyword.len())?;
    if !rest.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = arg[keyword.len()..].trim_start();
    let rest = rest.strip_prefix('<')?;
    let end = rest.find('>')?;
    let addr = &rest[..end];
    if addr.len() > 320 || addr.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    Some((addr, rest[end + 1..].trim()))
}

/// Map a public recipient `name[+tag]@<maildomain>` to an account name.
/// `+tag` is an ordinary sub-address delivered to `name` (ADR-011 section 4).
/// Only the configured mail domain is accepted; the domain is a setting,
/// never hard-coded (ADR-011 section 7).
pub fn recipient_account(addr: &str, mail_domain: &str) -> Option<AccountName> {
    let (local, domain) = addr.rsplit_once('@')?;
    if !domain.eq_ignore_ascii_case(mail_domain) || local.is_empty() {
        return None;
    }
    let base = local.split_once('+').map_or(local, |(b, _)| b);
    AccountName::for_lookup(base).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(parse_path("FROM:<a@b.org>", "FROM:"), Some(("a@b.org", "")));
        assert_eq!(
            parse_path("from: <a@b.org> SIZE=10 BODY=8BITMIME", "FROM:"),
            Some(("a@b.org", "SIZE=10 BODY=8BITMIME"))
        );
        assert_eq!(parse_path("FROM:<>", "FROM:"), Some(("", "")));
        assert_eq!(parse_path("TO:<x@y>", "FROM:"), None);
        assert_eq!(parse_path("FROM:a@b", "FROM:"), None);
        assert_eq!(parse_path("FROM:<a b@c>", "FROM:"), None);
    }

    #[test]
    fn recipients() {
        let d = "oceanmail.test";
        let name = |a| recipient_account(a, d).map(|n| n.as_str().to_owned());
        assert_eq!(name("Bob@OceanMail.test").as_deref(), Some("bob"));
        assert_eq!(name("bob+bosun@oceanmail.test").as_deref(), Some("bob"));
        assert_eq!(name("WKRP+bosun@oceanmail.test").as_deref(), Some("wkrp"));
        assert_eq!(name("bob@other.test"), None);
        assert_eq!(name("bob@sub.oceanmail.test"), None);
        assert_eq!(name("+x@oceanmail.test"), None);
        assert_eq!(name("bob"), None);
        assert_eq!(name("b!b@oceanmail.test"), None);
    }
}
