//! Public mail address handling (ADR-011).

use crate::accounts::names::AccountName;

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
