//! What changes in a message from a Station before it goes to the Internet.
//!
//! On the grid a person is `name@<call sign>.<grid>`, and mail to that
//! address works only there. So the addresses of the sender and of the
//! recipients become public ones, `name@<mail domain>`, and a reply comes
//! back through mailcow. What the Station's own mail system wrote on the way
//! (`Received` with addresses of the boat's network, `Bcc`) is taken out.
//! The body is never touched.

/// Written by mail systems for themselves, or not for the recipients.
const DROPPED: &[&str] = &[
    "return-path",
    "received",
    "bcc",
    "resent-bcc",
    "delivered-to",
    "x-original-to",
    // Says who sent for `From`. The Wharf lets accounts send only as
    // themselves.
    "sender",
];
/// Hold addresses.
const ADDRESSED: &[&str] = &[
    "to",
    "cc",
    "reply-to",
    "disposition-notification-to",
    "return-receipt-to",
];

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    #[error("the message header cannot be read")]
    Malformed,
    #[error("the message needs one From header with one address, and it must be the sender's own")]
    From,
}

/// The message with public addresses. `own` gives the public form of an
/// address of the sender, and `None` for any other. `known` are the other
/// addresses to change, each with its public form.
pub fn to_public(
    message: &[u8],
    own: impl Fn(&str) -> Option<String>,
    known: &[(String, String)],
) -> Result<Vec<u8>, HeaderError> {
    let (fields, body) = split(message)?;
    let mut out = Vec::with_capacity(message.len() + 256);
    let mut from = 0;
    for field in fields {
        let colon = field.iter().position(|b| *b == b':');
        let (name, value) = field.split_at(colon.ok_or(HeaderError::Malformed)?);
        let name = str::from_utf8(name).map_err(|_| HeaderError::Malformed)?;
        let name = name.trim_end().to_ascii_lowercase();
        if name.is_empty() || name.contains(|c: char| !c.is_ascii_graphic()) {
            return Err(HeaderError::Malformed);
        }
        if DROPPED.contains(&name.as_str()) {
            continue;
        }
        if name == "from" {
            from += 1;
            let address = only_address(&value[1..]).ok_or(HeaderError::From)?;
            let public = own(&address).ok_or(HeaderError::From)?;
            out.extend(replace(field, |a| {
                a.eq_ignore_ascii_case(&address).then(|| public.clone())
            }));
        } else if ADDRESSED.contains(&name.as_str()) {
            out.extend(replace(field, |a| {
                let known = known.iter().find(|(grid, _)| grid.eq_ignore_ascii_case(a));
                known.map(|(_, public)| public.clone()).or_else(|| own(a))
            }));
        } else {
            out.extend(field);
        }
    }
    if from != 1 {
        return Err(HeaderError::From);
    }
    out.extend(body);
    Ok(out)
}

/// The header fields, each with its folded lines and line ends, and the rest
/// from the empty line on.
fn split(message: &[u8]) -> Result<(Vec<&[u8]>, &[u8]), HeaderError> {
    let mut fields = Vec::new();
    let (mut start, mut pos) = (0, 0);
    while pos < message.len() {
        let line = message[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(&message[pos..], |n| &message[pos..=pos + n]);
        let folded = line.starts_with(b" ") || line.starts_with(b"\t");
        let end = matches!(line, b"\n" | b"\r\n");
        if folded && pos == 0 {
            return Err(HeaderError::Malformed);
        }
        if !folded && pos > start {
            fields.push(&message[start..pos]);
            start = pos;
        }
        if end {
            return Ok((fields, &message[pos..]));
        }
        pos += line.len();
    }
    if start < message.len() {
        fields.push(&message[start..]);
    }
    Ok((fields, &[]))
}

/// The address in a `From` value that holds one: `address`, `name <address>`
/// or either with comments. `None` for anything else, lists and groups
/// included.
fn only_address(value: &[u8]) -> Option<String> {
    let value = str::from_utf8(value).ok()?;
    let (mut plain, mut angle) = (String::new(), None::<String>);
    let (mut quoted, mut comment, mut in_angle) = (false, 0, false);
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted || comment > 0 => {
                chars.next()?;
            }
            '"' if comment == 0 && !in_angle => quoted = !quoted,
            _ if quoted => {}
            '(' => comment += 1,
            ')' if comment > 0 => comment -= 1,
            _ if comment > 0 => {}
            '<' if angle.is_none() => {
                in_angle = true;
                angle = Some(String::new());
            }
            '>' if in_angle => in_angle = false,
            '<' | '>' | ',' | ';' | ':' => return None,
            _ if in_angle => angle.as_mut()?.push(c),
            // After the address only comments and space may come.
            _ if angle.is_some() => {
                if !c.is_ascii_whitespace() {
                    return None;
                }
            }
            _ => plain.push(c),
        }
    }
    if quoted || comment > 0 || in_angle {
        return None;
    }
    let address = angle.unwrap_or(plain);
    let address = address.trim();
    let ok = !address.is_empty() && address.bytes().all(is_address_byte);
    ok.then(|| address.to_owned())
}

/// What an address that the grid uses can hold.
fn is_address_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._%+=!#&*/?^`{|}~-@".contains(&b)
}

/// The field with each address that `public` knows replaced, wherever it
/// stands: a display name can repeat the address.
fn replace(field: &[u8], public: impl Fn(&str) -> Option<String>) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len() + 64);
    let mut rest = field;
    while let Some(first) = rest.first() {
        let word = is_address_byte(*first);
        let len = rest
            .iter()
            .position(|b| is_address_byte(*b) != word)
            .unwrap_or(rest.len());
        let (part, after) = rest.split_at(len);
        let new = str::from_utf8(part)
            .ok()
            .filter(|p| word && p.contains('@'))
            .and_then(&public);
        match new {
            Some(new) => out.extend(new.as_bytes()),
            None => out.extend(part),
        }
        rest = after;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(address: &str) -> Option<String> {
        ["joe@kslw.grid.test", "joe@mail.test"]
            .iter()
            .any(|a| a.eq_ignore_ascii_case(address))
            .then(|| "joe@mail.test".to_owned())
    }

    fn public(message: &str) -> Result<String, HeaderError> {
        let known = [("bob@wkrp.grid.test".into(), "bob@mail.test".into())];
        to_public(message.as_bytes(), own, &known).map(|m| String::from_utf8(m).unwrap())
    }

    #[test]
    fn grid_addresses_become_public_and_traces_go() {
        let got = public(
            "Return-Path: <joe@kslw.grid.test>\r\n\
             Received: from phone (unknown [192.168.1.7])\r\n\tby kslw.grid.test; today\r\n\
             From: \"Joe, aboard\" <Joe@kslw.grid.test>\r\n\
             To: \"bob@wkrp.grid.test\"\r\n <bob@wkrp.grid.test>, ann@example.org\r\n\
             Cc: eve@other.grid.test\r\n\
             Reply-To: joe@kslw.grid.test\r\n\
             Bcc: secret@example.org\r\n\
             Sender: root@kslw.grid.test\r\n\
             Message-ID: <1@kslw.grid.test>\r\n\
             Subject: for bob@wkrp.grid.test\r\n\
             \r\n\
             From: joe@kslw.grid.test\r\n",
        );
        assert_eq!(
            got.unwrap(),
            "From: \"Joe, aboard\" <joe@mail.test>\r\n\
             To: \"bob@mail.test\"\r\n <bob@mail.test>, ann@example.org\r\n\
             Cc: eve@other.grid.test\r\n\
             Reply-To: joe@mail.test\r\n\
             Message-ID: <1@kslw.grid.test>\r\n\
             Subject: for bob@wkrp.grid.test\r\n\
             \r\n\
             From: joe@kslw.grid.test\r\n"
        );
    }

    #[test]
    fn from_has_one_address_and_it_is_the_senders() {
        for ok in [
            "joe@kslw.grid.test",
            "joe@mail.test",
            "<joe@kslw.grid.test>",
            "Joe <joe@kslw.grid.test>",
            "joe@kslw.grid.test (Joe <at> sea, \\) really)",
            "\"<eve@example.org>\" <joe@kslw.grid.test>",
            "=?utf-8?q?J=C3=B6?= <joe@kslw.grid.test>",
            "Jö <joe@kslw.grid.test>",
        ] {
            let got = public(&format!("From: {ok}\n\nhi\n"));
            assert!(got.is_ok_and(|m| m.contains("joe@mail.test")), "{ok}");
        }
        for bad in [
            "",
            "eve@example.org",
            "joe@kslw.grid.test, eve@example.org",
            "joe@kslw.grid.test <eve@example.org>",
            "<joe@kslw.grid.test> <eve@example.org>",
            "<joe@kslw.grid.test> eve@example.org",
            "Crew: joe@kslw.grid.test;",
            "\"Joe <joe@kslw.grid.test>",
            "joe@kslw.grid.test\0",
        ] {
            let got = public(&format!("From: {bad}\n\nhi\n"));
            assert_eq!(got, Err(HeaderError::From), "{bad}");
        }
        assert_eq!(public("Subject: x\n\nhi\n"), Err(HeaderError::From));
        let two = "From: joe@kslw.grid.test\nfrom : joe@kslw.grid.test\n\nhi\n";
        assert_eq!(public(two), Err(HeaderError::From));
    }

    #[test]
    fn a_header_that_is_none_is_refused() {
        for bad in [
            " From: joe@mail.test\n\n",
            "From joe@mail.test\n\n",
            ": x\nFrom: joe@mail.test\n\n",
            "From: joe@mail.test\nno colon\n\n",
            "A b: x\nFrom: joe@mail.test\n\n",
        ] {
            assert_eq!(public(bad), Err(HeaderError::Malformed), "{bad:?}");
        }
        // No body and no empty line.
        assert_eq!(
            public("From: joe@mail.test").unwrap(),
            "From: joe@mail.test"
        );
        assert_eq!(
            public("From: joe@mail.test\n").unwrap(),
            "From: joe@mail.test\n"
        );
    }
}
