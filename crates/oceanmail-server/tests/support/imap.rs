//! Fake IMAP server: a Dovecot master-user login, then read-only access to a
//! fixed INBOX per user (RFC 9051 subset: CAPABILITY, LOGIN, AUTHENTICATE
//! PLAIN, SELECT, EXAMINE, FETCH, UID FETCH, UID SEARCH [set] SINCE, NOOP, LOGOUT).
//!
//! Dovecot accepts a master user in two forms, and so does the fake:
//! `LOGIN "user*master" "master-password"` (the `*` separator) and
//! `AUTHENTICATE PLAIN` with authzid `user` and authcid `master`.
//! Logging in as a user with that user's own password is refused here,
//! because the Wharf only ever uses the master user (ADR-027 decision 6).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::{Running, listen};

/// One accepted login: the mailbox owner and the master user that opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub master: String,
}

#[derive(Default)]
struct State {
    master: String,
    password: String,
    /// user -> INBOX messages with their internal date; message i has
    /// UID i + 1.
    inboxes: HashMap<String, Vec<(Vec<u8>, time::Date)>>,
    /// `UIDVALIDITY` where it is not 1.
    uid_validity: HashMap<String, u32>,
    /// Commands received after login, as sent (tag removed).
    commands: Vec<String>,
    logins: Vec<Login>,
    failed_logins: usize,
    outage: Option<Outage>,
}

/// A mailcow that answers but cannot serve anyone now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outage {
    /// `* BYE` in place of the greeting.
    ByeGreeting,
    /// `* BYE` in answer to a login.
    ByeAtLogin,
    /// A tagged `NO [UNAVAILABLE]` to every login.
    LoginUnavailable,
}

pub struct FakeImap {
    pub addr: SocketAddr,
    state: Arc<Mutex<State>>,
    _running: Running,
}

impl FakeImap {
    pub async fn start(master: &str, password: &str) -> Self {
        let state = Arc::new(Mutex::new(State {
            master: master.into(),
            password: password.into(),
            ..State::default()
        }));
        let shared = state.clone();
        let (addr, running) = listen(move |s| session(s, shared.clone())).await;
        Self {
            addr,
            state,
            _running: running,
        }
    }

    /// Appends a message to `user`'s INBOX, filed today (UTC); returns its UID.
    pub fn add_message(&self, user: &str, raw: &[u8]) -> u32 {
        self.add_message_on(user, raw, time::OffsetDateTime::now_utc().date())
    }

    /// Appends a message to `user`'s INBOX with internal date `date`;
    /// returns its UID.
    pub fn add_message_on(&self, user: &str, raw: &[u8], date: time::Date) -> u32 {
        let mut st = self.state.lock().unwrap();
        let inbox = st.inboxes.entry(user.into()).or_default();
        inbox.push((raw.to_vec(), date));
        inbox.len() as u32
    }

    /// Renumber `user`'s INBOX: the same messages under another UIDVALIDITY.
    pub fn set_uid_validity(&self, user: &str, value: u32) {
        let mut st = self.state.lock().unwrap();
        st.uid_validity.insert(user.into(), value);
    }

    /// Be out of service this way from the next connection on.
    pub fn set_outage(&self, outage: Option<Outage>) {
        self.state.lock().unwrap().outage = outage;
    }

    /// Every command sent after a login, in order, without its tag.
    pub fn commands(&self) -> Vec<String> {
        self.state.lock().unwrap().commands.clone()
    }

    pub fn logins(&self) -> Vec<Login> {
        self.state.lock().unwrap().logins.clone()
    }

    pub fn failed_logins(&self) -> usize {
        self.state.lock().unwrap().failed_logins
    }
}

async fn session(stream: TcpStream, state: Arc<Mutex<State>>) {
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    let mut user: Option<String> = None;
    let mut selected = false;
    let outage = state.lock().unwrap().outage;
    if outage == Some(Outage::ByeGreeting) {
        let _ = w.write_all(b"* BYE down for maintenance\r\n").await;
        return;
    }
    if w.write_all(b"* OK [CAPABILITY IMAP4rev1 IMAP4rev2 AUTH=PLAIN] fake imap ready\r\n")
        .await
        .is_err()
    {
        return;
    }
    let mut line = String::new();
    loop {
        line.clear();
        match r.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let words = tokens(line.trim_end_matches(['\r', '\n']));
        let Some((tag, rest)) = words.split_first() else {
            continue;
        };
        let cmd = rest
            .first()
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or_default();
        let args = rest.get(1..).unwrap_or(&[]);
        // Literals are not supported: refuse at once rather than leave the
        // client waiting for a `+` continuation that never comes.
        if rest.last().is_some_and(|t| is_literal(t)) {
            let mut out = Vec::new();
            bad(&mut out, tag, "literals are not supported by this fake");
            if w.write_all(&out).await.is_err() {
                return;
            }
            continue;
        }
        let mut out = Vec::new();
        let mut done = false;
        if let (Some(outage), "LOGIN" | "AUTHENTICATE") = (outage, cmd.as_str()) {
            let answer = match outage {
                Outage::LoginUnavailable => {
                    format!("{tag} NO [UNAVAILABLE] Temporary authentication failure.\r\n")
                }
                _ => "* BYE shutting down\r\n".to_owned(),
            };
            let _ = w.write_all(answer.as_bytes()).await;
            return;
        }
        if user.is_some() {
            state.lock().unwrap().commands.push(rest.join(" "));
        }
        match (cmd.as_str(), user.is_some()) {
            ("CAPABILITY", _) => {
                out.extend_from_slice(b"* CAPABILITY IMAP4rev1 IMAP4rev2 AUTH=PLAIN\r\n");
                ok(&mut out, tag, "CAPABILITY done");
            }
            ("NOOP", _) => ok(&mut out, tag, "NOOP done"),
            ("LOGOUT", _) => {
                out.extend_from_slice(b"* BYE logging out\r\n");
                ok(&mut out, tag, "LOGOUT done");
                done = true;
            }
            ("LOGIN", false) if args.len() == 2 => {
                let (u, m) = match args[0].split_once('*') {
                    Some((u, m)) => (u.to_string(), m.to_string()),
                    None => (args[0].clone(), String::new()),
                };
                user = check_login(&state, u, m, &args[1]);
                login_reply(&mut out, tag, user.is_some());
            }
            ("AUTHENTICATE", false)
                if args
                    .first()
                    .is_some_and(|m| m.eq_ignore_ascii_case("PLAIN")) =>
            {
                let initial = match args.get(1) {
                    Some(ir) => ir.clone(),
                    None => {
                        if w.write_all(b"+ \r\n").await.is_err() {
                            return;
                        }
                        let mut ir = String::new();
                        if r.read_line(&mut ir).await.unwrap_or(0) == 0 {
                            return;
                        }
                        ir.trim_end().to_string()
                    }
                };
                user = B64
                    .decode(initial)
                    .ok()
                    .and_then(|b| {
                        let mut parts = b.split(|c| *c == 0);
                        let z = String::from_utf8(parts.next()?.to_vec()).ok()?;
                        let c = String::from_utf8(parts.next()?.to_vec()).ok()?;
                        let p = String::from_utf8(parts.next()?.to_vec()).ok()?;
                        Some((z, c, p))
                    })
                    .and_then(|(z, c, p)| check_login(&state, z, c, &p));
                login_reply(&mut out, tag, user.is_some());
            }
            ("SELECT" | "EXAMINE", true) if args.len() == 1 => {
                if args[0].eq_ignore_ascii_case("INBOX") {
                    let st = state.lock().unwrap();
                    let user = user.as_deref().unwrap();
                    let n = st.inboxes.get(user).map_or(0, Vec::len);
                    let validity = st.uid_validity.get(user).copied().unwrap_or(1);
                    out.extend_from_slice(
                        format!(
                            "* {n} EXISTS\r\n* FLAGS (\\Seen)\r\n* OK [PERMANENTFLAGS ()] read-only\r\n\
                             * OK [UIDVALIDITY {validity}] UIDs valid\r\n* OK [UIDNEXT {}] next\r\n",
                            n + 1
                        )
                        .as_bytes(),
                    );
                    selected = true;
                    ok(&mut out, tag, "[READ-ONLY] selected");
                } else {
                    selected = false;
                    no(&mut out, tag, "[NONEXISTENT] only INBOX exists here");
                }
            }
            ("UID", true)
                if selected
                    && args
                        .first()
                        .is_some_and(|a| a.eq_ignore_ascii_case("SEARCH")) =>
            {
                let (set, since, date) = match args {
                    [_, since, date] => (None, since, date),
                    [_, set, since, date] => (Some(set.as_str()), since, date),
                    _ => (None, &args[0], &args[0]),
                };
                match since.eq_ignore_ascii_case("SINCE") {
                    true => {
                        match parse_date(date) {
                            Some(since) => {
                                let st = state.lock().unwrap();
                                let inbox = st
                                    .inboxes
                                    .get(user.as_deref().unwrap())
                                    .map(Vec::as_slice)
                                    .unwrap_or(&[]);
                                // Sequence numbers equal UIDs here.
                                let wanted = set.map(|s| members(s, inbox.len() as u32));
                                let mut line = String::from("* SEARCH");
                                for (i, (_, d)) in inbox.iter().enumerate() {
                                    let n = i as u32 + 1;
                                    if *d >= since && wanted.as_ref().is_none_or(|w| w.contains(&n))
                                    {
                                        line.push_str(&format!(" {n}"));
                                    }
                                }
                                line.push_str("\r\n");
                                out.extend_from_slice(line.as_bytes());
                                ok(&mut out, tag, "SEARCH done");
                            }
                            None => bad(&mut out, tag, "bad date"),
                        }
                    }
                    false => bad(&mut out, tag, "only UID SEARCH [set] SINCE is supported"),
                }
            }
            ("FETCH", true) | ("UID", true) if selected => {
                let by_uid = cmd == "UID";
                let set = if by_uid {
                    match args {
                        [f, set, ..] if f.eq_ignore_ascii_case("FETCH") => Some(set),
                        _ => None,
                    }
                } else {
                    args.first()
                };
                match set {
                    Some(set) => {
                        let st = state.lock().unwrap();
                        let inbox = st
                            .inboxes
                            .get(user.as_deref().unwrap())
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        for n in members(set, inbox.len() as u32) {
                            let raw = &inbox[n as usize - 1].0;
                            out.extend_from_slice(
                                format!(
                                    "* {n} FETCH (UID {n} RFC822.SIZE {} BODY[] {{{}}}\r\n",
                                    raw.len(),
                                    raw.len()
                                )
                                .as_bytes(),
                            );
                            out.extend_from_slice(raw);
                            out.extend_from_slice(b")\r\n");
                        }
                        ok(&mut out, tag, "FETCH done");
                    }
                    None => bad(&mut out, tag, "unsupported UID command"),
                }
            }
            (_, false) if !cmd.is_empty() => bad(&mut out, tag, "log in first or unknown command"),
            _ => bad(&mut out, tag, "unknown command or no mailbox selected"),
        }
        if w.write_all(&out).await.is_err() || done {
            return;
        }
    }
}

fn check_login(
    state: &Mutex<State>,
    user: String,
    master: String,
    password: &str,
) -> Option<String> {
    let mut st = state.lock().unwrap();
    if !user.is_empty() && master == st.master && password == st.password {
        st.logins.push(Login {
            user: user.clone(),
            master,
        });
        Some(user)
    } else {
        st.failed_logins += 1;
        None
    }
}

fn login_reply(out: &mut Vec<u8>, tag: &str, accepted: bool) {
    if accepted {
        ok(out, tag, "logged in");
    } else {
        no(out, tag, "[AUTHENTICATIONFAILED] authentication failed");
    }
}

fn ok(out: &mut Vec<u8>, tag: &str, text: &str) {
    out.extend_from_slice(format!("{tag} OK {text}\r\n").as_bytes());
}

fn no(out: &mut Vec<u8>, tag: &str, text: &str) {
    out.extend_from_slice(format!("{tag} NO {text}\r\n").as_bytes());
}

fn bad(out: &mut Vec<u8>, tag: &str, text: &str) {
    out.extend_from_slice(format!("{tag} BAD {text}\r\n").as_bytes());
}

/// Splits a command line into atoms, quoted strings (unescaped) and
/// parenthesised lists (kept whole). Literals are not supported.
fn tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == ' ' {
            chars.next();
        } else if c == '"' {
            chars.next();
            let mut s = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => s.extend(chars.next()),
                    '"' => break,
                    c => s.push(c),
                }
            }
            out.push(s);
        } else if c == '(' {
            let mut s = String::new();
            let mut depth = 0;
            for c in chars.by_ref() {
                s.push(c);
                depth += match c {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                if depth == 0 {
                    break;
                }
            }
            out.push(s);
        } else {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c == ' ' {
                    break;
                }
                s.push(c);
                chars.next();
            }
            out.push(s);
        }
    }
    out
}

/// `{n}` or `{n+}`: a literal announcement.
fn is_literal(token: &str) -> bool {
    token
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .map(|t| t.strip_suffix('+').unwrap_or(t))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Members of an IMAP sequence set (`1`, `2:4`, `3:*`, comma lists) among
/// 1..=max, ascending. UIDs equal sequence numbers in this fake.
fn members(set: &str, max: u32) -> Vec<u32> {
    let num = |s: &str| {
        if s == "*" {
            Some(max)
        } else {
            s.parse::<u32>().ok()
        }
    };
    let mut out: Vec<u32> = set
        .split(',')
        .filter_map(|part| match part.split_once(':') {
            Some((a, b)) => {
                let (a, b) = (num(a)?, num(b)?);
                Some(a.min(b)..=a.max(b))
            }
            None => num(part).map(|n| n..=n),
        })
        .flatten()
        .filter(|n| (1..=max).contains(n))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// `d-Mon-yyyy` (RFC 9051 `date`), the only form the client sends.
fn parse_date(s: &str) -> Option<time::Date> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = s.split('-');
    let day: u8 = parts.next()?.parse().ok()?;
    let month = parts.next()?;
    let year: i32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let m = MONTHS.iter().position(|x| *x == month)?;
    let month = time::Month::try_from(u8::try_from(m + 1).ok()?).ok()?;
    time::Date::from_calendar_date(year, month, day).ok()
}
