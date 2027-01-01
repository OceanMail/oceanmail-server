//! Read mailcow mailboxes over IMAP as the Dovecot master user (server #36,
//! ADR-027 decision 6; see `docs/SYNC.md`).
//!
//! First slice, read only: open a user's mailbox with `EXAMINE`, list its
//! UIDs, and fetch one message with `BODY.PEEK[]`, so `\Seen` is never set.
//! Nothing here writes to mailcow.
//!
//! The login is `AUTHENTICATE PLAIN` with the mailbox owner as the
//! authorization identity and the master user as the authentication
//! identity. Dovecot accepts that form with no `auth_master_user_separator`
//! setting, so mailcow needs no change beyond its master-user file.
//!
//! The master password opens every mailbox. It is read from an owner-only
//! file (Q25: lab only on disk), kept out of `Debug` and error text, and sent
//! only over implicit TLS, or in clear to a literal loopback IP address (checked in
//! `crate::config`). There is no STARTTLS: no plaintext phase to strip.
//! The password and every buffer built from it are zeroized when dropped, on
//! every path, timeouts and errors included (Forgejo server #24). Copies that
//! the TLS library or the kernel make on the way out are not covered.
//!
//! The client is small on purpose: one command at a time, a limit on every
//! read, and a timeout on every step. It is not a general IMAP library.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::config::MailcowImapConfig;
use crate::keyfile::{self, Secret};

/// Longest response line (outside literals) the client accepts.
const MAX_LINE: usize = 64 * 1024;
/// Messages per `UID SEARCH` in [`ImapSession::uids_since`]. A UID has at
/// most ten digits, so the one-line answer for this many stays well under
/// [`MAX_LINE`] (4,096 x 11 bytes is 45,056).
const SEARCH_SLICE: u32 = 4096;
/// Largest literal (a message body) the client accepts.
pub const MAX_LITERAL: usize = 64 * 1024 * 1024;
/// Most bytes (lines and literals together) read for one command, so a
/// response of many literals cannot use memory up to the timeout.
pub const MAX_COMMAND_BYTES: usize = 2 * MAX_LITERAL;
/// Most server text kept in an error.
const MAX_ERROR_TEXT: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum ImapError {
    #[error("mailcow IMAP master password file {path}: {source}")]
    PasswordFile { path: String, source: io::Error },
    #[error("mailcow IMAP master password file {0} is empty or holds more than one line")]
    PasswordFormat(String),
    #[error("mailcow IMAP CA file {path}: {reason}")]
    CaFile { path: String, reason: String },
    #[error("mailcow IMAP: {0}")]
    Io(#[from] io::Error),
    #[error("mailcow IMAP: TLS: {0}")]
    Tls(String),
    #[error("mailcow IMAP: timed out after {0:?}")]
    Timeout(Duration),
    #[error("mailcow IMAP: connection closed")]
    Closed,
    /// `* BYE`, also as the greeting: mailcow is shutting down, full or in
    /// maintenance. It says nothing about the mailbox or the command.
    #[error("mailcow IMAP: server closed the session: {0}")]
    Bye(String),
    #[error("mailcow IMAP: protocol error: {0}")]
    Protocol(String),
    #[error("mailcow IMAP: master-user login for {user:?} refused: {text}")]
    LoginRefused { user: String, text: String },
    #[error("mailcow IMAP: {command} refused: {text}")]
    Refused { command: &'static str, text: String },
    #[error("mailcow IMAP: session closed after an earlier timeout or protocol error")]
    Broken,
    #[error("mailcow IMAP: invalid {what}: {reason}")]
    Invalid {
        what: &'static str,
        reason: &'static str,
    },
}

/// A loaded mailcow IMAP client: settings, master password and TLS trust.
/// Cheap to clone; opens one connection per [`MailcowImap::open`].
#[derive(Clone)]
pub struct MailcowImap {
    host: String,
    port: u16,
    master_user: String,
    password: Secret,
    tls: Option<tokio_rustls::TlsConnector>,
    timeout: Duration,
}

impl fmt::Debug for MailcowImap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailcowImap")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("master_user", &self.master_user)
            .field("password", &self.password)
            .field("tls", &self.tls.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl MailcowImap {
    /// Loads the master password (owner-only file) and the CA file named by
    /// `config`. Fails closed: a loose file mode, an empty password or a CA
    /// file without certificates is an error.
    pub fn from_config(config: &MailcowImapConfig) -> Result<Self, ImapError> {
        let password = load_password(&config.master_password_file)?;
        let tls = match &config.tls {
            None => None,
            Some(t) => Some(tls_connector(&t.ca_file)?),
        };
        Ok(Self {
            host: config.host.clone(),
            port: config.port,
            master_user: config.master_user.clone(),
            password,
            tls,
            timeout: config.timeout,
        })
    }

    /// Connects and logs in as the master user on behalf of `user` (the
    /// mailbox owner, e.g. `alice@example.org`).
    pub async fn open(&self, user: &str) -> Result<ImapSession, ImapError> {
        check_user(user)?;
        let mut session = self.connect().await?;
        session
            .authenticate(user, &self.master_user, &self.password)
            .await?;
        Ok(session)
    }

    /// Connects, reads the greeting and logs out without logging in: shows
    /// that mailcow answers and that TLS works (`oceanmail-server check`).
    pub async fn probe(&self) -> Result<(), ImapError> {
        self.connect().await?.logout().await
    }

    /// TCP, TLS if configured, and the server's greeting.
    async fn connect(&self) -> Result<ImapSession, ImapError> {
        let tcp = within(
            self.timeout,
            TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await??;
        let stream: Box<dyn Stream> = match &self.tls {
            None => Box::new(tcp),
            Some(connector) => {
                let name = ServerName::try_from(self.host.clone())
                    .map_err(|e| ImapError::Tls(e.to_string()))?;
                let tls = within(self.timeout, connector.connect(name, tcp))
                    .await?
                    .map_err(|e| ImapError::Tls(e.to_string()))?;
                Box::new(tls)
            }
        };
        let mut session = ImapSession {
            conn: Conn::new(stream),
            timeout: self.timeout,
            next_tag: 0,
            selected: None,
            broken: false,
        };
        session.greeting().await?;
        Ok(session)
    }
}

fn load_password(path: &Path) -> Result<Secret, ImapError> {
    let p = path.display().to_string();
    keyfile::read_secret_line(path, "mailcow IMAP master password file", |_| true).map_err(|e| {
        match e {
            keyfile::SecretLineError::Io(source) => ImapError::PasswordFile {
                path: p.clone(),
                source,
            },
            keyfile::SecretLineError::Format => ImapError::PasswordFormat(p.clone()),
        }
    })
}

/// The `AUTHENTICATE PLAIN` credentials line (base64 of
/// `user NUL master NUL password`, then CRLF). Both buffers are sized
/// exactly, so neither is reallocated, and both are wiped when dropped.
fn auth_plain_line(user: &str, master: &str, password: &Secret) -> Zeroizing<String> {
    let pw = password.as_bytes();
    let mut plain = Zeroizing::new(Vec::with_capacity(user.len() + master.len() + pw.len() + 2));
    plain.extend_from_slice(user.as_bytes());
    plain.push(0);
    plain.extend_from_slice(master.as_bytes());
    plain.push(0);
    plain.extend_from_slice(pw);
    let b64 = base64::encoded_len(plain.len(), true).unwrap_or(0);
    let mut line = Zeroizing::new(String::with_capacity(b64 + 2));
    B64.encode_string(&*plain, &mut line);
    line.push_str("\r\n");
    line
}

fn tls_connector(ca_file: &Path) -> Result<tokio_rustls::TlsConnector, ImapError> {
    let path = ca_file.display().to_string();
    let ca_err = |reason: String| ImapError::CaFile {
        path: path.clone(),
        reason,
    };
    let text = fs::read(ca_file).map_err(|e| ca_err(e.to_string()))?;
    let mut roots = rustls::RootCertStore::empty();
    for block in pem::parse_many(&text).map_err(|e| ca_err(e.to_string()))? {
        if block.tag() == "CERTIFICATE" {
            roots
                .add(CertificateDer::from(block.into_contents()))
                .map_err(|e| ca_err(e.to_string()))?;
        }
    }
    if roots.is_empty() {
        return Err(ca_err("no CERTIFICATE blocks".into()));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ImapError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// A mailbox owner as an IMAP authorization identity: non-empty, at most
/// 255 bytes, no control characters, no `*` (Dovecot's usual master-user
/// separator, so the name cannot be read as one).
fn check_user(user: &str) -> Result<(), ImapError> {
    let reason = if user.is_empty() || user.len() > 255 {
        Some("must be 1 to 255 bytes")
    } else if user.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Some("must not contain spaces or control characters")
    } else if user.contains('*') {
        Some("must not contain `*`")
    } else {
        None
    };
    match reason {
        Some(reason) => Err(ImapError::Invalid {
            what: "mailbox user",
            reason,
        }),
        None => Ok(()),
    }
}

/// A mailbox name as an IMAP quoted string. Printable ASCII only: modified
/// UTF-7 names are not handled in this slice.
fn quote_mailbox(name: &str) -> Result<String, ImapError> {
    if name.is_empty() || name.len() > 1024 || !name.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(ImapError::Invalid {
            what: "mailbox name",
            reason: "must be 1 to 1024 printable ASCII characters",
        });
    }
    let mut q = String::with_capacity(name.len() + 2);
    q.push('"');
    for c in name.chars() {
        if c == '"' || c == '\\' {
            q.push('\\');
        }
        q.push(c);
    }
    q.push('"');
    Ok(q)
}

async fn within<T>(limit: Duration, f: impl Future<Output = T>) -> Result<T, ImapError> {
    tokio::time::timeout(limit, f)
        .await
        .map_err(|_| ImapError::Timeout(limit))
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// One server response: its text with each literal replaced by a NUL byte
/// (NUL never appears in IMAP text), and the literals in order.
#[derive(Debug, Default, PartialEq, Eq)]
struct Response {
    text: String,
    literals: Vec<Vec<u8>>,
}

impl Response {
    /// Index of the literal that directly follows `item ` (e.g. `BODY[] `) in the
    /// text, if any.
    fn literal_index_after(&self, item: &str) -> Option<usize> {
        let marker = format!("{item} \0");
        let at = self.text.find(&marker)?;
        let index = self.text[..at].matches('\0').count();
        (index < self.literals.len()).then_some(index)
    }
}

struct Conn {
    r: BufReader<tokio::io::ReadHalf<Box<dyn Stream>>>,
    w: tokio::io::WriteHalf<Box<dyn Stream>>,
    /// Bytes still allowed before the current command's tagged response;
    /// reset by each [`Conn::send`].
    budget: usize,
}

impl Conn {
    fn new(stream: Box<dyn Stream>) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            r: BufReader::new(r),
            w,
            budget: MAX_COMMAND_BYTES,
        }
    }

    async fn send(&mut self, line: &[u8]) -> Result<(), ImapError> {
        self.budget = MAX_COMMAND_BYTES;
        self.w.write_all(line).await?;
        self.w.flush().await?;
        Ok(())
    }

    /// Reads one CRLF-terminated line, without the CRLF, refusing lines
    /// over [`MAX_LINE`].
    async fn line(&mut self) -> Result<Vec<u8>, ImapError> {
        let mut buf = Vec::new();
        let limit = (MAX_LINE + 2).min(self.budget);
        let n = (&mut self.r)
            .take(limit as u64)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 && limit > 0 {
            return Err(ImapError::Closed);
        }
        self.budget -= n;
        if !buf.ends_with(b"\n") {
            return Err(if n == limit && self.budget == 0 {
                over_budget()
            } else if buf.len() > MAX_LINE {
                ImapError::Protocol("response line too long".into())
            } else {
                ImapError::Closed
            });
        }
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        Ok(buf)
    }

    /// Reads one whole response, following any literals it announces.
    async fn response(&mut self) -> Result<Response, ImapError> {
        let mut resp = Response::default();
        loop {
            let line = self.line().await?;
            match literal_len(&line) {
                Some((head, len)) => {
                    if len > MAX_LITERAL {
                        return Err(ImapError::Protocol(format!(
                            "literal of {len} bytes is over the {MAX_LITERAL}-byte limit"
                        )));
                    }
                    if len > self.budget {
                        return Err(over_budget());
                    }
                    self.budget -= len;
                    resp.text.push_str(&text(head));
                    resp.text.push('\0');
                    let mut lit = vec![0; len];
                    self.r.read_exact(&mut lit).await?;
                    resp.literals.push(lit);
                }
                None => {
                    resp.text.push_str(&text(&line));
                    return Ok(resp);
                }
            }
        }
    }
}

fn over_budget() -> ImapError {
    ImapError::Protocol(format!(
        "response over the {MAX_COMMAND_BYTES}-byte limit for one command"
    ))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).replace('\0', "\u{FFFD}")
}

/// If `line` ends with a literal announcement `{n}`, the text before it and
/// `n`.
fn literal_len(line: &[u8]) -> Option<(&[u8], usize)> {
    let body = line.strip_suffix(b"}")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let digits = &body[open + 1..];
    if digits.is_empty() || digits.len() > 10 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = std::str::from_utf8(digits).ok()?.parse().ok()?;
    Some((&line[..open], n))
}

/// What `EXAMINE` reported about a mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxStatus {
    /// `UIDVALIDITY`: UIDs are only comparable while this is unchanged.
    pub uid_validity: u32,
    /// Number of messages when the mailbox was opened (a snapshot).
    pub exists: u32,
}

/// A logged-in connection for one mailbox owner.
pub struct ImapSession {
    conn: Conn,
    timeout: Duration,
    next_tag: u32,
    selected: Option<MailboxStatus>,
    /// Also set while a command is in flight, so a call cancelled by its
    /// caller leaves the session broken. Set by any error other than a
    /// clean tagged NO or BAD: a timeout,
    /// I/O or protocol error can leave unread bytes (say, the rest of a
    /// message body) on the connection, and reading on would take text the
    /// message's sender wrote for server responses. A broken session sends
    /// nothing more and answers every call with [`ImapError::Broken`].
    broken: bool,
}

impl fmt::Debug for ImapSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapSession")
            .field("selected", &self.selected)
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

/// Outcome of a tagged command: untagged responses and the tagged text.
struct Done {
    untagged: Vec<Response>,
}

impl ImapSession {
    fn tag(&mut self) -> String {
        self.next_tag += 1;
        format!("w{}", self.next_tag)
    }

    async fn greeting(&mut self) -> Result<(), ImapError> {
        let r = within(self.timeout, self.conn.response()).await??;
        check_untagged(&r)?;
        if r.text.starts_with("* OK") {
            Ok(())
        } else {
            Err(ImapError::Protocol(format!(
                "unexpected greeting: {}",
                clip(&r.text)
            )))
        }
    }

    async fn authenticate(
        &mut self,
        user: &str,
        master: &str,
        password: &Secret,
    ) -> Result<(), ImapError> {
        let tag = self.tag();
        let timeout = self.timeout;
        // Wiped when dropped, also when a timeout or error returns early.
        let ir = auth_plain_line(user, master, password);
        // Without SASL-IR: wait for the `+` continuation, which every IMAP
        // server sends, then the credentials.
        let result = within(timeout, async {
            self.conn
                .send(format!("{tag} AUTHENTICATE PLAIN\r\n").as_bytes())
                .await?;
            loop {
                let r = self.conn.response().await?;
                if r.text.starts_with('+') {
                    self.conn.send(ir.as_bytes()).await?;
                    break;
                }
                if r.text.starts_with(&format!("{tag} ")) {
                    return Ok(Err(r));
                }
                check_untagged(&r)?;
            }
            self.finish(&tag).await
        })
        .await?;
        match result? {
            Ok(_) => Ok(()),
            Err(r) => Err(ImapError::LoginRefused {
                user: user.to_owned(),
                text: clip(status_text(&r.text, &tag)),
            }),
        }
    }

    /// Reads to the tagged response of `tag`: `Ok(Ok(..))` for OK,
    /// `Ok(Err(tagged))` for NO or BAD.
    async fn finish(&mut self, tag: &str) -> Result<Result<Done, Response>, ImapError> {
        let prefix = format!("{tag} ");
        let mut untagged = Vec::new();
        loop {
            let r = self.conn.response().await?;
            if let Some(rest) = r.text.strip_prefix(&prefix) {
                return Ok(if rest.starts_with("OK") {
                    Ok(Done { untagged })
                } else {
                    Err(r)
                });
            }
            if r.text.starts_with('+') {
                return Err(ImapError::Protocol(
                    "unexpected continuation request".into(),
                ));
            }
            check_untagged(&r)?;
            untagged.push(r);
        }
    }

    /// Marks the session broken on any error that is not a clean refusal.
    fn guard<T>(&mut self, result: Result<T, ImapError>) -> Result<T, ImapError> {
        if let Err(e) = &result
            && !matches!(
                e,
                ImapError::Refused { .. }
                    | ImapError::LoginRefused { .. }
                    | ImapError::Invalid { .. }
            )
        {
            self.broken = true;
            self.selected = None;
        }
        result
    }

    async fn command(&mut self, name: &'static str, args: &str) -> Result<Done, ImapError> {
        if self.broken {
            return Err(ImapError::Broken);
        }
        // Broken until the command finishes: if the caller drops this
        // future mid-response (an outer timeout, `select!`, an abort), the
        // flag stays set and the leftover bytes are never read as replies.
        self.broken = true;
        let result = self.command_inner(name, args).await;
        self.broken = false;
        self.guard(result)
    }

    async fn command_inner(&mut self, name: &'static str, args: &str) -> Result<Done, ImapError> {
        let tag = self.tag();
        let line = if args.is_empty() {
            format!("{tag} {name}\r\n")
        } else {
            format!("{tag} {name} {args}\r\n")
        };
        let timeout = self.timeout;
        let result = within(timeout, async {
            self.conn.send(line.as_bytes()).await?;
            self.finish(&tag).await
        })
        .await??;
        result.map_err(|r| ImapError::Refused {
            command: name,
            text: clip(status_text(&r.text, &tag)),
        })
    }

    /// Opens `mailbox` read only (`EXAMINE`): the Wharf never changes
    /// flags in this slice.
    pub async fn examine(&mut self, mailbox: &str) -> Result<MailboxStatus, ImapError> {
        let quoted = quote_mailbox(mailbox)?;
        self.selected = None;
        let done = self.command("EXAMINE", &quoted).await?;
        let mut uid_validity = None;
        let mut exists = None;
        for r in &done.untagged {
            if let Some(v) = r
                .text
                .strip_prefix("* OK [UIDVALIDITY ")
                .and_then(|t| t.split(']').next())
            {
                uid_validity = v.parse().ok();
            } else if let Some(n) = r
                .text
                .strip_prefix("* ")
                .and_then(|t| t.strip_suffix(" EXISTS"))
            {
                exists = n.parse().ok();
            }
        }
        let status = match (uid_validity, exists) {
            (Some(uid_validity), Some(exists)) => MailboxStatus {
                uid_validity,
                exists,
            },
            _ => {
                return self.guard(Err(ImapError::Protocol(
                    "EXAMINE gave no UIDVALIDITY or no EXISTS".into(),
                )));
            }
        };
        self.selected = Some(status);
        Ok(status)
    }

    fn selected(&self) -> Result<MailboxStatus, ImapError> {
        if self.broken {
            return Err(ImapError::Broken);
        }
        self.selected.ok_or(ImapError::Invalid {
            what: "state",
            reason: "no mailbox is open; call examine first",
        })
    }

    /// The UIDs of every message in the open mailbox, ascending.
    pub async fn uids(&mut self) -> Result<Vec<u32>, ImapError> {
        // Always asked: `exists` from EXAMINE is a snapshot, and mail can
        // arrive while the session is open.
        self.selected()?;
        let done = self.command("UID FETCH", "1:* (UID)").await?;
        let mut uids: Vec<u32> = done.untagged.iter().filter_map(fetch_uid).collect();
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    /// The highest UID in the open mailbox, 0 if it was empty when it was
    /// opened.
    pub async fn highest_uid(&mut self) -> Result<u32, ImapError> {
        // `*` names no message in an empty mailbox, and a server may refuse it.
        if self.selected()?.exists == 0 {
            return Ok(0);
        }
        let done = self.command("UID FETCH", "* (UID)").await?;
        Ok(done
            .untagged
            .iter()
            .filter_map(fetch_uid)
            .max()
            .unwrap_or(0))
    }

    /// The UIDs above `uid` in the open mailbox, ascending: the mail filed
    /// since the one with `uid`.
    pub async fn uids_above(&mut self, uid: u32) -> Result<Vec<u32>, ImapError> {
        self.selected()?;
        let Some(first) = uid.checked_add(1) else {
            return Ok(Vec::new());
        };
        let done = self
            .command("UID FETCH", &format!("{first}:* (UID)"))
            .await?;
        let mut uids: Vec<u32> = done.untagged.iter().filter_map(fetch_uid).collect();
        // `n:*` always names the last message, also when its UID is below n
        // (RFC 9051 section 9, `seq-range`).
        uids.retain(|found| *found > uid);
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    /// The UIDs of the messages in the open mailbox whose internal date (when
    /// mailcow filed them) is on or after `since`, ascending (`UID SEARCH
    /// SINCE`). IMAP compares dates only, ignoring the time and the time zone
    /// (RFC 9051 section 6.4.4), and the server reads the date in its own
    /// time zone: a caller that wants "the last N days" passes a date one day
    /// earlier than the UTC start and gets up to two days more, never less.
    ///
    /// A `SEARCH` answer is one line, so the search runs in slices of 4,096
    /// messages by sequence number, up to the count `EXAMINE` reported: each
    /// answer stays under the 64 KiB line limit however large the mailbox.
    /// Messages filed after the `EXAMINE` are not searched.
    ///
    /// An expunge by another session renumbers the messages after it, but
    /// the server renumbers this session's messages only when it sends the
    /// `EXPUNGE` (RFC 9051 section 7.5.1). Each `* n EXPUNGE` in an answer
    /// moves the next slice's start and the end down by one when `n` is
    /// below them, so no message is skipped however many are expunged.
    pub async fn uids_since(&mut self, since: time::Date) -> Result<Vec<u32>, ImapError> {
        let status = self.selected()?;
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let month = MONTHS[usize::from(u8::from(since.month())) - 1];
        let date = format!("{}-{month}-{:04}", since.day(), since.year());
        let mut uids = Vec::new();
        // Sequence numbers in this session's current numbering.
        let mut end = status.exists;
        let mut first = 1_u32;
        while first <= end {
            let last = first.saturating_add(SEARCH_SLICE - 1).min(end);
            let done = self
                .command("UID SEARCH", &format!("{first}:{last} SINCE {date}"))
                .await?;
            // The first message not searched yet, renumbered below.
            let mut next = last + 1;
            for r in &done.untagged {
                if let Some(n) = expunged(&r.text) {
                    if n < next {
                        next -= 1;
                    }
                    if n <= end {
                        end -= 1;
                    }
                    continue;
                }
                let Some(rest) = r.text.strip_prefix("* SEARCH") else {
                    continue;
                };
                for w in rest.split_ascii_whitespace() {
                    match w.parse::<u32>() {
                        Ok(u) if u > 0 => uids.push(u),
                        _ => {
                            return self.guard(Err(ImapError::Protocol(
                                "SEARCH answer holds something other than UIDs".into(),
                            )));
                        }
                    }
                }
            }
            first = next;
        }
        uids.sort_unstable();
        uids.dedup();
        Ok(uids)
    }

    /// The raw message with `uid` in the open mailbox, or `None` if there
    /// is none. Uses `BODY.PEEK[]`, so the message stays unread.
    pub async fn fetch(&mut self, uid: u32) -> Result<Option<Vec<u8>>, ImapError> {
        self.selected()?;
        if uid == 0 {
            return Err(ImapError::Invalid {
                what: "UID",
                reason: "UIDs start at 1",
            });
        }
        let done = self
            .command("UID FETCH", &format!("{uid} (UID BODY.PEEK[])"))
            .await?;
        for mut r in done.untagged {
            if fetch_uid(&r) != Some(uid) {
                continue;
            }
            if let Some(index) = r.literal_index_after("BODY[]") {
                return Ok(Some(r.literals.swap_remove(index)));
            }
        }
        Ok(None)
    }

    /// Ends the session politely. Dropping the session also closes it.
    pub async fn logout(mut self) -> Result<(), ImapError> {
        if self.broken {
            // Nothing more is sent on a broken connection; dropping it closes it.
            return Ok(());
        }
        let tag = self.tag();
        let timeout = self.timeout;
        within(timeout, async {
            self.conn
                .send(format!("{tag} LOGOUT\r\n").as_bytes())
                .await?;
            loop {
                let r = match self.conn.response().await {
                    Ok(r) => r,
                    Err(ImapError::Closed) => return Ok(()),
                    Err(e) => return Err(e),
                };
                if r.text.starts_with(&format!("{tag} ")) {
                    return Ok(());
                }
            }
        })
        .await?
    }
}

/// An untagged `* BYE` ends the session: report it rather than wait.
fn check_untagged(r: &Response) -> Result<(), ImapError> {
    if r.text.starts_with("* BYE") {
        Err(ImapError::Bye(clip(&r.text)))
    } else {
        Ok(())
    }
}

/// The sequence number in a `* n EXPUNGE` response.
fn expunged(text: &str) -> Option<u32> {
    text.strip_prefix("* ")?
        .strip_suffix(" EXPUNGE")?
        .parse()
        .ok()
        .filter(|n| *n > 0)
}

/// The UID in an untagged `* n FETCH (... UID u ...)` response.
fn fetch_uid(r: &Response) -> Option<u32> {
    let rest = r.text.strip_prefix("* ")?;
    let (seq, rest) = rest.split_once(' ')?;
    seq.parse::<u32>().ok()?;
    let items = rest.strip_prefix("FETCH (")?;
    let mut words = items.split([' ', '(', ')']);
    while let Some(w) = words.next() {
        if w.eq_ignore_ascii_case("UID") {
            return words.next()?.parse().ok();
        }
    }
    None
}

fn status_text<'a>(tagged: &'a str, tag: &str) -> &'a str {
    tagged
        .strip_prefix(tag)
        .map(str::trim_start)
        .unwrap_or(tagged)
}

/// Server text for an error: printable, at most [`MAX_ERROR_TEXT`] chars.
fn clip(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_TEXT)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_announcements() {
        assert_eq!(
            literal_len(b"* 1 FETCH (UID 1 BODY[] {12}"),
            Some((&b"* 1 FETCH (UID 1 BODY[] "[..], 12))
        );
        assert_eq!(literal_len(b"* OK done"), None);
        assert_eq!(literal_len(b"* OK {}"), None);
        assert_eq!(literal_len(b"* OK {12a}"), None);
        assert_eq!(literal_len(b"* OK {99999999999}"), None);
    }

    #[test]
    fn fetch_responses() {
        let r = Response {
            text: "* 3 FETCH (UID 7 RFC822.SIZE 5 BODY[] \0)".into(),
            literals: vec![b"hello".to_vec()],
        };
        assert_eq!(fetch_uid(&r), Some(7));
        assert_eq!(r.literal_index_after("BODY[]"), Some(0));
        assert_eq!(r.literal_index_after("BODY[TEXT]"), None);
        let r = Response {
            text: "* 3 FETCH (FLAGS (\\Seen) UID 9)".into(),
            literals: vec![],
        };
        assert_eq!(fetch_uid(&r), Some(9));
        let r = Response {
            text: "* 3 FETCH (FLAGS (\\Seen))".into(),
            literals: vec![],
        };
        assert_eq!(fetch_uid(&r), None, "unsolicited flag update");
        let r = Response {
            text: "* 3 EXISTS".into(),
            literals: vec![],
        };
        assert_eq!(fetch_uid(&r), None);
    }

    #[test]
    fn users_and_mailboxes() {
        assert!(check_user("alice@example.org").is_ok());
        for bad in ["", "a b", "alice*wharf", "a\r\nb", &"x".repeat(256)] {
            assert!(check_user(bad).is_err(), "{bad:?}");
        }
        assert_eq!(quote_mailbox("INBOX").unwrap(), "\"INBOX\"");
        assert_eq!(quote_mailbox(r#"a"b\c"#).unwrap(), r#""a\"b\\c""#);
        for bad in ["", "a\r\nb", "Entwürfe"] {
            assert!(quote_mailbox(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn one_command_has_a_byte_budget() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut conn = Conn::new(Box::new(client));
        conn.budget = 100;
        // Two literals, each small, together over the budget.
        let mut resp = b"* 1 FETCH (BODY[1] {40}\r\n".to_vec();
        resp.extend_from_slice(&[b'a'; 40]);
        resp.extend_from_slice(b" BODY[2] {40}\r\n");
        resp.extend_from_slice(&[b'b'; 40]);
        resp.extend_from_slice(b")\r\n");
        server.write_all(&resp).await.unwrap();
        let err = conn.response().await.unwrap_err();
        assert!(
            matches!(&err, ImapError::Protocol(t) if t.contains("limit for one command")),
            "{err:?}"
        );
        // Sending the next command restores the full budget.
        conn.send(b"w2 NOOP\r\n").await.unwrap();
        assert_eq!(conn.budget, MAX_COMMAND_BYTES);
    }

    #[test]
    fn secret_and_errors_stay_quiet() {
        let s = Secret::new("hunter2");
        assert!(!format!("{s:?}").contains("hunter2"));
        assert_eq!(clip("a\r\nb"), "a  b");
        assert_eq!(clip(&"y".repeat(500)).len(), MAX_ERROR_TEXT);
    }

    /// Forgejo server #24: the credentials line is right, and built without
    /// a reallocation that would leave an unwiped copy behind.
    #[test]
    fn auth_line_is_sized_exactly() {
        for pw in ["p", "hunter2", &"x".repeat(1000)] {
            let s = Secret::new(pw);
            assert_eq!(s.capacity(), pw.len());
            let line = auth_plain_line("alice@example.org", "wharf-master", &s);
            assert_eq!(line.capacity(), line.len(), "{pw}");
            let b64 = line.strip_suffix("\r\n").unwrap();
            let plain = B64.decode(b64).unwrap();
            assert_eq!(
                plain,
                [b"alice@example.org\0wharf-master\0", pw.as_bytes()].concat()
            );
        }
    }
}
