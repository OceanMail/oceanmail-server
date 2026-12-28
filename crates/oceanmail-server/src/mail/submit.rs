//! Send Internet-bound mail to mailcow by authenticated SMTP submission
//! (server #39, ADR-027: mailcow is the Wharf's mail edge, so it signs and
//! relays outbound mail; the Wharf only submits).
//!
//! The Wharf logs in as one dedicated relay account with `AUTH PLAIN`. The
//! relay password is a Server key (Q25: lab only on disk), read from an
//! owner-only file, kept out of `Debug` and error text, and sent only inside
//! TLS: implicit TLS (port 465) or STARTTLS (port 587, required: a server
//! that does not offer it is refused, never used in clear). Plaintext is
//! allowed only to a literal loopback IP address (checked in
//! `crate::config`).
//!
//! [`Submitter::submit`] makes one attempt and reports each recipient as
//! accepted, rejected (5xx) or deferred (4xx), at RCPT or at DATA: a DATA
//! failure covers only the recipients RCPT took. [`Submitter::submit_with_retry`]
//! retries deferred recipients and temporary failures with exponential
//! backoff and returns an [`Outcome`] the caller records: permanent failures
//! belong to the sender, set-up failures (relay login refused, no STARTTLS,
//! bad certificate) to the operator, and neither is retried.
//!
//! The reply to the end of the data gets its own, longer limit
//! (RFC 5321 4.5.3.2.6: 10 minutes, or the command timeout if that is
//! longer). If it still does not come, mailcow may have the message, so
//! those recipients are reported as [`FailureClass::Unknown`] and never
//! resent automatically: a resend could deliver the message twice.
//!
//! The outbound queue (`super::outbound`, Forgejo server #19) calls
//! [`Submitter::submit_with_retry`] for one attempt at a time, so each
//! result is stored before the next attempt. The client is small on
//! purpose: one session per attempt, a limit on every read, a timeout on
//! every step. It is not a general SMTP library.
//!
//! The relay password, the file buffer it is read from and the `AUTH PLAIN`
//! line built from it are zeroized when dropped, on every path, timeouts and
//! errors included (server #101). Copies that the TLS library or the kernel
//! make on the way out are not covered.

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

use crate::config::{MailcowSmtpConfig, MailcowSmtpTls};
use crate::keyfile::{self, Secret};

/// Longest reply line the client accepts (RFC 5321 says 512; mailcow's
/// Postfix stays well inside this).
const MAX_LINE: usize = 4096;
/// Most lines in one multi-line reply.
const MAX_REPLY_LINES: usize = 100;
/// Most server text kept in an error or a failure.
const MAX_TEXT: usize = 300;
/// Most recipients in one submission (Postfix's default
/// `smtpd_recipient_limit` is 1000).
pub const MAX_RECIPIENTS: usize = 1000;
/// The least time to wait for the reply to the end of the data
/// (RFC 5321 4.5.3.2.6).
pub const FINAL_REPLY_MIN: Duration = Duration::from_secs(10 * 60);

/// One SMTP reply: the code and the text of its lines, joined by spaces and
/// cut to a few hundred bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

impl Reply {
    pub fn is_positive(&self) -> bool {
        (200..400).contains(&self.code)
    }
    pub fn is_temporary(&self) -> bool {
        (400..500).contains(&self.code)
    }
}

impl fmt::Display for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code, self.text)
    }
}

/// How a failure is handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureClass {
    /// Try again later (4xx, network trouble, timeout).
    Temporary,
    /// The message or recipient was refused for good (5xx on MAIL, RCPT or
    /// DATA, or a message the client cannot send): record it for the sender.
    Permanent,
    /// The Server's own set-up is wrong (relay login refused, no STARTTLS,
    /// no 8BITMIME for a message with 8-bit data, TLS or credential file
    /// trouble). Not the sender's fault and not fixed by retrying: keep the
    /// message and tell the operator.
    Setup,
    /// The whole message was sent but no reply to its end came: mailcow may
    /// already have it. Not resent automatically, since that could deliver
    /// it twice: keep the message and tell the operator.
    Unknown,
}

#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    #[error("mailcow SMTP relay password file {path}: {source}")]
    PasswordFile { path: String, source: io::Error },
    #[error("mailcow SMTP relay password file {0} is empty or holds more than one line")]
    PasswordFormat(String),
    #[error("mailcow SMTP CA file {path}: {reason}")]
    CaFile { path: String, reason: String },
    #[error("mailcow SMTP: {0}")]
    Io(#[from] io::Error),
    #[error("mailcow SMTP: TLS: {0}")]
    Tls(String),
    #[error("mailcow SMTP: timed out after {0:?}")]
    Timeout(Duration),
    #[error("mailcow SMTP: connection closed")]
    Closed,
    #[error("mailcow SMTP: protocol error: {0}")]
    Protocol(String),
    #[error("mailcow SMTP: server does not offer {0}")]
    Missing(&'static str),
    #[error("mailcow SMTP: relay login for {user:?} refused: {reply}")]
    LoginRefused { user: String, reply: Reply },
    #[error("mailcow SMTP: {stage} refused: {reply}")]
    Refused { stage: &'static str, reply: Reply },
    #[error("mailcow SMTP: message is {size} bytes; the server takes at most {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("mailcow SMTP: invalid {what}: {reason}")]
    Invalid {
        what: &'static str,
        reason: &'static str,
    },
}

impl SubmitError {
    pub fn class(&self) -> FailureClass {
        match self {
            Self::Io(_) | Self::Timeout(_) | Self::Closed | Self::Protocol(_) => {
                FailureClass::Temporary
            }
            Self::PasswordFile { .. }
            | Self::PasswordFormat(_)
            | Self::CaFile { .. }
            | Self::Tls(_)
            | Self::Missing(_) => FailureClass::Setup,
            Self::LoginRefused { reply, .. } if reply.is_temporary() => FailureClass::Temporary,
            Self::LoginRefused { .. } => FailureClass::Setup,
            // Only the message's own commands can refuse it for good. A 5xx
            // to the greeting, EHLO or STARTTLS is about the session.
            Self::Refused { stage, reply } => {
                if reply.is_temporary() {
                    FailureClass::Temporary
                } else if matches!(*stage, "MAIL" | "DATA") {
                    FailureClass::Permanent
                } else {
                    FailureClass::Setup
                }
            }
            Self::TooLarge { .. } | Self::Invalid { .. } => FailureClass::Permanent,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsMode {
    Off,
    Implicit,
    StartTls,
}

/// Sender and recipients of one message. Addresses are bare
/// (`alice@example.org`, no angle brackets) and ASCII: SMTPUTF8 is not
/// handled in this slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub from: String,
    pub to: Vec<String>,
}

/// What one submission attempt did with each recipient.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Submission {
    /// mailcow took the message for these.
    pub accepted: Vec<String>,
    /// Refused for good (5xx): at RCPT, or at DATA for the recipients RCPT
    /// took.
    pub rejected: Vec<(String, Reply)>,
    /// Refused for now (4xx): at RCPT, or at DATA for the recipients RCPT
    /// took. Try again.
    pub deferred: Vec<(String, Reply)>,
    /// Taken at RCPT, but the session failed without a reply before the end
    /// of the data was sent (connection lost, timeout): nothing was
    /// delivered. Try again.
    pub interrupted: Vec<(String, Failure)>,
    /// Taken at RCPT and the whole message was sent, but no reply to its end
    /// came ([`FailureClass::Unknown`]). Do not resend automatically.
    pub unknown: Vec<(String, Failure)>,
}

/// Backoff for [`Submitter::submit_with_retry`]: `first_delay`, doubling up
/// to `max_delay`, for at most `max_attempts` attempts in all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub first_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            first_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(15 * 60),
        }
    }
}

/// Why a recipient was not delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub class: FailureClass,
    /// The server's reply, when the failure was one.
    pub reply: Option<Reply>,
    /// Short text for the sender's record or the operator's log. Never
    /// holds the relay password.
    pub text: String,
}

impl Failure {
    fn from_reply(class: FailureClass, reply: Reply) -> Self {
        Self {
            class,
            text: reply.to_string(),
            reply: Some(reply),
        }
    }

    fn from_error(e: &SubmitError) -> Self {
        let reply = match e {
            SubmitError::Refused { reply, .. } | SubmitError::LoginRefused { reply, .. } => {
                Some(reply.clone())
            }
            _ => None,
        };
        Self {
            class: e.class(),
            reply,
            text: cut(&e.to_string()),
        }
    }
}

/// The end of [`Submitter::submit_with_retry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// mailcow accepted the message for these.
    pub delivered: Vec<String>,
    /// Refused for good: record each for the sender.
    pub failed: Vec<(String, Failure)>,
    /// Not delivered yet. Keep the message and check `Failure::class`:
    /// `Temporary` (still failing after the last attempt) may be tried again
    /// later, `Setup` waits for the operator, and `Unknown` must not be
    /// resent blindly, since mailcow may already have it.
    pub pending: Vec<(String, Failure)>,
    /// Attempts made.
    pub attempts: u32,
}

/// A loaded submission client: settings, relay password and TLS trust.
/// Cheap to clone; opens one connection per attempt.
#[derive(Clone)]
pub struct Submitter {
    host: String,
    port: u16,
    user: String,
    password: Secret,
    mode: TlsMode,
    tls: Option<tokio_rustls::TlsConnector>,
    timeout: Duration,
    /// Limit on the reply to the end of the data.
    final_reply_timeout: Duration,
    helo: String,
}

impl fmt::Debug for Submitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Submitter")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &self.password)
            .field("tls", &self.mode)
            .field("timeout", &self.timeout)
            .field("final_reply_timeout", &self.final_reply_timeout)
            .field("helo", &self.helo)
            .finish()
    }
}

impl Submitter {
    /// Loads the relay password (owner-only file) and the CA file named by
    /// `config`. Fails closed: a loose file mode, an empty password or a CA
    /// file without certificates is an error.
    pub fn from_config(config: &MailcowSmtpConfig) -> Result<Self, SubmitError> {
        let password = load_password(&config.password_file)?;
        let (mode, tls) = match &config.tls {
            MailcowSmtpTls::Off => (TlsMode::Off, None),
            MailcowSmtpTls::Implicit { ca_file } => {
                (TlsMode::Implicit, Some(tls_connector(ca_file)?))
            }
            MailcowSmtpTls::StartTls { ca_file } => {
                (TlsMode::StartTls, Some(tls_connector(ca_file)?))
            }
        };
        Ok(Self {
            host: config.host.clone(),
            port: config.port,
            user: config.user.clone(),
            password,
            mode,
            tls,
            timeout: config.timeout,
            final_reply_timeout: config.timeout.max(FINAL_REPLY_MIN),
            helo: config.helo.clone(),
        })
    }

    /// Sets the limit on the reply to the end of the data, by default
    /// [`FINAL_REPLY_MIN`] or the command timeout if that is longer. Keep it
    /// long: when it runs out the outcome is unknown and the message is not
    /// resent.
    pub fn with_final_reply_timeout(mut self, limit: Duration) -> Self {
        self.final_reply_timeout = limit;
        self
    }

    /// One attempt: connect, log in, send the message to every recipient
    /// mailcow accepts. An `Err` means nothing was sent and applies to every
    /// recipient; [`SubmitError::class`] says how to treat it. A failure
    /// after the recipients are known is reported per recipient in the
    /// [`Submission`].
    pub async fn submit(
        &self,
        envelope: &Envelope,
        data: &[u8],
    ) -> Result<Submission, SubmitError> {
        check_address(&envelope.from, "sender")?;
        if envelope.to.is_empty() || envelope.to.len() > MAX_RECIPIENTS {
            return Err(SubmitError::Invalid {
                what: "recipients",
                reason: "expected 1 to 1000",
            });
        }
        for to in &envelope.to {
            check_address(to, "recipient")?;
        }
        let (body, size) = encode_data(data);
        let eight_bit = data.iter().any(|b| *b >= 0x80);

        let mut s = self.connect().await?;
        let result = s.transaction(envelope, &body, size, eight_bit).await;
        // Best effort: the outcome is already known.
        if !s.broken {
            let _ = s.command("QUIT").await;
        }
        result
    }

    /// Connects and logs in, then quits without sending anything: shows
    /// that the relay login works (`oceanmail-server check`).
    pub async fn check_login(&self) -> Result<(), SubmitError> {
        let mut s = self.connect().await?;
        if !s.broken {
            let _ = s.command("QUIT").await;
        }
        Ok(())
    }

    /// Submits with retries: deferred recipients and temporary failures are
    /// tried again after `policy`'s backoff, up to its attempt limit.
    /// Permanent, set-up and unknown failures end the loop for the
    /// recipients they cover.
    pub async fn submit_with_retry(
        &self,
        envelope: &Envelope,
        data: &[u8],
        policy: RetryPolicy,
    ) -> Outcome {
        let mut out = Outcome::default();
        let mut remaining: Vec<(String, Option<Failure>)> =
            envelope.to.iter().map(|t| (t.clone(), None)).collect();
        let mut delay = policy.first_delay;
        while !remaining.is_empty() && out.attempts < policy.max_attempts.max(1) {
            if out.attempts > 0 {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(policy.max_delay);
            }
            out.attempts += 1;
            let attempt = Envelope {
                from: envelope.from.clone(),
                to: remaining.iter().map(|(t, _)| t.clone()).collect(),
            };
            match self.submit(&attempt, data).await {
                Ok(s) => {
                    out.delivered.extend(s.accepted);
                    for (to, reply) in s.rejected {
                        out.failed
                            .push((to, Failure::from_reply(FailureClass::Permanent, reply)));
                    }
                    out.pending.extend(s.unknown);
                    remaining = s
                        .deferred
                        .into_iter()
                        .map(|(to, r)| (to, Some(Failure::from_reply(FailureClass::Temporary, r))))
                        .chain(s.interrupted.into_iter().map(|(to, f)| {
                            // Only failures before the end of the data
                            // land here, and those are all temporary.
                            debug_assert_eq!(f.class, FailureClass::Temporary, "{}", f.text);
                            (to, Some(f))
                        }))
                        .collect();
                }
                Err(e) => {
                    let f = Failure::from_error(&e);
                    match f.class {
                        FailureClass::Temporary => {
                            for (_, last) in &mut remaining {
                                *last = Some(f.clone());
                            }
                        }
                        FailureClass::Permanent => {
                            out.failed
                                .extend(remaining.drain(..).map(|(to, _)| (to, f.clone())));
                        }
                        FailureClass::Setup | FailureClass::Unknown => {
                            out.pending
                                .extend(remaining.drain(..).map(|(to, _)| (to, f.clone())));
                        }
                    }
                }
            }
        }
        out.pending.extend(remaining.into_iter().map(|(to, last)| {
            let f = last.unwrap_or(Failure {
                class: FailureClass::Temporary,
                reply: None,
                text: "not attempted".into(),
            });
            (to, f)
        }));
        out
    }

    async fn connect(&self) -> Result<Session, SubmitError> {
        let tcp = within(
            self.timeout,
            TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await??;
        let stream: Box<dyn Stream> = match self.mode {
            TlsMode::Implicit => self.wrap_tls(Box::new(tcp)).await?,
            TlsMode::Off | TlsMode::StartTls => Box::new(tcp),
        };
        let mut s = Session {
            conn: BufReader::new(stream),
            timeout: self.timeout,
            final_reply_timeout: self.final_reply_timeout,
            broken: false,
            caps: Caps::default(),
        };
        let greeting = s.reply().await?;
        if greeting.code != 220 {
            s.broken = true;
            return Err(SubmitError::Refused {
                stage: "greeting",
                reply: greeting,
            });
        }
        s.ehlo(&self.helo).await?;
        if self.mode == TlsMode::StartTls {
            if !s.caps.starttls {
                return Err(SubmitError::Missing("STARTTLS"));
            }
            let r = s.command("STARTTLS").await?;
            if r.code != 220 {
                return Err(SubmitError::Refused {
                    stage: "STARTTLS",
                    reply: r,
                });
            }
            // Anything the server sent after its 220 arrived in clear and
            // could have been injected: refuse it (CVE-2011-0411 class).
            if !s.conn.buffer().is_empty() {
                return Err(SubmitError::Protocol(
                    "data after the STARTTLS reply, before the TLS handshake".into(),
                ));
            }
            let plain = std::mem::replace(&mut s.conn, BufReader::new(Box::new(Empty)));
            s.conn = BufReader::new(self.wrap_tls(plain.into_inner()).await?);
            // Forget what was learned in clear and ask again.
            s.caps = Caps::default();
            s.ehlo(&self.helo).await?;
        }
        if !s.caps.auth_plain {
            return Err(SubmitError::Missing("AUTH PLAIN"));
        }
        // Wiped when dropped, also when a timeout or error returns early.
        let line = auth_plain_line(&self.user, &self.password);
        s.write(line.as_bytes()).await?;
        let r = s.reply().await?;
        if r.code != 235 {
            return Err(SubmitError::LoginRefused {
                user: self.user.clone(),
                reply: r,
            });
        }
        Ok(s)
    }

    async fn wrap_tls(&self, stream: Box<dyn Stream>) -> Result<Box<dyn Stream>, SubmitError> {
        let connector = self
            .tls
            .as_ref()
            .expect("a TLS mode always has a connector");
        let name =
            ServerName::try_from(self.host.clone()).map_err(|e| SubmitError::Tls(e.to_string()))?;
        let tls = within(self.timeout, connector.connect(name, stream))
            .await?
            .map_err(handshake_error)?;
        Ok(Box::new(tls))
    }
}

/// A handshake failure is a set-up failure ([`SubmitError::Tls`]) only when
/// TLS itself refused (untrusted certificate, wrong name, an alert, a peer
/// that does not speak TLS). A connection dropped or reset mid-handshake is
/// network trouble, worth another try.
fn handshake_error(e: io::Error) -> SubmitError {
    if e.get_ref().is_some_and(|inner| inner.is::<rustls::Error>()) {
        SubmitError::Tls(e.to_string())
    } else {
        SubmitError::Io(e)
    }
}

/// How the data stage of one transaction ended.
enum DataEnd {
    /// 250 to the end of the data.
    Accepted,
    /// A 4xx or 5xx to `DATA` or to the end of the data.
    Refused(Reply),
    /// Failed before the end of the data was sent: nothing delivered.
    Interrupted(SubmitError),
    /// The whole message was sent but no usable reply to its end came.
    Unknown(SubmitError),
}

#[derive(Debug, Default)]
struct Caps {
    starttls: bool,
    auth_plain: bool,
    eight_bit_mime: bool,
    /// `SIZE` limit; `None` when not advertised or `0` (no limit).
    size: Option<usize>,
}

struct Session {
    conn: BufReader<Box<dyn Stream>>,
    timeout: Duration,
    final_reply_timeout: Duration,
    /// Set after a timeout, I/O or protocol error: the stream may be mid
    /// reply, so nothing more is sent on it.
    broken: bool,
    caps: Caps,
}

impl Session {
    /// `body` is the data as sent (see [`encode_data`]); `size` is the
    /// message's size for `SIZE` (RFC 1870: CRLF line ends, without the
    /// dot-stuffing and the final `.`).
    async fn transaction(
        &mut self,
        envelope: &Envelope,
        body: &[u8],
        size: usize,
        eight_bit: bool,
    ) -> Result<Submission, SubmitError> {
        if let Some(limit) = self.caps.size
            && size > limit
        {
            return Err(SubmitError::TooLarge { size, limit });
        }
        if eight_bit && !self.caps.eight_bit_mime {
            return Err(SubmitError::Missing(
                "8BITMIME (the message has 8-bit data)",
            ));
        }
        let mut mail = format!("MAIL FROM:<{}>", envelope.from);
        if self.caps.eight_bit_mime {
            mail.push_str(if eight_bit {
                " BODY=8BITMIME"
            } else {
                " BODY=7BIT"
            });
        }
        if self.caps.size.is_some() {
            mail.push_str(&format!(" SIZE={size}"));
        }
        let r = self.command(&mail).await?;
        if r.code != 250 {
            return Err(SubmitError::Refused {
                stage: "MAIL",
                reply: r,
            });
        }
        let mut out = Submission::default();
        for to in &envelope.to {
            let r = self.command(&format!("RCPT TO:<{to}>")).await?;
            if r.code == 250 || r.code == 251 {
                out.accepted.push(to.clone());
            } else if r.is_temporary() {
                out.deferred.push((to.clone(), r));
            } else if r.code >= 500 {
                out.rejected.push((to.clone(), r));
            } else {
                self.broken = true;
                return Err(SubmitError::Protocol(format!("unexpected RCPT reply {r}")));
            }
        }
        if out.accepted.is_empty() {
            let _ = self.command("RSET").await;
            return Ok(out);
        }
        // From here on a failure is the message's, and it covers only the
        // recipients RCPT took: the RCPT results above stand.
        match self.data(body).await {
            DataEnd::Accepted => {}
            DataEnd::Refused(r) => {
                let taken = std::mem::take(&mut out.accepted);
                let to = if r.is_temporary() {
                    &mut out.deferred
                } else {
                    &mut out.rejected
                };
                to.extend(taken.into_iter().map(|t| (t, r.clone())));
            }
            DataEnd::Interrupted(e) => {
                let f = Failure::from_error(&e);
                out.interrupted = std::mem::take(&mut out.accepted)
                    .into_iter()
                    .map(|t| (t, f.clone()))
                    .collect();
            }
            DataEnd::Unknown(e) => {
                let f = Failure {
                    class: FailureClass::Unknown,
                    reply: None,
                    text: cut(&format!(
                        "no reply to the end of the message ({e}); \
                         mailcow may have taken it, so it is not resent"
                    )),
                };
                out.unknown = std::mem::take(&mut out.accepted)
                    .into_iter()
                    .map(|t| (t, f.clone()))
                    .collect();
            }
        }
        Ok(out)
    }

    /// `DATA`, the message, and the reply to its end, which gets
    /// `final_reply_timeout`.
    async fn data(&mut self, body: &[u8]) -> DataEnd {
        let r = match self.command("DATA").await {
            Ok(r) => r,
            Err(e) => return DataEnd::Interrupted(e),
        };
        if r.code != 354 {
            if r.code >= 400 {
                return DataEnd::Refused(r);
            }
            self.broken = true;
            return DataEnd::Interrupted(SubmitError::Protocol(format!(
                "unexpected DATA reply {r}"
            )));
        }
        if let Err(e) = self.write(body).await {
            return DataEnd::Interrupted(e);
        }
        let limit = self.final_reply_timeout;
        match self.reply_within(limit).await {
            Ok(r) if r.code == 250 => DataEnd::Accepted,
            Ok(r) if r.code >= 400 => DataEnd::Refused(r),
            Ok(r) => {
                self.broken = true;
                DataEnd::Unknown(SubmitError::Protocol(format!(
                    "unexpected reply to the end of the data {r}"
                )))
            }
            Err(e) => DataEnd::Unknown(e),
        }
    }

    async fn ehlo(&mut self, helo: &str) -> Result<(), SubmitError> {
        self.write(format!("EHLO {helo}\r\n").as_bytes()).await?;
        let (code, lines) = self.reply_lines().await?;
        if code != 250 {
            return Err(SubmitError::Refused {
                stage: "EHLO",
                reply: reply_from(code, &lines),
            });
        }
        // The first line is the server's name; the rest are extensions.
        for line in lines.iter().skip(1) {
            let mut words = line.split_ascii_whitespace();
            let Some(kw) = words.next() else { continue };
            match kw.to_ascii_uppercase().as_str() {
                "STARTTLS" => self.caps.starttls = true,
                "8BITMIME" => self.caps.eight_bit_mime = true,
                "AUTH" => {
                    self.caps.auth_plain |= words.any(|m| m.eq_ignore_ascii_case("PLAIN"));
                }
                "SIZE" => {
                    self.caps.size = words
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| *n > 0);
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn command(&mut self, line: &str) -> Result<Reply, SubmitError> {
        let mut buf = Vec::with_capacity(line.len() + 2);
        buf.extend_from_slice(line.as_bytes());
        buf.extend_from_slice(b"\r\n");
        self.write(&buf).await?;
        self.reply().await
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), SubmitError> {
        if self.broken {
            return Err(SubmitError::Closed);
        }
        let timeout = self.timeout;
        let w = self.conn.get_mut();
        let r = within(timeout, async {
            w.write_all(bytes).await?;
            w.flush().await
        })
        .await
        .and_then(|r| r.map_err(SubmitError::from));
        if r.is_err() {
            self.broken = true;
        }
        r
    }

    async fn reply(&mut self) -> Result<Reply, SubmitError> {
        self.reply_within(self.timeout).await
    }

    async fn reply_within(&mut self, limit: Duration) -> Result<Reply, SubmitError> {
        let (code, lines) = self.reply_lines_within(limit).await?;
        Ok(reply_from(code, &lines))
    }

    /// Reads one reply, multi-line or not. Returns the code and each line's
    /// text after the code.
    async fn reply_lines(&mut self) -> Result<(u16, Vec<String>), SubmitError> {
        self.reply_lines_within(self.timeout).await
    }

    async fn reply_lines_within(
        &mut self,
        limit: Duration,
    ) -> Result<(u16, Vec<String>), SubmitError> {
        let r = within(limit, read_reply(&mut self.conn)).await;
        let r = r.and_then(|r| r);
        if r.is_err() {
            self.broken = true;
        }
        r
    }
}

async fn read_reply<R: tokio::io::AsyncBufRead + Unpin>(
    r: &mut R,
) -> Result<(u16, Vec<String>), SubmitError> {
    let mut lines = Vec::new();
    let mut code = None;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut *r)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            return Err(SubmitError::Closed);
        }
        if buf.last() != Some(&b'\n') {
            return Err(SubmitError::Protocol("reply line too long".into()));
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_end_matches(['\r', '\n']);
        let (num, rest) = (line.get(..3), line.get(3..).unwrap_or(""));
        let this: u16 = match num.and_then(|n| n.parse().ok()) {
            Some(c) if (200..600).contains(&c) => c,
            _ => {
                return Err(SubmitError::Protocol(format!(
                    "bad reply line {:?}",
                    cut(line)
                )));
            }
        };
        if *code.get_or_insert(this) != this {
            return Err(SubmitError::Protocol("reply code changed mid reply".into()));
        }
        let more = match rest.as_bytes().first() {
            Some(b'-') => true,
            Some(b' ') | None => false,
            _ => {
                return Err(SubmitError::Protocol(format!(
                    "bad reply line {:?}",
                    cut(line)
                )));
            }
        };
        lines.push(rest.get(1..).unwrap_or("").to_string());
        if !more {
            return Ok((this, lines));
        }
        if lines.len() >= MAX_REPLY_LINES {
            return Err(SubmitError::Protocol("reply has too many lines".into()));
        }
    }
}

fn reply_from(code: u16, lines: &[String]) -> Reply {
    Reply {
        code,
        text: cut(&lines.join(" ")),
    }
}

/// The message as sent after `DATA`: CRLF line ends, dot-stuffed, ending
/// with `CRLF.CRLF`. A bare LF ends a line too; a missing final line end
/// is added. Also returns the message's size for `SIZE` (RFC 1870): CRLF
/// line ends, without the dot-stuffing and the final `.` line.
fn encode_data(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(data.len() + data.len() / 32 + 5);
    let mut size = 0;
    let mut lines = data.split(|b| *b == b'\n').peekable();
    while let Some(line) = lines.next() {
        if lines.peek().is_none() && line.is_empty() {
            break; // the data ended with a line end
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
        size += line.len() + 2;
    }
    out.extend_from_slice(b".\r\n");
    (out, size)
}

/// A bare ASCII mailbox address for an SMTP path: `local@domain`, no
/// spaces, angle brackets or control characters.
pub(crate) fn check_address(addr: &str, what: &'static str) -> Result<(), SubmitError> {
    let reason = if addr.is_empty() || addr.len() > 254 {
        Some("must be 1 to 254 bytes")
    } else if !addr.bytes().all(|b| b.is_ascii_graphic()) || addr.contains(['<', '>']) {
        Some("must be printable ASCII without spaces or angle brackets")
    } else {
        match addr.rsplit_once('@') {
            Some((local, domain)) if !local.is_empty() && !domain.is_empty() => None,
            _ => Some("must be local@domain"),
        }
    };
    match reason {
        Some(reason) => Err(SubmitError::Invalid { what, reason }),
        None => Ok(()),
    }
}

fn load_password(path: &Path) -> Result<Secret, SubmitError> {
    let p = path.display().to_string();
    keyfile::read_secret_line(path, "mailcow SMTP relay password file", |_| true).map_err(|e| {
        match e {
            keyfile::SecretLineError::Io(source) => SubmitError::PasswordFile {
                path: p.clone(),
                source,
            },
            keyfile::SecretLineError::Format => SubmitError::PasswordFormat(p.clone()),
        }
    })
}

/// The `AUTH PLAIN` command line (`AUTH PLAIN `, base64 of
/// `NUL user NUL password`, then CRLF). Both buffers are sized exactly, so
/// neither is reallocated, and both are wiped when dropped.
fn auth_plain_line(user: &str, password: &Secret) -> Zeroizing<String> {
    const PREFIX: &str = "AUTH PLAIN ";
    let pw = password.as_bytes();
    let mut plain = Zeroizing::new(Vec::with_capacity(user.len() + pw.len() + 2));
    plain.push(0);
    plain.extend_from_slice(user.as_bytes());
    plain.push(0);
    plain.extend_from_slice(pw);
    let b64 = base64::encoded_len(plain.len(), true).unwrap_or(0);
    let mut line = Zeroizing::new(String::with_capacity(PREFIX.len() + b64 + 2));
    line.push_str(PREFIX);
    B64.encode_string(&*plain, &mut line);
    line.push_str("\r\n");
    line
}

fn tls_connector(ca_file: &Path) -> Result<tokio_rustls::TlsConnector, SubmitError> {
    let path = ca_file.display().to_string();
    let ca_err = |reason: String| SubmitError::CaFile {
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
        .map_err(|e| SubmitError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

fn cut(s: &str) -> String {
    if s.len() <= MAX_TEXT {
        return s.to_string();
    }
    let mut end = MAX_TEXT;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

async fn within<T>(limit: Duration, f: impl Future<Output = T>) -> Result<T, SubmitError> {
    tokio::time::timeout(limit, f)
        .await
        .map_err(|_| SubmitError::Timeout(limit))
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Placeholder stream while the plaintext one is handed to TLS.
struct Empty;

impl AsyncRead for Empty {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Empty {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_crlf_and_dot_stuffed() {
        let wire = |d: &[u8]| encode_data(d).0;
        assert_eq!(wire(b"a\nb"), b"a\r\nb\r\n.\r\n");
        assert_eq!(wire(b"a\r\n.b\r\n"), b"a\r\n..b\r\n.\r\n");
        assert_eq!(wire(b".\n"), b"..\r\n.\r\n");
        assert_eq!(wire(b""), b".\r\n");
        assert_eq!(wire(b"x\r\n\r\ny\r\n"), b"x\r\n\r\ny\r\n.\r\n");
    }

    #[test]
    fn size_is_the_message_not_the_wire() {
        // CRLF line ends count; dot-stuffing and the final `.` line do not.
        let size = |d: &[u8]| encode_data(d).1;
        assert_eq!(size(b"a\nb"), 6);
        assert_eq!(size(b"a\r\nb\r\n"), 6);
        assert_eq!(size(b".\n..x\n"), 3 + 5);
        assert_eq!(size(b""), 0);
    }

    #[test]
    fn only_a_tls_refusal_is_a_tls_error() {
        let refused = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert_eq!(handshake_error(refused).class(), FailureClass::Setup);
        let eof = io::Error::new(io::ErrorKind::UnexpectedEof, "tls handshake eof");
        assert_eq!(handshake_error(eof).class(), FailureClass::Temporary);
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(handshake_error(reset).class(), FailureClass::Temporary);
    }

    #[test]
    fn addresses() {
        assert!(check_address("alice@example.org", "sender").is_ok());
        for bad in [
            "",
            "alice",
            "@example.org",
            "alice@",
            "a b@example.org",
            "a>@example.org",
            "a@example.org\r\nRCPT TO:<x@y>",
            "jürgen@example.org",
        ] {
            assert!(check_address(bad, "sender").is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn replies() {
        let mut r: &[u8] = b"250-one\r\n250-AUTH PLAIN\r\n250 three\r\n";
        let (code, lines) = read_reply(&mut r).await.unwrap();
        assert_eq!(code, 250);
        assert_eq!(lines, ["one", "AUTH PLAIN", "three"]);
        let mut r: &[u8] = b"354\r\n";
        assert_eq!(read_reply(&mut r).await.unwrap().0, 354);
        for bad in [
            &b"250-a\r\n251 b\r\n"[..],
            b"25 x\r\n",
            b"999 x\r\n",
            b"250xx\r\n",
            b"250-a\r\n",
        ] {
            let mut r = bad;
            assert!(read_reply(&mut r).await.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn classes() {
        let r = |code| Reply {
            code,
            text: String::new(),
        };
        let refused = |stage, code| SubmitError::Refused {
            stage,
            reply: r(code),
        };
        assert_eq!(refused("MAIL", 550).class(), FailureClass::Permanent);
        assert_eq!(refused("DATA", 552).class(), FailureClass::Permanent);
        assert_eq!(refused("DATA", 451).class(), FailureClass::Temporary);
        assert_eq!(refused("greeting", 554).class(), FailureClass::Setup);
        assert_eq!(refused("greeting", 421).class(), FailureClass::Temporary);
        let login = |code| SubmitError::LoginRefused {
            user: "relay".into(),
            reply: r(code),
        };
        assert_eq!(login(535).class(), FailureClass::Setup);
        assert_eq!(login(454).class(), FailureClass::Temporary);
        assert_eq!(
            SubmitError::Missing("STARTTLS").class(),
            FailureClass::Setup
        );
        assert_eq!(SubmitError::Closed.class(), FailureClass::Temporary);
    }

    /// Server #101: the `AUTH PLAIN` line is right, and built without a
    /// reallocation that would leave an unwiped copy behind.
    #[test]
    fn auth_line_is_sized_exactly() {
        for pw in ["p", "hunter2", &"x".repeat(1000)] {
            let s = Secret::new(pw);
            let line = auth_plain_line("relay@example.org", &s);
            assert_eq!(line.capacity(), line.len(), "{pw}");
            let b64 = line
                .strip_prefix("AUTH PLAIN ")
                .and_then(|l| l.strip_suffix("\r\n"))
                .unwrap();
            let plain = B64.decode(b64).unwrap();
            assert_eq!(plain, [b"\0relay@example.org\0", pw.as_bytes()].concat());
        }
    }
}
