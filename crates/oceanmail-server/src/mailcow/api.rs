//! mailcow provisioning client (server #40, Forgejo server #9; ADR-027
//! decision 6: the mailcow REST API is for provisioning only).
//!
//! Three calls, and no others: create a mailbox, disable a mailbox, and read
//! a mailbox's quota. There is no message access here, and no call that
//! deletes anything: the user's mailcow mailbox is the never-deleted copy
//! (ADR-027 decision 5). Messages are read over IMAP (`mailcow::imap`, #36).
//!
//! The API key is a Server key (Q25: lab only on disk), read from an
//! owner-only file, sent only in the `X-API-Key` header, and kept out of
//! `Debug` and error text. HTTPS is required unless the URL's host is a
//! literal loopback IP (checked in `crate::config`). The CA file names the
//! certificates trusted for mailcow; there is no implicit trust store.
//!
//! A new mailbox gets a random password that is never stored or logged: the
//! Wharf reaches the mailbox as the Dovecot master user, and how users reach
//! mailcow directly is an open ADR-027 point (client access).
//!
//! The API key, its file buffer and each request buffer that carries it, and
//! a new mailbox's random password and the JSON body that holds it, are
//! zeroized when dropped, on every path, timeouts and errors included (server
//! #101). Copies that the TLS library or the kernel make on the way out are
//! not covered.
//!
//! The HTTP client is small on purpose: one connection per call
//! (`Connection: close`), a timeout on the whole call, and a limit on the
//! response size. It is not a general HTTP library.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::config::{MailcowApiConfig, MailcowApiScheme};
use crate::keyfile::{self, Secret};

/// Largest response body read from mailcow. Provisioning answers are small.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Largest quota accepted when creating a mailbox, in MiB (1 TiB).
pub const MAX_QUOTA_MIB: u64 = 1024 * 1024;
/// Longest text from mailcow kept in an error.
const MAX_TEXT: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum MailcowApiError {
    #[error("mailcow API key file {path}: {source}")]
    KeyFile { path: String, source: io::Error },
    #[error("mailcow API key file {0} must hold one non-empty line of printable ASCII")]
    KeyFormat(String),
    #[error("mailcow API CA file {path}: {reason}")]
    CaFile { path: String, reason: String },
    #[error("TLS: {0}")]
    Tls(String),
    #[error("invalid {what}: {reason}")]
    Invalid {
        what: &'static str,
        reason: &'static str,
    },
    #[error("mailcow API call timed out after {0:?}")]
    Timeout(Duration),
    #[error("mailcow API connection: {0}")]
    Io(#[from] io::Error),
    #[error("mailcow API answered with a malformed response: {0}")]
    Protocol(&'static str),
    #[error("mailcow API refused the API key (HTTP {0})")]
    Unauthorized(u16),
    #[error("mailcow API answered HTTP {status}: {text}")]
    Http { status: u16, text: String },
    #[error("mailcow refused the {action}: {msg}")]
    Refused { action: &'static str, msg: String },
    #[error("mailcow has no mailbox {0}")]
    NoMailbox(String),
}

/// A mailbox's quota as mailcow reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    /// The limit in bytes; 0 means unlimited.
    pub limit_bytes: u64,
    pub used_bytes: u64,
    /// Whether the mailbox is active.
    pub active: bool,
}

/// A loaded provisioning client: endpoint, API key and TLS trust. Cheap to
/// clone; opens one connection per call.
#[derive(Clone)]
pub struct MailcowApi {
    host: String,
    port: u16,
    api_key: Secret,
    tls: Option<tokio_rustls::TlsConnector>,
    timeout: Duration,
}

impl fmt::Debug for MailcowApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailcowApi")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("api_key", &self.api_key)
            .field("tls", &self.tls.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl MailcowApi {
    /// Loads the API key (owner-only file) and the CA file named by
    /// `config`. Fails closed: a loose file mode, an empty key or a CA file
    /// without certificates is an error.
    pub fn from_config(config: &MailcowApiConfig) -> Result<Self, MailcowApiError> {
        let api_key = load_key(&config.api_key_file)?;
        let tls = match &config.scheme {
            MailcowApiScheme::Https { ca_file } => Some(tls_connector(ca_file)?),
            MailcowApiScheme::Http => None,
        };
        Ok(Self {
            host: config.host.clone(),
            port: config.port,
            api_key,
            tls,
            timeout: config.timeout,
        })
    }

    /// Create an active mailbox for `address` with a quota of `quota_mib`
    /// MiB (0 is not allowed: a quota is always set). The mailbox password
    /// is random and discarded (see the module notes).
    pub async fn create_mailbox(
        &self,
        address: &str,
        quota_mib: u64,
    ) -> Result<(), MailcowApiError> {
        let (local, domain) = split_address(address)?;
        if quota_mib == 0 || quota_mib > MAX_QUOTA_MIB {
            return Err(MailcowApiError::Invalid {
                what: "quota",
                reason: "must be 1 MiB to 1 TiB",
            });
        }
        // Both wiped when dropped, also when a timeout or error returns early.
        let password = random_password()?;
        let body = mailbox_body(local, domain, address, quota_mib, &password);
        let answer = self
            .call("POST", "/api/v1/add/mailbox", Some(body.as_bytes()))
            .await?;
        expect_success(&answer, "mailbox creation")
    }

    /// Disable the mailbox for `address`: mailcow keeps it and its mail, and
    /// stops accepting logins and mail for it. Never deletes.
    pub async fn disable_mailbox(&self, address: &str) -> Result<(), MailcowApiError> {
        split_address(address)?;
        let body = json!({ "items": [address], "attr": { "active": "0" } }).to_string();
        let answer = self
            .call("POST", "/api/v1/edit/mailbox", Some(body.as_bytes()))
            .await?;
        expect_success(&answer, "mailbox disable")
    }

    /// Read the quota of the mailbox for `address`.
    pub async fn quota(&self, address: &str) -> Result<Quota, MailcowApiError> {
        split_address(address)?;
        let path = format!("/api/v1/get/mailbox/{}", percent_encode(address));
        let answer = self.call("GET", &path, None).await?;
        // An unknown mailbox comes back as an empty object or array.
        let mbox = match &answer {
            Value::Object(m) if m.is_empty() => None,
            Value::Object(_) => Some(&answer),
            Value::Array(a) if a.is_empty() => None,
            Value::Array(a) if a.len() == 1 => Some(&a[0]),
            _ => return Err(MailcowApiError::Protocol("unexpected mailbox answer")),
        };
        let Some(mbox) = mbox else {
            return Err(MailcowApiError::NoMailbox(address.to_string()));
        };
        let limit_bytes = number(mbox, "quota")?;
        let used_bytes = number(mbox, "quota_used")?;
        let active = match mbox.get("active") {
            Some(v) => number_value(v).ok_or(MailcowApiError::Protocol("bad active field"))? != 0,
            None => return Err(MailcowApiError::Protocol("no active field")),
        };
        Ok(Quota {
            limit_bytes,
            used_bytes,
            active,
        })
    }

    /// Asks for mailcow's version, a read-only call: shows that mailcow
    /// answers and accepts the API key (`oceanmail-server check`).
    pub async fn check_key(&self) -> Result<(), MailcowApiError> {
        match self.call("GET", "/api/v1/get/status/version", None).await? {
            Value::Object(m) if m.contains_key("version") => Ok(()),
            _ => Err(MailcowApiError::Protocol("unexpected version answer")),
        }
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, MailcowApiError> {
        let limit = self.timeout;
        tokio::time::timeout(limit, self.call_inner(method, path, body))
            .await
            .map_err(|_| MailcowApiError::Timeout(limit))?
    }

    async fn call_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, MailcowApiError> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        let mut stream: Box<dyn Stream> = match &self.tls {
            Some(connector) => {
                let name = ServerName::try_from(self.host.clone())
                    .map_err(|e| MailcowApiError::Tls(e.to_string()))?;
                Box::new(
                    connector
                        .connect(name, tcp)
                        .await
                        .map_err(|e| MailcowApiError::Tls(e.to_string()))?,
                )
            }
            None => Box::new(tcp),
        };
        let host_header = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        // Wiped when dropped, also when a timeout or error returns early.
        let req = request_bytes(method, path, &host_header, &self.api_key, body);
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > MAX_RESPONSE_BYTES + 16 * 1024 {
                return Err(MailcowApiError::Protocol("response too large"));
            }
            // A server that keeps the connection open despite
            // `Connection: close` is not waited on once the body is framed.
            if framed_and_complete(&raw) {
                break;
            }
        }
        let (status, body) = parse_response(&raw)?;
        match status {
            200..=299 => {}
            401 | 403 => return Err(MailcowApiError::Unauthorized(status)),
            _ => {
                return Err(MailcowApiError::Http {
                    status,
                    text: cut(&String::from_utf8_lossy(&body)),
                });
            }
        }
        serde_json::from_slice(&body).map_err(|_| MailcowApiError::Protocol("body is not JSON"))
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Status code and decoded body of a complete HTTP/1.1 response read until
/// the server closed the connection.
fn parse_response(raw: &[u8]) -> Result<(u16, Vec<u8>), MailcowApiError> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(MailcowApiError::Protocol("no end of headers"))?;
    let head = std::str::from_utf8(&raw[..end])
        .map_err(|_| MailcowApiError::Protocol("headers are not UTF-8"))?;
    let rest = &raw[end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(MailcowApiError::Protocol("bad status line"));
    };
    if !version.starts_with("HTTP/1.") || code.len() != 3 {
        return Err(MailcowApiError::Protocol("bad status line"));
    }
    let status: u16 = code
        .parse()
        .map_err(|_| MailcowApiError::Protocol("bad status code"))?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(MailcowApiError::Protocol("bad header line"));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let n: usize = value
                .parse()
                .map_err(|_| MailcowApiError::Protocol("bad Content-Length"))?;
            if length.is_some_and(|l| l != n) {
                return Err(MailcowApiError::Protocol("conflicting Content-Length"));
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(MailcowApiError::Protocol("unsupported Transfer-Encoding"));
            }
            chunked = true;
        }
    }
    let body = if chunked {
        dechunk(rest)?
    } else if let Some(n) = length {
        if rest.len() < n {
            return Err(MailcowApiError::Protocol(
                "body shorter than Content-Length",
            ));
        }
        rest[..n].to_vec()
    } else {
        rest.to_vec()
    };
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(MailcowApiError::Protocol("response too large"));
    }
    Ok((status, body))
}

/// True once `raw` holds a whole response framed by Content-Length or
/// chunked encoding. A response framed only by the end of the connection
/// is never complete before it.
fn framed_and_complete(raw: &[u8]) -> bool {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let framed = head
        .split("\r\n")
        .skip(1)
        .any(|l| l.starts_with("content-length:") || l.starts_with("transfer-encoding:"));
    framed && parse_response(raw).is_ok()
}

fn dechunk(mut rest: &[u8]) -> Result<Vec<u8>, MailcowApiError> {
    let mut out = Vec::new();
    loop {
        let eol = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(MailcowApiError::Protocol("bad chunk"))?;
        let size_text = std::str::from_utf8(&rest[..eol])
            .map_err(|_| MailcowApiError::Protocol("bad chunk"))?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| MailcowApiError::Protocol("bad chunk size"))?;
        rest = &rest[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if size > MAX_RESPONSE_BYTES || rest.len() < size + 2 || &rest[size..size + 2] != b"\r\n" {
            return Err(MailcowApiError::Protocol("bad chunk"));
        }
        out.extend_from_slice(&rest[..size]);
        if out.len() > MAX_RESPONSE_BYTES {
            return Err(MailcowApiError::Protocol("response too large"));
        }
        rest = &rest[size + 2..];
    }
}

/// mailcow answers a write with a list of `{type, msg, log}` entries; every
/// entry must be `success`.
fn expect_success(answer: &Value, action: &'static str) -> Result<(), MailcowApiError> {
    let entries: Vec<&Value> = match answer {
        Value::Array(a) if !a.is_empty() => a.iter().collect(),
        Value::Object(_) => vec![answer],
        _ => return Err(MailcowApiError::Protocol("unexpected write answer")),
    };
    for e in entries {
        match e.get("type").and_then(Value::as_str) {
            Some("success") => {}
            Some(_) => {
                return Err(MailcowApiError::Refused {
                    action,
                    msg: cut(&message(e.get("msg"))),
                });
            }
            None => return Err(MailcowApiError::Protocol("answer entry has no type")),
        }
    }
    Ok(())
}

fn message(msg: Option<&Value>) -> String {
    match msg {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .collect::<Vec<_>>()
            .join(", "),
        Some(v) => v.to_string(),
        None => "no message".into(),
    }
}

fn number(v: &Value, field: &'static str) -> Result<u64, MailcowApiError> {
    v.get(field)
        .and_then(number_value)
        .ok_or(MailcowApiError::Protocol("missing or bad quota field"))
}

/// mailcow sends some numbers as JSON numbers and some as strings.
fn number_value(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// `local@domain`, printable ASCII, no characters that mailcow or a URL path
/// would read differently.
fn split_address(address: &str) -> Result<(&str, &str), MailcowApiError> {
    let invalid = |reason| MailcowApiError::Invalid {
        what: "mailbox address",
        reason,
    };
    if address.is_empty() || address.len() > 254 {
        return Err(invalid("must be 1 to 254 bytes"));
    }
    if !address
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'@'))
    {
        return Err(invalid(
            "must be ASCII letters, digits, '.', '-', '_' or '+'",
        ));
    }
    match address.split_once('@') {
        Some((local, domain))
            if !local.is_empty() && !domain.is_empty() && !domain.contains('@') =>
        {
            Ok((local, domain))
        }
        _ => Err(invalid("must be local@domain")),
    }
}

/// Addresses are restricted by `split_address`; only `+` and `@` need
/// escaping in a path segment.
fn percent_encode(address: &str) -> String {
    address.replace('+', "%2B").replace('@', "%40")
}

/// 256 random bits in base64url, behind a fixed `Aa1-` so that every
/// character class a mailcow password policy can require (lower and upper
/// case, digit, special character) is always present. The fixed part adds
/// no strength and takes none away.
/// Both the random bytes and the password are wiped when dropped; the
/// password buffer is sized exactly, so it is never reallocated.
fn random_password() -> Result<Zeroizing<String>, MailcowApiError> {
    const PREFIX: &str = "Aa1-";
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *b)
        .map_err(|_| MailcowApiError::Protocol("random number generator failed"))?;
    let len = base64::encoded_len(b.len(), false).unwrap_or(0);
    let mut pw = Zeroizing::new(String::with_capacity(PREFIX.len() + len));
    pw.push_str(PREFIX);
    B64URL.encode_string(&b[..], &mut pw);
    Ok(pw)
}

/// The JSON body of a mailbox creation. It holds the new password twice, so
/// it is built in one buffer of exactly its size and wiped when dropped. The
/// password is base64url behind a fixed prefix and needs no JSON escaping;
/// the other strings are escaped by `serde_json`.
fn mailbox_body(
    local: &str,
    domain: &str,
    address: &str,
    quota_mib: u64,
    password: &str,
) -> Zeroizing<String> {
    let enc = |v: &str| serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into());
    let head = format!(
        "{{\"local_part\":{},\"domain\":{},\"name\":{},\"quota\":\"{quota_mib}\",\"password\":\"",
        enc(local),
        enc(domain),
        enc(address),
    );
    const MID: &str = "\",\"password2\":\"";
    const TAIL: &str = "\",\"active\":\"1\",\"force_pw_update\":\"0\"}";
    let mut body = Zeroizing::new(String::with_capacity(
        head.len() + MID.len() + TAIL.len() + 2 * password.len(),
    ));
    body.push_str(&head);
    body.push_str(password);
    body.push_str(MID);
    body.push_str(password);
    body.push_str(TAIL);
    body
}

/// The whole HTTP request, in one buffer of exactly its size that is wiped
/// when dropped: it carries the API key and, for a mailbox creation, the new
/// password.
fn request_bytes(
    method: &str,
    path: &str,
    host_header: &str,
    api_key: &Secret,
    body: Option<&[u8]>,
) -> Zeroizing<Vec<u8>> {
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: oceanmail-wharf\r\n\
         Accept: application/json\r\nConnection: close\r\nX-API-Key: "
    );
    let content = body
        .map(|b| {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            )
        })
        .unwrap_or_default();
    let payload = body.unwrap_or_default();
    let key = api_key.as_bytes();
    let mut req = Zeroizing::new(Vec::with_capacity(
        head.len() + key.len() + 2 + content.len() + 2 + payload.len(),
    ));
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(key);
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(content.as_bytes());
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(payload);
    req
}

fn load_key(path: &Path) -> Result<Secret, MailcowApiError> {
    let p = path.display().to_string();
    keyfile::read_secret_line(path, "mailcow API key file", |k| {
        k.bytes().all(|b| b.is_ascii_graphic())
    })
    .map_err(|e| match e {
        keyfile::SecretLineError::Io(source) => MailcowApiError::KeyFile {
            path: p.clone(),
            source,
        },
        keyfile::SecretLineError::Format => MailcowApiError::KeyFormat(p.clone()),
    })
}

fn tls_connector(ca_file: &Path) -> Result<tokio_rustls::TlsConnector, MailcowApiError> {
    let path = ca_file.display().to_string();
    let ca_err = |reason: String| MailcowApiError::CaFile {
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
        .map_err(|e| MailcowApiError::Tls(e.to_string()))?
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_and_chunked_bodies_parse() {
        let (s, b) = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]").unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"[]"[..]));
        let (s, b) = parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[{\r\n1;x=y\r\n}\r\n1\r\n]\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"[{}]"[..]));
        let (s, b) = parse_response(b"HTTP/1.0 500 Oops\r\n\r\nboom").unwrap();
        assert_eq!((s, b.as_slice()), (500, &b"boom"[..]));
    }

    #[test]
    fn malformed_responses_are_refused() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n[]"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n[]",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n[]",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n[]\r\n",
            b"SMTP 220 hello\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n",
        ] {
            assert!(
                parse_response(raw).is_err(),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    /// Server #101: the buffers that hold the API key or a new password are
    /// right, and built without a reallocation that would leave an unwiped
    /// copy behind.
    #[test]
    fn secret_buffers_are_sized_exactly() {
        let pw = random_password().unwrap();
        assert_eq!(pw.capacity(), pw.len());

        let body = mailbox_body("a.b+c", "x.test", "a.b+c@x.test", 512, &pw);
        assert_eq!(body.capacity(), body.len());
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            json!({
                "local_part": "a.b+c",
                "domain": "x.test",
                "name": "a.b+c@x.test",
                "quota": "512",
                "password": pw.as_str(),
                "password2": pw.as_str(),
                "active": "1",
                "force_pw_update": "0",
            })
        );
        // Strings that need JSON escaping stay valid JSON.
        let odd = mailbox_body("q\"\\", "x.test", "n", 1, &pw);
        let v: Value = serde_json::from_str(&odd).unwrap();
        assert_eq!(v["local_part"], "q\"\\");

        let key = Secret::new("k3y");
        for body in [None, Some(body.as_bytes())] {
            let req = request_bytes("POST", "/api/v1/add/mailbox", "127.0.0.1:8080", &key, body);
            assert_eq!(req.capacity(), req.len());
            let text = std::str::from_utf8(&req).unwrap();
            assert!(text.contains("\r\nX-API-Key: k3y\r\n"), "{text}");
            match body {
                Some(b) => {
                    assert!(text.contains(&format!("Content-Length: {}\r\n", b.len())));
                    assert!(req.ends_with(b));
                }
                None => {
                    assert!(!text.contains("Content-Length"));
                    assert!(text.ends_with("\r\n\r\n"));
                }
            }
        }
    }

    #[test]
    fn passwords_always_meet_every_character_class() {
        for _ in 0..200 {
            let pw = random_password().unwrap();
            assert!(pw.len() >= 47, "{} chars", pw.len());
            assert!(pw.bytes().any(|b| b.is_ascii_lowercase()));
            assert!(pw.bytes().any(|b| b.is_ascii_uppercase()));
            assert!(pw.bytes().any(|b| b.is_ascii_digit()));
            assert!(pw.bytes().any(|b| !b.is_ascii_alphanumeric()));
        }
        assert_ne!(random_password().unwrap(), random_password().unwrap());
    }

    #[test]
    fn addresses_are_checked_and_encoded() {
        assert_eq!(split_address("a.b+c@x.test").unwrap(), ("a.b+c", "x.test"));
        for bad in [
            "", "a", "@x", "a@", "a@b@c", "a b@x", "a/b@x", "a%40@x", "a?@x",
        ] {
            assert!(split_address(bad).is_err(), "{bad}");
        }
        assert_eq!(percent_encode("a+b@x.test"), "a%2Bb%40x.test");
    }

    #[test]
    fn write_answers_need_every_entry_to_succeed() {
        assert!(expect_success(&json!([{"type": "success", "msg": ["ok"]}]), "x").is_ok());
        assert!(matches!(
            expect_success(
                &json!([{"type": "success"}, {"type": "danger", "msg": ["mailbox_quota_exceeded", "a@x"]}]),
                "x"
            ),
            Err(MailcowApiError::Refused { msg, .. }) if msg == "mailbox_quota_exceeded, a@x"
        ));
        assert!(expect_success(&json!([]), "x").is_err());
        assert!(expect_success(&json!([{"msg": "no type"}]), "x").is_err());
    }
}
