//! Minimal LMTP server (RFC 2033): the intake for copies from the mailcow edge.
//!
//! Plaintext and unauthenticated, so it binds to loopback, or to a private
//! address with a required client allow-list (see config and `super::allow`).
//! A client outside the allow-list is closed before the greeting.
//! Supports LHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, with PIPELINING,
//! ENHANCEDSTATUSCODES, 8BITMIME and SIZE. Every accepted recipient gets its
//! own reply after DATA, as LMTP requires.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use uuid::Uuid;

use super::address::{parse_path, recipient_account};
use super::store;

pub const MAX_RECIPIENTS: usize = 100;
pub const MAX_COMMAND_LINE: usize = 4096;
/// RFC 5321 allows 1000 octets per line; accept more, but bound memory.
pub const MAX_DATA_LINE: usize = 64 * 1024;
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_SESSIONS: usize = 64;

#[derive(Clone)]
pub struct LmtpConfig {
    pub hostname: String,
    pub mail_domain: String,
    pub max_message_bytes: usize,
    /// Seals stored messages (`super::crypto`).
    pub mail_key: super::crypto::MailKey,
    /// Clients that may connect (`OCEANMAIL_LMTP_ALLOW`); empty allows all,
    /// which configuration permits only on loopback.
    pub allow: super::allow::AllowList,
}

/// Accept LMTP sessions until `stop` turns true.
pub async fn serve(
    listener: TcpListener,
    db: PgPool,
    config: LmtpConfig,
    mut stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let config = Arc::new(config);
    let permits = Arc::new(Semaphore::new(MAX_SESSIONS));
    let refused = super::allow::RefusalLog::default();
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => r?,
            _ = stop.wait_for(|v| *v) => return Ok(()),
        };
        if !config.allow.allows(peer.ip()) {
            // Closed before the greeting: nothing is said to the client.
            refused.record(peer.ip());
            drop(stream);
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            let mut s = stream;
            let _ = s
                .write_all(b"421 4.3.2 Too many sessions, try later\r\n")
                .await;
            continue;
        };
        let db = db.clone();
        let config = config.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let (r, w) = stream.into_split();
            if let Err(e) = session(BufReader::new(r), w, &db, &config, peer).await {
                tracing::debug!(%peer, error = %e, "LMTP session ended with error");
            }
        });
    }
}

enum Line {
    Text(Vec<u8>),
    TooLong,
    Eof,
}

/// Read one line (without CRLF), at most `max` bytes. An over-long line is
/// consumed to its end and reported as `TooLong`.
async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<Line> {
    let mut out = Vec::new();
    let mut too_long = false;
    loop {
        let buf = tokio::time::timeout(IDLE_TIMEOUT, r.fill_buf())
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle timeout"))??;
        if buf.is_empty() {
            return Ok(if out.is_empty() && !too_long {
                Line::Eof
            } else {
                Line::Text(out)
            });
        }
        let (chunk, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (&buf[..=i], true),
            None => (buf, false),
        };
        let n = chunk.len();
        if !too_long {
            if out.len() + n > max + 2 {
                too_long = true;
                out.clear();
            } else {
                out.extend_from_slice(chunk);
            }
        }
        r.consume(n);
        if done {
            if too_long {
                return Ok(Line::TooLong);
            }
            while matches!(out.last(), Some(b'\n' | b'\r')) {
                out.pop();
            }
            return Ok(Line::Text(out));
        }
    }
}

struct Rcpt {
    address: String,
    account_id: Uuid,
}

async fn reply<W: AsyncWrite + Unpin>(w: &mut W, text: &str) -> std::io::Result<()> {
    w.write_all(text.as_bytes()).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

pub async fn session<R, W>(
    mut r: R,
    mut w: W,
    db: &PgPool,
    cfg: &LmtpConfig,
    peer: SocketAddr,
) -> std::io::Result<()>
where
    R: AsyncBufRead + AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    reply(
        &mut w,
        &format!("220 {} LMTP OceanMail Server ready", cfg.hostname),
    )
    .await?;
    let mut greeted = false;
    let mut from: Option<String> = None;
    let mut rcpts: Vec<Rcpt> = Vec::new();

    loop {
        let line = match read_line(&mut r, MAX_COMMAND_LINE).await? {
            Line::Eof => return Ok(()),
            Line::TooLong => {
                reply(&mut w, "500 5.5.2 Line too long").await?;
                continue;
            }
            Line::Text(l) => l,
        };
        let line = String::from_utf8_lossy(&line);
        let (verb, arg) = line.split_once(' ').unwrap_or((&line, ""));
        match verb.to_ascii_uppercase().as_str() {
            "LHLO" => {
                greeted = true;
                from = None;
                rcpts.clear();
                reply(
                    &mut w,
                    &format!(
                        "250-{}\r\n250-PIPELINING\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 SIZE {}",
                        cfg.hostname, cfg.max_message_bytes
                    ),
                )
                .await?;
            }
            "HELO" | "EHLO" => reply(&mut w, "500 5.5.1 This is LMTP; use LHLO").await?,
            "MAIL" if !greeted => reply(&mut w, "503 5.5.1 LHLO first").await?,
            "MAIL" if from.is_some() => reply(&mut w, "503 5.5.1 Sender already given").await?,
            "MAIL" => match parse_path(arg, "FROM:") {
                None => reply(&mut w, "501 5.5.4 Syntax: MAIL FROM:<address>").await?,
                Some((addr, params)) => {
                    let declared = params.split_whitespace().find_map(|p| {
                        p.get(..5)
                            .filter(|k| k.eq_ignore_ascii_case("SIZE="))
                            .and_then(|_| p[5..].parse::<usize>().ok())
                    });
                    if declared.is_some_and(|n| n > cfg.max_message_bytes) {
                        reply(&mut w, "552 5.3.4 Message too big").await?;
                    } else {
                        from = Some(addr.to_owned());
                        reply(&mut w, "250 2.1.0 Sender OK").await?;
                    }
                }
            },
            "RCPT" if from.is_none() => reply(&mut w, "503 5.5.1 MAIL first").await?,
            "RCPT" if rcpts.len() >= MAX_RECIPIENTS => {
                reply(&mut w, "452 4.5.3 Too many recipients").await?;
            }
            "RCPT" => match parse_path(arg, "TO:") {
                None => reply(&mut w, "501 5.5.4 Syntax: RCPT TO:<address>").await?,
                Some((addr, _)) => {
                    let account = match recipient_account(addr, &cfg.mail_domain) {
                        None => Ok(None),
                        Some(name) => store::account_for_rcpt(db, name.as_str()).await,
                    };
                    match account {
                        Ok(Some(account_id)) => {
                            rcpts.push(Rcpt {
                                address: addr.to_owned(),
                                account_id,
                            });
                            reply(&mut w, "250 2.1.5 Recipient OK").await?;
                        }
                        Ok(None) => reply(&mut w, "550 5.1.1 No such user").await?,
                        Err(e) => {
                            tracing::error!(error = %e, "RCPT lookup failed");
                            reply(&mut w, "451 4.3.0 Temporary failure").await?;
                        }
                    }
                }
            },
            "DATA" if rcpts.is_empty() => reply(&mut w, "503 5.5.1 No valid recipients").await?,
            "DATA" => {
                reply(&mut w, "354 Start mail input; end with <CRLF>.<CRLF>").await?;
                let (body, too_big) = read_data(&mut r, cfg.max_message_bytes).await?;
                let sender = from.take().unwrap_or_default();
                for rcpt in rcpts.drain(..) {
                    let status = if too_big {
                        "552 5.3.4 Message too big".to_owned()
                    } else {
                        match store::deliver_inbound(
                            db,
                            &cfg.mail_key,
                            rcpt.account_id,
                            &sender,
                            &rcpt.address,
                            &body,
                        )
                        .await
                        {
                            Ok(id) => format!("250 2.0.0 Delivered {id}"),
                            Err(e) => {
                                tracing::error!(error = %e, %peer, "inbound delivery failed");
                                "451 4.3.0 Temporary failure, try again".to_owned()
                            }
                        }
                    };
                    reply(&mut w, &status).await?;
                }
            }
            "RSET" => {
                from = None;
                rcpts.clear();
                reply(&mut w, "250 2.0.0 OK").await?;
            }
            "NOOP" => reply(&mut w, "250 2.0.0 OK").await?,
            "QUIT" => {
                reply(&mut w, "221 2.0.0 Bye").await?;
                return Ok(());
            }
            _ => reply(&mut w, "500 5.5.2 Command not recognized").await?,
        }
    }
}

/// Read a DATA body up to the lone `.` line, undoing dot-stuffing and
/// normalizing line ends to CRLF. Keeps reading past the size limit (so the
/// session stays in sync) but stops storing.
async fn read_data<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    let mut too_big = false;
    loop {
        let line = match read_line(r, MAX_DATA_LINE).await? {
            Line::Eof => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed during DATA",
                ));
            }
            // An absurdly long line cannot be stored faithfully: refuse.
            Line::TooLong => {
                too_big = true;
                continue;
            }
            Line::Text(l) => l,
        };
        if line == b"." {
            return Ok((body, too_big));
        }
        let content = line.strip_prefix(b".").unwrap_or(&line);
        if !too_big {
            if body.len() + content.len() + 2 > max {
                too_big = true;
                body = Vec::new();
            } else {
                body.extend_from_slice(content);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
}
