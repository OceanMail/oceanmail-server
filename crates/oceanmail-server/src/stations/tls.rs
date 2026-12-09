//! TLS listener for the Station API. Yields completed TLS 1.3 connections
//! together with the SHA-256 of the client certificate, if one was presented
//! and chained to the Station CA.
//!
//! Failed accepts and failed handshakes are logged at `warn` with the peer
//! address and the reason, at most [`LOG_BURST`] lines per [`LOG_WINDOW`];
//! the next line after a quiet spell reports how many were left out.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::serve::Listener;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_HANDSHAKES: usize = 64;
/// Failure log lines allowed per window.
pub const LOG_BURST: u32 = 10;
pub const LOG_WINDOW: Duration = Duration::from_secs(60);

/// A fixed-window limit on log lines.
#[derive(Debug)]
pub struct LogLimiter {
    window: Duration,
    burst: u32,
    started: Instant,
    logged: u32,
    suppressed: u64,
}

impl LogLimiter {
    pub fn new(window: Duration, burst: u32, now: Instant) -> Self {
        Self {
            window,
            burst,
            started: now,
            logged: 0,
            suppressed: 0,
        }
    }

    /// `Some(n)` if a line may be logged now, `n` being the lines left out
    /// since the last one logged; `None` if this one is to be left out.
    pub fn check(&mut self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.started) >= self.window {
            self.started = now;
            self.logged = 0;
        }
        if self.logged < self.burst {
            self.logged += 1;
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed += 1;
            None
        }
    }
}

#[derive(Clone)]
struct FailureLog(Arc<Mutex<LogLimiter>>);

impl FailureLog {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(LogLimiter::new(
            LOG_WINDOW,
            LOG_BURST,
            Instant::now(),
        ))))
    }

    fn allow(&self) -> Option<u64> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(Instant::now())
    }

    fn accept_failed(&self, error: &io::Error) {
        if let Some(suppressed) = self.allow() {
            tracing::warn!(%error, suppressed, "Station listener: accept failed");
        }
    }

    fn handshake_failed(&self, peer: SocketAddr, reason: &str) {
        if let Some(suppressed) = self.allow() {
            tracing::warn!(%peer, reason, suppressed, "Station listener: TLS handshake failed");
        }
    }
}

/// Who is on the other end of a Station-listener connection.
#[derive(Clone, Copy, Debug)]
pub struct StationPeer {
    pub addr: SocketAddr,
    /// SHA-256 of the verified client certificate; `None` if none was sent.
    pub cert_sha256: Option<[u8; 32]>,
}

pub struct StationTlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, StationPeer)>,
    local: SocketAddr,
}

impl StationTlsListener {
    pub async fn bind(address: SocketAddr, config: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let tcp = TcpListener::bind(address).await?;
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let permits = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
        let failures = FailureLog::new();
        tokio::spawn(async move {
            loop {
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    return;
                };
                let (stream, addr) = match tcp.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        failures.accept_failed(&e);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                let failures = failures.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(e)) => return failures.handshake_failed(addr, &e.to_string()),
                        Err(_) => {
                            return failures.handshake_failed(
                                addr,
                                &format!("timed out after {}s", HANDSHAKE_TIMEOUT.as_secs()),
                            );
                        }
                    };
                    let cert_sha256 = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| Sha256::digest(c.as_ref()).into());
                    let _ = tx.send((tls, StationPeer { addr, cert_sha256 })).await;
                });
            }
        });
        Ok(Self { rx, local })
    }
}

impl Listener for StationTlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = StationPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(StationPeer {
            addr: self.local,
            cert_sha256: None,
        })
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, StationTlsListener>>
    for StationPeer
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, StationTlsListener>) -> Self {
        *stream.remote_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_allows_a_burst_then_counts_what_it_leaves_out() {
        let t0 = Instant::now();
        let mut l = LogLimiter::new(Duration::from_secs(60), 3, t0);
        assert_eq!(l.check(t0), Some(0));
        assert_eq!(l.check(t0), Some(0));
        assert_eq!(l.check(t0 + Duration::from_secs(1)), Some(0));
        assert_eq!(l.check(t0 + Duration::from_secs(2)), None);
        assert_eq!(l.check(t0 + Duration::from_secs(59)), None);
        // A new window: the first line reports the two left out.
        assert_eq!(l.check(t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(l.check(t0 + Duration::from_secs(61)), Some(0));
    }
}
