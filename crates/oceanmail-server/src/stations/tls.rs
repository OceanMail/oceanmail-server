//! TLS listener for the Station API. Yields completed TLS 1.3 connections
//! together with the SHA-256 of the client certificate, if one was presented
//! and chained to the Station CA.
//!
//! Failed accepts and failed handshakes are logged at `warn` with the peer
//! address and the reason, each kind at most [`LOG_BURST`] lines per
//! [`LOG_WINDOW`] on a limiter of its own, so a flood of bad handshakes
//! cannot hide accept errors. Lines left out are counted: the next line of
//! that kind reports the count, or, if none comes, a summary line does once
//! the window is over.
//!
//! At most [`MAX_PENDING_HANDSHAKES`] handshakes run at once, each limited to
//! [`HANDSHAKE_TIMEOUT`]. One source (an IPv4 address, or an IPv6 /64, as in
//! `stations::limit`) may hold at most [`MAX_PENDING_HANDSHAKES_PER_SOURCE`]
//! of them, so idle connections from one source cannot take every slot. A
//! connection over that limit is closed at once and logged as a failed
//! handshake.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::serve::Listener;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Longest a TLS handshake may take before the connection is dropped.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in progress at once, over all sources.
pub const MAX_PENDING_HANDSHAKES: usize = 64;
/// Handshakes in progress at once from one source. A tunable default.
pub const MAX_PENDING_HANDSHAKES_PER_SOURCE: usize = 8;

/// Handshakes in progress per source. Never holds more than
/// [`MAX_PENDING_HANDSHAKES`] entries, since each needs a global permit.
#[derive(Clone, Default)]
struct PendingBySource(Arc<Mutex<HashMap<IpAddr, usize>>>);

/// One counted handshake; uncounts itself when dropped.
struct PendingSlot {
    table: PendingBySource,
    key: IpAddr,
}

impl PendingBySource {
    /// Count a handshake from `ip`, or `None` if its source is at `limit`.
    fn try_take(&self, ip: IpAddr, limit: usize) -> Option<PendingSlot> {
        let key = super::limit::source_key(ip);
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = t.entry(key).or_insert(0);
        if *n >= limit {
            return None;
        }
        *n += 1;
        Some(PendingSlot {
            table: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        let mut t = self.table.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = t.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                t.remove(&self.key);
            }
        }
    }
}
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
        self.roll(now);
        if self.logged < self.burst {
            self.logged += 1;
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed += 1;
            None
        }
    }

    /// Once the window in which lines were left out is over, returns how
    /// many and starts a new window, so a burst followed by silence still
    /// gets reported. `None` while the window is open or nothing was left out.
    pub fn flush(&mut self, now: Instant) -> Option<u64> {
        if self.suppressed > 0 && self.roll(now) {
            Some(std::mem::take(&mut self.suppressed))
        } else {
            None
        }
    }

    fn roll(&mut self, now: Instant) -> bool {
        let over = now.saturating_duration_since(self.started) >= self.window;
        if over {
            self.started = now;
            self.logged = 0;
        }
        over
    }
}

/// How often the listener looks for left-out lines to summarise; a summary
/// comes at most this long after its window is over.
const FLUSH_EVERY: Duration = Duration::from_secs(15);

/// The failure log's limits; the listener uses the constants above, tests
/// use shorter ones.
#[derive(Clone, Copy)]
struct LogLimits {
    window: Duration,
    burst: u32,
    flush_every: Duration,
}

const LOG_LIMITS: LogLimits = LogLimits {
    window: LOG_WINDOW,
    burst: LOG_BURST,
    flush_every: FLUSH_EVERY,
};

/// The listener's failure log: one limiter for accept errors and one for
/// handshake failures.
#[derive(Clone)]
struct FailureLog {
    window_secs: u64,
    accept: Arc<Mutex<LogLimiter>>,
    handshake: Arc<Mutex<LogLimiter>>,
}

fn lock(m: &Mutex<LogLimiter>) -> std::sync::MutexGuard<'_, LogLimiter> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl FailureLog {
    fn new(limits: LogLimits, now: Instant) -> Self {
        let limiter = || {
            Arc::new(Mutex::new(LogLimiter::new(
                limits.window,
                limits.burst,
                now,
            )))
        };
        Self {
            window_secs: limits.window.as_secs(),
            accept: limiter(),
            handshake: limiter(),
        }
    }

    fn accept_failed(&self, error: &io::Error, now: Instant) {
        // Bound first, so the limiter's guard is dropped before the log line
        // is written (server #131): slow log output must not block the other
        // failure handlers.
        let logged = lock(&self.accept).check(now);
        if let Some(suppressed) = logged {
            tracing::warn!(%error, suppressed, "Station listener: accept failed");
        }
    }

    fn handshake_failed(&self, peer: SocketAddr, reason: &str, now: Instant) {
        let logged = lock(&self.handshake).check(now);
        if let Some(suppressed) = logged {
            tracing::warn!(%peer, reason, suppressed, "Station listener: TLS handshake failed");
        }
    }

    /// Logs a summary for each kind whose window left lines out and is over.
    /// Each guard is dropped before its line is written (server #131).
    fn flush(&self, now: Instant) {
        let accept = lock(&self.accept).flush(now);
        if let Some(suppressed) = accept {
            tracing::warn!(
                suppressed,
                window_secs = self.window_secs,
                "Station listener: accept failures left out of the log"
            );
        }
        let handshake = lock(&self.handshake).flush(now);
        if let Some(suppressed) = handshake {
            tracing::warn!(
                suppressed,
                window_secs = self.window_secs,
                "Station listener: TLS handshake failures left out of the log"
            );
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
        Self::bind_with(address, config, LOG_LIMITS).await
    }

    async fn bind_with(
        address: SocketAddr,
        config: Arc<rustls::ServerConfig>,
        limits: LogLimits,
    ) -> io::Result<Self> {
        Self::bind_limited(address, config, limits, MAX_PENDING_HANDSHAKES_PER_SOURCE).await
    }

    async fn bind_limited(
        address: SocketAddr,
        config: Arc<rustls::ServerConfig>,
        limits: LogLimits,
        per_source: usize,
    ) -> io::Result<Self> {
        let tcp = TcpListener::bind(address).await?;
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let permits = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
        let failures = FailureLog::new(limits, Instant::now());
        let pending = PendingBySource::default();
        tokio::spawn(async move {
            let mut flush = tokio::time::interval(limits.flush_every);
            flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let permit = tokio::select! {
                    p = permits.clone().acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => return,
                    },
                    _ = flush.tick() => {
                        failures.flush(Instant::now());
                        continue;
                    }
                };
                // Both futures are cancel-safe: a tick drops the pending
                // accept (and the permit) and starts over. A connection
                // already in the kernel backlog is not lost; the next
                // accept() takes it.
                let accepted = tokio::select! {
                    r = tcp.accept() => r,
                    _ = flush.tick() => {
                        failures.flush(Instant::now());
                        continue;
                    }
                };
                let (stream, addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        failures.accept_failed(&e, Instant::now());
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Some(slot) = pending.try_take(addr.ip(), per_source) else {
                    // Dropping the stream closes it; the permit goes back.
                    drop(stream);
                    failures.handshake_failed(
                        addr,
                        "too many handshakes in progress from this source",
                        Instant::now(),
                    );
                    continue;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                let failures = failures.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _slot = slot;
                    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(e)) => {
                            return failures.handshake_failed(addr, &e.to_string(), Instant::now());
                        }
                        Err(_) => {
                            return failures.handshake_failed(
                                addr,
                                &format!("timed out after {}s", HANDSHAKE_TIMEOUT.as_secs()),
                                Instant::now(),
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

    #[test]
    fn a_burst_followed_by_silence_is_summarised_when_its_window_ends() {
        let t0 = Instant::now();
        let mut l = LogLimiter::new(Duration::from_secs(60), 2, t0);
        assert_eq!(
            l.flush(t0 + Duration::from_secs(61)),
            None,
            "nothing left out"
        );
        let t1 = t0 + Duration::from_secs(61);
        for _ in 0..2 {
            assert!(l.check(t1).is_some());
        }
        for _ in 0..5 {
            assert_eq!(l.check(t1), None);
        }
        assert_eq!(
            l.flush(t1 + Duration::from_secs(59)),
            None,
            "window still open"
        );
        assert_eq!(l.flush(t1 + Duration::from_secs(60)), Some(5));
        assert_eq!(
            l.flush(t1 + Duration::from_secs(200)),
            None,
            "reported once"
        );
        // The next line does not report them again, and gets a fresh burst.
        assert_eq!(l.check(t1 + Duration::from_secs(201)), Some(0));
        assert_eq!(l.check(t1 + Duration::from_secs(201)), Some(0));
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn captured(f: impl FnOnce()) -> String {
        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        String::from_utf8(logs.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn accept_errors_are_logged_during_a_handshake_failure_flood() {
        let t0 = Instant::now();
        let peer: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let text = captured(|| {
            let log = FailureLog::new(LOG_LIMITS, t0);
            for _ in 0..LOG_BURST * 3 {
                log.handshake_failed(peer, "not TLS", t0);
            }
            log.accept_failed(&io::Error::other("too many open files"), t0);
            log.flush(t0 + LOG_WINDOW);
        });
        let count = |needle: &str| text.lines().filter(|l| l.contains(needle)).count();
        assert_eq!(count("TLS handshake failed"), LOG_BURST as usize, "{text}");
        assert_eq!(count("accept failed"), 1, "{text}");
        assert!(text.contains("too many open files"), "{text}");
        // The flood's left-out lines are summarised once its window is over.
        let summary: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("handshake failures left out"))
            .collect();
        assert_eq!(summary.len(), 1, "{text}");
        assert!(
            summary[0].contains(&format!("suppressed={}", LOG_BURST * 2)),
            "{text}"
        );
        assert_eq!(count("accept failures left out"), 0, "{text}");
        assert!(summary[0].contains("window_secs=60"), "{text}");
    }

    /// A log writer that records, for each line, whether both limiters were
    /// free while it was written.
    #[derive(Clone)]
    struct LockProbe {
        log: FailureLog,
        free: Arc<Mutex<Vec<bool>>>,
    }

    impl io::Write for LockProbe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let free = self.log.accept.try_lock().is_ok() && self.log.handshake.try_lock().is_ok();
            self.free.lock().unwrap().push(free);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Server #131: no limiter lock is held while a failure or summary line
    /// is written, so slow log output does not block the other handlers.
    #[test]
    fn no_limiter_lock_is_held_while_a_line_is_written() {
        let t0 = Instant::now();
        let peer: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let log = FailureLog::new(LOG_LIMITS, t0);
        let probe = LockProbe {
            log: log.clone(),
            free: Arc::default(),
        };
        let writer = probe.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..=LOG_BURST {
                log.handshake_failed(peer, "not TLS", t0);
                log.accept_failed(&io::Error::other("too many open files"), t0);
            }
            log.flush(t0 + LOG_WINDOW);
        });
        let free = probe.free.lock().unwrap().clone();
        // The burst of each kind, and one summary of each.
        assert!(free.len() as u32 >= 2 * LOG_BURST + 2, "{free:?}");
        assert!(free.iter().all(|f| *f), "{free:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_listener_summarises_a_burst_after_it_goes_quiet() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let logs = Captured::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        // The listener logs from worker threads, so this needs the global
        // subscriber; no other lib test may set one.
        assert!(
            tracing::subscriber::set_global_default(subscriber).is_ok(),
            "another test already set the global tracing subscriber"
        );
        let dir = std::env::temp_dir().join(format!("om-tls-log-{}", uuid::Uuid::new_v4()));
        let ca = Arc::new(crate::stations::StationCa::init(&dir).unwrap());
        let tls =
            crate::stations::ca::server_tls(ca, &["127.0.0.1".into()], Default::default()).unwrap();
        let limits = LogLimits {
            window: Duration::from_secs(8),
            burst: 2,
            flush_every: Duration::from_millis(100),
        };
        let listener =
            StationTlsListener::bind_with("127.0.0.1:0".parse().unwrap(), tls.config, limits)
                .await
                .unwrap();
        // Five plain-text connections in one window, then silence.
        for _ in 0..5 {
            let mut tcp = TcpStream::connect(listener.local).await.unwrap();
            tcp.write_all(b"not tls\r\n").await.unwrap();
            let mut buf = Vec::new();
            let _ = tcp.read_to_end(&mut buf).await;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        let text = loop {
            let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            if text.contains("handshake failures left out") || Instant::now() > deadline {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let _ = std::fs::remove_dir_all(&dir);
        // Only this test's plain-text connections: other listener tests
        // running at the same time log to the same global subscriber.
        let failed = text
            .lines()
            .filter(|l| l.contains("TLS handshake failed") && l.contains("corrupt message"))
            .count();
        let summary: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("handshake failures left out"))
            .collect();
        assert_eq!(failed, 2, "{text}");
        assert_eq!(summary.len(), 1, "{text}");
        assert!(summary[0].contains("suppressed=3"), "{text}");
    }

    #[test]
    fn pending_handshakes_are_counted_per_source() {
        let t = PendingBySource::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let a1 = t.try_take(ip("192.0.2.1"), 2).unwrap();
        let _a2 = t.try_take(ip("192.0.2.1"), 2).unwrap();
        assert!(t.try_take(ip("192.0.2.1"), 2).is_none());
        // The same address mapped into IPv6 is the same source.
        assert!(t.try_take(ip("::ffff:192.0.2.1"), 2).is_none());
        // Another address is not affected.
        let _b = t.try_take(ip("192.0.2.2"), 2).unwrap();
        // One IPv6 /64 is one source.
        let _c1 = t.try_take(ip("2001:db8:1:2::1"), 2).unwrap();
        let _c2 = t.try_take(ip("2001:db8:1:2:ffff::9"), 2).unwrap();
        assert!(t.try_take(ip("2001:db8:1:2::77"), 2).is_none());
        assert!(t.try_take(ip("2001:db8:1:3::1"), 2).is_some());
        // A finished handshake frees its slot.
        drop(a1);
        assert!(t.try_take(ip("192.0.2.1"), 2).is_some());
        drop((_a2, _b, _c1, _c2));
        assert_eq!(t.len(), 0, "empty sources are removed");
    }

    /// Idle connections from one source cannot hold every handshake slot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_source_cannot_hold_every_handshake_slot() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpSocket;

        let dir = std::env::temp_dir().join(format!("om-tls-src-{}", uuid::Uuid::new_v4()));
        let ca = Arc::new(crate::stations::StationCa::init(&dir).unwrap());
        let tls =
            crate::stations::ca::server_tls(ca, &["127.0.0.1".into()], Default::default()).unwrap();
        let listener = StationTlsListener::bind_limited(
            "127.0.0.1:0".parse().unwrap(),
            tls.config,
            LOG_LIMITS,
            2,
        )
        .await
        .unwrap();
        let to = listener.local;
        let connect = |from: &'static str| async move {
            let sock = TcpSocket::new_v4().unwrap();
            sock.bind(format!("{from}:0").parse().unwrap()).unwrap();
            sock.connect(to).await.unwrap()
        };
        // Closed by the listener within the wait: EOF or a reset.
        async fn closed(tcp: &mut TcpStream, wait: Duration) -> bool {
            let mut buf = [0u8; 64];
            matches!(
                tokio::time::timeout(wait, tcp.read(&mut buf)).await,
                Ok(Ok(0)) | Ok(Err(_))
            )
        }
        let short = Duration::from_millis(500);

        // Two idle connections that never start a handshake.
        let mut idle = vec![connect("127.0.0.1").await, connect("127.0.0.1").await];
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut third = connect("127.0.0.1").await;
        assert!(
            closed(&mut third, Duration::from_secs(3)).await,
            "over the per-source limit"
        );
        // Another source still gets a slot.
        let mut other = connect("127.0.0.2").await;
        assert!(
            !closed(&mut other, short).await,
            "another source is not refused"
        );
        for c in &mut idle {
            assert!(
                !closed(c, Duration::from_millis(50)).await,
                "idle ones wait for the timeout"
            );
        }
        // Once they go, the source may connect again.
        drop(idle);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut again = connect("127.0.0.1").await;
        assert!(
            !closed(&mut again, short).await,
            "slots are freed when connections end"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
