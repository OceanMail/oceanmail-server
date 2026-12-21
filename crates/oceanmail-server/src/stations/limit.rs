//! Per-source limit on unauthenticated registration requests.
//!
//! Registration needs no client certificate, so one source must not be able
//! to fill the pending queue. Each source may file at most [`PER_SOURCE`]
//! requests per [`WINDOW`]. IPv4 addresses are counted one by one; IPv6
//! addresses by their /64 prefix, the smallest block a single host is
//! usually given. The table is held in memory and bounded: once it tracks
//! [`MAX_SOURCES`] sources, a new source is refused until older windows end.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Registration requests one source may make per window.
pub const PER_SOURCE: u32 = 10;
/// Length of the counting window.
pub const WINDOW: Duration = Duration::from_secs(3600);
/// Most sources tracked at once.
pub const MAX_SOURCES: usize = 10_000;

#[derive(Debug)]
pub struct SourceLimiter {
    per_source: u32,
    window: Duration,
    max_sources: usize,
    seen: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl Default for SourceLimiter {
    fn default() -> Self {
        Self::new(PER_SOURCE, WINDOW, MAX_SOURCES)
    }
}

impl SourceLimiter {
    pub fn new(per_source: u32, window: Duration, max_sources: usize) -> Self {
        Self {
            per_source,
            window,
            max_sources,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Count one request from `ip` at `now`. `false` means refuse it.
    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let key = source_key(ip);
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if !seen.contains_key(&key) && seen.len() >= self.max_sources {
            let window = self.window;
            seen.retain(|_, (start, _)| now.saturating_duration_since(*start) < window);
            if seen.len() >= self.max_sources {
                return false;
            }
        }
        let entry = seen.entry(key).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_source {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// The address a limit is counted against.
pub(crate) fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_source_is_refused_after_its_quota_until_the_window_ends() {
        let l = SourceLimiter::new(3, Duration::from_secs(60), 100);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.allow(ip("192.0.2.1"), t0));
        }
        assert!(!l.allow(ip("192.0.2.1"), t0));
        assert!(!l.allow(ip("192.0.2.1"), t0 + Duration::from_secs(59)));
        // Another source has its own quota.
        assert!(l.allow(ip("192.0.2.2"), t0));
        assert!(l.allow(ip("192.0.2.1"), t0 + Duration::from_secs(60)));
    }

    #[test]
    fn ipv6_is_counted_per_64_and_mapped_ipv4_as_ipv4() {
        let l = SourceLimiter::new(1, Duration::from_secs(60), 100);
        let t0 = Instant::now();
        assert!(l.allow(ip("2001:db8:1:2::1"), t0));
        assert!(!l.allow(ip("2001:db8:1:2:ffff::9"), t0));
        assert!(l.allow(ip("2001:db8:1:3::1"), t0));
        assert!(l.allow(ip("192.0.2.7"), t0));
        assert!(!l.allow(ip("::ffff:192.0.2.7"), t0));
    }

    #[test]
    fn the_table_is_bounded_and_frees_ended_windows() {
        let l = SourceLimiter::new(5, Duration::from_secs(60), 2);
        let t0 = Instant::now();
        assert!(l.allow(ip("192.0.2.1"), t0));
        assert!(l.allow(ip("192.0.2.2"), t0));
        assert!(!l.allow(ip("192.0.2.3"), t0));
        // Known sources still count while the table is full.
        assert!(l.allow(ip("192.0.2.1"), t0));
        assert!(l.allow(ip("192.0.2.3"), t0 + Duration::from_secs(60)));
    }
}
