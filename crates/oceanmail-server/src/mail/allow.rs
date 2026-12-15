//! Client allow-list for the LMTP intake (server #13).
//!
//! LMTP here is plaintext and unauthenticated. It may listen on a private
//! network (RFC 1918 or IPv6 ULA) so that mailcow's Postfix container can
//! reach it, but only with an allow-list of client addresses or networks.
//! Every entry must lie inside loopback or private address space, so a
//! typo such as `0.0.0.0/0` cannot open the intake to the Internet.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

/// Most distinct refused sources logged by one listener; after that, one
/// more line says further sources are not logged.
pub const MAX_LOGGED_SOURCES: usize = 256;

/// An address block: an address and a prefix length. The address is kept
/// with its host bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum IpNetError {
    #[error("{0:?} is not an IP address or CIDR block")]
    Syntax(String),
    #[error("{0:?} has host bits set after the prefix")]
    HostBits(String),
    #[error("{0:?} is IPv4-mapped; write the IPv4 address or block")]
    Mapped(String),
    #[error("{0} is not inside loopback or private address space")]
    NotPrivate(String),
}

impl IpNet {
    /// Parse `addr` or `addr/prefix`. A bare address is a single host.
    /// Host bits after the prefix are refused, as they usually mean a typo.
    pub fn parse(raw: &str) -> Result<Self, IpNetError> {
        let raw = raw.trim();
        let syntax = || IpNetError::Syntax(raw.to_owned());
        let (addr_part, prefix_part) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let addr: IpAddr = addr_part.parse().map_err(|_| syntax())?;
        // An IPv4-mapped entry (`::ffff:a.b.c.d`) could never match: peers
        // are compared as IPv4. Refuse it and ask for the IPv4 form.
        if addr.to_canonical() != addr {
            return Err(IpNetError::Mapped(raw.to_owned()));
        }
        let max = max_prefix(addr);
        let prefix = match prefix_part {
            None => max,
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= max)
                .ok_or_else(syntax)?,
            Some(_) => return Err(syntax()),
        };
        let net = Self {
            addr: mask(addr, prefix),
            prefix,
        };
        if net.addr != addr {
            return Err(IpNetError::HostBits(raw.to_owned()));
        }
        Ok(net)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        same_family(self.addr, ip) && mask(ip, self.prefix) == self.addr
    }

    /// Last address of the block.
    fn last(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let host = u32::MAX.checked_shr(u32::from(self.prefix)).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(a) | host))
            }
            IpAddr::V6(a) => {
                let host = u128::MAX.checked_shr(u32::from(self.prefix)).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(a) | host))
            }
        }
    }

    /// True when the whole block is loopback or private. The private and
    /// loopback ranges are aligned blocks, so an aligned block lies inside
    /// one of them exactly when its first and last addresses both do.
    pub fn is_private_or_loopback(&self) -> bool {
        private_or_loopback(self.addr) && private_or_loopback(self.last())
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

fn max_prefix(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn same_family(a: IpAddr, b: IpAddr) -> bool {
    matches!(
        (a, b),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

/// Loopback, RFC 1918, or IPv6 unique local (`fc00::/7`). IPv4-mapped IPv6
/// addresses are judged as the IPv4 address. Link-local, unspecified and
/// every public address are not private here.
pub fn private_or_loopback(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_private(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The LMTP client allow-list. Empty means every client may connect, which
/// configuration permits only for a loopback listener.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowList(Vec<IpNet>);

impl AllowList {
    /// Parse a comma-separated list. Every entry must be loopback or
    /// private; an empty list parses to an empty `AllowList`.
    pub fn parse(raw: &str) -> Result<Self, IpNetError> {
        let mut nets = Vec::new();
        for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let net = IpNet::parse(part)?;
            if !net.is_private_or_loopback() {
                return Err(IpNetError::NotPrivate(net.to_string()));
            }
            nets.push(net);
        }
        Ok(Self(nets))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `ip` may open a session. An empty list allows everyone.
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.0.is_empty() || self.0.iter().any(|n| n.contains(ip))
    }

    pub fn entries(&self) -> &[IpNet] {
        &self.0
    }
}

/// Logs each refused source once, up to [`MAX_LOGGED_SOURCES`] sources.
#[derive(Default)]
pub struct RefusalLog {
    state: Mutex<RefusalState>,
}

#[derive(Default)]
struct RefusalState {
    seen: HashSet<IpAddr>,
    /// The "further sources are not logged" line has been written.
    capped: bool,
}

impl RefusalLog {
    pub fn record(&self, ip: IpAddr) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.seen.contains(&ip) {
            return;
        }
        if st.seen.len() < MAX_LOGGED_SOURCES {
            st.seen.insert(ip);
            tracing::warn!(peer = %ip, "LMTP connection refused: source not in OCEANMAIL_LMTP_ALLOW");
        } else if !st.capped {
            st.capped = true;
            tracing::warn!(
                limit = MAX_LOGGED_SOURCES,
                "LMTP: further refused sources are not logged"
            );
        }
    }

    /// Distinct sources logged so far, and whether the cap was reached.
    pub fn logged(&self) -> (usize, bool) {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        (st.seen.len(), st.capped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_hosts_and_blocks() {
        let n = IpNet::parse("172.18.0.0/16").unwrap();
        assert!(n.contains(ip("172.18.3.4")));
        assert!(!n.contains(ip("172.19.0.1")));
        assert!(!n.contains(ip("fd00::1")), "other family");
        let h = IpNet::parse("10.1.2.3").unwrap();
        assert!(h.contains(ip("10.1.2.3")) && !h.contains(ip("10.1.2.4")));
        assert!(h.contains(ip("::ffff:10.1.2.3")), "IPv4-mapped peer");
        let v6 = IpNet::parse("fd12:3456::/32").unwrap();
        assert!(v6.contains(ip("fd12:3456::9")));
        assert_eq!(v6.to_string(), "fd12:3456::/32");
    }

    #[test]
    fn refuses_bad_syntax_and_host_bits() {
        for bad in [
            "",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "fd00::/129",
            "x/8",
            "10.0.0.0/8/8",
        ] {
            assert!(
                matches!(IpNet::parse(bad), Err(IpNetError::Syntax(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            IpNet::parse("10.1.0.0/8"),
            Err(IpNetError::HostBits(_))
        ));
        for mapped in ["::ffff:172.18.0.0/112", "::ffff:10.0.0.1"] {
            assert!(
                matches!(IpNet::parse(mapped), Err(IpNetError::Mapped(_))),
                "{mapped}"
            );
        }
    }

    #[test]
    fn private_means_whole_block() {
        for ok in [
            "127.0.0.1",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "::1",
            "fc00::/7",
            "fd00::/8",
        ] {
            assert!(IpNet::parse(ok).unwrap().is_private_or_loopback(), "{ok}");
        }
        for bad in [
            "0.0.0.0/0",
            "0.0.0.0",
            "8.8.8.8",
            "172.0.0.0/11",
            "192.168.0.0/15",
            "169.254.0.0/16",
            "::/0",
            "fe80::/10",
            "2001:db8::/32",
            "fc00::/6",
        ] {
            assert!(
                !IpNet::parse(bad).unwrap().is_private_or_loopback(),
                "{bad}"
            );
        }
    }

    #[test]
    fn allow_list() {
        let a = AllowList::parse(" 172.18.0.0/16, fd00::5 ,").unwrap();
        assert_eq!(a.entries().len(), 2);
        assert!(a.allows(ip("172.18.0.7")));
        assert!(a.allows(ip("fd00::5")));
        assert!(!a.allows(ip("127.0.0.1")));
        assert!(!a.allows(ip("8.8.8.8")));
        assert!(AllowList::parse("").unwrap().is_empty());
        assert!(
            AllowList::default().allows(ip("8.8.8.8")),
            "empty allows all"
        );
        assert_eq!(
            AllowList::parse("10.0.0.0/8,0.0.0.0/0"),
            Err(IpNetError::NotPrivate("0.0.0.0/0".into()))
        );
    }

    #[test]
    fn refusal_log_is_bounded() {
        let log = RefusalLog::default();
        log.record(ip("192.0.2.1"));
        log.record(ip("192.0.2.1"));
        assert_eq!(log.logged(), (1, false), "once per source");
        for i in 0..1000u32 {
            log.record(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)));
        }
        assert_eq!(log.logged(), (MAX_LOGGED_SOURCES, true), "bounded");
    }
}
