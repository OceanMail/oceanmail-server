//! Runtime configuration from the environment.
//!
//! Nothing security-relevant has a default: a missing database URL is an
//! error, not a silent fallback.

use std::net::SocketAddr;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is not set")]
    Missing(&'static str),
    #[error("{name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

#[derive(Clone, Debug)]
pub struct Config {
    /// PostgreSQL connection URL (`OCEANMAIL_DATABASE_URL`). Required.
    pub database_url: String,
    /// HTTP listen address (`OCEANMAIL_LISTEN`). Must be a loopback address:
    /// the client API is plaintext HTTP. Defaults to `127.0.0.1:8080`.
    pub listen: SocketAddr,
    /// Maximum database connections (`OCEANMAIL_DB_MAX_CONNECTIONS`).
    pub db_max_connections: u32,
    /// Station mutual-TLS listener; off unless all three are set.
    pub station: Option<StationListenerConfig>,
    /// Station CA directory (`OCEANMAIL_STATION_CA_DIR`), also used by the
    /// operator `station` commands without a listener.
    pub station_ca_dir: Option<std::path::PathBuf>,
    /// LMTP intake for copies from the mailcow edge; off unless `OCEANMAIL_LMTP_LISTEN`
    /// is set.
    pub lmtp: Option<LmtpListenerConfig>,
    /// Cleanup periods; see `crate::retention`.
    pub retention: crate::retention::RetentionConfig,
    /// Directory holding the key directory signing key
    /// (`OCEANMAIL_KEY_DIRECTORY_DIR`), used only by the operator `keys` and
    /// `key-directory` commands. Lab only (Q25).
    pub key_directory_dir: Option<std::path::PathBuf>,
    /// Wharf mail key file (`OCEANMAIL_MAIL_KEY_FILE`): owner-only, 64 hex
    /// digits. Required to serve; see `crate::mail::crypto`.
    pub mail_key_file: Option<std::path::PathBuf>,
}

#[derive(Clone, Debug)]
pub struct LmtpListenerConfig {
    /// `OCEANMAIL_LMTP_LISTEN`. Must be a loopback address: LMTP here is
    /// plaintext and unauthenticated.
    pub listen: SocketAddr,
    /// `OCEANMAIL_MAIL_DOMAIN`: the public mail domain (ADR-011), required.
    pub mail_domain: String,
    /// `OCEANMAIL_MAX_MESSAGE_BYTES`, default 10 MiB.
    pub max_message_bytes: usize,
    /// `OCEANMAIL_HOSTNAME` for the LMTP greeting, default `localhost`.
    pub hostname: String,
}

pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct StationListenerConfig {
    /// `OCEANMAIL_STATION_LISTEN`
    pub listen: SocketAddr,
    /// `OCEANMAIL_STATION_TLS_NAMES`: comma-separated DNS names/IPs for the
    /// Server certificate Stations will see.
    pub tls_names: Vec<String>,
    pub ca_dir: std::path::PathBuf,
}

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
pub const DEFAULT_DB_MAX_CONNECTIONS: u32 = 10;

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Build a config from any key lookup; used by `from_env` and tests.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let database_url = get("OCEANMAIL_DATABASE_URL")
            .filter(|v| !v.trim().is_empty())
            .ok_or(ConfigError::Missing("OCEANMAIL_DATABASE_URL"))?;

        let listen_raw = get("OCEANMAIL_LISTEN").unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
        let listen: SocketAddr =
            listen_raw
                .parse()
                .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
                    name: "OCEANMAIL_LISTEN",
                    reason: e.to_string(),
                })?;
        // The client API is plain HTTP: passwords, bearer tokens and mail
        // would cross the network in clear. Same rule as LMTP; TLS for
        // clients comes from a front end, not from this listener.
        if !listen.ip().is_loopback() {
            return Err(ConfigError::Invalid {
                name: "OCEANMAIL_LISTEN",
                reason: "the client API is plaintext HTTP; bind it to loopback".into(),
            });
        }

        let db_max_connections = match get("OCEANMAIL_DB_MAX_CONNECTIONS") {
            None => DEFAULT_DB_MAX_CONNECTIONS,
            Some(v) => match v.parse::<u32>() {
                Ok(n) if (1..=1000).contains(&n) => n,
                _ => {
                    return Err(ConfigError::Invalid {
                        name: "OCEANMAIL_DB_MAX_CONNECTIONS",
                        reason: format!("expected 1..=1000, got {v:?}"),
                    });
                }
            },
        };

        let station_ca_dir = get("OCEANMAIL_STATION_CA_DIR")
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from);
        let station = match get("OCEANMAIL_STATION_LISTEN").filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(raw) => {
                let listen =
                    raw.parse()
                        .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
                            name: "OCEANMAIL_STATION_LISTEN",
                            reason: e.to_string(),
                        })?;
                let tls_names: Vec<String> = get("OCEANMAIL_STATION_TLS_NAMES")
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if tls_names.is_empty() {
                    return Err(ConfigError::Missing("OCEANMAIL_STATION_TLS_NAMES"));
                }
                let ca_dir = station_ca_dir
                    .clone()
                    .ok_or(ConfigError::Missing("OCEANMAIL_STATION_CA_DIR"))?;
                Some(StationListenerConfig {
                    listen,
                    tls_names,
                    ca_dir,
                })
            }
        };

        let lmtp = match get("OCEANMAIL_LMTP_LISTEN").filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(raw) => {
                let listen: SocketAddr =
                    raw.parse()
                        .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
                            name: "OCEANMAIL_LMTP_LISTEN",
                            reason: e.to_string(),
                        })?;
                if !listen.ip().is_loopback() {
                    return Err(ConfigError::Invalid {
                        name: "OCEANMAIL_LMTP_LISTEN",
                        reason: "LMTP is plaintext and unauthenticated; bind it to loopback".into(),
                    });
                }
                let mail_domain = get("OCEANMAIL_MAIL_DOMAIN")
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty() && d.contains('.') && !d.contains('@'))
                    .ok_or(ConfigError::Missing("OCEANMAIL_MAIL_DOMAIN"))?;
                let max_message_bytes = match get("OCEANMAIL_MAX_MESSAGE_BYTES") {
                    None => DEFAULT_MAX_MESSAGE_BYTES,
                    Some(v) => match v.parse::<usize>() {
                        Ok(n) if (1024..=(100 * 1024 * 1024)).contains(&n) => n,
                        _ => {
                            return Err(ConfigError::Invalid {
                                name: "OCEANMAIL_MAX_MESSAGE_BYTES",
                                reason: format!("expected 1024..=104857600, got {v:?}"),
                            });
                        }
                    },
                };
                Some(LmtpListenerConfig {
                    listen,
                    mail_domain,
                    max_message_bytes,
                    hostname: get("OCEANMAIL_HOSTNAME").unwrap_or_else(|| "localhost".into()),
                })
            }
        };

        let retention = retention_from(&get)?;
        let key_directory_dir = get("OCEANMAIL_KEY_DIRECTORY_DIR")
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from);
        let mail_key_file = get("OCEANMAIL_MAIL_KEY_FILE")
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from);

        Ok(Self {
            retention,
            mail_key_file,
            database_url,
            listen,
            db_max_connections,
            station,
            station_ca_dir,
            lmtp,
            key_directory_dir,
        })
    }
}

fn bounded(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    range: std::ops::RangeInclusive<i64>,
) -> Result<Option<i64>, ConfigError> {
    match get(name).filter(|v| !v.trim().is_empty()) {
        None => Ok(None),
        Some(v) => match v.trim().parse::<i64>() {
            Ok(n) if range.contains(&n) => Ok(Some(n)),
            _ => Err(ConfigError::Invalid {
                name,
                reason: format!("expected {}..={}, got {v:?}", range.start(), range.end()),
            }),
        },
    }
}

fn retention_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<crate::retention::RetentionConfig, ConfigError> {
    use time::Duration;
    let mut r = crate::retention::RetentionConfig::default();
    if let Some(s) = bounded(get, "OCEANMAIL_RETENTION_INTERVAL_SECS", 60..=86_400)? {
        r.interval = std::time::Duration::from_secs(s.unsigned_abs());
    }
    if let Some(d) = bounded(get, "OCEANMAIL_RETENTION_SESSIONS_DAYS", 1..=3650)? {
        r.sessions_after = Duration::days(d);
    }
    if let Some(d) = bounded(get, "OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS", 1..=3650)? {
        r.login_failures_after = Duration::days(d);
    }
    if let Some(d) = bounded(get, "OCEANMAIL_RETENTION_REGISTRATIONS_DAYS", 1..=365)? {
        r.registrations_after = Duration::days(d);
    }
    // 0 or unset keeps telemetry: its retention is not decided.
    if let Some(d) = bounded(get, "OCEANMAIL_RETENTION_TELEMETRY_DAYS", 0..=3650)? {
        r.telemetry_after = (d > 0).then(|| Duration::days(d));
    }
    // At least one day, so a flag set by mistake can still be cleared.
    if let Some(d) = bounded(get, "OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS", 1..=3650)? {
        r.flagged_mail_after = Duration::days(d);
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn database_url_is_required() {
        let err = Config::from_lookup(lookup(&[])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing("OCEANMAIL_DATABASE_URL")
        ));
        let err = Config::from_lookup(lookup(&[("OCEANMAIL_DATABASE_URL", "  ")])).unwrap_err();
        assert!(matches!(err, ConfigError::Missing(_)));
    }

    #[test]
    fn defaults_listen_on_loopback() {
        let c =
            Config::from_lookup(lookup(&[("OCEANMAIL_DATABASE_URL", "postgres://x/y")])).unwrap();
        assert!(c.listen.ip().is_loopback());
        assert_eq!(c.listen.port(), 8080);
        assert_eq!(c.db_max_connections, DEFAULT_DB_MAX_CONNECTIONS);
    }

    #[test]
    fn station_listener_needs_names_and_ca() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let c = Config::from_lookup(lookup(&[base])).unwrap();
        assert!(c.station.is_none(), "off by default");
        let l = ("OCEANMAIL_STATION_LISTEN", "0.0.0.0:8443");
        assert!(Config::from_lookup(lookup(&[base, l])).is_err());
        let names = ("OCEANMAIL_STATION_TLS_NAMES", "server.test, 10.0.0.1");
        assert!(Config::from_lookup(lookup(&[base, l, names])).is_err());
        let ca = ("OCEANMAIL_STATION_CA_DIR", "/var/lib/oceanmail/station-ca");
        let s = Config::from_lookup(lookup(&[base, l, names, ca]))
            .unwrap()
            .station
            .unwrap();
        assert_eq!(s.tls_names, vec!["server.test", "10.0.0.1"]);
    }

    #[test]
    fn lmtp_is_loopback_only_and_needs_a_domain() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let domain = ("OCEANMAIL_MAIL_DOMAIN", "OceanMail.test");
        let open = ("OCEANMAIL_LMTP_LISTEN", "0.0.0.0:2424");
        assert!(Config::from_lookup(lookup(&[base, domain, open])).is_err());
        let lo = ("OCEANMAIL_LMTP_LISTEN", "127.0.0.1:2424");
        assert!(
            Config::from_lookup(lookup(&[base, lo])).is_err(),
            "domain required"
        );
        let l = Config::from_lookup(lookup(&[base, lo, domain]))
            .unwrap()
            .lmtp
            .unwrap();
        assert_eq!(l.mail_domain, "oceanmail.test");
        assert_eq!(l.max_message_bytes, DEFAULT_MAX_MESSAGE_BYTES);
    }

    #[test]
    fn retention_settings() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let r = Config::from_lookup(lookup(&[base])).unwrap().retention;
        assert_eq!(r, crate::retention::RetentionConfig::default());
        assert!(r.telemetry_after.is_none(), "telemetry kept by default");
        let r = Config::from_lookup(lookup(&[
            base,
            ("OCEANMAIL_RETENTION_INTERVAL_SECS", "600"),
            ("OCEANMAIL_RETENTION_SESSIONS_DAYS", "7"),
            ("OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS", "2"),
            ("OCEANMAIL_RETENTION_REGISTRATIONS_DAYS", "3"),
            ("OCEANMAIL_RETENTION_TELEMETRY_DAYS", "90"),
            ("OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS", "14"),
        ]))
        .unwrap()
        .retention;
        assert_eq!(r.interval.as_secs(), 600);
        assert_eq!(r.sessions_after, time::Duration::days(7));
        assert_eq!(r.login_failures_after, time::Duration::days(2));
        assert_eq!(r.registrations_after, time::Duration::days(3));
        assert_eq!(r.telemetry_after, Some(time::Duration::days(90)));
        assert_eq!(r.flagged_mail_after, time::Duration::days(14));
        for (k, bad) in [
            ("OCEANMAIL_RETENTION_INTERVAL_SECS", "59"),
            ("OCEANMAIL_RETENTION_SESSIONS_DAYS", "0"),
            ("OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS", "x"),
            ("OCEANMAIL_RETENTION_REGISTRATIONS_DAYS", "0"),
            ("OCEANMAIL_RETENTION_REGISTRATIONS_DAYS", "366"),
            ("OCEANMAIL_RETENTION_TELEMETRY_DAYS", "-1"),
            ("OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS", "0"),
        ] {
            assert!(
                Config::from_lookup(lookup(&[base, (k, bad)])).is_err(),
                "{k}={bad}"
            );
        }
    }

    #[test]
    fn client_listener_is_loopback_only() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        for open in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.0.0.5:8080",
            "203.0.113.7:80",
        ] {
            let err = Config::from_lookup(lookup(&[base, ("OCEANMAIL_LISTEN", open)])).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "OCEANMAIL_LISTEN",
                        ..
                    }
                ),
                "{open} should be refused"
            );
        }
        for lo in ["127.0.0.1:9000", "127.0.0.2:8080", "[::1]:8080"] {
            let c = Config::from_lookup(lookup(&[base, ("OCEANMAIL_LISTEN", lo)])).unwrap();
            assert_eq!(c.listen, lo.parse::<SocketAddr>().unwrap());
        }
    }

    #[test]
    fn client_listener_refuses_ipv4_mapped_loopback() {
        // `Ipv6Addr::is_loopback` is true only for `::1`, so the IPv4-mapped
        // form of 127.0.0.1 is not loopback to the check and is refused.
        // Pin that: a later change to the check must not let it through
        // without a decision.
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        for mapped in ["[::ffff:127.0.0.1]:8080", "[::ffff:7f00:1]:8080"] {
            let err =
                Config::from_lookup(lookup(&[base, ("OCEANMAIL_LISTEN", mapped)])).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "OCEANMAIL_LISTEN",
                        ..
                    }
                ),
                "{mapped} should be refused"
            );
        }
    }

    #[test]
    fn rejects_bad_values() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        assert!(Config::from_lookup(lookup(&[base, ("OCEANMAIL_LISTEN", "nope")])).is_err());
        for bad in ["0", "1001", "-1", "ten"] {
            assert!(
                Config::from_lookup(lookup(&[base, ("OCEANMAIL_DB_MAX_CONNECTIONS", bad)]))
                    .is_err(),
                "{bad} should be rejected"
            );
        }
    }
}
