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
    /// HTTP listen address (`OCEANMAIL_LISTEN`). Defaults to loopback only.
    pub listen: SocketAddr,
    /// Maximum database connections (`OCEANMAIL_DB_MAX_CONNECTIONS`).
    pub db_max_connections: u32,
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
        let listen =
            listen_raw
                .parse()
                .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
                    name: "OCEANMAIL_LISTEN",
                    reason: e.to_string(),
                })?;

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

        Ok(Self {
            database_url,
            listen,
            db_max_connections,
        })
    }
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
