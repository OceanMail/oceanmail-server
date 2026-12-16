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
    /// mailcow IMAP as the Dovecot master user (server #36, ADR-027
    /// decision 6); off unless `OCEANMAIL_MAILCOW_IMAP_HOST` is set.
    pub mailcow_imap: Option<MailcowImapConfig>,
    /// SMTP submission of Internet-bound mail to mailcow (server #39,
    /// ADR-027); off unless `OCEANMAIL_MAILCOW_SMTP_HOST` is set.
    pub mailcow_smtp: Option<MailcowSmtpConfig>,
    /// mailcow provisioning API (server #40, ADR-027); off unless
    /// `OCEANMAIL_MAILCOW_API_URL` is set.
    pub mailcow_api: Option<MailcowApiConfig>,
}

/// How the Wharf reaches the mailcow REST API, for provisioning only. See
/// `crate::mailcow::api`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailcowApiConfig {
    /// Host from `OCEANMAIL_MAILCOW_API_URL` (`https://host[:port]`, no
    /// path). Also the name the TLS certificate is checked against.
    pub host: String,
    /// Port from the URL; default 443 (80 for `http`).
    pub port: u16,
    pub scheme: MailcowApiScheme,
    /// `OCEANMAIL_MAILCOW_API_KEY_FILE`: owner-only file holding the API key
    /// (a Server key under Q25: lab only).
    pub api_key_file: std::path::PathBuf,
    /// `OCEANMAIL_MAILCOW_API_TIMEOUT_SECS`, default 30: limit on each call.
    pub timeout: std::time::Duration,
}

/// `https` needs `OCEANMAIL_MAILCOW_API_CA_FILE` (PEM CA certificates
/// trusted for mailcow's certificate; no implicit trust store). `http` is
/// allowed only to a literal loopback IP: the API key must not cross the
/// network in clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailcowApiScheme {
    Https { ca_file: std::path::PathBuf },
    Http,
}

pub const DEFAULT_MAILCOW_API_TIMEOUT_SECS: u64 = 30;
/// How the Wharf reaches mailcow's Dovecot over IMAP. See
/// `crate::mailcow::imap`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailcowImapConfig {
    /// `OCEANMAIL_MAILCOW_IMAP_HOST`: DNS name or IP address. Also the name
    /// the TLS certificate is checked against.
    pub host: String,
    /// `OCEANMAIL_MAILCOW_IMAP_PORT`, default 993 with TLS, 143 without.
    pub port: u16,
    /// TLS settings; `None` only for a loopback host
    /// (`OCEANMAIL_MAILCOW_IMAP_TLS=off`).
    pub tls: Option<MailcowImapTls>,
    /// `OCEANMAIL_MAILCOW_IMAP_MASTER_USER`: the Dovecot master user name.
    pub master_user: String,
    /// `OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE`: owner-only file
    /// holding the master password (a Server key under Q25: lab only).
    pub master_password_file: std::path::PathBuf,
    /// `OCEANMAIL_MAILCOW_IMAP_TIMEOUT_SECS`, default 30: limit on each
    /// connect, login and command.
    pub timeout: std::time::Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailcowImapTls {
    /// `OCEANMAIL_MAILCOW_IMAP_CA_FILE`: PEM file of the CA certificates
    /// trusted for mailcow's IMAP certificate (for a public certificate,
    /// the system bundle). Required with TLS: there is no implicit trust
    /// store.
    pub ca_file: std::path::PathBuf,
}

pub const DEFAULT_MAILCOW_IMAP_TIMEOUT_SECS: u64 = 30;

/// How the Wharf submits Internet-bound mail to mailcow. See
/// `crate::mail::submit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailcowSmtpConfig {
    /// `OCEANMAIL_MAILCOW_SMTP_HOST`: DNS name or IP address. Also the name
    /// the TLS certificate is checked against.
    pub host: String,
    /// `OCEANMAIL_MAILCOW_SMTP_PORT`, default 587 (465 with implicit TLS).
    pub port: u16,
    pub tls: MailcowSmtpTls,
    /// `OCEANMAIL_MAILCOW_SMTP_USER`: the dedicated relay account.
    pub user: String,
    /// `OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE`: owner-only file holding the
    /// relay password (a Server key under Q25: lab only).
    pub password_file: std::path::PathBuf,
    /// `OCEANMAIL_MAILCOW_SMTP_TIMEOUT_SECS`, default 30: limit on each
    /// connect, handshake and command.
    pub timeout: std::time::Duration,
    /// Name sent in `EHLO`: `OCEANMAIL_HOSTNAME`, default `localhost`.
    pub helo: String,
}

/// `OCEANMAIL_MAILCOW_SMTP_TLS`: `starttls` (default), `tls` (implicit) or
/// `off` (a literal loopback IP only). `OCEANMAIL_MAILCOW_SMTP_CA_FILE`
/// names the PEM CA certificates trusted for mailcow's certificate; it is
/// required with TLS, as there is no implicit trust store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailcowSmtpTls {
    StartTls { ca_file: std::path::PathBuf },
    Implicit { ca_file: std::path::PathBuf },
    Off,
}

pub const DEFAULT_MAILCOW_SMTP_TIMEOUT_SECS: u64 = 30;

#[derive(Clone, Debug)]
pub struct LmtpListenerConfig {
    /// `OCEANMAIL_LMTP_LISTEN`. Loopback, or a private address (RFC 1918 or
    /// IPv6 ULA) with `allow` set: LMTP here is plaintext and
    /// unauthenticated, so it must never face the Internet.
    pub listen: SocketAddr,
    /// `OCEANMAIL_LMTP_ALLOW`: comma-separated client addresses or CIDR
    /// blocks, each inside loopback or private space. Required unless the
    /// listener is on loopback.
    pub allow: crate::mail::allow::AllowList,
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
                let ip = listen.ip().to_canonical();
                if !ip.is_loopback() && !crate::mail::allow::private_or_loopback(ip) {
                    return Err(ConfigError::Invalid {
                        name: "OCEANMAIL_LMTP_LISTEN",
                        reason: "LMTP is plaintext and unauthenticated; bind it to loopback \
                                 or a private (RFC 1918 or ULA) address"
                            .into(),
                    });
                }
                let allow = crate::mail::allow::AllowList::parse(
                    &get("OCEANMAIL_LMTP_ALLOW").unwrap_or_default(),
                )
                .map_err(|e| ConfigError::Invalid {
                    name: "OCEANMAIL_LMTP_ALLOW",
                    reason: e.to_string(),
                })?;
                if !ip.is_loopback() && allow.is_empty() {
                    return Err(ConfigError::Missing("OCEANMAIL_LMTP_ALLOW"));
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
                    allow,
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

        let mailcow_imap = mailcow_imap_from(&get)?;
        let mailcow_smtp = mailcow_smtp_from(&get)?;
        let mailcow_api = mailcow_api_from(&get)?;

        Ok(Self {
            mailcow_imap,
            mailcow_smtp,
            mailcow_api,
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

/// True only for a literal loopback IP address: the only host the
/// master-user credential may be sent to without TLS. A name such as
/// `localhost` is refused, because it goes through the system resolver.
fn is_loopback_host(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn mailcow_imap_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<MailcowImapConfig>, ConfigError> {
    let Some(host) = get("OCEANMAIL_MAILCOW_IMAP_HOST")
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
    else {
        return Ok(None);
    };
    if host
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/' || b == b'@')
    {
        return Err(ConfigError::Invalid {
            name: "OCEANMAIL_MAILCOW_IMAP_HOST",
            reason: "expected a host name or IP address, without port or scheme".into(),
        });
    }
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    // The master password opens every mailbox: it leaves the host only
    // inside TLS (ADR-027 decision 6). Implicit TLS (port 993) only; no
    // STARTTLS, so there is no plaintext phase to strip.
    let tls_on = match get("OCEANMAIL_MAILCOW_IMAP_TLS")
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("" | "on") => true,
        Some("off") => {
            if !is_loopback_host(&host) {
                return Err(ConfigError::Invalid {
                    name: "OCEANMAIL_MAILCOW_IMAP_TLS",
                    reason: "TLS may be off only for a loopback host; \
                             the master password must not cross the network in clear"
                        .into(),
                });
            }
            false
        }
        Some(other) => {
            return Err(ConfigError::Invalid {
                name: "OCEANMAIL_MAILCOW_IMAP_TLS",
                reason: format!("expected on or off, got {other:?}"),
            });
        }
    };
    let tls = if tls_on {
        let ca_file = get("OCEANMAIL_MAILCOW_IMAP_CA_FILE")
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from)
            .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_IMAP_CA_FILE"))?;
        Some(MailcowImapTls { ca_file })
    } else {
        None
    };
    let port = match bounded(get, "OCEANMAIL_MAILCOW_IMAP_PORT", 1..=65_535)? {
        Some(p) => u16::try_from(p).expect("bounded to the u16 range"),
        None if tls_on => 993,
        None => 143,
    };
    let master_user = get("OCEANMAIL_MAILCOW_IMAP_MASTER_USER")
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_IMAP_MASTER_USER"))?;
    if master_user
        .chars()
        .any(|c| c.is_control() || c == '*' || c.is_whitespace())
    {
        return Err(ConfigError::Invalid {
            name: "OCEANMAIL_MAILCOW_IMAP_MASTER_USER",
            reason: "must not contain spaces, control characters or `*`".into(),
        });
    }
    let master_password_file = get("OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE")
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
        .ok_or(ConfigError::Missing(
            "OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE",
        ))?;
    let timeout = bounded(get, "OCEANMAIL_MAILCOW_IMAP_TIMEOUT_SECS", 1..=600)?
        .map_or(DEFAULT_MAILCOW_IMAP_TIMEOUT_SECS, i64::unsigned_abs);
    Ok(Some(MailcowImapConfig {
        host,
        port,
        tls,
        master_user,
        master_password_file,
        timeout: std::time::Duration::from_secs(timeout),
    }))
}

/// True only for a literal loopback IP address. A name such as `localhost`
/// is refused, because it goes through the system resolver.
fn literal_loopback(host: &str) -> bool {
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn mailcow_api_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<MailcowApiConfig>, ConfigError> {
    const URL: &str = "OCEANMAIL_MAILCOW_API_URL";
    let Some(url) = get(URL)
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
    else {
        return Ok(None);
    };
    let invalid = |reason: &str| ConfigError::Invalid {
        name: URL,
        reason: reason.to_owned(),
    };
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(invalid("expected https://host[:port]"));
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'@' | b'?' | b'#')
        })
    {
        return Err(invalid(
            "expected https://host[:port], without user, path or query (the client adds /api/v1)",
        ));
    }
    // `[v6]`, `[v6]:port`, `host` or `host:port`.
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or_else(|| invalid("unclosed '['"))?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid("bad IPv6 address"));
        }
        match after {
            "" => (h.to_owned(), None),
            p => (
                h.to_owned(),
                Some(p.strip_prefix(':').ok_or_else(|| invalid("bad port"))?),
            ),
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p)),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty() {
        return Err(invalid("no host"));
    }
    let port = match port {
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 => n,
            _ => return Err(invalid("bad port")),
        },
        None if https => 443,
        None => 80,
    };
    let scheme = if https {
        MailcowApiScheme::Https {
            ca_file: get("OCEANMAIL_MAILCOW_API_CA_FILE")
                .filter(|v| !v.trim().is_empty())
                .map(std::path::PathBuf::from)
                .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_API_CA_FILE"))?,
        }
    } else if literal_loopback(&host) {
        MailcowApiScheme::Http
    } else {
        return Err(invalid(
            "http is allowed only to a loopback IP address; \
             the API key must not cross the network in clear",
        ));
    };
    let api_key_file = get("OCEANMAIL_MAILCOW_API_KEY_FILE")
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
        .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_API_KEY_FILE"))?;
    let timeout = bounded(get, "OCEANMAIL_MAILCOW_API_TIMEOUT_SECS", 1..=600)?
        .map_or(DEFAULT_MAILCOW_API_TIMEOUT_SECS, i64::unsigned_abs);
    Ok(Some(MailcowApiConfig {
        host,
        port,
        scheme,
        api_key_file,
        timeout: std::time::Duration::from_secs(timeout),
    }))
}

fn mailcow_smtp_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<MailcowSmtpConfig>, ConfigError> {
    let Some(host) = get("OCEANMAIL_MAILCOW_SMTP_HOST")
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
    else {
        return Ok(None);
    };
    if host
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'/' || b == b'@')
    {
        return Err(ConfigError::Invalid {
            name: "OCEANMAIL_MAILCOW_SMTP_HOST",
            reason: "expected a host name or IP address, without port or scheme".into(),
        });
    }
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    // A colon is allowed only in an IPv6 address: `name:587` is a port.
    if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(ConfigError::Invalid {
            name: "OCEANMAIL_MAILCOW_SMTP_HOST",
            reason: "expected a host name or IP address, without port or scheme; \
                     set the port in OCEANMAIL_MAILCOW_SMTP_PORT"
                .into(),
        });
    }
    let ca_file = || {
        get("OCEANMAIL_MAILCOW_SMTP_CA_FILE")
            .filter(|v| !v.trim().is_empty())
            .map(std::path::PathBuf::from)
            .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_SMTP_CA_FILE"))
    };
    // The relay password leaves the host only inside TLS. With STARTTLS the
    // client refuses a server that does not offer it.
    let tls = match get("OCEANMAIL_MAILCOW_SMTP_TLS")
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("" | "starttls") => MailcowSmtpTls::StartTls {
            ca_file: ca_file()?,
        },
        Some("tls") => MailcowSmtpTls::Implicit {
            ca_file: ca_file()?,
        },
        Some("off") => {
            if !literal_loopback(&host) {
                return Err(ConfigError::Invalid {
                    name: "OCEANMAIL_MAILCOW_SMTP_TLS",
                    reason: "TLS may be off only for a loopback IP address; \
                             the relay password must not cross the network in clear"
                        .into(),
                });
            }
            MailcowSmtpTls::Off
        }
        Some(other) => {
            return Err(ConfigError::Invalid {
                name: "OCEANMAIL_MAILCOW_SMTP_TLS",
                reason: format!("expected starttls, tls or off, got {other:?}"),
            });
        }
    };
    let port = match bounded(get, "OCEANMAIL_MAILCOW_SMTP_PORT", 1..=65_535)? {
        Some(p) => u16::try_from(p).expect("bounded to the u16 range"),
        None if matches!(tls, MailcowSmtpTls::Implicit { .. }) => 465,
        None => 587,
    };
    let user = get("OCEANMAIL_MAILCOW_SMTP_USER")
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_SMTP_USER"))?;
    if user.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ConfigError::Invalid {
            name: "OCEANMAIL_MAILCOW_SMTP_USER",
            reason: "must not contain spaces or control characters".into(),
        });
    }
    let password_file = get("OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE")
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
        .ok_or(ConfigError::Missing("OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE"))?;
    let timeout = bounded(get, "OCEANMAIL_MAILCOW_SMTP_TIMEOUT_SECS", 1..=600)?
        .map_or(DEFAULT_MAILCOW_SMTP_TIMEOUT_SECS, i64::unsigned_abs);
    let helo = get("OCEANMAIL_HOSTNAME")
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into());
    if !helo
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'))
    {
        return Err(ConfigError::Invalid {
            name: "OCEANMAIL_HOSTNAME",
            reason: "expected a host name or address literal".into(),
        });
    }
    Ok(Some(MailcowSmtpConfig {
        host,
        port,
        tls,
        user,
        password_file,
        timeout: std::time::Duration::from_secs(timeout),
        helo,
    }))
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
    if let Some(d) = bounded(get, "OCEANMAIL_RETENTION_OUTBOUND_DAYS", 1..=3650)? {
        r.outbound_after = Duration::days(d);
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
    fn lmtp_loopback_needs_a_domain() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let domain = ("OCEANMAIL_MAIL_DOMAIN", "OceanMail.test");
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
        assert!(l.allow.is_empty(), "loopback needs no allow-list");
        let v6 = ("OCEANMAIL_LMTP_LISTEN", "[::1]:2424");
        assert!(Config::from_lookup(lookup(&[base, v6, domain])).is_ok());
        // An allow-list on loopback is kept and still applies.
        let allow = ("OCEANMAIL_LMTP_ALLOW", "127.0.0.1");
        let l = Config::from_lookup(lookup(&[base, lo, domain, allow]))
            .unwrap()
            .lmtp
            .unwrap();
        assert_eq!(l.allow.entries().len(), 1);
    }

    #[test]
    fn lmtp_private_needs_an_allow_list() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let domain = ("OCEANMAIL_MAIL_DOMAIN", "oceanmail.test");
        for listen in [
            "172.18.0.5:2424",
            "10.0.0.2:24",
            "192.168.7.1:24",
            "[fd00::2]:24",
        ] {
            let l = ("OCEANMAIL_LMTP_LISTEN", listen);
            let err = Config::from_lookup(lookup(&[base, domain, l])).unwrap_err();
            assert!(
                matches!(err, ConfigError::Missing("OCEANMAIL_LMTP_ALLOW")),
                "{listen}: {err}"
            );
            let empty = ("OCEANMAIL_LMTP_ALLOW", " , ");
            assert!(Config::from_lookup(lookup(&[base, domain, l, empty])).is_err());
            let allow = ("OCEANMAIL_LMTP_ALLOW", "172.18.0.0/16, fd00::/8");
            let c = Config::from_lookup(lookup(&[base, domain, l, allow]))
                .unwrap()
                .lmtp
                .unwrap();
            assert_eq!(c.allow.entries().len(), 2, "{listen}");
        }
        let l = ("OCEANMAIL_LMTP_LISTEN", "172.18.0.5:2424");
        for bad in ["0.0.0.0/0", "8.8.8.8", "172.18.0.0/8", "nonsense"] {
            let allow = ("OCEANMAIL_LMTP_ALLOW", bad);
            let err = Config::from_lookup(lookup(&[base, domain, l, allow])).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "OCEANMAIL_LMTP_ALLOW",
                        ..
                    }
                ),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn lmtp_public_listen_is_refused() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let domain = ("OCEANMAIL_MAIL_DOMAIN", "oceanmail.test");
        let allow = ("OCEANMAIL_LMTP_ALLOW", "172.18.0.0/16");
        for listen in [
            "0.0.0.0:2424",
            "[::]:2424",
            "203.0.113.5:24",
            "[2001:db8::1]:24",
            "169.254.1.1:24",
            "[fe80::1]:24",
        ] {
            let l = ("OCEANMAIL_LMTP_LISTEN", listen);
            let err = Config::from_lookup(lookup(&[base, domain, l, allow])).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "OCEANMAIL_LMTP_LISTEN",
                        ..
                    }
                ),
                "{listen}: {err}"
            );
        }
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
            ("OCEANMAIL_RETENTION_OUTBOUND_DAYS", "2"),
        ]))
        .unwrap()
        .retention;
        assert_eq!(r.interval.as_secs(), 600);
        assert_eq!(r.sessions_after, time::Duration::days(7));
        assert_eq!(r.login_failures_after, time::Duration::days(2));
        assert_eq!(r.registrations_after, time::Duration::days(3));
        assert_eq!(r.telemetry_after, Some(time::Duration::days(90)));
        assert_eq!(r.flagged_mail_after, time::Duration::days(14));
        assert_eq!(r.outbound_after, time::Duration::days(2));
        for (k, bad) in [
            ("OCEANMAIL_RETENTION_INTERVAL_SECS", "59"),
            ("OCEANMAIL_RETENTION_SESSIONS_DAYS", "0"),
            ("OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS", "x"),
            ("OCEANMAIL_RETENTION_REGISTRATIONS_DAYS", "0"),
            ("OCEANMAIL_RETENTION_REGISTRATIONS_DAYS", "366"),
            ("OCEANMAIL_RETENTION_TELEMETRY_DAYS", "-1"),
            ("OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS", "0"),
            ("OCEANMAIL_RETENTION_OUTBOUND_DAYS", "0"),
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
    fn mailcow_api_is_off_by_default_and_needs_https_off_loopback() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        let key = (
            "OCEANMAIL_MAILCOW_API_KEY_FILE",
            "/etc/oceanmail/mailcow-api-key",
        );
        let ca = ("OCEANMAIL_MAILCOW_API_CA_FILE", "/etc/ssl/certs/ca.pem");
        let api = |url| -> Result<Option<MailcowApiConfig>, ConfigError> {
            Config::from_lookup(lookup(&[base, key, ca, ("OCEANMAIL_MAILCOW_API_URL", url)]))
                .map(|c| c.mailcow_api)
        };
        assert!(
            Config::from_lookup(lookup(&[base, key, ca]))
                .unwrap()
                .mailcow_api
                .is_none(),
            "off by default"
        );

        let c = api("https://mail.example.org").unwrap().unwrap();
        assert_eq!((c.host.as_str(), c.port), ("mail.example.org", 443));
        assert!(matches!(c.scheme, MailcowApiScheme::Https { .. }));
        assert_eq!(c.timeout.as_secs(), DEFAULT_MAILCOW_API_TIMEOUT_SECS);
        let c = api("https://mail.example.org:8443/").unwrap().unwrap();
        assert_eq!(c.port, 8443);
        let c = api("https://[2001:db8::1]:8443").unwrap().unwrap();
        assert_eq!((c.host.as_str(), c.port), ("2001:db8::1", 8443));
        let c = api("http://127.0.0.1:8080").unwrap().unwrap();
        assert_eq!((c.scheme, c.port), (MailcowApiScheme::Http, 8080));
        let c = api("http://[::1]").unwrap().unwrap();
        assert_eq!((c.host.as_str(), c.port), ("::1", 80));

        // The API key never crosses the network in clear.
        for bad in [
            "http://mail.example.org",
            "http://localhost:8080",
            "http://10.0.0.5",
            "ftp://mail.example.org",
            "mail.example.org",
            "https://mail.example.org/api/v1",
            "https://user@mail.example.org",
            "https://mail.example.org:0",
            "https://mail.example.org:http",
            "https://[mail.example.org]",
            "https://",
        ] {
            assert!(
                matches!(
                    api(bad),
                    Err(ConfigError::Invalid {
                        name: "OCEANMAIL_MAILCOW_API_URL",
                        ..
                    })
                ),
                "{bad}"
            );
        }

        // https needs a CA file; every configuration needs the key file.
        let url = ("OCEANMAIL_MAILCOW_API_URL", "https://mail.example.org");
        assert!(matches!(
            Config::from_lookup(lookup(&[base, key, url])),
            Err(ConfigError::Missing("OCEANMAIL_MAILCOW_API_CA_FILE"))
        ));
        assert!(matches!(
            Config::from_lookup(lookup(&[base, ca, url])),
            Err(ConfigError::Missing("OCEANMAIL_MAILCOW_API_KEY_FILE"))
        ));
        let slow = ("OCEANMAIL_MAILCOW_API_TIMEOUT_SECS", "601");
        assert!(Config::from_lookup(lookup(&[base, key, ca, url, slow])).is_err());
    }

    #[test]
    fn mailcow_imap_needs_tls_off_host() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        assert!(
            Config::from_lookup(lookup(&[base]))
                .unwrap()
                .mailcow_imap
                .is_none(),
            "off by default"
        );
        let host = ("OCEANMAIL_MAILCOW_IMAP_HOST", "mail.example.org");
        let user = ("OCEANMAIL_MAILCOW_IMAP_MASTER_USER", "wharf");
        let pw = (
            "OCEANMAIL_MAILCOW_IMAP_MASTER_PASSWORD_FILE",
            "/etc/oceanmail/imap-master",
        );
        let ca = ("OCEANMAIL_MAILCOW_IMAP_CA_FILE", "/etc/ssl/certs/ca.pem");
        // TLS is on by default and needs a CA file.
        let err = Config::from_lookup(lookup(&[base, host, user, pw])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing("OCEANMAIL_MAILCOW_IMAP_CA_FILE")
        ));
        let c = Config::from_lookup(lookup(&[base, host, user, pw, ca]))
            .unwrap()
            .mailcow_imap
            .unwrap();
        assert_eq!(c.host, "mail.example.org");
        assert_eq!(c.port, 993);
        assert_eq!(c.master_user, "wharf");
        assert!(c.tls.is_some());
        assert_eq!(c.timeout.as_secs(), DEFAULT_MAILCOW_IMAP_TIMEOUT_SECS);
        // The master password never leaves the host in clear.
        for h in [
            "mail.example.org",
            "10.0.0.5",
            "localhost",
            "localhost.example.org",
        ] {
            let err = Config::from_lookup(lookup(&[
                base,
                ("OCEANMAIL_MAILCOW_IMAP_HOST", h),
                ("OCEANMAIL_MAILCOW_IMAP_TLS", "off"),
                user,
                pw,
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "OCEANMAIL_MAILCOW_IMAP_TLS",
                        ..
                    }
                ),
                "{h}"
            );
        }
        for h in ["127.0.0.1", "127.0.0.2", "::1", "[::1]"] {
            let c = Config::from_lookup(lookup(&[
                base,
                ("OCEANMAIL_MAILCOW_IMAP_HOST", h),
                ("OCEANMAIL_MAILCOW_IMAP_TLS", "off"),
                user,
                pw,
            ]))
            .unwrap()
            .mailcow_imap
            .unwrap();
            assert!(c.tls.is_none(), "{h}");
            assert_eq!(c.port, 143);
        }
        // Each of user and password file is required.
        assert!(Config::from_lookup(lookup(&[base, host, pw, ca])).is_err());
        assert!(Config::from_lookup(lookup(&[base, host, user, ca])).is_err());
        for (k, bad) in [
            ("OCEANMAIL_MAILCOW_IMAP_HOST", "imaps://mail.example.org"),
            ("OCEANMAIL_MAILCOW_IMAP_HOST", "mail example"),
            ("OCEANMAIL_MAILCOW_IMAP_TLS", "starttls"),
            ("OCEANMAIL_MAILCOW_IMAP_PORT", "0"),
            ("OCEANMAIL_MAILCOW_IMAP_PORT", "65536"),
            ("OCEANMAIL_MAILCOW_IMAP_MASTER_USER", "user*wharf"),
            ("OCEANMAIL_MAILCOW_IMAP_TIMEOUT_SECS", "0"),
        ] {
            let mut pairs = vec![base, host, user, pw, ca];
            pairs.retain(|(name, _)| *name != k);
            pairs.push((k, bad));
            assert!(Config::from_lookup(lookup(&pairs)).is_err(), "{k}={bad}");
        }
    }

    #[test]
    fn mailcow_smtp_needs_tls_off_loopback() {
        let base = ("OCEANMAIL_DATABASE_URL", "postgres://x/y");
        assert!(
            Config::from_lookup(lookup(&[base]))
                .unwrap()
                .mailcow_smtp
                .is_none(),
            "off by default"
        );
        let host = ("OCEANMAIL_MAILCOW_SMTP_HOST", "mail.example.org");
        let user = ("OCEANMAIL_MAILCOW_SMTP_USER", "wharf-relay@example.org");
        let pw = (
            "OCEANMAIL_MAILCOW_SMTP_PASSWORD_FILE",
            "/etc/oceanmail/smtp-relay",
        );
        let ca = ("OCEANMAIL_MAILCOW_SMTP_CA_FILE", "/etc/ssl/certs/ca.pem");
        // STARTTLS by default, and it needs a CA file.
        let err = Config::from_lookup(lookup(&[base, host, user, pw])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Missing("OCEANMAIL_MAILCOW_SMTP_CA_FILE")
        ));
        let c = Config::from_lookup(lookup(&[base, host, user, pw, ca]))
            .unwrap()
            .mailcow_smtp
            .unwrap();
        assert_eq!(c.host, "mail.example.org");
        assert_eq!(c.port, 587);
        assert_eq!(c.user, "wharf-relay@example.org");
        assert!(matches!(c.tls, MailcowSmtpTls::StartTls { .. }));
        assert_eq!(c.timeout.as_secs(), DEFAULT_MAILCOW_SMTP_TIMEOUT_SECS);
        assert_eq!(c.helo, "localhost");
        let c = Config::from_lookup(lookup(&[
            base,
            host,
            user,
            pw,
            ca,
            ("OCEANMAIL_MAILCOW_SMTP_TLS", "tls"),
            ("OCEANMAIL_HOSTNAME", "wharf.example.org"),
        ]))
        .unwrap()
        .mailcow_smtp
        .unwrap();
        assert_eq!(c.port, 465);
        assert!(matches!(c.tls, MailcowSmtpTls::Implicit { .. }));
        assert_eq!(c.helo, "wharf.example.org");
        // The relay password never leaves the host in clear.
        for h in [
            "mail.example.org",
            "10.0.0.5",
            "localhost",
            "::ffff:127.0.0.1",
        ] {
            let err = Config::from_lookup(lookup(&[
                base,
                ("OCEANMAIL_MAILCOW_SMTP_HOST", h),
                ("OCEANMAIL_MAILCOW_SMTP_TLS", "off"),
                user,
                pw,
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "OCEANMAIL_MAILCOW_SMTP_TLS",
                        ..
                    }
                ),
                "{h}"
            );
        }
        for h in ["127.0.0.1", "::1", "[::1]"] {
            let c = Config::from_lookup(lookup(&[
                base,
                ("OCEANMAIL_MAILCOW_SMTP_HOST", h),
                ("OCEANMAIL_MAILCOW_SMTP_TLS", "off"),
                user,
                pw,
            ]))
            .unwrap()
            .mailcow_smtp
            .unwrap();
            assert_eq!(c.tls, MailcowSmtpTls::Off, "{h}");
            assert_eq!(c.port, 587);
        }
        assert!(Config::from_lookup(lookup(&[base, host, pw, ca])).is_err());
        assert!(Config::from_lookup(lookup(&[base, host, user, ca])).is_err());
        for (k, bad) in [
            ("OCEANMAIL_MAILCOW_SMTP_HOST", "smtp://mail.example.org"),
            ("OCEANMAIL_MAILCOW_SMTP_HOST", "mail example"),
            ("OCEANMAIL_MAILCOW_SMTP_HOST", "mail.example.org:587"),
            ("OCEANMAIL_MAILCOW_SMTP_HOST", "[mail.example.org]:587"),
            ("OCEANMAIL_MAILCOW_SMTP_TLS", "ssl"),
            ("OCEANMAIL_MAILCOW_SMTP_PORT", "0"),
            ("OCEANMAIL_MAILCOW_SMTP_PORT", "65536"),
            ("OCEANMAIL_MAILCOW_SMTP_USER", "wharf relay"),
            ("OCEANMAIL_MAILCOW_SMTP_TIMEOUT_SECS", "0"),
            ("OCEANMAIL_HOSTNAME", "wharf example"),
        ] {
            let mut pairs = vec![base, host, user, pw, ca];
            pairs.retain(|(name, _)| *name != k);
            pairs.push((k, bad));
            assert!(Config::from_lookup(lookup(&pairs)).is_err(), "{k}={bad}");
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
