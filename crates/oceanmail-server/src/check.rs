//! `oceanmail-server check` (server #146): says whether this Wharf can work,
//! before it serves.
//!
//! It reads the same configuration as `serve` and checks each part on its
//! own: the database and its migrations (reported, **never run**), the key
//! files, the Station CA's and the listener certificate's remaining life, and
//! a login to each configured mailcow part that changes nothing there. Each
//! check is one [`Line`]: `ok`, `warn`, `fail`, or `off` for a part that is
//! not configured, with what to do about it.
//!
//! Output carries no secret, mailbox address or message data: mailcow's own
//! reply texts are left out (they can name the login), and only codes,
//! stages, paths and setting names are printed.

use std::fmt;
use std::sync::Arc;

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

use crate::Config;
use crate::db;
use crate::keys::{self, DirectorySigner, WharfKeys};
use crate::mail::crypto::MailKey;
use crate::mail::submit::{SubmitError, Submitter};
use crate::mailcow::api::{MailcowApi, MailcowApiError};
use crate::mailcow::imap::{ImapError, MailcowImap};
use crate::stations::StationCa;
use crate::stations::ca::{ServerCertLifetime, server_tls};

/// Warn when the Station CA has fewer days left than this.
pub const CA_WARN_DAYS: i64 = 90;
/// Warn when the listener's certificate has fewer days left than this. `serve`
/// issues it at start and renews it in memory, but no certificate the CA
/// signs is accepted past the CA's own end, so that end counts too.
pub const LISTENER_WARN_DAYS: i64 = 14;

/// Warn when the Wharf key record has fewer days left than this. Stations
/// stop sealing to it when it ends.
pub const WHARF_KEYS_WARN_DAYS: i64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
    /// The part is not configured; that is neither good nor bad here.
    Off,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Off => "off",
        }
    }
}

/// One check: what was checked, how it went and what to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:<4}  {}: {}",
            self.status.as_str(),
            self.name,
            self.detail
        )
    }
}

/// What `check` needs besides the configuration.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// A mailbox to log in to as the IMAP master user. Dovecot's master
    /// login always acts for a mailbox, so without one only the connection
    /// is checked. Never printed.
    pub imap_mailbox: Option<String>,
}

/// Every line, in a fixed order.
#[derive(Clone, Debug)]
pub struct Report {
    pub lines: Vec<Line>,
}

impl Report {
    /// True if any check failed: the exit code is then not 0.
    pub fn failed(&self) -> bool {
        self.lines.iter().any(|l| l.status == Status::Fail)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

fn line(name: &'static str, status: Status, detail: impl Into<String>) -> Line {
    Line {
        name,
        status,
        detail: detail.into(),
    }
}

/// Runs every check against `config` at `now`.
pub async fn run(config: &Config, opts: &Options, now: OffsetDateTime) -> Report {
    let mut lines = Vec::new();
    lines.extend(database(config).await);
    lines.push(mail_key(config));
    lines.extend(station(config, now));
    lines.push(key_directory(config));
    lines.push(wharf_keys(config, now));
    lines.push(mailcow_imap(config, opts).await);
    lines.push(mailcow_smtp(config).await);
    lines.push(mailcow_api(config).await);
    Report { lines }
}

async fn database(config: &Config) -> Vec<Line> {
    let pool = match db::connect(config).await {
        Ok(p) => p,
        Err(e) => {
            return vec![line(
                "database",
                Status::Fail,
                format!(
                    "does not answer ({}); check OCEANMAIL_DATABASE_URL and that PostgreSQL runs",
                    db_error_kind(&e)
                ),
            )];
        }
    };
    let l = migrations(&pool).await;
    pool.close().await;
    vec![line("database", Status::Ok, "answers"), l]
}

/// The kind of a connection error, without the URL or server text.
fn db_error_kind(e: &sqlx::Error) -> &'static str {
    match e {
        sqlx::Error::Io(_) => "connection failed",
        sqlx::Error::Tls(_) => "TLS failed",
        sqlx::Error::PoolTimedOut => "timed out",
        sqlx::Error::Database(_) => "refused by the server, for example the login",
        sqlx::Error::Configuration(_) => "the URL is not valid",
        _ => "error",
    }
}

async fn migrations(pool: &PgPool) -> Line {
    const NAME: &str = "migrations";
    let table: bool = match sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await
    {
        Ok(t) => t,
        Err(_) => return line(NAME, Status::Fail, "cannot read the migration table"),
    };
    let applied: Vec<(i64, bool, Vec<u8>)> = if table {
        match sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations")
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows,
            Err(_) => return line(NAME, Status::Fail, "cannot read the migration table"),
        }
    } else {
        Vec::new()
    };
    let known: Vec<_> = db::MIGRATOR
        .iter()
        .filter(|m| !m.migration_type.is_down_migration())
        .collect();

    if let Some((v, _, _)) = applied.iter().find(|(_, ok, _)| !ok) {
        return line(
            NAME,
            Status::Fail,
            format!("migration {v} failed part-way; repair the database before serving"),
        );
    }
    if let Some((v, _, _)) = applied
        .iter()
        .find(|(v, _, _)| !known.iter().any(|m| m.version == *v))
    {
        return line(
            NAME,
            Status::Fail,
            format!(
                "the database has migration {v}, which this build does not know; run the newer build"
            ),
        );
    }
    if let Some(m) = known.iter().find(|m| {
        applied
            .iter()
            .any(|(v, _, sum)| *v == m.version && sum.as_slice() != &*m.checksum)
    }) {
        return line(
            NAME,
            Status::Fail,
            format!(
                "migration {} differs from the one applied; the build and the database do not match",
                m.version
            ),
        );
    }
    let pending: Vec<i64> = known
        .iter()
        .filter(|m| !applied.iter().any(|(v, _, _)| *v == m.version))
        .map(|m| m.version)
        .collect();
    match pending.as_slice() {
        [] => line(
            NAME,
            Status::Ok,
            format!("{} applied, none pending", applied.len()),
        ),
        [first, ..] => line(
            NAME,
            Status::Warn,
            format!(
                "{} pending, from {first}; not run by check. `serve` applies them at start: \
                 take a backup first",
                pending.len()
            ),
        ),
    }
}

fn mail_key(config: &Config) -> Line {
    const NAME: &str = "mail key";
    if config.mail_key_file.is_none() {
        return line(
            NAME,
            Status::Fail,
            "OCEANMAIL_MAIL_KEY_FILE is not set, and `serve` refuses to start without it",
        );
    }
    match MailKey::from_config(config) {
        Ok(k) => line(
            NAME,
            Status::Ok,
            format!("loads, key id {}", k.key_id_hex()),
        ),
        Err(e) => line(NAME, Status::Fail, e.to_string()),
    }
}

fn station(config: &Config, now: OffsetDateTime) -> Vec<Line> {
    let dir = config
        .station
        .as_ref()
        .map(|s| s.ca_dir.as_path())
        .or(config.station_ca_dir.as_deref());
    let Some(dir) = dir else {
        return vec![
            line(
                "Station CA",
                Status::Off,
                "not configured (OCEANMAIL_STATION_CA_DIR unset)",
            ),
            line(
                "Station listener",
                Status::Off,
                "not configured (OCEANMAIL_STATION_LISTEN unset)",
            ),
        ];
    };
    let ca = match StationCa::load(dir) {
        Ok(ca) => Arc::new(ca),
        Err(e) => {
            let listener = if config.station.is_some() {
                line(
                    "Station listener",
                    Status::Fail,
                    "cannot start without the Station CA",
                )
            } else {
                line(
                    "Station listener",
                    Status::Off,
                    "not configured (OCEANMAIL_STATION_LISTEN unset)",
                )
            };
            return vec![line("Station CA", Status::Fail, e.to_string()), listener];
        }
    };
    let ca_end = ca_not_after(&ca);
    let ca_line = match ca_end {
        Some(not_after) => remaining(
            "Station CA",
            not_after,
            now,
            CA_WARN_DAYS,
            "every Station certificate ends with it: plan a new CA and re-registration",
        ),
        None => line(
            "Station CA",
            Status::Fail,
            "ca.pem has no readable validity",
        ),
    };
    let Some(sc) = &config.station else {
        return vec![
            ca_line,
            line(
                "Station listener",
                Status::Off,
                "not configured (OCEANMAIL_STATION_LISTEN unset)",
            ),
        ];
    };
    let lifetime = ServerCertLifetime::default();
    let valid_for = lifetime.valid_for;
    // Builds the listener's TLS as `serve` does; the certificate `serve`
    // would issue at `now` is valid for `valid_for`, and never past the CA.
    let listener = match server_tls(ca, &sc.tls_names, lifetime) {
        Ok(_) => remaining(
            "Station listener",
            ca_end.map_or(now + valid_for, |end| end.min(now + valid_for)),
            now,
            LISTENER_WARN_DAYS,
            "Stations accept it only while the Station CA is valid: renew the CA",
        ),
        Err(e) => line("Station listener", Status::Fail, e.to_string()),
    };
    vec![ca_line, listener]
}

fn ca_not_after(ca: &StationCa) -> Option<OffsetDateTime> {
    let (_, cert) = x509_parser::parse_x509_certificate(&ca.ca_der).ok()?;
    OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp()).ok()
}

/// `ok` with the days left, `warn` under `warn_days`, `fail` when expired.
fn remaining(
    name: &'static str,
    not_after: OffsetDateTime,
    now: OffsetDateTime,
    warn_days: i64,
    advice: &str,
) -> Line {
    let left = not_after - now;
    if left <= Duration::ZERO {
        line(name, Status::Fail, format!("certificate expired; {advice}"))
    } else if left < Duration::days(warn_days) {
        line(
            name,
            Status::Warn,
            format!(
                "certificate valid {} more days (under {warn_days}); {advice}",
                left.whole_days()
            ),
        )
    } else {
        line(
            name,
            Status::Ok,
            format!("certificate valid {} more days", left.whole_days()),
        )
    }
}

fn key_directory(config: &Config) -> Line {
    const NAME: &str = "key directory key";
    let Some(dir) = &config.key_directory_dir else {
        return line(
            NAME,
            Status::Off,
            "not configured (OCEANMAIL_KEY_DIRECTORY_DIR unset); only the `keys` commands need it",
        );
    };
    match DirectorySigner::load(dir) {
        Ok(s) => line(NAME, Status::Ok, format!("loads, key id {}", s.key_id())),
        Err(e) => line(NAME, Status::Fail, e.to_string()),
    }
}

fn wharf_keys(config: &Config, now: OffsetDateTime) -> Line {
    const NAME: &str = "Wharf keys";
    let Some(w) = &config.wharf else {
        return line(
            NAME,
            Status::Off,
            "not configured (OCEANMAIL_WHARF_KEYS_DIR unset): Stations cannot send mail here",
        );
    };
    let keys = match WharfKeys::load(&w.keys_dir) {
        Ok(k) => k,
        Err(e) => return line(NAME, Status::Fail, e.to_string()),
    };
    // Only where the directory key is at hand, which it need not be.
    if let Some(Ok(directory)) = config
        .key_directory_dir
        .as_deref()
        .map(DirectorySigner::load)
        && let Err(e) = keys::wharf::verify(&keys.signed, directory.public_key())
    {
        return line(NAME, Status::Fail, format!("their record: {e}"));
    }
    let left = (keys.record.not_after - now).whole_days();
    let (status, advice) = match keys.record.not_after > now {
        false => (Status::Fail, "expired: run `wharf-keys sign` and restart"),
        true if left < WHARF_KEYS_WARN_DAYS => (Status::Warn, "run `wharf-keys sign` and restart"),
        true => (Status::Ok, "no action"),
    };
    let name = keys.name();
    line(
        NAME,
        status,
        format!("{name}, record valid {left} more days; {advice}"),
    )
}

async fn mailcow_imap(config: &Config, opts: &Options) -> Line {
    const NAME: &str = "mailcow IMAP";
    let Some(c) = &config.mailcow_imap else {
        return line(
            NAME,
            Status::Off,
            "not configured (OCEANMAIL_MAILCOW_IMAP_HOST unset)",
        );
    };
    let imap = match MailcowImap::from_config(c) {
        Ok(i) => i,
        Err(e) => return line(NAME, Status::Fail, imap_error(&e)),
    };
    match &opts.imap_mailbox {
        None => match imap.probe().await {
            Ok(()) => line(
                NAME,
                Status::Warn,
                "answers, but the master login was not tried: give --imap-mailbox with any \
                 existing mailbox to try it",
            ),
            Err(e) => line(NAME, Status::Fail, imap_error(&e)),
        },
        Some(mailbox) => match imap.open(mailbox).await {
            Ok(session) => {
                let _ = session.logout().await;
                line(NAME, Status::Ok, "the master login works")
            }
            Err(e) => line(NAME, Status::Fail, imap_error(&e)),
        },
    }
}

/// What went wrong, without the mailbox or mailcow's reply text.
fn imap_error(e: &ImapError) -> String {
    match e {
        ImapError::LoginRefused { .. } => "mailcow refused the master login; check \
             OCEANMAIL_MAILCOW_IMAP_MASTER_USER, the password file and that the mailbox exists"
            .into(),
        ImapError::Refused { command, .. } => format!("mailcow refused {command}"),
        ImapError::Bye(_) => "mailcow closed the session (shutdown or maintenance)".into(),
        ImapError::Protocol(_) => "mailcow's answer was not IMAP as expected".into(),
        ImapError::Invalid { what, reason } => format!("invalid {what}: {reason}"),
        other => other.to_string(),
    }
}

async fn mailcow_smtp(config: &Config) -> Line {
    const NAME: &str = "mailcow SMTP";
    let Some(c) = &config.mailcow_smtp else {
        return line(
            NAME,
            Status::Off,
            "not configured (OCEANMAIL_MAILCOW_SMTP_HOST unset)",
        );
    };
    let submitter = match Submitter::from_config(c) {
        Ok(s) => s,
        Err(e) => return line(NAME, Status::Fail, smtp_error(&e)),
    };
    match submitter.check_login().await {
        Ok(()) => line(NAME, Status::Ok, "the relay login works; nothing was sent"),
        Err(e) => line(NAME, Status::Fail, smtp_error(&e)),
    }
}

/// What went wrong, without the relay login or mailcow's reply text.
fn smtp_error(e: &SubmitError) -> String {
    match e {
        SubmitError::LoginRefused { reply, .. } => format!(
            "mailcow refused the relay login (reply {}); check OCEANMAIL_MAILCOW_SMTP_USER \
             and the password file",
            reply.code
        ),
        SubmitError::Refused { stage, reply } => {
            format!("mailcow refused {stage} (reply {})", reply.code)
        }
        SubmitError::Protocol(_) => "mailcow's answer was not SMTP as expected".into(),
        other => other.to_string(),
    }
}

async fn mailcow_api(config: &Config) -> Line {
    const NAME: &str = "mailcow API";
    let Some(c) = &config.mailcow_api else {
        return line(
            NAME,
            Status::Off,
            "not configured (OCEANMAIL_MAILCOW_API_URL unset)",
        );
    };
    let api = match MailcowApi::from_config(c) {
        Ok(a) => a,
        Err(e) => return line(NAME, Status::Fail, api_error(&e)),
    };
    match api.check_key().await {
        Ok(()) => line(NAME, Status::Ok, "answers and accepts the API key"),
        Err(e) => line(NAME, Status::Fail, api_error(&e)),
    }
}

/// What went wrong, without mailcow's reply text.
fn api_error(e: &MailcowApiError) -> String {
    match e {
        MailcowApiError::Unauthorized(code) => format!(
            "mailcow refused the API key (HTTP {code}); check OCEANMAIL_MAILCOW_API_KEY_FILE \
             and the key's allowed addresses in mailcow"
        ),
        MailcowApiError::Http { status, .. } => format!("mailcow answered HTTP {status}"),
        MailcowApiError::Refused { action, .. } => format!("mailcow refused the {action}"),
        MailcowApiError::NoMailbox(_) => "mailcow has no such mailbox".into(),
        other => other.to_string(),
    }
}
