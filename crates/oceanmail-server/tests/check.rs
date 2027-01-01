//! `oceanmail-server check` (server #146), against PostgreSQL and the
//! mailcow fakes from server #43.

mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use oceanmail_server::Config;
use oceanmail_server::check::{self, Line, Options, Report, Status};
use oceanmail_server::config::{
    MailcowApiConfig, MailcowApiScheme, MailcowImapConfig, MailcowSmtpConfig, MailcowSmtpTls,
    StationListenerConfig, WharfConfig,
};
use oceanmail_server::keys::{DirectorySigner, WharfKeys};
use oceanmail_server::mail::crypto::MailKey;
use oceanmail_server::stations::StationCa;
use sqlx::PgPool;
use support::http::FakeHttp;
use support::imap::FakeImap;
use support::smtp::FakeSmtp;
use time::OffsetDateTime;

const MASTER: &str = "wharf-master";
const MASTER_PW: &str = "imap-master-secret-71";
const RELAY: &str = "relay@wharf.oceanmail.test";
const RELAY_PW: &str = "smtp-relay-secret-72";
const API_KEY: &str = "MAILCOW-API-KEY-SECRET-73";
const MAILBOX: &str = "alice@oceanmail.test";
const VERSION: &str = "/api/v1/get/status/version";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmpdir() -> Dir {
    let dir = std::env::temp_dir().join(format!("om-check-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

fn write_file(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
}

/// The URL of the test's own database: `DATABASE_URL` with its name.
async fn url_of(pool: &PgPool) -> String {
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .unwrap();
    let base = std::env::var("DATABASE_URL").unwrap();
    let (root, _) = base.rsplit_once('/').unwrap();
    format!("{root}/{name}")
}

/// Only the database and the mail key: everything else off.
async fn minimal(pool: &PgPool, dir: &Path) -> Config {
    let url = url_of(pool).await;
    let mut c =
        Config::from_lookup(|k| (k == "OCEANMAIL_DATABASE_URL").then(|| url.clone())).unwrap();
    let key = dir.join("mail.key");
    MailKey::init(&key).unwrap();
    c.mail_key_file = Some(key);
    c
}

/// Every part configured and working.
struct Wharf {
    config: Config,
    imap: FakeImap,
    smtp: FakeSmtp,
    api: FakeHttp,
}

async fn full(pool: &PgPool, dir: &Path) -> Wharf {
    let mut config = minimal(pool, dir).await;
    let ca_dir = dir.join("ca");
    StationCa::init(&ca_dir).unwrap();
    config.station = Some(StationListenerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        tls_names: vec!["wharf.oceanmail.test".into()],
        ca_dir: ca_dir.clone(),
    });
    config.station_ca_dir = Some(ca_dir);
    let key_dir = dir.join("keys");
    let directory = DirectorySigner::init(&key_dir).unwrap();
    config.key_directory_dir = Some(key_dir);
    let wharf_dir = dir.join("wharf-keys");
    let now = OffsetDateTime::now_utc();
    WharfKeys::init(&wharf_dir, "wharf.grid.test", &directory, now).unwrap();
    config.wharf = Some(WharfConfig {
        keys_dir: wharf_dir,
        mail_domain: "oceanmail.test".into(),
    });

    let imap = FakeImap::start(MASTER, MASTER_PW).await;
    imap.add_message(MAILBOX, b"Subject: hi\r\n\r\nbody\r\n");
    let imap_pw = dir.join("imap-master");
    write_file(&imap_pw, &format!("{MASTER_PW}\n"), 0o600);
    config.mailcow_imap = Some(MailcowImapConfig {
        host: imap.addr.ip().to_string(),
        port: imap.addr.port(),
        tls: None,
        master_user: MASTER.into(),
        master_password_file: imap_pw,
        timeout: Duration::from_secs(5),
    });

    let smtp = FakeSmtp::start(RELAY, RELAY_PW).await;
    let smtp_pw = dir.join("smtp-relay");
    write_file(&smtp_pw, &format!("{RELAY_PW}\n"), 0o600);
    config.mailcow_smtp = Some(MailcowSmtpConfig {
        host: smtp.addr.ip().to_string(),
        port: smtp.addr.port(),
        tls: MailcowSmtpTls::Off,
        user: RELAY.into(),
        password_file: smtp_pw,
        timeout: Duration::from_secs(5),
        helo: "wharf.oceanmail.test".into(),
    });

    let api = FakeHttp::start().await;
    api.route(
        Method::GET,
        VERSION,
        StatusCode::OK,
        r#"{"version":"2026-12a"}"#,
    );
    let api_key = dir.join("mailcow-api-key");
    write_file(&api_key, &format!("{API_KEY}\n"), 0o600);
    config.mailcow_api = Some(MailcowApiConfig {
        host: api.addr.ip().to_string(),
        port: api.addr.port(),
        scheme: MailcowApiScheme::Http,
        api_key_file: api_key,
        timeout: Duration::from_secs(5),
    });
    Wharf {
        config,
        imap,
        smtp,
        api,
    }
}

fn with_mailbox() -> Options {
    Options {
        imap_mailbox: Some(MAILBOX.into()),
    }
}

async fn run(config: &Config, opts: &Options) -> Report {
    check::run(config, opts, OffsetDateTime::now_utc()).await
}

fn get<'a>(report: &'a Report, name: &str) -> &'a Line {
    report
        .lines
        .iter()
        .find(|l| l.name == name)
        .unwrap_or_else(|| panic!("no line {name}:\n{report}"))
}

fn status(report: &Report, name: &str) -> Status {
    get(report, name).status
}

/// No secret, mailbox address or relay login in what `check` prints.
fn assert_clean(report: &Report) {
    let text = report.to_string();
    for secret in [MASTER_PW, RELAY_PW, API_KEY, MAILBOX, RELAY] {
        assert!(!text.contains(secret), "{secret} printed:\n{text}");
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_good_wharf_is_ok_everywhere(pool: PgPool) {
    let dir = tmpdir();
    let w = full(&pool, &dir.0).await;
    let report = run(&w.config, &with_mailbox()).await;
    for l in &report.lines {
        assert_eq!(l.status, Status::Ok, "{l}\n{report}");
    }
    assert!(!report.failed());
    assert!(get(&report, "migrations").detail.contains("none pending"));
    assert_clean(&report);

    // Logins only: nothing sent, nothing changed.
    assert!(w.smtp.messages().is_empty());
    assert_eq!(w.smtp.auth_attempts(), 1);
    assert_eq!(w.imap.logins().len(), 1);
    let calls = w.api.requests();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        (calls[0].method.clone(), calls[0].path.as_str()),
        (Method::GET, VERSION)
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn parts_that_are_not_configured_are_off_not_ok(pool: PgPool) {
    let dir = tmpdir();
    let config = minimal(&pool, &dir.0).await;
    let report = run(&config, &Options::default()).await;
    for name in [
        "Station CA",
        "Station listener",
        "key directory key",
        "Wharf keys",
        "mailcow IMAP",
        "mailcow SMTP",
        "mailcow API",
    ] {
        let l = get(&report, name);
        assert_eq!(l.status, Status::Off, "{l}");
        assert!(l.detail.starts_with("not configured"), "{l}");
    }
    assert_eq!(status(&report, "database"), Status::Ok);
    assert_eq!(status(&report, "mail key"), Status::Ok);
    assert!(!report.failed());
    assert!(
        report
            .to_string()
            .contains("off   mailcow SMTP: not configured")
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_wharf_key_record_ends_or_is_from_another_directory(pool: PgPool) {
    let dir = tmpdir();
    let mut w = full(&pool, &dir.0).await;
    let now = OffsetDateTime::now_utc();
    for (days, want) in [(330, Status::Ok), (340, Status::Warn), (366, Status::Fail)] {
        let then = now + time::Duration::days(days);
        let report = check::run(&w.config, &Options::default(), then).await;
        assert_eq!(status(&report, "Wharf keys"), want, "{days}");
    }
    let other = dir.0.join("other-directory");
    DirectorySigner::init(&other).unwrap();
    w.config.key_directory_dir = Some(other);
    let report = run(&w.config, &Options::default()).await;
    assert_eq!(status(&report, "Wharf keys"), Status::Fail);
}

#[sqlx::test(migrations = false)]
async fn pending_migrations_are_reported_and_not_run(pool: PgPool) {
    let dir = tmpdir();
    let config = minimal(&pool, &dir.0).await;
    let report = run(&config, &Options::default()).await;
    let l = get(&report, "migrations");
    assert_eq!(l.status, Status::Warn, "{l}");
    assert!(l.detail.contains("not run by check"), "{l}");
    assert!(!report.failed());
    let table: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!table, "check created the migration table");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_migration_this_build_does_not_know_fails(pool: PgPool) {
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (99990101000000, 'from a newer build', true, '\\x00', 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let dir = tmpdir();
    let config = minimal(&pool, &dir.0).await;
    let report = run(&config, &Options::default()).await;
    assert_eq!(status(&report, "migrations"), Status::Fail, "{report}");
    assert!(report.failed());
}

#[tokio::test]
async fn a_database_that_does_not_answer_fails() {
    let dir = tmpdir();
    let mut config = Config::from_lookup(|k| {
        (k == "OCEANMAIL_DATABASE_URL")
            .then(|| "postgres://check:db-password-74@127.0.0.1:1/none".to_owned())
    })
    .unwrap();
    let key = dir.0.join("mail.key");
    MailKey::init(&key).unwrap();
    config.mail_key_file = Some(key);
    let report = run(&config, &Options::default()).await;
    let l = get(&report, "database");
    assert_eq!(l.status, Status::Fail, "{l}");
    assert!(report.failed());
    assert!(!report.to_string().contains("db-password-74"));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn key_files_must_exist_and_be_owner_only(pool: PgPool) {
    let dir = tmpdir();
    let mut w = full(&pool, &dir.0).await;
    w.config.mail_key_file = None;
    let report = run(&w.config, &with_mailbox()).await;
    assert_eq!(status(&report, "mail key"), Status::Fail);
    assert!(report.failed());

    let key = dir.0.join("mail.key");
    write_file(&key, &"ab".repeat(32), 0o644);
    w.config.mail_key_file = Some(key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ca = w.config.station_ca_dir.clone().unwrap();
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o755)).unwrap();
        let keys = w.config.key_directory_dir.clone().unwrap();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o755)).unwrap();
        let report = run(&w.config, &with_mailbox()).await;
        for name in [
            "mail key",
            "Station CA",
            "Station listener",
            "key directory key",
        ] {
            let l = get(&report, name);
            assert_eq!(l.status, Status::Fail, "{l}");
        }
        assert!(
            get(&report, "mail key").detail.contains("chmod"),
            "{report}"
        );
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn certificate_life_warns_then_fails(pool: PgPool) {
    let dir = tmpdir();
    let mut w = full(&pool, &dir.0).await;
    // Their record ends long before the CA does.
    w.config.wharf = None;
    // The Station CA is valid for 3650 days from `init`.
    let soon = OffsetDateTime::now_utc() + time::Duration::days(3650 - 30);
    let report = check::run(&w.config, &with_mailbox(), soon).await;
    assert_eq!(status(&report, "Station CA"), Status::Warn, "{report}");
    assert_eq!(status(&report, "Station listener"), Status::Ok, "{report}");
    assert!(!report.failed());

    let sooner = OffsetDateTime::now_utc() + time::Duration::days(3650 - 7);
    let report = check::run(&w.config, &with_mailbox(), sooner).await;
    assert_eq!(status(&report, "Station CA"), Status::Warn, "{report}");
    assert_eq!(
        status(&report, "Station listener"),
        Status::Warn,
        "{report}"
    );

    let later = OffsetDateTime::now_utc() + time::Duration::days(3651);
    let report = check::run(&w.config, &with_mailbox(), later).await;
    assert_eq!(status(&report, "Station CA"), Status::Fail, "{report}");
    assert_eq!(
        status(&report, "Station listener"),
        Status::Fail,
        "{report}"
    );
    assert!(report.failed());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn refused_mailcow_logins_fail_without_saying_who(pool: PgPool) {
    let dir = tmpdir();
    let w = full(&pool, &dir.0).await;
    for (file, wrong) in [
        ("imap-master", "imap-wrong-75"),
        ("smtp-relay", "smtp-wrong-76"),
        ("mailcow-api-key", "API-WRONG-77"),
    ] {
        write_file(&dir.0.join(file), &format!("{wrong}\n"), 0o600);
    }
    w.api.route(
        Method::GET,
        VERSION,
        StatusCode::UNAUTHORIZED,
        r#"{"msg":"authentication failed"}"#,
    );
    let report = run(&w.config, &with_mailbox()).await;
    for name in ["mailcow IMAP", "mailcow SMTP", "mailcow API"] {
        let l = get(&report, name);
        assert_eq!(l.status, Status::Fail, "{l}");
        assert!(l.detail.contains("refused"), "{l}");
    }
    assert!(report.failed());
    assert_clean(&report);
    let text = report.to_string();
    for wrong in ["imap-wrong-75", "smtp-wrong-76", "API-WRONG-77"] {
        assert!(!text.contains(wrong), "{wrong} printed:\n{text}");
    }
    assert!(w.smtp.messages().is_empty());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn without_a_mailbox_imap_is_only_probed(pool: PgPool) {
    let dir = tmpdir();
    let w = full(&pool, &dir.0).await;
    let report = run(&w.config, &Options::default()).await;
    let l = get(&report, "mailcow IMAP");
    assert_eq!(l.status, Status::Warn, "{l}");
    assert!(l.detail.contains("--imap-mailbox"), "{l}");
    assert!(w.imap.logins().is_empty());
    assert_eq!(w.imap.failed_logins(), 0);
    assert!(!report.failed());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_mailcow_that_does_not_answer_fails(pool: PgPool) {
    let dir = tmpdir();
    let mut w = full(&pool, &dir.0).await;
    // A port nothing listens on.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    w.config.mailcow_imap.as_mut().unwrap().port = closed;
    w.config.mailcow_smtp.as_mut().unwrap().port = closed;
    w.config.mailcow_api.as_mut().unwrap().port = closed;
    let report = run(&w.config, &with_mailbox()).await;
    for name in ["mailcow IMAP", "mailcow SMTP", "mailcow API"] {
        assert_eq!(status(&report, name), Status::Fail, "{report}");
    }
    assert_clean(&report);
}
