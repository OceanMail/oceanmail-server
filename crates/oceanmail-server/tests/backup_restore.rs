//! Backup and restore (oceanmail-server #145, ADR-029 decision 16.15): a
//! Wharf dumped with `pg_dump` and restored with `pg_restore` into an empty
//! database, with the same Station CA directory and mail key, serves the same
//! Station with its old certificate, still holds its queued mail (which opens
//! only with the same mail key) and keeps its audit history append-only.
//! It also shows what a restore loses: a certificate renewed after the dump
//! is unknown, and a Station revoked after the dump is live again, which is
//! why `docs/BACKUP_RESTORE.md` has the operator revoke it again before the
//! Station listener is opened.
//!
//! Needs `pg_dump` and `pg_restore` of the server's major version on `PATH`
//! (the CI image has PostgreSQL 16) and `DATABASE_URL` with a role that may
//! create databases, as every database test here does.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::audit;
use oceanmail_server::home::store::{self as home, EventKind};
use oceanmail_server::mail::crypto::MailKey;
use oceanmail_server::mail::store as mail;
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::ca::server_tls;
use oceanmail_server::stations::store as stations;
use oceanmail_server::stations::tls::{StationPeer, StationTlsListener};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const PW: &str = "correct horse battery staple";
const WHOAMI: &str = "/v0/station/whoami";
const RENEW: &str = "/v0/station/certificate/renew";
const MAIL_KEY: [u8; 32] = [7; 32];

/// A scratch directory (the Station CA and the dump), removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A Station's key and certificate.
struct Held {
    key: KeyPair,
    cert_pem: String,
}

fn key_and_csr() -> (KeyPair, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, "anything");
    let csr = p.serialize_request(&key).unwrap().pem().unwrap();
    (key, csr)
}

/// Register and approve `call_sign`; its key and certificate.
async fn registered(pool: &PgPool, ca: &StationCa, call_sign: &str) -> (Uuid, Held) {
    let (key, csr) = key_and_csr();
    let r = stations::request(pool, call_sign, &csr).await.unwrap();
    let station_id = stations::approve(pool, ca, r.id).await.unwrap().station_id;
    let cert_pem: String =
        sqlx::query_scalar("SELECT certificate_pem FROM station_registrations WHERE id = $1")
            .bind(r.id)
            .fetch_one(pool)
            .await
            .unwrap();
    (station_id, Held { key, cert_pem })
}

/// The Station mutual-TLS listener on `pool`, with the CA loaded from `dir`
/// as `serve` loads it.
async fn listener(pool: PgPool, dir: &Path) -> (SocketAddr, Arc<StationCa>) {
    let ca = Arc::new(StationCa::load(dir).unwrap());
    let tls = server_tls(ca.clone(), &["127.0.0.1".into()], Default::default()).unwrap();
    let listener = StationTlsListener::bind("127.0.0.1:0".parse().unwrap(), tls.config)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap().addr;
    let app = router(StationState {
        db: pool,
        ca: ca.clone(),
        items: None,
    });
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<StationPeer>(),
        )
        .await
        .unwrap();
    });
    (addr, ca)
}

/// Minimal HTTP/1.1 over TLS 1.3 with the Station's certificate.
async fn call(
    addr: SocketAddr,
    ca: &StationCa,
    held: &Held,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(
                pem::parse(&held.cert_pem).unwrap().into_contents(),
            )],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(held.key.serialize_der())),
        )
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body);
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw);
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let rest = text.split_once("\r\n\r\n").map(|(_, r)| r).unwrap_or("");
    let json_body = rest
        .find('{')
        .and_then(|s| rest.rfind('}').map(|e| &rest[s..=e]))
        .unwrap_or("");
    (
        status,
        serde_json::from_str(json_body).unwrap_or(Value::Null),
    )
}

/// `DATABASE_URL` pointing at database `name` instead.
fn url_for(name: &str) -> String {
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL");
    let (base, query) = match base.split_once('?') {
        Some((b, q)) => (b.to_owned(), format!("?{q}")),
        None => (base, String::new()),
    };
    let (server, _) = base.rsplit_once('/').expect("DATABASE_URL has a database");
    format!("{server}/{name}{query}")
}

/// Run a PostgreSQL client tool; panics with its output on failure.
fn run(tool: &str, args: &[&str]) {
    let out = Command::new(tool)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{tool} not runnable ({e}); install the PostgreSQL client"));
    assert!(
        out.status.success(),
        "{tool} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn audit_ids(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT count(*), COALESCE(max(id), 0) FROM audit_events")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_restored_wharf_serves_the_same_station_and_mail(pool: PgPool) {
    let scratch = Scratch(std::env::temp_dir().join(format!("om-restore-{}", Uuid::new_v4())));
    let ca_dir = scratch.0.join("ca");
    let ca = StationCa::init(&ca_dir).unwrap();
    let key = MailKey::from_bytes(MAIL_KEY);

    // The Wharf before the backup: an account with an active grant on an
    // approved Station, one message queued for it, and the audit trail all
    // of that wrote. A second Station that is revoked after the dump, and a
    // third whose certificate is renewed after the dump.
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let (station, held) = registered(&pool, &ca, "kx1aa").await;
    home::station_event(
        &pool,
        station,
        Uuid::new_v4(),
        "bob",
        EventKind::Joined,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    home::confirm(&pool, bob, "kx1aa").await.unwrap();
    let raw = b"Subject: before the backup\r\n\r\nhello\r\n";
    let msg = mail::deliver_inbound(&pool, &key, bob, "a@example.org", "bob@x", raw)
        .await
        .unwrap();
    let (_, lost) = registered(&pool, &ca, "kx2bb").await;
    let (_, renewing) = registered(&pool, &ca, "kx3cc").await;
    sqlx::query(
        "UPDATE station_certificates SET not_after = now() + interval '10 days' \
         WHERE station_id = (SELECT id FROM stations WHERE call_sign = 'kx3cc')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (audit_count, audit_max) = audit_ids(&pool).await;
    assert!(audit_count > 0, "the setup wrote no audit events");

    // Back up: the database with pg_dump. The CA directory and the mail key
    // are files and are copied as they are (here: kept).
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let dump = scratch.0.join("wharf.dump");
    run(
        "pg_dump",
        &[
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--file",
            dump.to_str().unwrap(),
            "--dbname",
            &url_for(&name),
        ],
    );

    // State moves on after the dump: a Station is revoked, another renews.
    stations::revoke(&pool, "kx2bb").await.unwrap();
    {
        let (addr, ca) = listener(pool.clone(), &ca_dir).await;
        let (_, csr) = key_and_csr();
        let (s, v) = call(
            addr,
            &ca,
            &renewing,
            "POST",
            RENEW,
            Some(json!({ "csr_pem": csr })),
        )
        .await;
        assert_eq!(s, 200, "renewal before the restore: {v}");
    }
    let renewed_serial: String = sqlx::query_scalar(
        "SELECT c.serial_hex FROM station_certificates c JOIN stations s ON s.id = c.station_id \
         WHERE s.call_sign = 'kx3cc' AND c.renewed_from IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // Restore into an empty database.
    // Our own name (hex only), so it is safe in SQL and under the 63-byte
    // limit.
    let restored_name = format!("om_restored_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{restored_name}\""
    )))
    .execute(&pool)
    .await
    .unwrap();
    run(
        "pg_restore",
        &[
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--dbname",
            &url_for(&restored_name),
            dump.to_str().unwrap(),
        ],
    );
    let restored = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url_for(&restored_name))
        .await
        .unwrap();
    // `serve` runs the migrations at start: on a restore they are all
    // recorded already and nothing runs again.
    oceanmail_server::db::MIGRATOR.run(&restored).await.unwrap();

    {
        let (addr, ca) = listener(restored.clone(), &ca_dir).await;

        // The same Station with its old certificate.
        let (s, who) = call(addr, &ca, &held, "GET", WHOAMI, None).await;
        assert_eq!(s, 200, "{who}");
        assert_eq!(who["call_sign"], "kx1aa");

        // Its mail is still queued, and opens with the same mail key only.
        let status: String = sqlx::query_scalar(
            "SELECT status FROM station_delivery_queue WHERE station_id = $1 AND message_id = $2",
        )
        .bind(station)
        .bind(msg)
        .fetch_one(&restored)
        .await
        .unwrap();
        assert_eq!(status, "queued");
        let opened = mail::raw(&restored, &key, bob, msg).await.unwrap();
        assert_eq!(opened.as_deref(), Some(&raw[..]));
        assert!(
            mail::raw(&restored, &MailKey::from_bytes([8; 32]), bob, msg)
                .await
                .is_err(),
            "a restore with another mail key must not open the mail"
        );

        // The audit history is all there, new events follow it, and it is
        // still append-only.
        assert_eq!(audit_ids(&restored).await, (audit_count, audit_max));
        let next = audit::record(&restored, "ops", "restore.checked", None, json!({}))
            .await
            .unwrap();
        assert!(next > audit_max, "new audit id {next} after {audit_max}");
        assert!(
            sqlx::query("UPDATE audit_events SET subject = 'x' WHERE id = $1")
                .bind(audit_max)
                .execute(&restored)
                .await
                .is_err(),
            "audit_events must stay append-only after a restore"
        );

        // What the dump did not see. The renewed certificate is unknown, so
        // that Station cannot connect until it registers again.
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM station_certificates WHERE serial_hex = $1)",
        )
        .bind(&renewed_serial)
        .fetch_one(&restored)
        .await
        .unwrap();
        assert!(
            !known,
            "a certificate issued after the dump is not restored"
        );
        // The Station revoked after the dump is live again: the operator
        // revokes it again before opening the listener (BACKUP_RESTORE.md).
        let (s, _) = call(addr, &ca, &lost, "GET", WHOAMI, None).await;
        assert_eq!(s, 200, "the revocation after the dump is lost");
        stations::revoke(&restored, "kx2bb").await.unwrap();
        let (s, _) = call(addr, &ca, &lost, "GET", WHOAMI, None).await;
        assert_ne!(s, 200, "revoked again after the restore");
    }

    restored.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE \"{restored_name}\" WITH (FORCE)"
    )))
    .execute(&pool)
    .await
    .unwrap();
}
