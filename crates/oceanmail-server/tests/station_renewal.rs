//! Station client-certificate renewal (oceanmail-server #24) over the
//! mutual-TLS Station listener, against a real PostgreSQL.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::ca::server_tls;
use oceanmail_server::stations::renew::{MAX_RENEWALS_PER_DAY, RENEWAL_WINDOW_DAYS};
use oceanmail_server::stations::store;
use oceanmail_server::stations::tls::{StationPeer, StationTlsListener};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const RENEW: &str = "/v0/station/certificate/renew";
const WHOAMI: &str = "/v0/station/whoami";

struct Lab {
    pool: PgPool,
    ca: Arc<StationCa>,
    addr: SocketAddr,
    dir: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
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

async fn lab(pool: PgPool) -> Lab {
    let dir = std::env::temp_dir().join(format!("om-renew-ca-{}", Uuid::new_v4()));
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let tls = server_tls(ca.clone(), &["127.0.0.1".into()], Default::default()).unwrap();
    let listener = StationTlsListener::bind("127.0.0.1:0".parse().unwrap(), tls.config)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap().addr;
    let app = router(StationState {
        db: pool.clone(),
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
    Lab {
        pool,
        ca,
        addr,
        dir,
    }
}

impl Lab {
    /// Register and approve `call_sign`; return the Station's key and certificate.
    async fn registered(&self, call_sign: &str) -> Held {
        let (key, csr) = key_and_csr();
        let r = store::request(&self.pool, call_sign, &csr).await.unwrap();
        store::approve(&self.pool, &self.ca, r.id).await.unwrap();
        let cert_pem: String =
            sqlx::query_scalar("SELECT certificate_pem FROM station_registrations WHERE id = $1")
                .bind(r.id)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        Held { key, cert_pem }
    }

    /// Move the recorded expiry of the certificate with this serial. The
    /// database record, not the certificate's own field, decides whether the
    /// Server accepts it.
    async fn set_not_after(&self, serial: &str, minutes_from_now: i32) {
        let n = sqlx::query(
            "UPDATE station_certificates \
             SET not_after = now() + make_interval(mins => $2) WHERE serial_hex = $1",
        )
        .bind(serial)
        .bind(minutes_from_now)
        .execute(&self.pool)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(n, 1);
    }

    async fn whoami(&self, held: Option<&Held>) -> (u16, Value) {
        self.call(held, "GET", WHOAMI, None).await
    }

    async fn renew(&self, held: Option<&Held>) -> (u16, Value, Option<Held>) {
        let (key, csr) = key_and_csr();
        self.renew_with(held, key, csr).await
    }

    /// Renew with this key and CSR (oceanmail-server #59 reuses a key).
    async fn renew_with(
        &self,
        held: Option<&Held>,
        key: KeyPair,
        csr: String,
    ) -> (u16, Value, Option<Held>) {
        let (s, v) = self
            .call(held, "POST", RENEW, Some(json!({ "csr_pem": csr })))
            .await;
        let next = v["certificate_pem"].as_str().map(|pem| Held {
            key,
            cert_pem: pem.to_owned(),
        });
        (s, v, next)
    }

    /// Minimal HTTP/1.1 over TLS 1.3, with the Station's certificate if given.
    async fn call(
        &self,
        held: Option<&Held>,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca.ca_der.clone()))
            .unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
        let config = match held {
            None => builder.with_no_client_auth(),
            Some(h) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(
                        pem::parse(&h.cert_pem).unwrap().into_contents(),
                    )],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(h.key.serialize_der())),
                )
                .unwrap(),
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(self.addr).await.unwrap();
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
        let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let json_body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            rest.find('{')
                .and_then(|s| rest.rfind('}').map(|e| &rest[s..=e]))
                .unwrap_or("")
                .to_owned()
        } else {
            rest.to_owned()
        };
        (
            status,
            serde_json::from_str(&json_body).unwrap_or(Value::Null),
        )
    }

    async fn serial(&self, held: &Held) -> String {
        let (s, who) = self.whoami(Some(held)).await;
        assert_eq!(s, 200, "{who}");
        who["certificate_serial"].as_str().unwrap().to_owned()
    }

    async fn audit_actions(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT action FROM audit_events WHERE domain = 'stations' \
               AND action LIKE 'certificate.%' ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn renew_inside_the_window_then_first_use_retires_the_old_certificate(pool: PgPool) {
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;

    let (s, body, new) = lab.renew(Some(&old)).await;
    assert_eq!(s, 200, "{body}");
    let new = new.unwrap();
    let new_serial = body["certificate_serial"].as_str().unwrap().to_owned();
    assert_ne!(new_serial, old_serial);
    assert_eq!(body["previous_certificate_serial"], old_serial);
    let not_after = time::OffsetDateTime::parse(
        body["certificate_not_after"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(not_after > time::OffsetDateTime::now_utc() + time::Duration::days(364));

    // Until the new certificate is used, the old one keeps working.
    assert_eq!(lab.serial(&old).await, old_serial);
    assert_eq!(lab.audit_actions().await, ["certificate.renewed"]);

    // First use of the new one: same Station, new serial, old one revoked.
    let (s, who) = lab.whoami(Some(&new)).await;
    assert_eq!(s, 200, "{who}");
    assert_eq!(who["call_sign"], "kd7abc");
    assert_eq!(who["certificate_serial"], new_serial);
    let (s, _) = lab.whoami(Some(&old)).await;
    assert_eq!(s, 403, "old certificate is revoked after first use");
    assert_eq!(lab.serial(&new).await, new_serial);
    assert_eq!(
        lab.audit_actions().await,
        ["certificate.renewed", "certificate.renewal_completed"]
    );

    // The new certificate is outside the window, so it cannot renew again yet.
    let (s, body, _) = lab.renew(Some(&new)).await;
    assert_eq!(s, 409, "{body}");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_certificate_outside_the_window_is_refused_with_the_date(pool: PgPool) {
    let lab = lab(pool).await;
    let held = lab.registered("kd7abc").await;
    let (s, body, new) = lab.renew(Some(&held)).await;
    assert_eq!(s, 409, "{body}");
    assert!(new.is_none());
    let from = time::OffsetDateTime::parse(
        body["renewable_from"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let expected =
        time::OffsetDateTime::now_utc() + time::Duration::days(365 - RENEWAL_WINDOW_DAYS);
    assert!((from - expected).abs() < time::Duration::hours(2), "{from}");
    assert!(lab.audit_actions().await.is_empty());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn an_expired_certificate_cannot_renew(pool: PgPool) {
    let lab = lab(pool).await;
    let held = lab.registered("kd7abc").await;
    let serial = lab.serial(&held).await;
    lab.set_not_after(&serial, -1).await;
    let (s, body, _) = lab.renew(Some(&held)).await;
    assert_eq!(s, 403, "{body}");
    assert!(lab.audit_actions().await.is_empty());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_revoked_certificate_cannot_renew(pool: PgPool) {
    let lab = lab(pool).await;
    let held = lab.registered("kd7abc").await;
    let serial = lab.serial(&held).await;
    lab.set_not_after(&serial, 10 * 24 * 60).await;
    store::revoke(&lab.pool, "kd7abc").await.unwrap();
    let (s, body, _) = lab.renew(Some(&held)).await;
    assert_eq!(s, 403, "{body}");
    assert!(lab.audit_actions().await.is_empty());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_disabled_station_cannot_renew(pool: PgPool) {
    let lab = lab(pool).await;
    let held = lab.registered("kd7abc").await;
    let serial = lab.serial(&held).await;
    lab.set_not_after(&serial, 10 * 24 * 60).await;
    sqlx::query("UPDATE stations SET disabled_at = now()")
        .execute(&lab.pool)
        .await
        .unwrap();
    let (s, _, _) = lab.renew(Some(&held)).await;
    assert_eq!(s, 403);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn renewing_again_replaces_an_unused_renewal_and_is_limited(pool: PgPool) {
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;

    // The first response is lost; the Station asks again with its old certificate.
    let (s, _, lost) = lab.renew(Some(&old)).await;
    assert_eq!(s, 200);
    let (s, _, kept) = lab.renew(Some(&old)).await;
    assert_eq!(s, 200);
    let (s, _) = lab.whoami(lost.as_ref()).await;
    assert_eq!(s, 403, "the unused renewal is revoked");
    let kept = kept.unwrap();
    lab.serial(&kept).await;
    let (s, _) = lab.whoami(Some(&old)).await;
    assert_eq!(s, 403);

    // At most MAX_RENEWALS_PER_DAY renewals from one certificate a day.
    let other = lab.registered("wkrp").await;
    let serial = lab.serial(&other).await;
    lab.set_not_after(&serial, 30 * 24 * 60).await;
    for _ in 0..MAX_RENEWALS_PER_DAY {
        let (s, body, _) = lab.renew(Some(&other)).await;
        assert_eq!(s, 200, "{body}");
    }
    let (s, _, _) = lab.renew(Some(&other)).await;
    assert_eq!(s, 429);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM station_certificates c JOIN stations s ON s.id = c.station_id \
         WHERE s.call_sign = 'wkrp' AND c.revoked_at IS NULL",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(live, 2, "the current certificate and one unused renewal");
}

/// A CSR for `key`.
fn csr_for(key: &KeyPair) -> String {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, "anything");
    p.serialize_request(key).unwrap().pem().unwrap()
}

/// The same key in a second `KeyPair` value, for a renewal that reuses it.
fn same_key(key: &KeyPair) -> KeyPair {
    KeyPair::try_from(key.serialize_der().as_slice()).unwrap()
}

async fn certificate_count(pool: &PgPool, call_sign: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM station_certificates c JOIN stations s ON s.id = c.station_id \
         WHERE s.call_sign = $1",
    )
    .bind(call_sign)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_renewal_that_reuses_the_current_key_is_refused_and_audited(pool: PgPool) {
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;

    let csr = csr_for(&old.key);
    let (s, body, new) = lab.renew_with(Some(&old), same_key(&old.key), csr).await;
    assert_eq!(s, 422, "{body}");
    assert!(new.is_none());
    assert!(
        body["error"].as_str().unwrap().contains("new key pair"),
        "{body}"
    );
    assert_eq!(
        certificate_count(&lab.pool, "kd7abc").await,
        1,
        "nothing issued"
    );
    assert_eq!(lab.audit_actions().await, ["certificate.renewal_refused"]);
    let (reason, serial): (String, String) = sqlx::query_as(
        "SELECT detail->>'reason', detail->>'serial' FROM audit_events \
         WHERE action = 'certificate.renewal_refused'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        (reason.as_str(), serial.as_str()),
        ("key_reused", old_serial.as_str())
    );
    // The current certificate still works, and a new key renews.
    assert_eq!(lab.serial(&old).await, old_serial);
    let (s, body, new) = lab.renew(Some(&old)).await;
    assert_eq!(s, 200, "{body}");

    // The renewed certificate records its own key: renewing from it with
    // that key again is refused too.
    let new = new.unwrap();
    let new_serial = lab.serial(&new).await;
    lab.set_not_after(&new_serial, 30 * 24 * 60).await;
    let csr = csr_for(&new.key);
    let (s, body, _) = lab.renew_with(Some(&new), same_key(&new.key), csr).await;
    assert_eq!(s, 422, "{body}");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn reused_key_refusals_count_against_the_daily_limit(pool: PgPool) {
    // Crashdown's note on #86: a Station repeating a same-key CSR gets the
    // daily limit, not one audit row per request.
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;
    let refusals = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_events WHERE action = 'certificate.renewal_refused'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    for i in 0..MAX_RENEWALS_PER_DAY {
        let csr = csr_for(&old.key);
        let (s, body, _) = lab.renew_with(Some(&old), same_key(&old.key), csr).await;
        assert_eq!(s, 422, "attempt {i}: {body}");
    }
    assert_eq!(refusals(lab.pool.clone()).await, MAX_RENEWALS_PER_DAY);
    for _ in 0..3 {
        let csr = csr_for(&old.key);
        let (s, body, _) = lab.renew_with(Some(&old), same_key(&old.key), csr).await;
        assert_eq!(s, 429, "{body}");
    }
    assert_eq!(
        refusals(lab.pool.clone()).await,
        MAX_RENEWALS_PER_DAY,
        "no audit row once limited"
    );
    // The limit covers a good CSR too, until the day has passed.
    let (s, _, _) = lab.renew(Some(&old)).await;
    assert_eq!(s, 429);
    assert_eq!(certificate_count(&lab.pool, "kd7abc").await, 1);

    // The limit is per certificate: another Station renews meanwhile.
    let other = lab.registered("wkrp").await;
    let serial = lab.serial(&other).await;
    lab.set_not_after(&serial, 30 * 24 * 60).await;
    let (s, body, _) = lab.renew(Some(&other)).await;
    assert_eq!(s, 200, "{body}");

    // Refusals more than 24 hours old no longer count. The audit log is
    // append-only, so the test dates the rows back with its trigger off.
    sqlx::query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_events SET occurred_at = occurred_at - interval '25 hours'")
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
        .execute(&lab.pool)
        .await
        .unwrap();
    let (s, body, new) = lab.renew(Some(&old)).await;
    assert_eq!(s, 200, "{body}");
    assert!(new.is_some());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_lost_response_can_be_retried_with_the_same_new_key(pool: PgPool) {
    // Only the current certificate's key is refused. A Station whose first
    // renewal response was lost may ask again with the new key it made.
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;
    let (key, csr) = key_and_csr();
    let (s, body, _) = lab
        .renew_with(Some(&old), same_key(&key), csr.clone())
        .await;
    assert_eq!(s, 200, "{body}");
    let (s, body, kept) = lab.renew_with(Some(&old), key, csr).await;
    assert_eq!(s, 200, "{body}");
    lab.serial(&kept.unwrap()).await;
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_certificate_from_before_the_key_hash_renews_once_with_any_key(pool: PgPool) {
    // Certificates issued before migration 0018 have no key hash.
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;
    sqlx::query("UPDATE station_certificates SET public_key_sha256 = NULL WHERE serial_hex = $1")
        .bind(&old_serial)
        .execute(&lab.pool)
        .await
        .unwrap();

    let csr = csr_for(&old.key);
    let (s, body, new) = lab.renew_with(Some(&old), same_key(&old.key), csr).await;
    assert_eq!(s, 200, "allowed as before: {body}");
    let new = new.unwrap();
    let new_serial = lab.serial(&new).await;
    let recorded: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT public_key_sha256 FROM station_certificates WHERE serial_hex = $1",
    )
    .bind(&new_serial)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        recorded.map(|h| h.len()),
        Some(32),
        "the new certificate has the hash"
    );
    lab.set_not_after(&new_serial, 30 * 24 * 60).await;
    let csr = csr_for(&new.key);
    let (s, body, _) = lab.renew_with(Some(&new), same_key(&new.key), csr).await;
    assert_eq!(s, 422, "{body}");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn renewal_needs_a_certificate_and_a_valid_csr(pool: PgPool) {
    let lab = lab(pool).await;
    let (s, _, _) = lab.renew(None).await;
    assert_eq!(s, 401);

    let held = lab.registered("kd7abc").await;
    let serial = lab.serial(&held).await;
    lab.set_not_after(&serial, 30 * 24 * 60).await;
    let (s, body) = lab
        .call(
            Some(&held),
            "POST",
            RENEW,
            Some(json!({ "csr_pem": "not a csr" })),
        )
        .await;
    assert_eq!(s, 422, "{body}");
    assert!(lab.audit_actions().await.is_empty());
}

/// Wait until another session is blocked on a row lock.
async fn wait_for_lock_waiter(pool: &PgPool) {
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE wait_event_type = 'Lock' AND datname = current_database()",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no session started waiting on a lock");
}

/// `station revoke` while a renewal is between its lock and its commit must
/// revoke the certificate that renewal issues too.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn revoke_during_a_renewal_also_revokes_the_new_certificate(pool: PgPool) {
    let lab = lab(pool).await;
    let held = lab.registered("kd7abc").await;
    let serial = lab.serial(&held).await;
    lab.set_not_after(&serial, 30 * 24 * 60).await;

    // A renewal in progress: the same locks `renew` takes, then the insert
    // of the new certificate, with the commit held back.
    let mut renewal = lab.pool.begin().await.unwrap();
    let (station_id, old_sha): (Uuid, Vec<u8>) = sqlx::query_as(
        "SELECT c.station_id, c.sha256 FROM station_certificates c WHERE c.serial_hex = $1",
    )
    .bind(&serial)
    .fetch_one(&mut *renewal)
    .await
    .unwrap();
    sqlx::query("SELECT id FROM stations WHERE id = $1 FOR UPDATE")
        .bind(station_id)
        .execute(&mut *renewal)
        .await
        .unwrap();
    sqlx::query("SELECT sha256 FROM station_certificates WHERE sha256 = $1 FOR UPDATE")
        .bind(&old_sha)
        .execute(&mut *renewal)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO station_certificates \
           (sha256, station_id, registration_id, serial_hex, not_before, not_after, renewed_from) \
         SELECT sha256(sha256), station_id, registration_id, 'renewed-' || serial_hex, \
                now(), now() + interval '365 days', sha256 \
         FROM station_certificates WHERE sha256 = $1",
    )
    .bind(&old_sha)
    .execute(&mut *renewal)
    .await
    .unwrap();

    // The operator revokes the Station while the renewal is open.
    let revoke = {
        let pool = lab.pool.clone();
        tokio::spawn(async move { store::revoke(&pool, "kd7abc").await })
    };
    wait_for_lock_waiter(&lab.pool).await;
    renewal.commit().await.unwrap();
    let n = revoke.await.unwrap().unwrap();
    assert_eq!(n, 2, "the old and the new certificate");

    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM station_certificates WHERE station_id = $1 AND revoked_at IS NULL",
    )
    .bind(station_id)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(live, 0, "no certificate of a revoked Station stays live");
}

/// A renewal that was revoked never retires the certificate it replaced.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_revoked_renewal_does_not_retire_its_predecessor(pool: PgPool) {
    let lab = lab(pool).await;
    let old = lab.registered("kd7abc").await;
    let old_serial = lab.serial(&old).await;
    lab.set_not_after(&old_serial, 30 * 24 * 60).await;
    let (s, body, _) = lab.renew(Some(&old)).await;
    assert_eq!(s, 200, "{body}");
    let new_sha: Vec<u8> = sqlx::query_scalar(
        "UPDATE station_certificates SET revoked_at = now() WHERE serial_hex = $1 RETURNING sha256",
    )
    .bind(body["certificate_serial"].as_str().unwrap())
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let new_sha: [u8; 32] = new_sha.try_into().unwrap();
    assert!(
        !oceanmail_server::stations::renew::complete_on_first_use(&lab.pool, &new_sha)
            .await
            .unwrap()
    );
    assert_eq!(
        lab.serial(&old).await,
        old_serial,
        "old certificate still works"
    );
}
