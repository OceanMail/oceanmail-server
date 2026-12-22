//! Operator Station disable/enable and the registration cap.

use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::mail::store as mail;
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::store::{self, MAX_PENDING, StationsError};
use rcgen::{CertificateParams, KeyPair};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";

struct Ca {
    ca: StationCa,
    dir: std::path::PathBuf,
}

impl Drop for Ca {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ca() -> Ca {
    let dir = std::env::temp_dir().join(format!("om-station-ops-{}", Uuid::new_v4()));
    Ca {
        ca: StationCa::init(&dir).unwrap(),
        dir,
    }
}

fn csr() -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

/// Register and approve a Station; returns (station id, certificate SHA-256).
async fn station(pool: &PgPool, ca: &StationCa, call_sign: &str) -> (Uuid, [u8; 32]) {
    let r = store::request(pool, call_sign, &csr()).await.unwrap();
    let a = store::approve(pool, ca, r.id).await.unwrap();
    let p = store::poll(pool, r.id, &r.poll_token)
        .await
        .unwrap()
        .unwrap();
    let der = pem::parse(p.certificate_pem.unwrap())
        .unwrap()
        .into_contents();
    (a.station_id, Sha256::digest(&der).into())
}

async fn audited(pool: &PgPool, action: &str, subject: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1 AND subject = $2")
        .bind(action)
        .bind(subject.to_string())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn queued_for(pool: &PgPool, message: Uuid) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT station_id FROM station_delivery_queue WHERE message_id = $1")
        .bind(message)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_disabled_station_cannot_identify_or_receive_mail(pool: PgPool) {
    let ca = ca();
    let (id, cert) = station(&pool, &ca.ca, "kd7abc").await;
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    sqlx::query(
        "INSERT INTO account_station_grants (account_id, station_id, status, last_event_at) \
         VALUES ($1, $2, 'active', now())",
    )
    .bind(bob)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(store::identify(&pool, &cert).await.unwrap().is_some());

    // Disable: no identification, no delivery, status says so. Idempotent.
    assert!(store::set_disabled(&pool, "KD7ABC", true).await.unwrap());
    assert!(!store::set_disabled(&pool, "kd7abc", true).await.unwrap());
    assert!(store::identify(&pool, &cert).await.unwrap().is_none());
    let st = store::status(&pool).await.unwrap();
    assert!(st[0].disabled);
    let m = mail::deliver_inbound(
        &pool,
        &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        bob,
        "a@example.org",
        "bob@oceanmail.test",
        b"x",
    )
    .await
    .unwrap();
    assert!(queued_for(&pool, m).await.is_empty());
    assert_eq!(audited(&pool, "station.disabled", id).await, 1);
    let missed = m;

    // Enable: the same certificate works again, the mail it missed is
    // queued (server #130), and delivery resumes.
    assert!(store::set_disabled(&pool, "kd7abc", false).await.unwrap());
    assert_eq!(queued_for(&pool, missed).await, vec![id]);
    assert!(!store::set_disabled(&pool, "kd7abc", false).await.unwrap());
    assert!(store::identify(&pool, &cert).await.unwrap().is_some());
    let m = mail::deliver_inbound(
        &pool,
        &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        bob,
        "a@example.org",
        "bob@oceanmail.test",
        b"y",
    )
    .await
    .unwrap();
    assert_eq!(queued_for(&pool, m).await, vec![id]);
    assert_eq!(audited(&pool, "station.enabled", id).await, 1);

    assert!(matches!(
        store::set_disabled(&pool, "w1aw", true).await,
        Err(StationsError::NoStation)
    ));
    assert!(matches!(
        store::set_disabled(&pool, "not a call sign", true).await,
        Err(StationsError::CallSign(_))
    ));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn registration_requests_stop_at_the_pending_cap(pool: PgPool) {
    // Fill the queue to the cap directly; each row needs a unique token.
    sqlx::query(
        "INSERT INTO station_registrations (id, call_sign, csr_pem, csr_sha256, poll_token_sha256) \
         SELECT gen_random_uuid(), 'kd7abc', 'x', sha256(i::text::bytea), \
                sha256(('t' || i)::bytea) \
         FROM generate_series(1, $1) AS i",
    )
    .bind(MAX_PENDING)
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        store::request(&pool, "w1aw", &csr()).await,
        Err(StationsError::Busy)
    ));

    // Deciding one frees a slot.
    sqlx::query(
        "UPDATE station_registrations SET status = 'rejected', decided_at = now() \
         WHERE id = (SELECT id FROM station_registrations LIMIT 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(store::request(&pool, "w1aw", &csr()).await.is_ok());
}
