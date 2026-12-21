//! ADR-015 (server #25): the Server mail copy is removed only after the user
//! flags it for deletion. Delivery, Station departures, Station revocation and
//! retention never remove it, and an account with mail cannot be deleted.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::home::store::{self as home, EventKind};
use oceanmail_server::http::{AppState, router};
use oceanmail_server::mail::store as mail;
use oceanmail_server::retention::{self, RetentionConfig};
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::store as stations;
use rcgen::{CertificateParams, KeyPair};
use serde_json::Value;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";
const BODY: &[u8] = b"Subject: secret plans\r\n\r\nmeet at dawn\r\n";

async fn station(pool: &PgPool, ca: &StationCa, call_sign: &str) -> Uuid {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let r = stations::request(pool, call_sign, &csr).await.unwrap();
    stations::approve(pool, ca, r.id).await.unwrap().station_id
}

async fn join(pool: &PgPool, station_id: Uuid, account: &str, account_id: Uuid, call_sign: &str) {
    home::station_event(
        pool,
        station_id,
        Uuid::new_v4(),
        account,
        EventKind::Joined,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    home::confirm(pool, account_id, call_sign).await.unwrap();
}

async fn deliver(pool: &PgPool, account_id: Uuid) -> Uuid {
    mail::deliver_inbound(
        pool,
        &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        account_id,
        "alice@example.org",
        "bob@oceanmail.test",
        BODY,
    )
    .await
    .unwrap()
}

async fn mail_count(pool: &PgPool, account_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM mailbox_messages WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Every retention period at its shortest, telemetry cleanup on.
fn aggressive() -> RetentionConfig {
    RetentionConfig {
        sessions_after: Duration::days(1),
        login_failures_after: Duration::days(1),
        telemetry_after: Some(Duration::days(1)),
        flagged_mail_after: Duration::days(1),
        ..RetentionConfig::default()
    }
}

async fn delete_account(pool: &PgPool, id: Uuid) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
}

fn is_fk_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "23503")
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn server_copy_survives_delivery_departure_and_station_cleanup(pool: PgPool) {
    let dir = std::env::temp_dir().join(format!("om-protect-ca-{}", Uuid::new_v4()));
    let ca = StationCa::init(&dir).unwrap();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let kd7 = station(&pool, &ca, "kd7abc").await;
    let w1 = station(&pool, &ca, "w1aw").await;
    join(&pool, kd7, "bob", bob.id, "kd7abc").await;
    join(&pool, w1, "bob", bob.id, "w1aw").await;

    // Delivery adds a copy and never replaces or removes an earlier one.
    let first = deliver(&pool, bob.id).await;
    deliver(&pool, bob.id).await;
    assert_eq!(mail_count(&pool, bob.id).await, 2);
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM station_delivery_queue")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(queued, 4, "two messages queued for two Stations");

    // A Station acknowledges telemetry (it may then purge its local copies)
    // and cleanup runs years later with every period at its shortest.
    sqlx::query(
        "INSERT INTO station_telemetry_cursor (station_id, acked_through) VALUES ($1, 1000)",
    )
    .bind(kd7)
    .execute(&pool)
    .await
    .unwrap();
    let later = OffsetDateTime::now_utc() + Duration::days(3650);
    let r = retention::run_once(&pool, &aggressive(), later)
        .await
        .unwrap();
    assert_eq!(r.flagged_mail, 0);
    assert_eq!(mail_count(&pool, bob.id).await, 2);

    // Departures: one reported by the Station, one set by the holder.
    home::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "bob",
        EventKind::Departed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    home::holder_depart(&pool, bob.id, "w1aw").await.unwrap();
    assert_eq!(mail_count(&pool, bob.id).await, 2);

    // A retired Station's certificates are revoked.
    stations::revoke(&pool, "kd7abc").await.unwrap();
    retention::run_once(&pool, &aggressive(), later)
        .await
        .unwrap();
    assert_eq!(mail_count(&pool, bob.id).await, 2);

    // Mail delivered after every departure is still kept.
    deliver(&pool, bob.id).await;
    assert_eq!(mail_count(&pool, bob.id).await, 3);

    // Deleting the account is refused while it has mail, and nothing is lost.
    let err = delete_account(&pool, bob.id).await.unwrap_err();
    assert!(is_fk_violation(&err), "{err}");
    assert_eq!(mail_count(&pool, bob.id).await, 3);
    let raw: Option<Vec<u8>> = mail::raw(
        &pool,
        &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        bob.id,
        first,
    )
    .await
    .unwrap();
    assert_eq!(raw.as_deref(), Some(BODY));
    let _ = std::fs::remove_dir_all(&dir);
}

async fn call(app: &axum::Router, method: Method, uri: &str, token: &str) -> (StatusCode, Value) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn only_flagged_messages_are_purged_after_the_delay(pool: PgPool) {
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap();
    let m1 = deliver(&pool, bob.id).await;
    let m2 = deliver(&pool, bob.id).await;
    let c1 = deliver(&pool, carol.id).await;
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let bob_t = accounts::login(&pool, "bob", PW, None).await.unwrap().token;
    let carol_t = accounts::login(&pool, "carol", PW, None)
        .await
        .unwrap()
        .token;

    // Flag m1. Flagging again keeps the first time, so the delay is not reset.
    let (st, first) = call(
        &app,
        Method::POST,
        &format!("/v0/me/messages/{m1}/delete-flag"),
        &bob_t,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(first["id"], m1.to_string());
    let (st, again) = call(
        &app,
        Method::POST,
        &format!("/v0/me/messages/{m1}/delete-flag"),
        &bob_t,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(again["delete_flagged_at"], first["delete_flagged_at"]);

    // Nobody else can flag or unflag it; unknown ids look the same.
    for uri in [
        format!("/v0/me/messages/{m1}/delete-flag"),
        format!("/v0/me/messages/{}/delete-flag", Uuid::new_v4()),
    ] {
        let (st, _) = call(&app, Method::POST, &uri, &carol_t).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = call(&app, Method::DELETE, &uri, &carol_t).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
    let (st, _) = call(
        &app,
        Method::POST,
        &format!("/v0/me/messages/{m1}/delete-flag"),
        "nope",
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // The flag is kept with the message, and a flagged message is still
    // stored. No route serves stored mail to clients (server #120, owner
    // Q63), so this is checked in the store.
    let key = oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]);
    let list = mail::list(&pool, &key, bob.id, 50).await.unwrap();
    let flagged: Vec<Uuid> = list
        .iter()
        .filter(|m| m.delete_flagged_at.is_some())
        .map(|m| m.id)
        .collect();
    assert_eq!(flagged, vec![m1]);
    let raw = mail::raw(&pool, &key, bob.id, m1).await.unwrap();
    assert_eq!(raw.as_deref(), Some(BODY));

    // Flag m2, then change of mind: unflag it (twice is fine).
    let (st, _) = call(
        &app,
        Method::POST,
        &format!("/v0/me/messages/{m2}/delete-flag"),
        &bob_t,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for _ in 0..2 {
        let (st, _) = call(
            &app,
            Method::DELETE,
            &format!("/v0/me/messages/{m2}/delete-flag"),
            &bob_t,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }

    // Before the delay nothing goes.
    let cfg = RetentionConfig::default();
    let now = OffsetDateTime::now_utc();
    let r = retention::run_once(&pool, &cfg, now + Duration::days(29))
        .await
        .unwrap();
    assert_eq!(r.flagged_mail, 0);
    assert_eq!(mail_count(&pool, bob.id).await, 2);

    // After it, only the flagged message goes.
    let r = retention::run_once(&pool, &cfg, now + Duration::days(31))
        .await
        .unwrap();
    assert_eq!(r.flagged_mail, 1);
    assert_eq!(
        mail::raw(
            &pool,
            &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
            bob.id,
            m1
        )
        .await
        .unwrap(),
        None
    );
    assert!(
        mail::raw(
            &pool,
            &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
            bob.id,
            m2
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(
        mail::raw(
            &pool,
            &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
            carol.id,
            c1
        )
        .await
        .unwrap()
        .is_some()
    );
    // That pass also expired the old sessions; log in again.
    let bob_t = accounts::login(&pool, "bob", PW, None).await.unwrap().token;
    let (st, _) = call(
        &app,
        Method::DELETE,
        &format!("/v0/me/messages/{m1}/delete-flag"),
        &bob_t,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "purged");

    // The audit trail records each step by id only, never content or addresses.
    let rows: Vec<(String, Option<String>, Value)> = sqlx::query_as(
        "SELECT action, subject, detail FROM audit_events \
         WHERE domain = 'mail' AND action LIKE 'message.%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let actions: Vec<(&str, Option<&str>)> = rows
        .iter()
        .map(|(a, s, _)| (a.as_str(), s.as_deref()))
        .collect();
    let (m1s, m2s) = (m1.to_string(), m2.to_string());
    assert_eq!(
        actions,
        vec![
            ("message.delete_flagged", Some(m1s.as_str())),
            ("message.delete_flagged", Some(m2s.as_str())),
            ("message.delete_unflagged", Some(m2s.as_str())),
            ("message.purged", Some(m1s.as_str())),
        ]
    );
    for (_, _, d) in &rows {
        let t = d.to_string();
        assert!(!t.contains("alice") && !t.contains("secret") && !t.contains("dawn"));
    }

    // Once the user's mail is all flagged and purged, the account can go.
    assert!(delete_account(&pool, bob.id).await.is_err());
    let (st, _) = call(
        &app,
        Method::POST,
        &format!("/v0/me/messages/{m2}/delete-flag"),
        &bob_t,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    retention::run_once(&pool, &cfg, now + Duration::days(62))
        .await
        .unwrap();
    assert_eq!(mail_count(&pool, bob.id).await, 0);
    assert_eq!(delete_account(&pool, bob.id).await.unwrap(), 1);
    assert_eq!(mail_count(&pool, carol.id).await, 1);
}

/// Server #120 (owner Q63, ADR-029): no route serves stored mail to clients.
/// The list and raw routes are gone, for the owner as for anyone else.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn no_route_serves_stored_mail(pool: PgPool) {
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let m = deliver(&pool, bob.id).await;
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let token = accounts::login(&pool, "bob", PW, None).await.unwrap().token;
    for uri in [
        "/v0/me/messages".to_string(),
        "/v0/me/messages?limit=5".to_string(),
        format!("/v0/me/messages/{m}/raw"),
        format!("/v0/me/messages/{m}"),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::get(&uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert!(
            status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
            "{uri}: {status}"
        );
        assert!(
            !body
                .windows(b"meet at dawn".len())
                .any(|w| w == b"meet at dawn"),
            "{uri}"
        );
    }
}
