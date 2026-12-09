//! Account-home grant set (ADR-015) with the provisional holder-confirmation
//! rule (oceanmail-server #11, option A).

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::home::store::{self, EventKind, EventResult, HomeError};
use oceanmail_server::http::{AppState, router as client_router};
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router as station_router};
use oceanmail_server::stations::store as stations;
use oceanmail_server::stations::tls::StationPeer;
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";

struct Fixture {
    ca: Arc<StationCa>,
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("om-home-ca-{}", Uuid::new_v4()));
    Fixture {
        ca: Arc::new(StationCa::init(&dir).unwrap()),
        dir,
    }
}

/// Register and approve a Station; returns (station id, certificate SHA-256).
async fn station(pool: &PgPool, ca: &StationCa, call_sign: &str) -> (Uuid, [u8; 32]) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let r = stations::request(pool, call_sign, &csr).await.unwrap();
    let a = stations::approve(pool, ca, r.id).await.unwrap();
    let (_, p) = (
        0,
        stations::poll(pool, r.id, &r.poll_token)
            .await
            .unwrap()
            .unwrap(),
    );
    let der = pem::parse(p.certificate_pem.unwrap())
        .unwrap()
        .into_contents();
    (a.station_id, Sha256::digest(&der).into())
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn session(pool: &PgPool, name: &str) -> String {
    accounts::login(pool, name, PW, None).await.unwrap().token
}

fn client(method: &str, uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

/// A Station-listener request as if it arrived over mTLS with `cert`.
fn from_station(method: &str, uri: &str, cert: Option<[u8; 32]>, body: Value) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(StationPeer {
        addr: "127.0.0.1:1".parse().unwrap(),
        cert_sha256: cert,
    }));
    req
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn join_confirm_deliver_depart(pool: PgPool) {
    let f = fixture();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (kd7, cert) = station(&pool, &f.ca, "kd7abc").await;
    let (w1, _) = station(&pool, &f.ca, "w1aw").await;
    let st = station_router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
    });
    let cl = client_router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });

    // The Station reports Bob joined, over its authenticated listener.
    let ev = json!({"event_id": Uuid::new_v4(), "account": "bob", "kind": "joined",
                    "occurred_at": "2026-12-07T05:00:00Z"});
    let (s, v) = call(
        &st,
        from_station("POST", "/v0/station/grant-events", Some(cert), ev.clone()),
    )
    .await;
    assert_eq!(
        (s, v["result"].as_str()),
        (StatusCode::OK, Some("pending_confirmation"))
    );
    // Retrying the same notice (lossy link) gives the same answer.
    let (s, v) = call(
        &st,
        from_station("POST", "/v0/station/grant-events", Some(cert), ev),
    )
    .await;
    assert_eq!(
        (s, v["result"].as_str()),
        (StatusCode::OK, Some("pending_confirmation"))
    );

    // Pending grants receive nothing.
    assert!(
        store::delivery_stations(&pool, bob.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Bob confirms with his own login.
    let token = session(&pool, "bob").await;
    let (s, _) = call(
        &cl,
        client("POST", "/v0/me/stations/KD7ABC/confirm", &token),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        store::delivery_stations(&pool, bob.id).await.unwrap(),
        ["kd7abc"]
    );

    // Joining a second Station adds to the set; it does not replace (ADR-015).
    store::station_event(&pool, w1, Uuid::new_v4(), "bob", EventKind::Joined, now())
        .await
        .unwrap();
    store::confirm(&pool, bob.id, "w1aw").await.unwrap();
    assert_eq!(
        store::delivery_stations(&pool, bob.id).await.unwrap(),
        ["kd7abc", "w1aw"]
    );

    // The Station sees its grants for reconciliation.
    let (s, g) = call(
        &st,
        from_station("GET", "/v0/station/grants", Some(cert), json!(null)),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(g[0]["account"], "bob");
    assert_eq!(g[0]["status"], "active");

    // Departure from the Station applies at once.
    let r = store::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "bob",
        EventKind::Departed,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(r, EventResult::Departed);
    assert_eq!(
        store::delivery_stations(&pool, bob.id).await.unwrap(),
        ["w1aw"]
    );

    // Bob can leave a Station himself.
    let (s, _) = call(&cl, client("POST", "/v0/me/stations/w1aw/depart", &token)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        store::delivery_stations(&pool, bob.id)
            .await
            .unwrap()
            .is_empty()
    );
    let (_, mine) = call(&cl, client("GET", "/v0/me/stations", &token)).await;
    assert!(
        mine.as_array()
            .unwrap()
            .iter()
            .all(|g| g["status"] == "departed")
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_station_cannot_activate_someone_by_itself(pool: PgPool) {
    let f = fixture();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap();
    let (kd7, _) = station(&pool, &f.ca, "kd7abc").await;

    // Repeated join notices never activate a grant.
    for _ in 0..3 {
        store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, now())
            .await
            .unwrap();
    }
    assert!(
        store::delivery_stations(&pool, bob.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Another account cannot confirm Bob's grant: Carol's confirm finds no
    // grant of hers.
    let carol = session(&pool, "carol").await;
    let cl = client_router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (s, _) = call(
        &cl,
        client("POST", "/v0/me/stations/kd7abc/confirm", &carol),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        store::delivery_stations(&pool, bob.id)
            .await
            .unwrap()
            .is_empty()
    );

    // A join after a departure needs confirming again.
    store::confirm(&pool, bob.id, "kd7abc").await.unwrap();
    store::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "bob",
        EventKind::Departed,
        now(),
    )
    .await
    .unwrap();
    store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, now())
        .await
        .unwrap();
    assert!(
        store::delivery_stations(&pool, bob.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn station_routes_require_a_registered_certificate(pool: PgPool) {
    let f = fixture();
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (_, cert) = station(&pool, &f.ca, "kd7abc").await;
    let st = station_router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
    });
    let ev = json!({"event_id": Uuid::new_v4(), "account": "bob", "kind": "joined",
                    "occurred_at": "2026-12-07T05:00:00Z"});

    let (s, _) = call(
        &st,
        from_station("POST", "/v0/station/grant-events", None, ev.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(
        &st,
        from_station(
            "POST",
            "/v0/station/grant-events",
            Some([7; 32]),
            ev.clone(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    stations::revoke(&pool, "kd7abc").await.unwrap();
    let (s, _) = call(
        &st,
        from_station("POST", "/v0/station/grant-events", Some(cert), ev),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn event_ordering_idempotency_and_input_rules(pool: PgPool) {
    let f = fixture();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (kd7, _) = station(&pool, &f.ca, "kd7abc").await;
    let (w1, _) = station(&pool, &f.ca, "w1aw").await;
    let t0 = now() - time::Duration::hours(2);

    store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, t0)
        .await
        .unwrap();
    store::confirm(&pool, bob.id, "kd7abc").await.unwrap();
    // A delayed departure from before the join is stale and changes nothing.
    let r = store::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "bob",
        EventKind::Departed,
        t0 - time::Duration::minutes(5),
    )
    .await
    .unwrap();
    assert_eq!(r, EventResult::Stale);
    assert_eq!(
        store::delivery_stations(&pool, bob.id).await.unwrap(),
        ["kd7abc"]
    );
    // A later join for an active grant keeps it active.
    let r = store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, now())
        .await
        .unwrap();
    assert_eq!(r, EventResult::AlreadyActive);

    // Departure for someone never aboard.
    let r = store::station_event(&pool, w1, Uuid::new_v4(), "bob", EventKind::Departed, now())
        .await
        .unwrap();
    assert_eq!(r, EventResult::NotOnStation);

    // An event id reused for a different event, or by another Station.
    let id = Uuid::new_v4();
    store::station_event(&pool, w1, id, "bob", EventKind::Joined, now())
        .await
        .unwrap();
    assert!(matches!(
        store::station_event(&pool, w1, id, "bob", EventKind::Departed, now()).await,
        Err(HomeError::EventIdReused)
    ));
    assert!(matches!(
        store::station_event(&pool, kd7, id, "bob", EventKind::Joined, now()).await,
        Err(HomeError::EventIdReused)
    ));

    // Unknown or disabled accounts, clocks far ahead.
    assert!(matches!(
        store::station_event(
            &pool,
            w1,
            Uuid::new_v4(),
            "nobody",
            EventKind::Joined,
            now()
        )
        .await,
        Err(HomeError::NoAccount)
    ));
    assert!(matches!(
        store::station_event(
            &pool,
            w1,
            Uuid::new_v4(),
            "bob",
            EventKind::Joined,
            now() + time::Duration::hours(1)
        )
        .await,
        Err(HomeError::FutureEvent)
    ));
    accounts::disable(&pool, "bob").await.unwrap();
    assert!(matches!(
        store::station_event(&pool, w1, Uuid::new_v4(), "bob", EventKind::Joined, now()).await,
        Err(HomeError::NoAccount)
    ));
    assert!(matches!(
        store::confirm(&pool, bob.id, "nope!").await,
        Err(HomeError::NoStation)
    ));
}
