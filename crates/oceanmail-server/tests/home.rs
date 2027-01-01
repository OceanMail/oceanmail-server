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
        items: None,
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
        items: None,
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

    // A reused event id is refused even when the new account name is unknown.
    assert!(matches!(
        store::station_event(&pool, w1, id, "nobody", EventKind::Joined, now()).await,
        Err(HomeError::EventIdReused)
    ));

    // Clocks far ahead.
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
    assert!(matches!(
        store::confirm(&pool, bob.id, "nope!").await,
        Err(HomeError::NoStation)
    ));
}

/// Add plain accounts straight to the table (no password; these tests only
/// need names a Station can name).
async fn bare_accounts(pool: &PgPool, prefix: &str, n: i64) {
    sqlx::query(
        "INSERT INTO accounts (id, name, kind) \
         SELECT gen_random_uuid(), $1 || i, 'person' FROM generate_series(1, $2) AS i",
    )
    .bind(prefix)
    .bind(n)
    .execute(pool)
    .await
    .unwrap();
}

async fn pending_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM account_station_grants WHERE status = 'pending'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn join_notices_answer_alike_for_unknown_disabled_and_real_accounts(pool: PgPool) {
    let f = fixture();
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::create(&pool, "dave", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::disable(&pool, "dave").await.unwrap();
    let (_, cert) = station(&pool, &f.ca, "kd7abc").await;
    let st = station_router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let send = |account: &str, kind: &str| {
        from_station(
            "POST",
            "/v0/station/grant-events",
            Some(cert),
            json!({"event_id": Uuid::new_v4(), "account": account, "kind": kind,
                   "occurred_at": OffsetDateTime::now_utc()
                       .format(&time::format_description::well_known::Rfc3339)
                       .unwrap()}),
        )
    };

    // A real account, an unknown name, a disabled account and a name that is
    // not even valid all get the same status and result.
    for name in ["bob", "nobody", "dave", "Not A Name!"] {
        let (s, v) = call(&st, send(name, "departed")).await;
        assert_eq!(
            (s, v["result"].as_str()),
            (StatusCode::OK, Some("not_on_station")),
            "departed for {name}"
        );
        let (s, v) = call(&st, send(name, "joined")).await;
        assert_eq!(
            (s, v["result"].as_str()),
            (StatusCode::OK, Some("pending_confirmation")),
            "joined for {name}"
        );
    }
    // Only the real, enabled account got a pending grant.
    assert_eq!(pending_rows(&pool).await, 1);
    let unknown: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'station_event.unknown_account'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unknown, 6);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn unconfirmed_join_notices_per_station_are_capped(pool: PgPool) {
    let f = fixture();
    let max = store::MAX_PENDING_GRANTS_PER_STATION;
    bare_accounts(&pool, "crew", max + 1).await;
    let (kd7, cert) = station(&pool, &f.ca, "kd7abc").await;
    let (w1, _) = station(&pool, &f.ca, "w1aw").await;

    for i in 1..=max {
        let r = store::station_event(
            &pool,
            kd7,
            Uuid::new_v4(),
            &format!("crew{i}"),
            EventKind::Joined,
            now(),
        )
        .await
        .unwrap();
        assert_eq!(r, EventResult::PendingConfirmation);
    }
    // One more is refused, for a real account and an unknown name alike.
    let over = format!("crew{}", max + 1);
    for name in [over.as_str(), "nobody"] {
        assert!(
            matches!(
                store::station_event(&pool, kd7, Uuid::new_v4(), name, EventKind::Joined, now())
                    .await,
                Err(HomeError::TooManyPending)
            ),
            "{name}"
        );
    }
    let st = station_router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let ev = json!({"event_id": Uuid::new_v4(), "account": over, "kind": "joined",
                    "occurred_at": "2026-12-07T05:00:00Z"});
    let (s, _) = call(
        &st,
        from_station("POST", "/v0/station/grant-events", Some(cert), ev),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(pending_rows(&pool).await, max);

    // The cap is per Station.
    let r = store::station_event(&pool, w1, Uuid::new_v4(), &over, EventKind::Joined, now())
        .await
        .unwrap();
    assert_eq!(r, EventResult::PendingConfirmation);

    // A departure frees a place.
    store::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "crew1",
        EventKind::Departed,
        now(),
    )
    .await
    .unwrap();
    let r = store::station_event(&pool, kd7, Uuid::new_v4(), &over, EventKind::Joined, now())
        .await
        .unwrap();
    assert_eq!(r, EventResult::PendingConfirmation);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn unconfirmed_join_notices_expire(pool: PgPool) {
    let f = fixture();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (kd7, _) = station(&pool, &f.ca, "kd7abc").await;
    let cl = client_router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let token = session(&pool, "bob").await;

    // The claim time shown to the holder is when the Server received the
    // notice, not the Station's clock.
    let before = now();
    store::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "bob",
        EventKind::Joined,
        now() - time::Duration::days(30),
    )
    .await
    .unwrap();
    let (_, mine) = call(&cl, client("GET", "/v0/me/stations", &token)).await;
    assert_eq!(mine[0]["status"], "pending");
    assert_eq!(mine[0]["call_sign"], "kd7abc");
    let claimed = OffsetDateTime::parse(
        mine[0]["claimed_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(claimed >= before - time::Duration::seconds(1));

    // Once the claim is older than the limit it is gone: not listed, not
    // confirmable, not counted against the Station.
    sqlx::query("UPDATE account_station_grants SET claimed_at = $1")
        .bind(now() - store::PENDING_GRANT_TTL - time::Duration::minutes(1))
        .execute(&pool)
        .await
        .unwrap();
    let (_, mine) = call(&cl, client("GET", "/v0/me/stations", &token)).await;
    assert_eq!(mine, json!([]));
    let (s, _) = call(
        &cl,
        client("POST", "/v0/me/stations/kd7abc/confirm", &token),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        store::delivery_stations(&pool, bob.id)
            .await
            .unwrap()
            .is_empty()
    );

    // A fresh notice from the Station starts a new claim the holder can confirm.
    store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, now())
        .await
        .unwrap();
    store::confirm(&pool, bob.id, "kd7abc").await.unwrap();
    assert_eq!(
        store::delivery_stations(&pool, bob.id).await.unwrap(),
        ["kd7abc"]
    );
}

/// The names in a Station's own grant list, in order.
async fn listed(st: &Router, cert: [u8; 32]) -> Vec<(String, String)> {
    let (s, g) = call(
        st,
        from_station("GET", "/v0/station/grants", Some(cert), json!(null)),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    g.as_array()
        .unwrap()
        .iter()
        .map(|g| {
            (
                g["account"].as_str().unwrap().to_owned(),
                g["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn station_grant_list_shows_only_confirmed_grants(pool: PgPool) {
    let f = fixture();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::create(&pool, "dave", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::disable(&pool, "dave").await.unwrap();
    let (kd7, cert) = station(&pool, &f.ca, "kd7abc").await;
    let st = station_router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });

    // Joins for a real, an unknown, a disabled and an invalid name: none is
    // listed while unconfirmed, so the list is the same whichever names exist.
    for name in ["bob", "nobody", "dave", "Not A Name!"] {
        let r = store::station_event(&pool, kd7, Uuid::new_v4(), name, EventKind::Joined, now())
            .await
            .unwrap();
        assert_eq!(r, EventResult::PendingConfirmation, "{name}");
    }
    assert_eq!(listed(&st, cert).await, []);

    // A departure for an unconfirmed join is not listed either.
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
    assert_eq!(listed(&st, cert).await, []);

    // Once the holder confirms, the grant is listed, and it stays listed
    // after a departure.
    store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, now())
        .await
        .unwrap();
    store::confirm(&pool, bob.id, "kd7abc").await.unwrap();
    assert_eq!(listed(&st, cert).await, [("bob".into(), "active".into())]);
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
    assert_eq!(listed(&st, cert).await, [("bob".into(), "departed".into())]);

    // A new join needs confirming again and is not listed until it is.
    store::station_event(&pool, kd7, Uuid::new_v4(), "bob", EventKind::Joined, now())
        .await
        .unwrap();
    assert_eq!(listed(&st, cert).await, []);

    // The holder still sees the unconfirmed join, so they can confirm it.
    let token = session(&pool, "bob").await;
    let cl = client_router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (_, mine) = call(&cl, client("GET", "/v0/me/stations", &token)).await;
    assert_eq!(mine[0]["status"], "pending");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_replayed_event_id_answers_alike_for_unknown_and_real_accounts(pool: PgPool) {
    let f = fixture();
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::create(&pool, "dave", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::disable(&pool, "dave").await.unwrap();
    let (_, cert) = station(&pool, &f.ca, "kd7abc").await;
    let st = station_router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let send = |id: Uuid, account: &str, kind: &str| {
        from_station(
            "POST",
            "/v0/station/grant-events",
            Some(cert),
            json!({"event_id": id, "account": account, "kind": kind,
                   "occurred_at": OffsetDateTime::now_utc()
                       .format(&time::format_description::well_known::Rfc3339)
                       .unwrap()}),
        )
    };

    for name in ["bob", "nobody", "dave", "Not A Name!"] {
        // The same id with a different kind is refused for every name.
        let id = Uuid::new_v4();
        let (s, v) = call(&st, send(id, name, "departed")).await;
        assert_eq!(
            (s, v["result"].as_str()),
            (StatusCode::OK, Some("not_on_station")),
            "{name}"
        );
        let (s, _) = call(&st, send(id, name, "joined")).await;
        assert_eq!(s, StatusCode::CONFLICT, "kind changed for {name}");
        // An exact replay gets the first answer again.
        let (s, v) = call(&st, send(id, name, "departed")).await;
        assert_eq!(
            (s, v["result"].as_str()),
            (StatusCode::OK, Some("not_on_station")),
            "replay for {name}"
        );
        // The same id naming someone else is refused too.
        let (s, _) = call(&st, send(id, "someone-else", "departed")).await;
        assert_eq!(s, StatusCode::CONFLICT, "name changed for {name}");
    }

    // The name is matched in lookup form, as for a real account.
    let id = Uuid::new_v4();
    let (s, _) = call(&st, send(id, "nobody", "departed")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&st, send(id, " NoBody ", "departed")).await;
    assert_eq!(
        (s, v["result"].as_str()),
        (StatusCode::OK, Some("not_on_station"))
    );
}

/// Migration 0009 fills `subject_sha256` for notices stored before it with
/// SQL; that must match what the Server computes for new notices.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn stored_notice_subject_matches_the_migration_formula(pool: PgPool) {
    let f = fixture();
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (kd7, _) = station(&pool, &f.ca, "kd7abc").await;
    store::station_event(&pool, kd7, Uuid::new_v4(), " Bob", EventKind::Joined, now())
        .await
        .unwrap();
    let same: bool = sqlx::query_scalar(
        "SELECT e.subject_sha256 = sha256(convert_to( \
           'oceanmail-station-notice-subject-v1' || chr(10) || a.name, 'UTF8')) \
         FROM station_grant_events e JOIN accounts a ON a.id = e.account_id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(same);
}

/// Send `kind` for `name` from `station` at `at`; the result, or the error
/// as text.
async fn notice(
    pool: &PgPool,
    station: Uuid,
    name: &str,
    kind: EventKind,
    at: OffsetDateTime,
) -> Result<EventResult, String> {
    store::station_event(pool, station, Uuid::new_v4(), name, kind, at)
        .await
        .map_err(|e| e.to_string())
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn notice_sequences_answer_alike_for_unknown_and_real_accounts(pool: PgPool) {
    let f = fixture();
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::create(&pool, "dave", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::disable(&pool, "dave").await.unwrap();
    let t0 = now() - time::Duration::hours(2);
    let mins = |m: i64| t0 + time::Duration::minutes(m);
    use EventKind::{Departed, Joined};
    // Each step: (kind, minutes after t0), applied in this order.
    let steps = [
        (Joined, 10),
        (Departed, 5), // older than the join: stale
        (Departed, 20),
        (Departed, 25), // departed again
        (Joined, 15),   // older than the departure: stale
        (Joined, 30),
        (Joined, 35), // join again while pending
    ];

    let mut answers = Vec::new();
    for (i, name) in ["bob", "nobody", "dave", "Not A Name!"].iter().enumerate() {
        let (st, _) = station(&pool, &f.ca, &format!("kd{i}abc")).await;
        let mut got = Vec::new();
        for (kind, m) in steps {
            got.push(notice(&pool, st, name, kind, mins(m)).await);
        }
        answers.push((name, got));
    }
    let expected: Vec<Result<EventResult, String>> = vec![
        Ok(EventResult::PendingConfirmation),
        Ok(EventResult::Stale),
        Ok(EventResult::Departed),
        Ok(EventResult::Departed),
        Ok(EventResult::Stale),
        Ok(EventResult::PendingConfirmation),
        Ok(EventResult::PendingConfirmation),
    ];
    for (name, got) in answers {
        assert_eq!(got, expected, "{name}");
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_pending_cap_counts_unknown_and_real_names_alike(pool: PgPool) {
    let f = fixture();
    let max = store::MAX_PENDING_GRANTS_PER_STATION;
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();

    // Fill a Station to one below the cap with unknown names, join a
    // candidate, then try one more. The answer is the same whether the
    // candidate is an account or not.
    for (i, candidate) in ["bob", "nobody"].iter().enumerate() {
        let (st, _) = station(&pool, &f.ca, &format!("kd{i}abc")).await;
        for n in 1..max {
            let r = notice(&pool, st, &format!("ghost{n}"), EventKind::Joined, now()).await;
            assert_eq!(r, Ok(EventResult::PendingConfirmation));
        }
        assert_eq!(
            notice(&pool, st, candidate, EventKind::Joined, now()).await,
            Ok(EventResult::PendingConfirmation),
            "{candidate}"
        );
        // A repeat join for a name already pending does not count it twice.
        assert_eq!(
            notice(&pool, st, candidate, EventKind::Joined, now()).await,
            Ok(EventResult::PendingConfirmation),
            "{candidate} again"
        );
        assert!(
            matches!(
                store::station_event(&pool, st, Uuid::new_v4(), "extra", EventKind::Joined, now())
                    .await,
                Err(HomeError::TooManyPending)
            ),
            "{candidate}"
        );
        // A departure of an unknown name frees a place, as for a real one.
        assert_eq!(
            notice(&pool, st, "ghost1", EventKind::Departed, now()).await,
            Ok(EventResult::Departed)
        );
        assert_eq!(
            notice(&pool, st, "extra", EventKind::Joined, now()).await,
            Ok(EventResult::PendingConfirmation)
        );
    }

    // Expired unknown-name claims stop counting, as for real ones.
    let (st, _) = station(&pool, &f.ca, "w1aw").await;
    for n in 1..=max {
        notice(&pool, st, &format!("ghost{n}"), EventKind::Joined, now())
            .await
            .unwrap();
    }
    assert!(
        notice(&pool, st, "bob", EventKind::Joined, now())
            .await
            .is_err()
    );
    sqlx::query("UPDATE station_unmatched_claims SET claimed_at = $1 WHERE station_id = $2")
        .bind(now() - store::PENDING_GRANT_TTL - time::Duration::minutes(1))
        .bind(st)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        notice(&pool, st, "bob", EventKind::Joined, now()).await,
        Ok(EventResult::PendingConfirmation)
    );
}
