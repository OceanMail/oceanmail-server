//! Account API against a real PostgreSQL.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::accounts::{AccountKind, AccountsError, store};
use oceanmail_server::http::{AppState, router};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

const PW: &str = "correct horse battery staple";

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

fn login_req(name: &str, pw: &str) -> Request<Body> {
    Request::post("/v0/sessions")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"name": name, "password": pw}).to_string(),
        ))
        .unwrap()
}

fn authed(method: &str, uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

async fn login(app: &Router, name: &str) -> String {
    let (s, v) = call(app, login_req(name, PW)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_owned()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn login_me_logout(pool: PgPool) {
    let acct = store::create(&pool, "Bob", AccountKind::Person, PW)
        .await
        .unwrap();
    assert_eq!(acct.name, "bob");
    let app = router(AppState {
        db: pool,
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });

    let token = login(&app, "BOB").await;
    let (s, me) = call(&app, authed("GET", "/v0/me", &token)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["name"], "bob");
    assert_eq!(me["kind"], "person");
    assert!(me.get("phc").is_none());

    let (s, _) = call(&app, authed("DELETE", "/v0/sessions/current", &token)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, authed("GET", "/v0/me", &token)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn every_login_failure_looks_the_same(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    store::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap();
    store::disable(&pool, "carol").await.unwrap();
    let app = router(AppState {
        db: pool,
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });

    for (name, pw) in [
        ("bob", "wrong password!!"),
        ("nobody", PW),
        ("bad name!", PW),
        ("carol", PW),
    ] {
        let (s, v) = call(&app, login_req(name, pw)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(v, json!({"error": "login refused"}), "{name}");
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn unauthenticated_requests_are_refused(pool: PgPool) {
    let app = router(AppState {
        db: pool,
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (s, _) = call(&app, Request::get("/v0/me").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    for bad in [
        "garbage",
        "oms_AAAA",
        "oms_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        let (s, _) = call(&app, authed("GET", "/v0/me", bad)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{bad}");
    }
    let req = Request::get("/v0/me")
        .header(header::AUTHORIZATION, "Basic Ym9iOng=")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn disabling_revokes_live_sessions(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let token = login(&app, "bob").await;
    store::disable(&pool, "bob").await.unwrap();
    let (s, _) = call(&app, authed("GET", "/v0/me", &token)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn expired_sessions_are_refused(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let token = login(&app, "bob").await;
    sqlx::query("UPDATE account_sessions SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = call(&app, authed("GET", "/v0/me", &token)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn throttles_after_repeated_failures(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    for _ in 0..store::MAX_FAILURES {
        assert!(matches!(
            store::login(&pool, "bob", "wrong password!!", None).await,
            Err(AccountsError::LoginRefused)
        ));
    }
    // Even the right password is refused while throttled.
    assert!(matches!(
        store::login(&pool, "bob", PW, None).await,
        Err(AccountsError::LoginRefused)
    ));
    // Failures age out of the window.
    sqlx::query("UPDATE account_login_failures SET failed_at = now() - interval '16 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(store::login(&pool, "bob", PW, None).await.is_ok());
}

/// #175 (GH #64 review): the burst really overlaps. The test holds the
/// per-account lock that `record_attempt` takes, starts every attempt, and
/// lets go only once all of them wait on it. Then they are counted one after
/// another, each before its password check, so exactly one gets in: the
/// first, which sees one failure fewer than the limit. Were an attempt not
/// counted before its check, every one would see that and get in.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn concurrent_logins_cannot_exceed_the_throttle(
    _test_pool: PgPoolOptions,
    connect: PgConnectOptions,
) {
    const BURST: usize = 20;
    // Each waiting attempt holds a connection, and the gate one more: more
    // than the test harness's pools allow, so a pool of its own.
    let pool = PgPoolOptions::new()
        .max_connections(BURST as u32 + 2)
        .connect_with(connect)
        .await
        .unwrap();
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    for _ in 0..store::MAX_FAILURES - 1 {
        assert!(
            store::login(&pool, "bob", "wrong password!!", None)
                .await
                .is_err()
        );
    }
    let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE name = 'bob'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let key = id.to_string();
    let mut gate = pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock($1, hashtext($2))")
        .bind(store::ATTEMPT_LOCK_CLASS)
        .bind(&key)
        .execute(&mut *gate)
        .await
        .unwrap();

    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..BURST {
        let pool = pool.clone();
        burst.spawn(async move { store::login(&pool, "bob", PW, None).await.is_ok() });
    }
    // Wait, without a timer, until every attempt waits on the gate. Locks
    // are listed for the whole cluster, so only this database's count.
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
             AND classid = $1::oid AND objid = hashtext($2)::oid AND objsubid = 2",
        )
        .bind(store::ATTEMPT_LOCK_CLASS)
        .bind(&key)
        .fetch_one(&mut *gate)
        .await
        .unwrap();
        if waiting == BURST as i64 {
            break;
        }
        assert!(
            burst.try_join_next().is_none(),
            "an attempt finished without waiting for the throttle"
        );
        tokio::task::yield_now().await;
    }
    sqlx::query("SELECT pg_advisory_unlock($1, hashtext($2))")
        .bind(store::ATTEMPT_LOCK_CLASS)
        .bind(&key)
        .execute(&mut *gate)
        .await
        .unwrap();
    drop(gate);

    let mut accepted = 0;
    while let Some(ok) = burst.join_next().await {
        accepted += usize::from(ok.unwrap());
    }
    assert_eq!(accepted, 1, "exactly the first attempt gets in");
    // Only wrong passwords count as failures, as before.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM account_login_failures")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, store::MAX_FAILURES - 1);
    pool.close().await;
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_successful_login_does_not_count_as_a_failure(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    for _ in 0..2 * store::MAX_FAILURES {
        assert!(store::login(&pool, "bob", PW, None).await.is_ok());
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM account_login_failures")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn creation_rules(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    assert!(matches!(
        store::create(&pool, "BOB", AccountKind::Person, PW).await,
        Err(AccountsError::Taken)
    ));
    assert!(matches!(
        store::create(&pool, "kd7abc", AccountKind::Person, PW).await,
        Err(AccountsError::Name(_))
    ));
    assert!(
        store::create(&pool, "kd7abc", AccountKind::Vessel, PW)
            .await
            .is_ok()
    );
    assert!(matches!(
        store::create(&pool, "alice", AccountKind::Person, "short").await,
        Err(AccountsError::Password(_))
    ));
    // Stored as Argon2id, and creation is audited without secrets.
    let phc: String = sqlx::query_scalar("SELECT phc FROM account_passwords LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(phc.starts_with("$argon2id$"));
    let details: Vec<Value> =
        sqlx::query_scalar("SELECT detail FROM audit_events WHERE action = 'account.created'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(details.len(), 2);
    assert!(details.iter().all(|d| !d.to_string().contains("argon2")));
}
