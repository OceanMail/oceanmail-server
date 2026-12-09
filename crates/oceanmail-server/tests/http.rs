//! Router tests against a real PostgreSQL. `#[sqlx::test]` creates a fresh
//! database per test from `DATABASE_URL` and applies the migrations.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use oceanmail_server::http::{AppState, router};
use sqlx::PgPool;
use tower::ServiceExt;

async fn get(pool: PgPool, uri: &str) -> (StatusCode, String) {
    let res = router(AppState {
        db: pool,
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    })
    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
    .await
    .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn healthz_and_readyz(pool: PgPool) {
    assert_eq!(
        get(pool.clone(), "/healthz").await,
        (StatusCode::OK, "ok".into())
    );
    assert_eq!(get(pool, "/readyz").await, (StatusCode::OK, "ready".into()));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn readyz_fails_when_database_is_gone(pool: PgPool) {
    pool.close().await;
    let (status, _) = get(pool, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn version_reports_api(pool: PgPool) {
    let (status, body) = get(pool, "/v0/version").await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["name"], "oceanmail-server");
    assert_eq!(v["api"], "v0");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn unknown_route_is_404(pool: PgPool) {
    let (status, _) = get(pool, "/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
