//! TOTP second factor and password change.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::accounts::totp;
use oceanmail_server::accounts::{AccountKind, AccountsError, store};
use oceanmail_server::http::{AppState, router};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const PW: &str = "correct horse battery staple";

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = b
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(if body.is_null() {
            String::new()
        } else {
            body.to_string()
        }))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let s = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn secret_from_b32(b32: &str) -> Vec<u8> {
    base32::decode(base32::Alphabet::Rfc4648 { padding: false }, b32).unwrap()
}

fn code_at(secret: &[u8], step_offset: i64) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    format!(
        "{:06}",
        totp::code_for_step(secret, totp::step_at(now) + step_offset)
    )
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn totp_enroll_login_replay_disable(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let app = router(AppState { db: pool.clone() });
    let token = store::login(&pool, "bob", PW, None).await.unwrap().token;

    let (s, e) = call(&app, "POST", "/v0/me/mfa/totp", Some(&token), Value::Null).await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(e["otpauth_uri"].as_str().unwrap().contains("OceanMail:bob"));
    let secret = secret_from_b32(e["secret_base32"].as_str().unwrap());

    // Not active until confirmed: password alone still works.
    assert!(store::login(&pool, "bob", PW, None).await.is_ok());
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/mfa/totp/confirm",
        Some(&token),
        json!({"code": "000000"}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/mfa/totp/confirm",
        Some(&token),
        json!({"code": code_at(&secret, 0)}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, "POST", "/v0/me/mfa/totp", Some(&token), Value::Null).await;
    assert_eq!(s, StatusCode::CONFLICT, "cannot silently re-enroll");

    // Now a code is required.
    let (s, v) = call(
        &app,
        "POST",
        "/v0/sessions",
        None,
        json!({"name": "bob", "password": PW}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("totp required"))
    );
    let (s, v) = call(
        &app,
        "POST",
        "/v0/sessions",
        None,
        json!({"name": "bob", "password": PW, "totp": "123456"}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("login refused"))
    );
    // A wrong password with any code is a plain refusal (no hint about MFA).
    let (s, v) = call(
        &app,
        "POST",
        "/v0/sessions",
        None,
        json!({"name": "bob", "password": "wrong password!!"}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("login refused"))
    );

    // The confirm code's step is used up; the next step's code works once.
    let next = code_at(&secret, 1);
    assert!(store::login(&pool, "bob", PW, Some(&next)).await.is_ok());
    assert!(
        matches!(
            store::login(&pool, "bob", PW, Some(&next)).await,
            Err(AccountsError::LoginRefused)
        ),
        "replay refused"
    );

    // Disabling needs a fresh code; the used one is refused.
    let (s, _) = call(
        &app,
        "DELETE",
        "/v0/me/mfa/totp",
        Some(&token),
        json!({"code": next}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE account_totp SET last_used_step = 0")
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = call(
        &app,
        "DELETE",
        "/v0/me/mfa/totp",
        Some(&token),
        json!({"code": code_at(&secret, 0)}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(store::login(&pool, "bob", PW, None).await.is_ok());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn password_change_revokes_other_sessions(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let app = router(AppState { db: pool.clone() });
    let mine = store::login(&pool, "bob", PW, None).await.unwrap().token;
    let other = store::login(&pool, "bob", PW, None).await.unwrap().token;

    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/password",
        Some(&mine),
        json!({"current_password": "nope nope nope", "new_password": "another long password"}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/password",
        Some(&mine),
        json!({"current_password": PW, "new_password": "short"}),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/password",
        Some(&mine),
        json!({"current_password": PW, "new_password": "another long password"}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    assert_eq!(
        call(&app, "GET", "/v0/me", Some(&mine), Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, "GET", "/v0/me", Some(&other), Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(store::login(&pool, "bob", PW, None).await.is_err());
    assert!(
        store::login(&pool, "bob", "another long password", None)
            .await
            .is_ok()
    );
}
