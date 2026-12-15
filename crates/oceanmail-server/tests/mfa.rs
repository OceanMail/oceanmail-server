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
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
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
    let (s, v) = call(
        &app,
        "POST",
        "/v0/me/mfa/totp/confirm",
        Some(&token),
        json!({"code": code_at(&secret, 0)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["recovery_codes"].as_array().unwrap().len(), 10);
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
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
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

/// Enable TOTP for bob over the API; returns (session token, secret, codes).
async fn bob_with_totp(pool: &PgPool, app: &Router) -> (String, Vec<u8>, Vec<String>) {
    store::create(pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let token = store::login(pool, "bob", PW, None).await.unwrap().token;
    let (_, e) = call(app, "POST", "/v0/me/mfa/totp", Some(&token), Value::Null).await;
    let secret = secret_from_b32(e["secret_base32"].as_str().unwrap());
    let (s, v) = call(
        app,
        "POST",
        "/v0/me/mfa/totp/confirm",
        Some(&token),
        json!({"code": code_at(&secret, 0)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let codes = v["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    (token, secret, codes)
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_missing_second_factor_is_audited(pool: PgPool) {
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    bob_with_totp(&pool, &app).await;
    assert!(matches!(
        store::login(&pool, "bob", PW, None).await,
        Err(AccountsError::MfaRequired)
    ));
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE domain = 'accounts' \
         AND action = 'login.mfa_required'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows, 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn recovery_codes_are_single_use_and_regenerate(pool: PgPool) {
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (token, secret, codes) = bob_with_totp(&pool, &app).await;

    // Only digests are stored.
    let raw: Vec<Vec<u8>> = sqlx::query_scalar("SELECT code_sha256 FROM account_recovery_codes")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(raw.len(), 10);
    assert!(raw.iter().all(|d| d.len() == 32));

    // A recovery code stands in for the TOTP code, once, in any case/spacing.
    let typed = codes[0].to_ascii_uppercase().replace('-', " ");
    let (s, _) = call(
        &app,
        "POST",
        "/v0/sessions",
        None,
        json!({"name": "bob", "password": PW, "totp": typed}),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert!(matches!(
        store::login(&pool, "bob", PW, Some(&codes[0])).await,
        Err(AccountsError::LoginRefused)
    ));
    // A recovery code never bypasses the password.
    assert!(matches!(
        store::login(&pool, "bob", "wrong password!!", Some(&codes[1])).await,
        Err(AccountsError::LoginRefused)
    ));
    assert!(
        store::login(&pool, "bob", PW, Some(&codes[1]))
            .await
            .is_ok()
    );

    // Regenerating needs a valid code and retires every old code.
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/mfa/recovery-codes",
        Some(&token),
        json!({"code": "000000"}),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = call(
        &app,
        "POST",
        "/v0/me/mfa/recovery-codes",
        Some(&token),
        json!({"code": code_at(&secret, 1)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let fresh: Vec<String> = v["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_eq!(fresh.len(), 10);
    assert!(
        store::login(&pool, "bob", PW, Some(&codes[2]))
            .await
            .is_err()
    );

    // Lost authenticator: a recovery code turns TOTP off, and the codes go too.
    let (s, _) = call(
        &app,
        "DELETE",
        "/v0/me/mfa/totp",
        Some(&token),
        json!({"code": fresh[0]}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM account_recovery_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    assert!(store::login(&pool, "bob", PW, None).await.is_ok());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn concurrent_confirmations_enable_totp_once(pool: PgPool) {
    let bob = store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let e = store::totp_enroll(&pool, bob).await.unwrap();
    let secret = secret_from_b32(&e.secret_base32);
    let code = code_at(&secret, 0);

    // The same valid code sent many times at once: exactly one confirmation
    // wins, and only its recovery codes are stored.
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (pool, code) = (pool.clone(), code.clone());
        set.spawn(async move { store::totp_confirm(&pool, bob, &code).await });
    }
    let mut won = Vec::new();
    while let Some(r) = set.join_next().await {
        match r.unwrap() {
            Ok(codes) => won.push(codes),
            Err(AccountsError::TotpAlreadyEnabled) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!(won.len(), 1, "{} confirmations succeeded", won.len());
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM account_recovery_codes WHERE account_id = $1")
            .bind(bob)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, won[0].len() as i64);
    let enabled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'totp.enabled' AND subject = $1",
    )
    .bind(bob.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(enabled, 1);
}

async fn refusals(pool: &PgPool, action: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'reauth.refused' \
         AND detail->>'action' = $1 ORDER BY id",
    )
    .bind(action)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn wrong_codes_on_totp_disable_are_limited(pool: PgPool) {
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (token, secret, _) = bob_with_totp(&pool, &app).await;

    for _ in 0..store::MAX_FAILURES {
        let (s, _) = call(
            &app,
            "DELETE",
            "/v0/me/mfa/totp",
            Some(&token),
            json!({"code": "000000"}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // The right code is now refused too, and TOTP stays on.
    let (s, v) = call(
        &app,
        "DELETE",
        "/v0/me/mfa/totp",
        Some(&token),
        json!({"code": code_at(&secret, 1)}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (
            StatusCode::TOO_MANY_REQUESTS,
            Some("too many failed attempts")
        )
    );
    assert!(matches!(
        store::login(&pool, "bob", PW, None).await,
        Err(AccountsError::LoginRefused)
    ));
    let audited = refusals(&pool, "totp_disable").await;
    assert_eq!(audited.len() as i64, store::MAX_FAILURES + 1);
    assert_eq!(audited[0]["reason"], "code");
    assert_eq!(audited.last().unwrap()["reason"], "throttled");

    // Failures age out; the code (not spent while throttled) then works.
    sqlx::query("UPDATE account_login_failures SET failed_at = now() - interval '16 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, _) = call(
        &app,
        "DELETE",
        "/v0/me/mfa/totp",
        Some(&token),
        json!({"code": code_at(&secret, 1)}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn wrong_codes_on_recovery_regenerate_are_limited(pool: PgPool) {
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (token, _, codes) = bob_with_totp(&pool, &app).await;

    for _ in 0..store::MAX_FAILURES {
        let (s, _) = call(
            &app,
            "POST",
            "/v0/me/mfa/recovery-codes",
            Some(&token),
            json!({"code": "000000"}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // A valid recovery code is refused and not spent.
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/mfa/recovery-codes",
        Some(&token),
        json!({"code": codes[0]}),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let unused: i64 =
        sqlx::query_scalar("SELECT count(*) FROM account_recovery_codes WHERE used_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(unused, 10);
    let audited = refusals(&pool, "recovery_codes_regenerate").await;
    assert_eq!(audited.len() as i64, store::MAX_FAILURES + 1);
    assert_eq!(audited.last().unwrap()["reason"], "throttled");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn wrong_current_passwords_are_limited(pool: PgPool) {
    store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let token = store::login(&pool, "bob", PW, None).await.unwrap().token;

    for _ in 0..store::MAX_FAILURES {
        let (s, _) = call(
            &app,
            "POST",
            "/v0/me/password",
            Some(&token),
            json!({"current_password": "nope nope nope", "new_password": "another long password"}),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    // The right current password is refused while throttled; nothing changes.
    let (s, _) = call(
        &app,
        "POST",
        "/v0/me/password",
        Some(&token),
        json!({"current_password": PW, "new_password": "another long password"}),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let audited = refusals(&pool, "password_change").await;
    assert_eq!(audited.len() as i64, store::MAX_FAILURES + 1);
    assert_eq!(audited[0]["reason"], "password");
    assert_eq!(audited.last().unwrap()["reason"], "throttled");

    sqlx::query("UPDATE account_login_failures SET failed_at = now() - interval '16 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(store::login(&pool, "bob", PW, None).await.is_ok());
    assert!(
        store::login(&pool, "bob", "another long password", None)
            .await
            .is_err()
    );
}

async fn failures(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM account_login_failures")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_parallel_burst_of_wrong_codes_stays_within_the_limit(pool: PgPool) {
    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let (_, secret, codes) = bob_with_totp(&pool, &app).await;
    let bob: uuid::Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE name = 'bob'")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Three times the limit, all at once, on both code routes. Attempts are
    // recorded one after another under a per-account lock, so exactly
    // `MAX_FAILURES` codes are checked and the rest are throttled
    // (Forgejo server #30: without the lock, all could be throttled).
    let burst = 3 * store::MAX_FAILURES;
    let mut set = tokio::task::JoinSet::new();
    for i in 0..burst {
        let pool = pool.clone();
        set.spawn(async move {
            if i % 2 == 0 {
                store::totp_disable(&pool, bob, "000000").await.map(|_| ())
            } else {
                store::regenerate_recovery_codes(&pool, bob, "000000")
                    .await
                    .map(|_| ())
            }
        });
    }
    let (mut checked, mut throttled) = (0, 0);
    while let Some(r) = set.join_next().await {
        match r.unwrap() {
            Err(AccountsError::BadCode) => checked += 1,
            Err(AccountsError::Throttled) => throttled += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(checked, store::MAX_FAILURES, "{checked} codes were checked");
    assert_eq!(checked + throttled, burst);
    // Throttled attempts are not left counted; wrong codes are.
    assert_eq!(failures(&pool).await, checked);

    // A right code is now refused and not spent.
    assert!(matches!(
        store::totp_disable(&pool, bob, &code_at(&secret, 1)).await,
        Err(AccountsError::Throttled)
    ));
    assert!(matches!(
        store::regenerate_recovery_codes(&pool, bob, &codes[0]).await,
        Err(AccountsError::Throttled)
    ));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_parallel_burst_of_wrong_passwords_stays_within_the_limit(pool: PgPool) {
    let bob = store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let burst = 2 * store::MAX_FAILURES;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..burst {
        let pool = pool.clone();
        set.spawn(async move {
            store::change_password(&pool, bob, "nope nope nope", "another long password", "").await
        });
    }
    let (mut checked, mut throttled) = (0, 0);
    while let Some(r) = set.join_next().await {
        match r.unwrap() {
            Err(AccountsError::LoginRefused) => checked += 1,
            Err(AccountsError::Throttled) => throttled += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(
        checked,
        store::MAX_FAILURES,
        "{checked} passwords were hashed"
    );
    assert_eq!(checked + throttled, burst);
    assert_eq!(failures(&pool).await, checked);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn right_answers_and_no_totp_do_not_count(pool: PgPool) {
    let bob = store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    // TOTP is off: nothing is checked, so nothing counts, however often.
    for _ in 0..=store::MAX_FAILURES {
        assert!(matches!(
            store::totp_disable(&pool, bob, "000000").await,
            Err(AccountsError::TotpNotEnabled)
        ));
        assert!(matches!(
            store::regenerate_recovery_codes(&pool, bob, "000000").await,
            Err(AccountsError::TotpNotEnabled)
        ));
    }
    assert_eq!(failures(&pool).await, 0);
    // A right current password is not left counted either.
    store::change_password(&pool, bob, PW, "another long password", "")
        .await
        .unwrap();
    assert_eq!(failures(&pool).await, 0);
}

/// Forgejo server #30: attempts on one account are recorded under a
/// per-account advisory lock, so a burst is numbered one after another.
/// While another session holds that lock, an attempt on the account waits,
/// and one on another account does not.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn attempts_wait_for_the_per_account_lock(pool: PgPool) {
    let bob = store::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    store::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap();
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(store::ATTEMPT_LOCK_CLASS)
        .bind(bob.to_string())
        .execute(&mut *holder)
        .await
        .unwrap();

    let waiting = {
        let pool = pool.clone();
        tokio::spawn(async move { store::login(&pool, "bob", "wrong password!!", None).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // Nothing is recorded for bob while the lock is held, and his password
    // is not checked: that comes after the record.
    assert!(
        !waiting.is_finished(),
        "bob's attempt did not wait for the lock"
    );
    assert_eq!(
        failures(&pool).await,
        0,
        "bob's attempt did not wait for the lock"
    );
    assert!(matches!(
        store::login(&pool, "carol", "wrong password!!", None).await,
        Err(AccountsError::LoginRefused)
    ));

    holder.commit().await.unwrap();
    assert!(matches!(
        waiting.await.unwrap(),
        Err(AccountsError::LoginRefused)
    ));
    assert_eq!(failures(&pool).await, 2, "carol's, then bob's");
}
