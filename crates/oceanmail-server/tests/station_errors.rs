//! Every error of the Station listener has a text and a code, and the code
//! says what the Station does (gateway API 0.1, section 2).

mod support;

use axum::http::{HeaderMap, Method, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::station::{csr, wharf};
use uuid::Uuid;

/// Status, code and reason; also checks that there is a text for people.
fn read((status, _, body): (StatusCode, HeaderMap, Value)) -> (u16, String, Option<String>) {
    assert!(
        body["error"].as_str().is_some_and(|t| !t.is_empty()),
        "{status} {body}"
    );
    (
        status.as_u16(),
        body["code"].as_str().unwrap_or_default().to_owned(),
        body["reason"].as_str().map(str::to_owned),
    )
}

fn told(status: u16, code: &str, reason: Option<&str>) -> (u16, String, Option<String>) {
    (status, code.to_owned(), reason.map(str::to_owned))
}

const REGISTRATIONS: &str = "/v0/stations/registrations";
const RENEW: &str = "/v0/station/certificate/renew";
const TELEMETRY: &str = "/v0/station/telemetry";
const EVENTS: &str = "/v0/station/grant-events";
const SEALING: &str = "/v0/station/keys/sealing";

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn every_station_route_says_whether_the_certificate_is_the_problem(pool: PgPool) {
    let w = wharf(&pool).await;
    for (method, path) in [
        (Method::GET, "/v0/station/whoami"),
        (Method::GET, "/v0/station/api-versions"),
        (Method::GET, "/v0/station/grants"),
        (Method::GET, "/v0/station/key-directory"),
        (Method::POST, RENEW),
        (Method::POST, TELEMETRY),
        (Method::POST, EVENTS),
        (Method::PUT, SEALING),
    ] {
        for (cert, want) in [
            (None, told(401, "no_certificate", None)),
            (Some([7; 32]), told(403, "station_refused", None)),
        ] {
            let got = w
                .raw(cert, method.clone(), path, "application/json", b"{}".into())
                .await;
            assert_eq!(read(got), want, "{method} {path}");
        }
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn bad_bodies_are_malformed_on_every_route_that_takes_one(pool: PgPool) {
    let w = wharf(&pool).await;
    for (method, path, limit) in [
        (Method::POST, REGISTRATIONS, 16 * 1024),
        (Method::POST, RENEW, 16 * 1024),
        (Method::POST, TELEMETRY, 1024 * 1024),
        (Method::POST, EVENTS, 16 * 1024),
        (Method::PUT, SEALING, 16 * 1024),
    ] {
        for (kind, body) in [
            ("application/json", "{"),
            ("application/json", "[]"),
            ("application/json", r#"{"secret-value": 1}"#),
            ("text/plain", "{}"),
        ] {
            let got = w
                .raw(Some(w.cert), method.clone(), path, kind, body.into())
                .await;
            assert!(!got.2.to_string().contains("secret-value"));
            assert_eq!(
                read(got),
                told(400, "malformed", None),
                "{method} {path} {kind} {body}"
            );
        }
        let huge = format!("{{\"x\": \"{}\"}}", "y".repeat(limit));
        let got = w
            .raw(
                Some(w.cert),
                method.clone(),
                path,
                "application/json",
                huge.into(),
            )
            .await;
        assert_eq!(got.2["limit_bytes"], limit, "{method} {path}");
        assert_eq!(read(got), told(413, "too_large", None), "{method} {path}");
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn refusals_name_their_reason(pool: PgPool) {
    let w = wharf(&pool).await;
    let event = |seq: i64| json!({"seq": seq, "occurred_at": "2026-12-07T05:00:00Z", "kind": "link.up", "data": {}});
    for (method, path, body, want) in [
        (
            Method::POST,
            REGISTRATIONS,
            json!({"call_sign": "!", "csr_pem": csr()}),
            told(422, "refused", Some("bad_call_sign")),
        ),
        (
            Method::POST,
            REGISTRATIONS,
            json!({"call_sign": "w1aw", "csr_pem": "x"}),
            told(422, "refused", Some("bad_csr")),
        ),
        (
            Method::POST,
            TELEMETRY,
            json!({"events": [event(0)]}),
            told(422, "refused", Some("bad_event")),
        ),
        (
            Method::PUT,
            SEALING,
            json!({"alg": "x25519", "public_key": "AA"}),
            told(422, "refused", Some("bad_key")),
        ),
        (
            Method::POST,
            EVENTS,
            json!({"event_id": Uuid::new_v4(), "account": "alice", "kind": "joined",
                   "occurred_at": "2999-01-01T00:00:00Z"}),
            told(422, "refused", Some("future_event")),
        ),
    ] {
        let got = w.ask(method, path, &body).await;
        assert_eq!(read(got), want, "{path} {body}");
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn conflicts_and_limits_say_what_to_wait_for(pool: PgPool) {
    let w = wharf(&pool).await;

    // A new certificate is not due for renewal.
    let got = w.ask(Method::POST, RENEW, &json!({"csr_pem": csr()})).await;
    assert!(got.2["renewable_from"].as_str().unwrap().ends_with('Z'));
    assert_eq!(read(got), told(409, "not_due", None));

    // One event id names one event.
    let id = Uuid::new_v4();
    let event = |account: &str| {
        json!({"event_id": id, "account": account, "kind": "joined",
               "occurred_at": "2026-12-07T05:00:00Z"})
    };
    let (status, _, _) = w.ask(Method::POST, EVENTS, &event("alice")).await;
    assert_eq!(status, StatusCode::OK);
    let got = w.ask(Method::POST, EVENTS, &event("bob")).await;
    assert_eq!(read(got), told(409, "conflict", None));

    // Registrations are limited per source.
    let body = json!({"call_sign": "!", "csr_pem": ""});
    for _ in 0..10 {
        let (status, _, _) = w.ask(Method::POST, REGISTRATIONS, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let got = w.ask(Method::POST, REGISTRATIONS, &body).await;
    assert_eq!(got.1[header::RETRY_AFTER], "3600");
    assert_eq!(read(got), told(429, "rate_limited", None));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn unknown_places_have_the_same_shape(pool: PgPool) {
    let w = wharf(&pool).await;
    let none = json!({});
    for (method, path, want) in [
        (
            Method::GET,
            "/v0/station/nothing",
            told(404, "not_found", None),
        ),
        (Method::GET, "/", told(404, "not_found", None)),
        (
            Method::DELETE,
            "/v0/station/whoami",
            told(405, "method_not_allowed", None),
        ),
        (
            Method::GET,
            TELEMETRY,
            told(405, "method_not_allowed", None),
        ),
        (
            Method::GET,
            "/v0/stations/registrations/x",
            told(400, "malformed", None),
        ),
        (
            Method::GET,
            "/v0/stations/registrations/6f8b1c1e-0b7b-4d1a-9a52-2d0a3d1f3a10",
            told(401, "no_poll_token", None),
        ),
    ] {
        let got = w.ask(method.clone(), path, &none).await;
        assert_eq!(read(got), want, "{method} {path}");
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_lost_database_is_unavailable(pool: PgPool) {
    let w = wharf(&pool).await;
    pool.close().await;
    let got = w.ask(Method::GET, "/v0/station/whoami", &json!({})).await;
    assert_eq!(read(got), told(503, "unavailable", None));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_station_learns_the_versions_spoken(pool: PgPool) {
    let w = wharf(&pool).await;
    let (status, _, body) = w
        .ask(Method::GET, "/v0/station/api-versions", &json!({}))
        .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, json!({"gateway": ["0.1"]}))
    );
}
