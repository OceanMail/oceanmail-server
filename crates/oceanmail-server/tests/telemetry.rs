//! Station telemetry ingestion and the operator status view.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::store;
use oceanmail_server::stations::tls::StationPeer;
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn registered(pool: &PgPool, ca: &StationCa, call_sign: &str) -> [u8; 32] {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let r = store::request(pool, call_sign, &csr).await.unwrap();
    store::approve(pool, ca, r.id).await.unwrap();
    let p = store::poll(pool, r.id, &r.poll_token)
        .await
        .unwrap()
        .unwrap();
    let der = pem::parse(p.certificate_pem.unwrap())
        .unwrap()
        .into_contents();
    Sha256::digest(&der).into()
}

async fn post(app: &Router, cert: [u8; 32], body: &Value) -> (StatusCode, Value) {
    let mut req = Request::post("/v0/station/telemetry")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(StationPeer {
        addr: "127.0.0.1:1".parse().unwrap(),
        cert_sha256: Some(cert),
    }));
    let res = app.clone().oneshot(req).await.unwrap();
    let s = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn ev(seq: i64) -> Value {
    json!({"seq": seq, "occurred_at": "2026-12-07T05:00:00Z", "kind": "link.up",
           "data": {"band": 2, "snr_db": 4.5}})
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn idempotent_ingest_with_contiguous_ack(pool: PgPool) {
    let dir = std::env::temp_dir().join(format!("om-tel-ca-{}", Uuid::new_v4()));
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let a = registered(&pool, &ca, "kd7abc").await;
    let b = registered(&pool, &ca, "w1aw").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: ca.clone(),
        items: None,
    });

    let (s, ack) = post(&app, a, &json!({"events": [ev(1), ev(2), ev(4)]})).await;
    assert_eq!(s, StatusCode::OK, "{ack}");
    assert_eq!(
        ack,
        json!({"accepted": 3, "duplicates": 0, "acked_through": 2})
    );

    // Retry plus the missing event closes the gap.
    let (_, ack) = post(&app, a, &json!({"events": [ev(2), ev(3), ev(4)]})).await;
    assert_eq!(
        ack,
        json!({"accepted": 1, "duplicates": 2, "acked_through": 4})
    );

    // Sequences are per Station.
    let (_, ack) = post(&app, b, &json!({"events": [ev(1)]})).await;
    assert_eq!(ack["acked_through"], 1);

    // A large batch fits the telemetry body limit (beyond the 16 KiB default).
    let big: Vec<Value> = (5..=304).map(ev).collect();
    let (s, ack) = post(&app, a, &json!({"events": big})).await;
    assert_eq!(
        (s, ack["acked_through"].as_i64()),
        (StatusCode::OK, Some(304))
    );

    let st = store::status(&pool).await.unwrap();
    let kd7 = st.iter().find(|x| x.call_sign == "kd7abc").unwrap();
    assert_eq!(kd7.telemetry_acked_through, 304);
    assert_eq!(kd7.live_certificates, 1);
    assert!(kd7.last_seen_at.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn rejects_bad_batches_atomically(pool: PgPool) {
    let dir = std::env::temp_dir().join(format!("om-tel-ca-{}", Uuid::new_v4()));
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let a = registered(&pool, &ca, "kd7abc").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: ca.clone(),
        items: None,
    });

    let mut bad_kind = ev(2);
    bad_kind["kind"] = json!("Bad Kind");
    let mut not_object = ev(2);
    not_object["data"] = json!([1, 2]);
    let mut huge = ev(2);
    huge["data"] = json!({"x": "y".repeat(5000)});
    for batch in [
        json!({"events": []}),
        json!({"events": [ev(0)]}),
        json!({"events": [ev(1), ev(200_000)]}),
        json!({"events": [ev(1), bad_kind]}),
        json!({"events": [ev(1), not_object]}),
        json!({"events": [ev(1), huge]}),
    ] {
        let (s, _) = post(&app, a, &batch).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{batch}");
    }
    // Nothing from the refused batches was stored, not even their good events.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM station_telemetry")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
