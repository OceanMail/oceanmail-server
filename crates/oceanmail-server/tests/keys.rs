//! Station key directory (oceanmail-server #21): submission over the Station
//! listener, operator signing, rotation, renewal, revocation and the read
//! endpoint, checked the way a Station would check it.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::keys::record::{
    RecordKind, b64, sealing_key_id, select_current, signing_key_id,
};
use oceanmail_server::keys::store::{self, KeysError};
use oceanmail_server::keys::{DirectorySigner, KeyRecord, SignedRecord};
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::ca::hex;
use oceanmail_server::stations::store as stations;
use oceanmail_server::stations::tls::StationPeer;
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use uuid::Uuid;

struct Fixture {
    ca: Arc<StationCa>,
    signer: DirectorySigner,
    dirs: Vec<std::path::PathBuf>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

fn fixture() -> Fixture {
    let ca_dir = std::env::temp_dir().join(format!("om-keys-ca-{}", Uuid::new_v4()));
    let key_dir = std::env::temp_dir().join(format!("om-keys-dir-{}", Uuid::new_v4()));
    Fixture {
        ca: Arc::new(StationCa::init(&ca_dir).unwrap()),
        signer: DirectorySigner::init(&key_dir).unwrap(),
        dirs: vec![ca_dir, key_dir],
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
    let p = stations::poll(pool, r.id, &r.poll_token)
        .await
        .unwrap()
        .unwrap();
    let der = pem::parse(p.certificate_pem.unwrap())
        .unwrap()
        .into_contents();
    (a.station_id, Sha256::digest(&der).into())
}

fn from_station(
    method: &str,
    uri: &str,
    cert: Option<[u8; 32]>,
    body: Option<Value>,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(StationPeer {
        addr: "127.0.0.1:1".parse().unwrap(),
        cert_sha256: cert,
    }));
    req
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

async fn submit(app: &Router, cert: [u8; 32], key: [u8; 32]) -> (StatusCode, Value) {
    call(
        app,
        from_station(
            "PUT",
            "/v0/station/keys/sealing",
            Some(cert),
            Some(json!({"alg": "x25519", "public_key": b64(&key)})),
        ),
    )
    .await
}

/// Read the directory as `cert` and verify every record against `public_key`.
async fn read_directory(app: &Router, cert: [u8; 32], public_key: &[u8]) -> Vec<KeyRecord> {
    let (s, v) = call(
        app,
        from_station("GET", "/v0/station/key-directory", Some(cert), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let signed: Vec<SignedRecord> = serde_json::from_value(v["records"].clone()).unwrap();
    signed
        .iter()
        .map(|r| r.verify(public_key).expect("every served record verifies"))
        .collect()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn submit_sign_rotate_renew_revoke(pool: PgPool) {
    let f = fixture();
    let (_, cert) = station(&pool, &f.ca, "wdx1234").await;
    let (_, other_cert) = station(&pool, &f.ca, "kx9zz").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let pk = f.signer.public_key().to_vec();
    let now = OffsetDateTime::now_utc();

    // Empty directory; nothing to sign yet.
    assert!(read_directory(&app, cert, &pk).await.is_empty());
    assert!(matches!(
        store::sign(&pool, &f.signer, "wdx1234", now).await,
        Err(KeysError::NothingToSign)
    ));

    // The Station submits its sealing key; an operator signs it.
    let (s, v) = submit(&app, cert, [1; 32]).await;
    assert_eq!(
        (s, v["status"].as_str()),
        (StatusCode::ACCEPTED, Some("pending"))
    );
    let pending = store::pending(&pool).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].call_sign, "wdx1234");
    assert_eq!(pending[0].key_id, sealing_key_id(&[1; 32]));

    let signed = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((signed.serial, signed.rotated), (1, true));
    assert!(store::pending(&pool).await.unwrap().is_empty());

    // Any Station reads it and checks it against the provisioned key.
    let records = read_directory(&app, other_cert, &pk).await;
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!(
        (r.kind, r.serial, r.call_sign.as_str()),
        (RecordKind::Key, 1, "wdx1234")
    );
    assert_eq!(r.sealing_public_key().unwrap(), vec![1; 32]);
    assert_eq!(r.tls_cert_sha256.as_deref(), Some(hex(&cert).as_str()));
    assert_eq!(r.ocp_link_key, None);
    assert!(r.is_valid_at(now));
    // Never longer than the record lifetime, nor past the client certificate.
    let not_after = r.not_after.unwrap();
    assert!(not_after <= now + Duration::days(365));
    let cert_expiry = stations::identify(&pool, &cert)
        .await
        .unwrap()
        .unwrap()
        .certificate_not_after;
    assert!(not_after <= cert_expiry);

    // Submitting the key already published changes nothing.
    let (s, v) = submit(&app, cert, [1; 32]).await;
    assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("current")));
    assert!(store::pending(&pool).await.unwrap().is_empty());

    // Rotation: a new key gets a higher serial and replaces the old record.
    submit(&app, cert, [2; 32]).await;
    let signed = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((signed.serial, signed.rotated), (2, true));
    let records = read_directory(&app, cert, &pk).await;
    let current = select_current(&records, "wdx1234", now).unwrap();
    assert_eq!(current.serial, 2);
    assert_eq!(current.sealing_public_key().unwrap(), vec![2; 32]);

    // Renewal: nothing pending, so the current key is re-signed.
    let signed = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((signed.serial, signed.rotated), (3, false));
    let records = read_directory(&app, cert, &pk).await;
    assert_eq!(records[0].serial, 3);
    assert_eq!(records[0].sealing_public_key().unwrap(), vec![2; 32]);

    // Revocation withdraws the key and drops a pending submission.
    submit(&app, cert, [3; 32]).await;
    let rev = store::revoke(&pool, &f.signer, "wdx1234", now)
        .await
        .unwrap();
    assert_eq!((rev.serial, rev.kind), (4, RecordKind::Revocation));
    assert!(store::pending(&pool).await.unwrap().is_empty());
    let records = read_directory(&app, cert, &pk).await;
    assert_eq!(records[0].kind, RecordKind::Revocation);
    assert!(select_current(&records, "wdx1234", now).is_none());
    assert!(matches!(
        store::revoke(&pool, &f.signer, "wdx1234", now).await,
        Err(KeysError::NothingToRevoke)
    ));
    // After a revocation only a new submission can be signed.
    assert!(matches!(
        store::sign(&pool, &f.signer, "wdx1234", now).await,
        Err(KeysError::NothingToSign)
    ));
    submit(&app, cert, [4; 32]).await;
    let signed = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!(signed.serial, 5);

    // Every step left an audit event.
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE domain = 'keys' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "keys.record_signed")
            .count(),
        4
    );
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "keys.record_revoked")
            .count(),
        1
    );
    assert_eq!(actions.iter().filter(|a| *a == "keys.submitted").count(), 4);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn endpoints_require_a_registered_certificate_and_a_valid_key(pool: PgPool) {
    let f = fixture();
    let (_, cert) = station(&pool, &f.ca, "wdx1234").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });

    for (method, uri) in [
        ("GET", "/v0/station/key-directory"),
        ("PUT", "/v0/station/keys/sealing"),
    ] {
        let body = Some(json!({"alg": "x25519", "public_key": b64(&[1; 32])}));
        let (s, _) = call(&app, from_station(method, uri, None, body.clone())).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{uri} without a certificate");
        let (s, _) = call(&app, from_station(method, uri, Some([9; 32]), body)).await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "{uri} with an unknown certificate"
        );
    }

    let sealing = |signing: Value| json!({"alg": "x25519", "public_key": b64(&[1; 32]), "signing_key": signing});
    for body in [
        json!({"alg": "ed25519", "public_key": b64(&[1; 32])}),
        json!({"alg": "x25519", "public_key": b64(&[1; 31])}),
        json!({"alg": "x25519", "public_key": b64(&[0; 32])}),
        json!({"alg": "x25519", "public_key": "not base64url!"}),
        // A signing key (server #163) is checked the same way.
        sealing(json!({"alg": "x25519", "public_key": b64(&[2; 32])})),
        sealing(json!({"alg": "ed25519", "public_key": b64(&[2; 31])})),
        sealing(json!({"alg": "ed25519", "public_key": b64(&[2; 33])})),
        sealing(json!({"alg": "ed25519", "public_key": b64(&[0; 32])})),
        sealing(json!({"alg": "ed25519", "public_key": "not base64url!"})),
        sealing(json!({"alg": "ed25519", "public_key": b64(&[1; 32])})),
    ] {
        let (s, v) = call(
            &app,
            from_station(
                "PUT",
                "/v0/station/keys/sealing",
                Some(cert),
                Some(body.clone()),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(v["reason"], "bad_key", "{body}: {v}");
    }
    assert!(store::pending(&pool).await.unwrap().is_empty());

    // A revoked certificate can no longer submit or read.
    stations::revoke(&pool, "wdx1234").await.unwrap();
    let (s, _) = submit(&app, cert, [1; 32]).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn signing_needs_a_live_station_and_certificate(pool: PgPool) {
    let f = fixture();
    let (_, cert) = station(&pool, &f.ca, "wdx1234").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let now = OffsetDateTime::now_utc();

    assert!(matches!(
        store::sign(&pool, &f.signer, "w9zzz", now).await,
        Err(KeysError::NoStation)
    ));
    assert!(matches!(
        store::sign(&pool, &f.signer, "Not A Call Sign!", now).await,
        Err(KeysError::CallSign(_))
    ));

    // No valid client certificate at signing time: refused, and the
    // submission stays pending.
    submit(&app, cert, [1; 32]).await;
    stations::revoke(&pool, "wdx1234").await.unwrap();
    assert!(matches!(
        store::sign(&pool, &f.signer, "wdx1234", now).await,
        Err(KeysError::NoCertificate)
    ));
    assert_eq!(store::pending(&pool).await.unwrap().len(), 1);

    // A disabled Station is never signed for, but can still be revoked.
    let (_, cert2) = station(&pool, &f.ca, "kx9zz").await;
    submit(&app, cert2, [2; 32]).await;
    store::sign(&pool, &f.signer, "kx9zz", now).await.unwrap();
    sqlx::query("UPDATE stations SET disabled_at = now() WHERE call_sign = 'kx9zz'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        store::sign(&pool, &f.signer, "kx9zz", now).await,
        Err(KeysError::StationDisabled)
    ));
    store::revoke(&pool, &f.signer, "kx9zz", now).await.unwrap();
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn records_from_another_directory_key_are_refused(pool: PgPool) {
    let f = fixture();
    let (_, cert) = station(&pool, &f.ca, "wdx1234").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    submit(&app, cert, [1; 32]).await;
    store::sign(&pool, &f.signer, "wdx1234", OffsetDateTime::now_utc())
        .await
        .unwrap();

    let other_dir = std::env::temp_dir().join(format!("om-keys-other-{}", Uuid::new_v4()));
    let other = DirectorySigner::init(&other_dir).unwrap();
    let (_, v) = call(
        &app,
        from_station("GET", "/v0/station/key-directory", Some(cert), None),
    )
    .await;
    let signed: Vec<SignedRecord> = serde_json::from_value(v["records"].clone()).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(signed[0].verify(other.public_key()).is_err());
    assert!(signed[0].verify(f.signer.public_key()).is_ok());
    let _ = std::fs::remove_dir_all(other_dir);
}

/// Forgejo server #27: `submit` takes the Station row lock, so a revoke
/// that commits while it waits is seen and the current-key shortcut is not
/// taken on a stale read.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn submit_waits_for_a_concurrent_revoke(pool: PgPool) {
    let f = fixture();
    let (station_id, _) = station(&pool, &f.ca, "wdx1234").await;
    let now = OffsetDateTime::now_utc();
    store::submit(&pool, station_id, "x25519", &b64(&[1; 32]), None)
        .await
        .unwrap();
    store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();

    // A revoke in progress: it holds the Station row lock and has written
    // its revocation record, not yet committed.
    let mut revoke = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM stations WHERE id = $1 FOR UPDATE")
        .bind(station_id)
        .execute(&mut *revoke)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO station_key_records \
           (station_id, serial, kind, record, signature, directory_key_id) \
         VALUES ($1, 2, 'revocation', '\\x7b7d', $2, 'test')",
    )
    .bind(station_id)
    .bind(vec![0u8; 64])
    .execute(&mut *revoke)
    .await
    .unwrap();

    // The Station resubmits the key that is current before the revoke.
    let p = pool.clone();
    let submitting =
        tokio::spawn(
            async move { store::submit(&p, station_id, "x25519", &b64(&[1; 32]), None).await },
        );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !submitting.is_finished(),
        "submit waits for the Station lock"
    );
    revoke.commit().await.unwrap();

    // After the revoke the key is no longer current: it is pending again.
    assert_eq!(
        submitting.await.unwrap().unwrap(),
        store::Submitted::Pending
    );
    assert_eq!(store::pending(&pool).await.unwrap().len(), 1);
}

/// Server #149: after a restore, records signed since the dump are gone from
/// the database but Stations may hold them. Without a floor the next record
/// reuses such a serial with other bytes; `--min-serial` skips past it.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_serial_floor_skips_records_lost_in_a_restore(pool: PgPool) {
    let f = fixture();
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let now = OffsetDateTime::now_utc();
    let (a, cert_a) = station(&pool, &f.ca, "wdx1234").await;
    let (b, cert_b) = station(&pool, &f.ca, "kx9zz").await;
    for (id, cert) in [(a, cert_a), (b, cert_b)] {
        submit(&app, cert, [1; 32]).await;
        assert_eq!(
            store::sign(&pool, &f.signer, &call_sign(&pool, id).await, now)
                .await
                .unwrap()
                .serial,
            1
        );
        submit(&app, cert, [2; 32]).await;
        assert_eq!(
            store::sign(&pool, &f.signer, &call_sign(&pool, id).await, now)
                .await
                .unwrap()
                .serial,
            2
        );
    }
    // What Stations hold of serial 2, then the restore to before it.
    let held = |id| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT record FROM station_key_records WHERE station_id = $1 AND serial = 2",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let held_b = held(b).await;
    sqlx::query("DELETE FROM station_key_records WHERE serial = 2")
        .execute(&pool)
        .await
        .unwrap();

    // Without a floor: serial 2 again, with other bytes. This is the bug.
    submit(&app, cert_b, [3; 32]).await;
    assert_eq!(
        store::sign(&pool, &f.signer, "kx9zz", now)
            .await
            .unwrap()
            .serial,
        2
    );
    assert_ne!(held(b).await, held_b);

    // A floor at or below the stored serial is refused, and changes nothing.
    submit(&app, cert_a, [3; 32]).await;
    for n in [0, 1] {
        assert!(matches!(
            store::sign_at_least(&pool, &f.signer, "wdx1234", now, Some(n)).await,
            Err(KeysError::MinSerialTooLow { stored: 1 })
        ));
    }
    assert_eq!(store::pending(&pool).await.unwrap().len(), 1);

    // With a floor above what Stations hold: a new serial, audited.
    let signed = store::sign_at_least(&pool, &f.signer, "wdx1234", now, Some(5))
        .await
        .unwrap();
    assert_eq!((signed.serial, signed.rotated), (5, true));
    let records = read_directory(&app, cert_a, f.signer.public_key()).await;
    let current = records.iter().find(|r| r.call_sign == "wdx1234").unwrap();
    assert_eq!(current.serial, 5);
    assert_eq!(current.sealing_public_key().unwrap(), vec![3; 32]);
    let raised: Value = sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'keys.record_signed' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (
            raised["serial"].clone(),
            raised["serial_raised_from"].clone()
        ),
        (json!(5), json!(2))
    );

    // A floor that is exactly the next serial is not a raise.
    let signed = store::sign_at_least(&pool, &f.signer, "wdx1234", now, Some(6))
        .await
        .unwrap();
    assert_eq!(signed.serial, 6);
    let detail: Value = sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'keys.record_signed' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(detail.get("serial_raised_from").is_none(), "{detail}");

    // Revocations take the floor too.
    assert!(matches!(
        store::revoke_at_least(&pool, &f.signer, "wdx1234", now, Some(6)).await,
        Err(KeysError::MinSerialTooLow { stored: 6 })
    ));
    let revoked = store::revoke_at_least(&pool, &f.signer, "wdx1234", now, Some(9))
        .await
        .unwrap();
    assert_eq!((revoked.kind, revoked.serial), (RecordKind::Revocation, 9));
    let detail: Value = sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'keys.record_revoked' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(detail["serial_raised_from"], json!(7));
}

async fn call_sign(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT call_sign FROM stations WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Server #149, Codex on PR 155: a restore can leave a revocation, or no
/// record, as the newest one while Stations hold a key signed after it. With
/// a floor, `keys revoke` withdraws it anyway; without one it still refuses.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_floor_revokes_a_key_the_restore_forgot(pool: PgPool) {
    let f = fixture();
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let now = OffsetDateTime::now_utc();
    let (_, cert) = station(&pool, &f.ca, "wdx1234").await;
    let (_, other) = station(&pool, &f.ca, "kx9zz").await;
    submit(&app, cert, [1; 32]).await;
    store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    store::revoke(&pool, &f.signer, "wdx1234", now)
        .await
        .unwrap();
    // Serial 3, a replacement key, was signed after the dump and is lost.
    assert!(matches!(
        store::revoke(&pool, &f.signer, "wdx1234", now).await,
        Err(KeysError::NothingToRevoke)
    ));
    let r = store::revoke_at_least(&pool, &f.signer, "wdx1234", now, Some(4))
        .await
        .unwrap();
    assert_eq!((r.kind, r.serial), (RecordKind::Revocation, 4));

    // A Station whose records were all lost.
    assert!(matches!(
        store::revoke(&pool, &f.signer, "kx9zz", now).await,
        Err(KeysError::NothingToRevoke)
    ));
    let r = store::revoke_at_least(&pool, &f.signer, "kx9zz", now, Some(2))
        .await
        .unwrap();
    assert_eq!((r.kind, r.serial), (RecordKind::Revocation, 2));
    let records = read_directory(&app, other, f.signer.public_key()).await;
    assert!(records.iter().all(|r| r.kind == RecordKind::Revocation));
    assert_eq!(records.len(), 2);
}

/// Codex on PR 155: a floor cannot use up the serial range, so a Station's
/// key can always be replaced or revoked afterwards.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_floor_cannot_use_up_the_serials(pool: PgPool) {
    let f = fixture();
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let now = OffsetDateTime::now_utc();
    let (_, cert) = station(&pool, &f.ca, "wdx1234").await;
    submit(&app, cert, [1; 32]).await;
    for n in [store::MAX_MIN_SERIAL + 1, i64::MAX] {
        assert!(matches!(
            store::sign_at_least(&pool, &f.signer, "wdx1234", now, Some(n)).await,
            Err(KeysError::MinSerialTooHigh)
        ));
    }
    assert_eq!(store::pending(&pool).await.unwrap().len(), 1);

    // The highest floor still leaves room to renew and revoke.
    let s = store::sign_at_least(
        &pool,
        &f.signer,
        "wdx1234",
        now,
        Some(store::MAX_MIN_SERIAL),
    )
    .await
    .unwrap();
    assert_eq!(s.serial, store::MAX_MIN_SERIAL);
    let s = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!(s.serial, store::MAX_MIN_SERIAL + 1);
    let r = store::revoke(&pool, &f.signer, "wdx1234", now)
        .await
        .unwrap();
    assert_eq!(r.serial, store::MAX_MIN_SERIAL + 2);
    let records = read_directory(&app, cert, f.signer.public_key()).await;
    assert_eq!(records[0].serial, store::MAX_MIN_SERIAL + 2);
}

async fn submit_v2(
    app: &Router,
    cert: [u8; 32],
    key: [u8; 32],
    signing: [u8; 32],
) -> (StatusCode, Value) {
    call(
        app,
        from_station(
            "PUT",
            "/v0/station/keys/sealing",
            Some(cert),
            Some(json!({
                "alg": "x25519",
                "public_key": b64(&key),
                "signing_key": {"alg": "ed25519", "public_key": b64(&signing)},
            })),
        ),
    )
    .await
}

/// Server #163: a Station on a v1 record submits a signing key, and records
/// carry it from then on (v2); renewals keep it, revocations stay v1.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_signing_key_moves_the_record_to_v2(pool: PgPool) {
    let f = fixture();
    let (station_id, cert) = station(&pool, &f.ca, "wdx1234").await;
    let app = router(StationState {
        db: pool.clone(),
        ca: f.ca.clone(),
        items: None,
    });
    let pk = f.signer.public_key().to_vec();
    let now = OffsetDateTime::now_utc();

    // v1 first, and a renewal of it stays v1.
    submit(&app, cert, [1; 32]).await;
    let s1 = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((s1.serial, s1.v, s1.signing_key_id), (1, 1, None));
    let s2 = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((s2.serial, s2.v, s2.rotated), (2, 1, false));
    let r = &read_directory(&app, cert, &pk).await[0];
    assert_eq!((r.v, r.signing_public_key()), (1, None));

    // The same sealing key with a signing key is a new submission.
    let (s, v) = submit_v2(&app, cert, [1; 32], [7; 32]).await;
    assert_eq!(
        (s, v["status"].as_str()),
        (StatusCode::ACCEPTED, Some("pending"))
    );
    let pending = store::pending(&pool).await.unwrap();
    assert_eq!(pending[0].signing_key_id, Some(signing_key_id(&[7; 32])));
    let s3 = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((s3.serial, s3.v, s3.rotated), (3, 2, true));
    assert_eq!(s3.signing_key_id, Some(signing_key_id(&[7; 32])));
    let r = read_directory(&app, cert, &pk).await.remove(0);
    assert_eq!((r.serial, r.v, r.kind), (3, 2, RecordKind::Key));
    assert_eq!(r.sealing_public_key().unwrap(), vec![1; 32]);
    assert_eq!(r.signing_public_key().unwrap(), vec![7; 32]);
    assert_eq!(
        r.signing.as_ref().unwrap().signing_key_id,
        Some(signing_key_id(&[7; 32]))
    );

    // Both keys published: current. Only the sealing key: a new submission,
    // which would drop the signing key, so it is not current.
    let (s, v) = submit_v2(&app, cert, [1; 32], [7; 32]).await;
    assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("current")));
    let (s, _) = submit(&app, cert, [1; 32]).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, _) = submit_v2(&app, cert, [1; 32], [7; 32]).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "current again, and the v1 submission is gone"
    );
    assert!(store::pending(&pool).await.unwrap().is_empty());

    // A renewal keeps the signing key.
    let s4 = store::sign(&pool, &f.signer, "wdx1234", now).await.unwrap();
    assert_eq!((s4.serial, s4.v, s4.rotated), (4, 2, false));
    let r = read_directory(&app, cert, &pk).await.remove(0);
    assert_eq!(r.signing_public_key().unwrap(), vec![7; 32]);

    // A revocation is v1, so a reader that knows only v1 honours it too.
    let s5 = store::revoke(&pool, &f.signer, "wdx1234", now)
        .await
        .unwrap();
    assert_eq!((s5.serial, s5.v), (5, 1));
    let records = read_directory(&app, cert, &pk).await;
    assert_eq!((records[0].v, records[0].kind), (1, RecordKind::Revocation));
    assert_eq!(select_current(&records, "wdx1234", now), None);

    // The audit trail names the version and the key ids, never key bytes.
    let details: Vec<Value> = sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'keys.record_signed' AND subject = $1 \
         ORDER BY id",
    )
    .bind(station_id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(details[2]["v"], 2);
    assert_eq!(details[2]["signing_key_id"], signing_key_id(&[7; 32]));
    assert_eq!(details[0]["v"], 1);
    assert!(details[0]["signing_key_id"].is_null());
    let all: Vec<String> =
        sqlx::query_scalar("SELECT detail::text FROM audit_events WHERE domain = 'keys'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(all.iter().all(|d| !d.contains(&b64(&[7; 32]))), "{all:?}");
}
