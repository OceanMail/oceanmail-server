//! Station registry and the mutual-TLS Station listener, end to end against
//! a real PostgreSQL and real TLS 1.3 connections.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::store::{self, StationsError};
use oceanmail_server::stations::tls::{StationPeer, StationTlsListener};
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

fn tmp_ca_dir() -> PathBuf {
    std::env::temp_dir().join(format!("om-station-ca-{}", Uuid::new_v4()))
}

fn station_key_and_csr() -> (KeyPair, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, "anything");
    let csr = p.serialize_request(&key).unwrap().pem().unwrap();
    (key, csr)
}

async fn start(pool: PgPool, ca: Arc<StationCa>) -> SocketAddr {
    let tls = ca.server_config(&["127.0.0.1".into()]).unwrap();
    let listener = StationTlsListener::bind("127.0.0.1:0".parse().unwrap(), tls)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap().addr;
    let app = router(StationState { db: pool, ca });
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<StationPeer>(),
        )
        .await
        .unwrap();
    });
    addr
}

/// Minimal HTTP/1.1 over TLS client. `client` is (cert PEM, key) or none.
async fn request(
    addr: SocketAddr,
    ca: &StationCa,
    client: Option<(&str, &KeyPair)>,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let config = match client {
        None => builder.with_no_client_auth(),
        Some((cert_pem, key)) => {
            let der = pem::parse(cert_pem).unwrap().into_contents();
            builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(der)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap()
        }
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();

    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(t) = bearer {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    tls.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw);
    let status: u16 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    // Handle chunked bodies from hyper by taking the first JSON object.
    let json_body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        rest.find('{')
            .and_then(|s| rest.rfind('}').map(|e| &rest[s..=e]))
            .unwrap_or("")
            .to_owned()
    } else {
        rest.to_owned()
    };
    (
        status,
        serde_json::from_str(&json_body).unwrap_or(Value::Null),
    )
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn register_approve_connect_revoke(pool: PgPool) {
    let dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let addr = start(pool.clone(), ca.clone()).await;
    let (key, csr) = station_key_and_csr();

    // 1. A new Station registers without a client certificate.
    let (s, reg) = request(
        addr,
        &ca,
        None,
        "POST",
        "/v0/stations/registrations",
        None,
        Some(json!({"call_sign": "KD7ABC", "csr_pem": csr})),
    )
    .await;
    assert_eq!(s, 202, "{reg}");
    assert_eq!(reg["server_ca_sha256"], ca.fingerprint());
    let id = reg["registration_id"].as_str().unwrap().to_owned();
    let poll_token = reg["poll_token"].as_str().unwrap().to_owned();
    let poll_path = format!("/v0/stations/registrations/{id}");

    // 2. Pending; a wrong poll token looks like an unknown registration.
    let (s, p) = request(addr, &ca, None, "GET", &poll_path, Some(&poll_token), None).await;
    assert_eq!((s, p["status"].as_str()), (200, Some("pending")));
    assert!(p.get("certificate_pem").is_none());
    let (s, _) = request(addr, &ca, None, "GET", &poll_path, Some("oms_wrong"), None).await;
    assert_eq!(s, 404);

    // whoami without a certificate is refused.
    let (s, _) = request(addr, &ca, None, "GET", "/v0/station/whoami", None, None).await;
    assert_eq!(s, 401);

    // 3. Operator sees and approves it.
    let pending = store::pending(&pool).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].call_sign, "kd7abc");
    assert_eq!(pending[0].csr_sha256, reg["csr_sha256"].as_str().unwrap());
    let approved = store::approve(&pool, &ca, id.parse().unwrap())
        .await
        .unwrap();
    assert_eq!(approved.revoked_previous, 0);

    // 4. The Station collects its certificate and connects with it.
    let (s, p) = request(addr, &ca, None, "GET", &poll_path, Some(&poll_token), None).await;
    assert_eq!((s, p["status"].as_str()), (200, Some("approved")));
    let cert_pem = p["certificate_pem"].as_str().unwrap().to_owned();
    let (s, who) = request(
        addr,
        &ca,
        Some((&cert_pem, &key)),
        "GET",
        "/v0/station/whoami",
        None,
        None,
    )
    .await;
    assert_eq!(s, 200, "{who}");
    assert_eq!(who["call_sign"], "kd7abc");
    assert_eq!(who["certificate_serial"], approved.serial_hex);

    // 5. Revocation takes effect on the next request.
    assert_eq!(store::revoke(&pool, "kd7abc").await.unwrap(), 1);
    let (s, _) = request(
        addr,
        &ca,
        Some((&cert_pem, &key)),
        "GET",
        "/v0/station/whoami",
        None,
        None,
    )
    .await;
    assert_eq!(s, 403);
    let _ = std::fs::remove_dir_all(&dir);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_certificate_from_another_ca_does_not_connect_as_a_station(pool: PgPool) {
    let dir = tmp_ca_dir();
    let other_dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let other = StationCa::init(&other_dir).unwrap();
    let addr = start(pool, ca.clone()).await;
    let (key, csr) = station_key_and_csr();
    let foreign = other.issue_station_cert(&csr, "kd7abc").unwrap();

    // The TLS handshake itself fails: the certificate does not chain.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(foreign.der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    // TLS 1.3 reports client-certificate rejection on first read/write.
    let _ = tls
        .write_all(b"GET /v0/station/whoami HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await;
    let mut buf = Vec::new();
    let r = tls.read_to_end(&mut buf).await;
    assert!(
        r.is_err() || buf.is_empty(),
        "foreign certificate must be refused"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other_dir);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn replacing_hardware_revokes_the_old_certificate(pool: PgPool) {
    let dir = tmp_ca_dir();
    let ca = StationCa::init(&dir).unwrap();
    let (_k1, csr1) = station_key_and_csr();
    let r1 = store::request(&pool, "kd7abc", &csr1).await.unwrap();
    let a1 = store::approve(&pool, &ca, r1.id).await.unwrap();

    let (_k2, csr2) = station_key_and_csr();
    let r2 = store::request(&pool, "kd7abc", &csr2).await.unwrap();
    let pending = store::pending(&pool).await.unwrap();
    assert!(pending[0].replaces_existing, "operator is warned");
    let a2 = store::approve(&pool, &ca, r2.id).await.unwrap();
    assert_eq!(a1.station_id, a2.station_id, "same Station, new hardware");
    assert_eq!(a2.revoked_previous, 1);

    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM station_certificates WHERE revoked_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(live, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn registration_input_and_decision_rules(pool: PgPool) {
    let dir = tmp_ca_dir();
    let ca = StationCa::init(&dir).unwrap();
    let (_k, csr) = station_key_and_csr();

    assert!(matches!(
        store::request(&pool, "bob", &csr).await,
        Err(StationsError::CallSign(_))
    ));
    assert!(matches!(
        store::request(&pool, "kd7abc", "not a csr").await,
        Err(StationsError::BadCsr)
    ));
    assert!(matches!(
        store::request(&pool, "kd7abc", &"x".repeat(store::MAX_CSR_PEM + 1)).await,
        Err(StationsError::BadCsr)
    ));
    // Interim Grid names and four-letter ship calls are valid Station names.
    assert!(store::request(&pool, "seawitch-7k2q", &csr).await.is_ok());
    let r = store::request(&pool, "WKRP", &csr).await.unwrap();

    store::reject(&pool, r.id).await.unwrap();
    assert!(matches!(
        store::reject(&pool, r.id).await,
        Err(StationsError::NotPending)
    ));
    assert!(matches!(
        store::approve(&pool, &ca, r.id).await,
        Err(StationsError::NotPending)
    ));
    assert!(matches!(
        store::approve(&pool, &ca, Uuid::new_v4()).await,
        Err(StationsError::NotFound)
    ));
    assert!(matches!(
        store::revoke(&pool, "wkrp").await,
        Err(StationsError::NoStation)
    ));

    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE domain = 'stations' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        actions,
        [
            "registration.requested",
            "registration.requested",
            "registration.rejected"
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
