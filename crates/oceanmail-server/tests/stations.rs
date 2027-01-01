//! Station registry and the mutual-TLS Station listener, end to end against
//! a real PostgreSQL and real TLS 1.3 connections.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::ca::{ServerCertLifetime, server_tls};
use oceanmail_server::stations::store::{self, StationsError};
use oceanmail_server::stations::tls::{LOG_BURST, StationPeer, StationTlsListener};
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
    let tls = server_tls(ca.clone(), &["127.0.0.1".into()], Default::default()).unwrap();
    let listener = StationTlsListener::bind("127.0.0.1:0".parse().unwrap(), tls.config)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap().addr;
    let app = router(StationState {
        db: pool,
        ca,
        items: None,
    });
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
async fn a_tls12_client_is_refused(pool: PgPool) {
    let dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let addr = start(pool, ca.clone()).await;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
    // rustls has TLS 1.2 compiled in here (sqlx enables it), so this client
    // really offers TLS 1.2 and only TLS 1.2.
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let Err(err) = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
    else {
        panic!("a TLS 1.2 handshake must fail");
    };
    let reason = err.to_string();
    assert!(
        reason.contains("ProtocolVersion"),
        "refused for the protocol version, not something else: {reason}"
    );
    let _ = std::fs::remove_dir_all(&dir);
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

/// Complete a TLS handshake as a client without a certificate and return the
/// SHA-256 of the Server certificate presented.
async fn server_cert_sha256(addr: SocketAddr, ca: &StationCa) -> [u8; 32] {
    use sha2::Digest;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    // The handshake verifies the chain and validity period.
    let tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
    sha2::Sha256::digest(leaf.as_ref()).into()
}

#[tokio::test]
async fn the_server_certificate_is_reissued_before_it_expires() {
    let dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    // A 6-second certificate renewed 5 seconds before expiry: the first
    // rotation is due about a second after start.
    let lifetime = ServerCertLifetime {
        valid_for: time::Duration::seconds(6),
        renew_before: time::Duration::seconds(5),
    };
    let tls = server_tls(ca.clone(), &["127.0.0.1".into()], lifetime).unwrap();
    let certs = tls.certs.clone();
    let listener = StationTlsListener::bind("127.0.0.1:0".parse().unwrap(), tls.config)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap().addr;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let rotation = tokio::spawn(certs.clone().run(stop_rx));

    let first = server_cert_sha256(addr, &ca).await;
    assert_eq!(first, certs.current_sha256());

    // Over 8 seconds, longer than one lifetime, every handshake succeeds and
    // the certificate changes more than once.
    let mut seen = vec![first];
    for _ in 0..16 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let now = server_cert_sha256(addr, &ca).await;
        if seen.last() != Some(&now) {
            seen.push(now);
        }
    }
    assert!(
        seen.len() >= 3,
        "expected at least two rotations, saw {}",
        seen.len() - 1
    );
    assert_eq!(seen.last(), Some(&certs.current_sha256()));

    stop_tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), rotation)
        .await
        .expect("rotation task stops")
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[tokio::test]
async fn failed_handshakes_are_logged_with_peer_and_reason_and_rate_limited() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    // The test runtime is single-threaded, so the listener's tasks log here.
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let tls = server_tls(ca.clone(), &["127.0.0.1".into()], Default::default()).unwrap();
    let listener = StationTlsListener::bind("127.0.0.1:0".parse().unwrap(), tls.config)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap().addr;

    // Plain text instead of a TLS ClientHello, more times than the burst.
    let attempts = LOG_BURST as usize + 5;
    let mut ports = Vec::new();
    for _ in 0..attempts {
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        ports.push(tcp.local_addr().unwrap().port());
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = tcp.read_to_end(&mut buf).await;
    }
    // A valid handshake is not logged.
    server_cert_sha256(addr, &ca).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let text = logs.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("TLS handshake failed"))
        .collect();
    assert_eq!(lines.len(), LOG_BURST as usize, "rate-limited:\n{text}");
    assert!(lines.iter().all(|l| l.contains("WARN")));
    assert!(
        lines[0].contains(&format!("peer=127.0.0.1:{}", ports[0])),
        "{text}"
    );
    assert!(lines[0].contains("reason="), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

async fn statusz(app: axum::Router) -> Value {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let resp = app
        .oneshot(
            axum::http::Request::get("/statusz")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[tokio::test]
async fn statusz_reports_the_listener_certificate() {
    use oceanmail_server::http::status_router;

    let off = statusz(status_router(None)).await;
    assert_eq!(off, json!({ "station_listener": null }));

    let dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let tls = server_tls(ca, &["127.0.0.1".into()], Default::default()).unwrap();
    let body = statusz(status_router(Some(tls.certs.clone()))).await;
    let s = &body["station_listener"];
    assert_eq!(s["state"], "ok");
    assert_eq!(
        s["server_cert_sha256"],
        oceanmail_server::stations::ca::hex(&tls.certs.current_sha256())
    );
    let not_after = time::OffsetDateTime::parse(
        s["not_after"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(not_after, tls.certs.not_after());
    assert!(s["renew_at"].is_string());
    assert_eq!(s["consecutive_rotation_failures"], 0);
    assert_eq!(s["last_rotation_attempt_at"], Value::Null);

    tls.certs.rotate().unwrap();
    let s = statusz(status_router(Some(tls.certs.clone()))).await["station_listener"].clone();
    assert!(s["last_rotation_success_at"].is_string(), "{s}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fill the pending queue to the cap with rows created `age_days` ago.
async fn fill_pending(pool: &PgPool, age_days: i32) {
    sqlx::query(
        "INSERT INTO station_registrations \
           (id, call_sign, csr_pem, csr_sha256, poll_token_sha256, created_at) \
         SELECT gen_random_uuid(), 'kd7abc', 'x', \
           sha256(convert_to('csr' || i, 'UTF8')), sha256(convert_to('poll' || i, 'UTF8')), \
           now() - make_interval(days => $2) \
         FROM generate_series(1, $1) AS i",
    )
    .bind(store::MAX_PENDING)
    .bind(age_days)
    .execute(pool)
    .await
    .unwrap();
}

async fn pending_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM station_registrations WHERE status = 'pending'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_full_pending_queue_is_refused_and_drains_by_retention(pool: PgPool) {
    use oceanmail_server::retention::{self, RetentionConfig};
    let (_k, csr) = station_key_and_csr();

    fill_pending(&pool, 8).await;
    assert!(matches!(
        store::request(&pool, "kd7abc", &csr).await,
        Err(StationsError::Busy)
    ));

    // Pending requests older than the retention period are removed, so the
    // queue cannot stay full without an operator.
    let now = time::OffsetDateTime::now_utc();
    retention::run_once(&pool, &RetentionConfig::default(), now)
        .await
        .unwrap();
    assert_eq!(pending_count(&pool).await, 0);
    let fresh = store::request(&pool, "kd7abc", &csr).await.unwrap();

    // A request newer than the period stays.
    retention::run_once(&pool, &RetentionConfig::default(), now)
        .await
        .unwrap();
    assert_eq!(pending_count(&pool).await, 1);
    assert!(store::reject(&pool, fresh.id).await.is_ok());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn registration_requests_are_limited_per_source_address(pool: PgPool) {
    let dir = tmp_ca_dir();
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let addr = start(pool.clone(), ca.clone()).await;
    let limit = oceanmail_server::stations::limit::PER_SOURCE;

    for i in 0..limit {
        let (_k, csr) = station_key_and_csr();
        let (status, _) = request(
            addr,
            &ca,
            None,
            "POST",
            "/v0/stations/registrations",
            None,
            Some(json!({ "call_sign": format!("kd7a{i:02}"), "csr_pem": csr })),
        )
        .await;
        assert_eq!(status, 202, "request {i}");
    }
    let (_k, csr) = station_key_and_csr();
    let (status, body) = request(
        addr,
        &ca,
        None,
        "POST",
        "/v0/stations/registrations",
        None,
        Some(json!({ "call_sign": "kd7zzz", "csr_pem": csr })),
    )
    .await;
    assert_eq!(status, 429);
    assert_eq!(body["error"], "try again later");
    assert_eq!(pending_count(&pool).await, i64::from(limit));
    let _ = std::fs::remove_dir_all(&dir);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_operator_can_reject_every_pending_registration_at_once(pool: PgPool) {
    let dir = tmp_ca_dir();
    let ca = StationCa::init(&dir).unwrap();
    let (_k, csr) = station_key_and_csr();
    let keep = store::request(&pool, "kd7abc", &csr).await.unwrap();
    store::approve(&pool, &ca, keep.id).await.unwrap();
    fill_pending(&pool, 0).await;

    assert_eq!(
        store::reject_all_pending(&pool).await.unwrap(),
        u64::try_from(store::MAX_PENDING).unwrap()
    );
    assert_eq!(pending_count(&pool).await, 0);
    assert_eq!(store::reject_all_pending(&pool).await.unwrap(), 0);
    // The approved registration is untouched.
    let status: String =
        sqlx::query_scalar("SELECT status FROM station_registrations WHERE id = $1")
            .bind(keep.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "approved");
    // One audit event for the bulk decision, none for the empty run.
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'registration.rejected_all_pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
