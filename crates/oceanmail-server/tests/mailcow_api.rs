//! mailcow provisioning client (server #40, Forgejo server #9) against the
//! HTTP fake, plus one HTTPS round trip and its certificate check.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use oceanmail_server::config::{MailcowApiConfig, MailcowApiScheme};
use oceanmail_server::mailcow::api::{MailcowApi, MailcowApiError, Quota};
use serde_json::{Value, json};
use support::http::FakeHttp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const KEY: &str = "MAILCOW-API-KEY-0123456789";

fn tmpdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("om-mailcow-api-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn config(addr: std::net::SocketAddr, dir: &Path) -> MailcowApiConfig {
    let file = dir.join("mailcow-api-key");
    write_file(&file, &format!("{KEY}\n"), 0o600);
    MailcowApiConfig {
        host: addr.ip().to_string(),
        port: addr.port(),
        scheme: MailcowApiScheme::Http,
        api_key_file: file,
        timeout: Duration::from_secs(5),
    }
}

fn client(api: &FakeHttp, dir: &Path) -> MailcowApi {
    MailcowApi::from_config(&config(api.addr, dir)).unwrap()
}

#[tokio::test]
async fn create_mailbox_sends_the_key_and_a_random_password() {
    let api = FakeHttp::start().await;
    let dir = tmpdir();
    api.route(
        Method::POST,
        "/api/v1/add/mailbox",
        StatusCode::OK,
        r#"[{"type":"success","log":["mailbox","add"],"msg":["mailbox_added","alice@oceanmail.test"]}]"#,
    );
    let c = client(&api, &dir);
    c.create_mailbox("alice@oceanmail.test", 2048)
        .await
        .unwrap();
    c.create_mailbox("alice@oceanmail.test", 2048)
        .await
        .unwrap();

    let reqs = api.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].api_key.as_deref(), Some(KEY));
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["local_part"], "alice");
    assert_eq!(body["domain"], "oceanmail.test");
    assert_eq!(body["quota"], "2048");
    assert_eq!(body["active"], "1");
    // No per-mailbox TLS enforcement: mailcow's domain defaults apply, so
    // Internet mail from servers without TLS is not refused.
    assert!(body.get("tls_enforce_in").is_none());
    assert!(body.get("tls_enforce_out").is_none());
    let pw = body["password"].as_str().unwrap();
    assert!(pw.len() >= 40, "random password, {} chars", pw.len());
    assert_eq!(body["password2"], body["password"]);
    let again: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    assert_ne!(
        again["password"], body["password"],
        "a fresh password per call"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn disable_mailbox_sets_active_off_and_never_deletes() {
    let api = FakeHttp::start().await;
    let dir = tmpdir();
    api.route(
        Method::POST,
        "/api/v1/edit/mailbox",
        StatusCode::OK,
        r#"[{"type":"success","msg":["mailbox_modified","alice@oceanmail.test"]}]"#,
    );
    client(&api, &dir)
        .disable_mailbox("alice@oceanmail.test")
        .await
        .unwrap();
    let reqs = api.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, "/api/v1/edit/mailbox");
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(
        body,
        json!({"items": ["alice@oceanmail.test"], "attr": {"active": "0"}})
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn quota_reads_limit_use_and_state() {
    let api = FakeHttp::start().await;
    let dir = tmpdir();
    api.route(
        Method::GET,
        "/api/v1/get/mailbox/bob%2Blab%40oceanmail.test",
        StatusCode::OK,
        r#"{"username":"bob+lab@oceanmail.test","quota":2147483648,"quota_used":"1048576","active":"1","messages":3}"#,
    );
    api.route(
        Method::GET,
        "/api/v1/get/mailbox/nobody%40oceanmail.test",
        StatusCode::OK,
        "{}",
    );
    let c = client(&api, &dir);
    assert_eq!(
        c.quota("bob+lab@oceanmail.test").await.unwrap(),
        Quota {
            limit_bytes: 2_147_483_648,
            used_bytes: 1_048_576,
            active: true,
        }
    );
    assert!(matches!(
        c.quota("nobody@oceanmail.test").await,
        Err(MailcowApiError::NoMailbox(a)) if a == "nobody@oceanmail.test"
    ));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn refusals_and_http_errors_are_reported_without_the_key() {
    let api = FakeHttp::start().await;
    let dir = tmpdir();
    api.route(
        Method::POST,
        "/api/v1/add/mailbox",
        StatusCode::OK,
        r#"[{"type":"danger","log":["mailbox","add"],"msg":["object_exists","alice@oceanmail.test"]}]"#,
    );
    api.route(
        Method::POST,
        "/api/v1/edit/mailbox",
        StatusCode::UNAUTHORIZED,
        r#"{"type":"error","msg":"authentication failed"}"#,
    );
    api.route(
        Method::GET,
        "/api/v1/get/mailbox/alice%40oceanmail.test",
        StatusCode::INTERNAL_SERVER_ERROR,
        r#"{"type":"error","msg":"database down"}"#,
    );
    let c = client(&api, &dir);
    let errs = [
        c.create_mailbox("alice@oceanmail.test", 10)
            .await
            .unwrap_err(),
        c.disable_mailbox("alice@oceanmail.test").await.unwrap_err(),
        c.quota("alice@oceanmail.test").await.unwrap_err(),
    ];
    assert!(
        matches!(&errs[0], MailcowApiError::Refused { msg, .. } if msg.starts_with("object_exists"))
    );
    assert!(matches!(errs[1], MailcowApiError::Unauthorized(401)));
    assert!(matches!(errs[2], MailcowApiError::Http { status: 500, .. }));
    for e in &errs {
        assert!(!e.to_string().contains(KEY), "{e}");
    }
    assert!(!format!("{c:?}").contains(KEY));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn bad_input_is_refused_before_anything_is_sent() {
    let api = FakeHttp::start().await;
    let dir = tmpdir();
    let c = client(&api, &dir);
    for addr in [
        "alice",
        "a b@x.test",
        "a/../b@x.test",
        "a@b@x.test",
        "a%40@x.test",
    ] {
        assert!(
            matches!(
                c.create_mailbox(addr, 10).await,
                Err(MailcowApiError::Invalid { .. })
            ),
            "{addr}"
        );
        assert!(c.quota(addr).await.is_err(), "{addr}");
    }
    for quota in [0, oceanmail_server::mailcow::api::MAX_QUOTA_MIB + 1] {
        assert!(matches!(
            c.create_mailbox("alice@oceanmail.test", quota).await,
            Err(MailcowApiError::Invalid { what: "quota", .. })
        ));
    }
    assert!(api.requests().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_key_file_must_be_owner_only_and_non_empty() {
    let api = FakeHttp::start().await;
    let dir = tmpdir();
    let mut cfg = config(api.addr, &dir);
    #[cfg(unix)]
    {
        write_file(&cfg.api_key_file, KEY, 0o640);
        let err = MailcowApi::from_config(&cfg).unwrap_err();
        assert!(matches!(err, MailcowApiError::KeyFile { .. }), "{err}");
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }
    write_file(&cfg.api_key_file, "\n", 0o600);
    assert!(matches!(
        MailcowApi::from_config(&cfg),
        Err(MailcowApiError::KeyFormat(_))
    ));
    write_file(&cfg.api_key_file, "two words\n", 0o600);
    assert!(MailcowApi::from_config(&cfg).is_err());
    cfg.api_key_file = dir.join("missing");
    assert!(matches!(
        MailcowApi::from_config(&cfg),
        Err(MailcowApiError::KeyFile { .. })
    ));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_server_that_never_answers_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (_conn, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let dir = tmpdir();
    let mut cfg = config(addr, &dir);
    cfg.timeout = Duration::from_millis(300);
    let err = MailcowApi::from_config(&cfg)
        .unwrap()
        .quota("alice@oceanmail.test")
        .await
        .unwrap_err();
    assert!(matches!(err, MailcowApiError::Timeout(_)), "{err}");
    hold.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

/// One-request HTTPS server with a certificate for 127.0.0.1. Returns the
/// address, the CA PEM and a handle that yields the request it read.
async fn https_once(
    answer: &'static str,
) -> (
    std::net::SocketAddr,
    String,
    tokio::task::JoinHandle<Vec<u8>>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let ca_pem = cert.cert.pem();
    let chain = vec![cert.cert.der().clone()];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return Vec::new();
        };
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{answer}\r\n0\r\n\r\n",
            answer.len()
        );
        tls.write_all(resp.as_bytes()).await.unwrap();
        tls.shutdown().await.ok();
        req
    });
    (addr, ca_pem, task)
}

#[tokio::test]
async fn https_checks_the_certificate_and_carries_the_key_inside_tls() {
    let dir = tmpdir();
    let (addr, ca_pem, server) = https_once(r#"{"quota":"0","quota_used":0,"active":0}"#).await;
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let mut cfg = config(addr, &dir);
    cfg.scheme = MailcowApiScheme::Https { ca_file: ca };
    let q = MailcowApi::from_config(&cfg)
        .unwrap()
        .quota("alice@oceanmail.test")
        .await
        .unwrap();
    assert_eq!(
        q,
        Quota {
            limit_bytes: 0,
            used_bytes: 0,
            active: false
        }
    );
    let req = String::from_utf8(server.await.unwrap()).unwrap();
    assert!(req.starts_with("GET /api/v1/get/mailbox/alice%40oceanmail.test HTTP/1.1\r\n"));
    assert!(req.contains(&format!("X-API-Key: {KEY}\r\n")));

    // A certificate from another CA is refused before the key is sent.
    let (addr, _, server) = https_once("{}").await;
    let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let other_ca = dir.join("other.pem");
    std::fs::write(&other_ca, other.cert.pem()).unwrap();
    let mut cfg = config(addr, &dir);
    cfg.scheme = MailcowApiScheme::Https { ca_file: other_ca };
    let err = MailcowApi::from_config(&cfg)
        .unwrap()
        .quota("alice@oceanmail.test")
        .await
        .unwrap_err();
    assert!(matches!(err, MailcowApiError::Tls(_)), "{err}");
    assert!(server.await.unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
