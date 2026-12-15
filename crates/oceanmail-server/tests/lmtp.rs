//! Inbound Internet mail over LMTP into the account-home mailbox, queued for
//! the account's active Stations. Lab only; no Postfix in the loop here.

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::home::store::{self as home, EventKind};
use oceanmail_server::http::{AppState, router};
use oceanmail_server::mail::allow::AllowList;
use oceanmail_server::mail::lmtp::{self, LmtpConfig};
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::store as stations;
use rcgen::{CertificateParams, KeyPair};
use serde_json::Value;
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tower::ServiceExt;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";
const DOMAIN: &str = "oceanmail.test";

async fn start(pool: PgPool, max: usize) -> SocketAddr {
    start_allowing(pool, max, AllowList::default()).await
}

async fn start_allowing(pool: PgPool, max: usize, allow: AllowList) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let cfg = LmtpConfig {
        hostname: "server.test".into(),
        mail_domain: DOMAIN.into(),
        max_message_bytes: max,
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        allow,
    };
    tokio::spawn(async move {
        let _keep = _tx;
        lmtp::serve(listener, pool, cfg, rx).await.unwrap();
    });
    addr
}

struct Client {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl Client {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut c = Self {
            r: BufReader::new(r),
            w,
        };
        assert!(c.reply().await.starts_with("220 "));
        c
    }

    /// One (possibly multi-line) reply; returns its last line.
    async fn reply(&mut self) -> String {
        loop {
            let mut line = String::new();
            self.r.read_line(&mut line).await.unwrap();
            assert!(!line.is_empty(), "connection closed");
            if line.as_bytes().get(3) != Some(&b'-') {
                return line.trim_end().to_owned();
            }
        }
    }

    async fn send(&mut self, raw: &str) {
        self.w.write_all(raw.as_bytes()).await.unwrap();
    }

    async fn cmd(&mut self, line: &str) -> String {
        self.send(&format!("{line}\r\n")).await;
        self.reply().await
    }
}

async fn station(pool: &PgPool, ca: &StationCa, call_sign: &str) -> Uuid {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let r = stations::request(pool, call_sign, &csr).await.unwrap();
    stations::approve(pool, ca, r.id).await.unwrap().station_id
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn delivers_to_mailbox_and_queues_for_active_stations(pool: PgPool) {
    let dir = std::env::temp_dir().join(format!("om-lmtp-ca-{}", Uuid::new_v4()));
    let ca = StationCa::init(&dir).unwrap();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap();
    let kd7 = station(&pool, &ca, "kd7abc").await;
    let w1 = station(&pool, &ca, "w1aw").await;
    home::station_event(
        &pool,
        kd7,
        Uuid::new_v4(),
        "bob",
        EventKind::Joined,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    home::confirm(&pool, bob.id, "kd7abc").await.unwrap();
    // Pending on w1aw: must not be queued there.
    home::station_event(
        &pool,
        w1,
        Uuid::new_v4(),
        "bob",
        EventKind::Joined,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();

    let addr = start(pool.clone(), 1024 * 1024).await;
    let mut c = Client::connect(addr).await;
    assert!(c.cmd("LHLO edge.test").await.starts_with("250 SIZE"));

    // Pipelined envelope.
    c.send(&format!(
        "MAIL FROM:<alice@example.org> SIZE=200\r\nRCPT TO:<Bob+sailing@{DOMAIN}>\r\n\
         RCPT TO:<nobody@{DOMAIN}>\r\nRCPT TO:<carol@{DOMAIN}>\r\nRCPT TO:<bob@elsewhere.test>\r\nDATA\r\n"
    ))
    .await;
    assert!(c.reply().await.starts_with("250 2.1.0"));
    assert!(c.reply().await.starts_with("250 2.1.5"));
    assert!(c.reply().await.starts_with("550 5.1.1"));
    assert!(c.reply().await.starts_with("250 2.1.5"));
    assert!(c.reply().await.starts_with("550 5.1.1"));
    assert!(c.reply().await.starts_with("354"));
    c.send("Subject: hello\r\n\r\nline one\r\n..dot-stuffed\r\n.\r\n")
        .await;
    // One reply per accepted recipient (LMTP).
    assert!(c.reply().await.starts_with("250 2.0.0 Delivered"));
    assert!(c.reply().await.starts_with("250 2.0.0 Delivered"));
    assert!(c.cmd("QUIT").await.starts_with("221"));

    let app = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
    });
    let token = accounts::login(&pool, "bob", PW, None).await.unwrap().token;
    let res = app
        .clone()
        .oneshot(
            Request::get("/v0/me/messages")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let list: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["envelope_from"], "alice@example.org");
    assert_eq!(list[0]["queued_for"], serde_json::json!(["kd7abc"]));
    let id = list[0]["id"].as_str().unwrap().to_owned();

    let res = app
        .clone()
        .oneshot(
            Request::get(format!("/v0/me/messages/{id}/raw"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let raw = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &raw[..],
        b"Subject: hello\r\n\r\nline one\r\n.dot-stuffed\r\n"
    );

    // At rest, neither the body nor the envelope is stored in clear, and a
    // Wharf with another mail key cannot read it.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT raw_sealed || envelope_from_sealed || envelope_rcpt_sealed \
         FROM mailbox_messages",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stored.len(), 2);
    for row in &stored {
        for needle in [
            &b"line one"[..],
            b"Subject",
            b"alice@example.org",
            b"oceanmail.test",
        ] {
            assert!(!row.windows(needle.len()).any(|w| w == needle));
        }
    }
    let wrong = router(AppState {
        db: pool.clone(),
        mail_key: oceanmail_server::mail::crypto::MailKey::from_bytes([8; 32]),
    });
    let res = wrong
        .oneshot(
            Request::get(format!("/v0/me/messages/{id}/raw"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Carol got her own copy, queued nowhere, and cannot read Bob's.
    let carol_token = accounts::login(&pool, "carol", PW, None)
        .await
        .unwrap()
        .token;
    let res = app
        .oneshot(
            Request::get(format!("/v0/me/messages/{id}/raw"))
                .header(header::AUTHORIZATION, format!("Bearer {carol_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let carol_queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM station_delivery_queue q JOIN mailbox_messages m ON m.id = q.message_id \
         WHERE m.account_id = $1",
    )
    .bind(carol.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(carol_queued, 0);

    // The audit trail has no addresses or content.
    let details: Vec<Value> =
        sqlx::query_scalar("SELECT detail FROM audit_events WHERE domain = 'mail'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(details.len(), 2);
    for d in details {
        let t = d.to_string();
        assert!(!t.contains("alice") && !t.contains("hello") && !t.contains("bob"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn size_limits_and_protocol_errors(pool: PgPool) {
    accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::create(&pool, "dora", AccountKind::Person, PW)
        .await
        .unwrap();
    accounts::disable(&pool, "dora").await.unwrap();
    let addr = start(pool.clone(), 2048).await;
    let mut c = Client::connect(addr).await;

    assert!(
        c.cmd("MAIL FROM:<a@b.test>").await.starts_with("503"),
        "LHLO first"
    );
    assert!(c.cmd("HELO x").await.starts_with("500"));
    assert!(c.cmd("LHLO edge.test").await.starts_with("250"));
    assert!(
        c.cmd("RCPT TO:<bob@oceanmail.test>")
            .await
            .starts_with("503"),
        "MAIL first"
    );
    assert!(
        c.cmd("MAIL FROM:<a@b.test> SIZE=999999")
            .await
            .starts_with("552")
    );
    assert!(c.cmd("MAIL FROM:a@b.test").await.starts_with("501"));
    assert!(
        c.cmd("MAIL FROM:<>").await.starts_with("250"),
        "null sender for bounces"
    );
    assert!(
        c.cmd("MAIL FROM:<x@y.test>").await.starts_with("503"),
        "one sender"
    );
    assert!(c.cmd("DATA").await.starts_with("503"), "no recipients");
    assert!(
        c.cmd("RCPT TO:<dora@oceanmail.test>")
            .await
            .starts_with("550"),
        "disabled"
    );
    assert!(
        c.cmd("RCPT TO:<bob@oceanmail.test>")
            .await
            .starts_with("250")
    );
    assert!(c.cmd("DATA").await.starts_with("354"));
    // Over the 2048-byte limit: refused per recipient, nothing stored, and
    // the session stays usable.
    let big = "x".repeat(100);
    let mut body = String::new();
    for _ in 0..40 {
        body.push_str(&big);
        body.push_str("\r\n");
    }
    c.send(&format!("{body}.\r\n")).await;
    assert!(c.reply().await.starts_with("552 5.3.4"));
    assert!(c.cmd("NOOP").await.starts_with("250"));
    assert!(
        c.cmd(&format!("BOGUS {}", "y".repeat(5000)))
            .await
            .starts_with("500")
    );
    assert!(c.cmd("RSET").await.starts_with("250"));
    assert!(c.cmd("QUIT").await.starts_with("221"));

    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mailbox_messages")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn allow_list_closes_other_clients_before_the_greeting(pool: PgPool) {
    // The test client connects from 127.0.0.1, which this list leaves out.
    let only_private = AllowList::parse("10.0.0.0/8, fd00::/8").unwrap();
    let addr = start_allowing(pool.clone(), 1 << 20, only_private).await;
    for _ in 0..2 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf),
        )
        .await
        .expect("closed promptly")
        .unwrap_or(0);
        assert_eq!(n, 0, "no greeting: {:?}", String::from_utf8_lossy(&buf));
    }

    // A listed client gets the normal session.
    let loopback = AllowList::parse("127.0.0.1").unwrap();
    let addr = start_allowing(pool, 1 << 20, loopback).await;
    let mut c = Client::connect(addr).await;
    assert!(c.cmd("LHLO mailcow.test").await.starts_with("250 "));
    assert!(c.cmd("QUIT").await.starts_with("221 "));
}
