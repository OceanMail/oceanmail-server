//! Self-tests for the in-process fakes in `tests/support/` (server #43).

mod support;

use axum::http::{Method, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use support::http::FakeHttp;
use support::imap::{FakeImap, Login};
use support::smtp::FakeSmtp;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

struct Client {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl Client {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        Self {
            r: BufReader::new(r),
            w,
        }
    }

    async fn line(&mut self) -> String {
        let mut l = String::new();
        self.r.read_line(&mut l).await.unwrap();
        l
    }

    async fn send(&mut self, s: &str) {
        self.w.write_all(s.as_bytes()).await.unwrap();
    }

    /// Sends a command and reads lines until one starts with `until`.
    async fn cmd(&mut self, s: &str, until: &str) -> Vec<String> {
        self.send(s).await;
        let mut lines = Vec::new();
        loop {
            let l = self.line().await;
            assert!(!l.is_empty(), "connection closed after {lines:?}");
            let last = l.starts_with(until);
            lines.push(l);
            if last {
                return lines;
            }
        }
    }
}

#[tokio::test]
async fn imap_fake_serves_mail_to_the_master_user_only() {
    let imap = FakeImap::start("wharf", "master-secret").await;
    let msg = b"From: a@example.org\r\nSubject: one\r\n\r\nbody one\r\n";
    assert_eq!(imap.add_message("alice", msg), 1);
    assert_eq!(
        imap.add_message("alice", b"Subject: two\r\n\r\nbody two\r\n"),
        2
    );

    let mut c = Client::connect(imap.addr).await;
    assert!(c.line().await.starts_with("* OK"));
    // A user's own password is refused; so is a wrong master password.
    let l = c.cmd("a1 LOGIN alice alice-password\r\n", "a1 ").await;
    assert!(l[0].starts_with("a1 NO [AUTHENTICATIONFAILED]"), "{l:?}");
    let l = c.cmd("a2 LOGIN \"alice*wharf\" wrong\r\n", "a2 ").await;
    assert!(l[0].starts_with("a2 NO"), "{l:?}");
    let l = c.cmd("a3 SELECT INBOX\r\n", "a3 ").await;
    assert!(l[0].starts_with("a3 BAD"), "{l:?}");
    // A literal is refused at once instead of waiting for a continuation.
    let l = c.cmd("a3b LOGIN alice*wharf {13}\r\n", "a3b ").await;
    assert!(l[0].starts_with("a3b BAD"), "{l:?}");

    let l = c
        .cmd("a4 LOGIN \"alice*wharf\" \"master-secret\"\r\n", "a4 ")
        .await;
    assert_eq!(l, ["a4 OK logged in\r\n"]);
    let l = c.cmd("a5 EXAMINE INBOX\r\n", "a5 ").await;
    assert!(l.contains(&"* 2 EXISTS\r\n".to_string()), "{l:?}");
    assert!(l.contains(&"* FLAGS (\\Seen)\r\n".to_string()), "{l:?}");
    assert!(l.last().unwrap().starts_with("a5 OK"));

    c.send("a6 UID FETCH 1:* (UID RFC822.SIZE BODY.PEEK[])\r\n")
        .await;
    let head = c.line().await;
    assert_eq!(
        head,
        format!(
            "* 1 FETCH (UID 1 RFC822.SIZE {0} BODY[] {{{0}}}\r\n",
            msg.len()
        )
    );
    let mut body = vec![0; msg.len()];
    c.r.read_exact(&mut body).await.unwrap();
    assert_eq!(body, msg);
    assert_eq!(c.line().await, ")\r\n");
    assert!(c.line().await.starts_with("* 2 FETCH (UID 2 "));
    let rest = c.cmd("", "a6 ").await;
    assert_eq!(rest.last().unwrap(), "a6 OK FETCH done\r\n");

    let l = c.cmd("a7 UID FETCH 2 (BODY.PEEK[])\r\n", "a7 ").await;
    assert!(l[0].starts_with("* 2 FETCH (UID 2 "), "{l:?}");
    let l = c.cmd("a8 LOGOUT\r\n", "a8 ").await;
    assert!(l[0].starts_with("* BYE"));

    // SASL PLAIN with authzid = mailbox owner, authcid = master user.
    let mut c = Client::connect(imap.addr).await;
    c.line().await;
    let ir = B64.encode(b"bob\0wharf\0master-secret");
    let l = c
        .cmd(&format!("b1 AUTHENTICATE PLAIN {ir}\r\n"), "b1 ")
        .await;
    assert_eq!(l, ["b1 OK logged in\r\n"]);
    let l = c.cmd("b2 SELECT INBOX\r\n", "b2 ").await;
    assert!(l.contains(&"* 0 EXISTS\r\n".to_string()), "{l:?}");

    assert_eq!(
        imap.logins(),
        [
            Login {
                user: "alice".into(),
                master: "wharf".into()
            },
            Login {
                user: "bob".into(),
                master: "wharf".into()
            },
        ]
    );
    assert_eq!(imap.failed_logins(), 2);
}

#[tokio::test]
async fn smtp_fake_records_authenticated_submissions() {
    let smtp = FakeSmtp::start("wharf@oceanmail.test", "submit-secret").await;
    let mut c = Client::connect(smtp.addr).await;
    assert!(c.line().await.starts_with("220 "));
    let l = c.cmd("EHLO server.test\r\n", "250 ").await;
    assert!(l.iter().any(|l| l.contains("AUTH PLAIN")), "{l:?}");
    let l = c.cmd("MAIL FROM:<alice@oceanmail.test>\r\n", "5").await;
    assert!(
        l[0].starts_with("530 "),
        "submission needs AUTH first: {l:?}"
    );
    let bad = B64.encode(b"\0wharf@oceanmail.test\0wrong");
    assert!(c.cmd(&format!("AUTH PLAIN {bad}\r\n"), "5").await[0].starts_with("535 "));
    let good = B64.encode(b"\0wharf@oceanmail.test\0submit-secret");
    assert!(c.cmd(&format!("AUTH PLAIN {good}\r\n"), "2").await[0].starts_with("235 "));
    assert!(c.cmd(&format!("AUTH PLAIN {good}\r\n"), "5").await[0].starts_with("503 "));

    assert!(
        c.cmd("MAIL FROM:<alice@oceanmail.test> BODY=8BITMIME\r\n", "2")
            .await[0]
            .starts_with("250 ")
    );
    assert!(c.cmd("RCPT TO:<carol@example.org>\r\n", "2").await[0].starts_with("250 "));
    assert!(c.cmd("RCPT TO:<dave@example.net>\r\n", "2").await[0].starts_with("250 "));
    assert!(c.cmd("DATA\r\n", "3").await[0].starts_with("354 "));
    let l = c
        .cmd("Subject: hi\r\n\r\n..leading dot\r\nend\r\n.\r\n", "2")
        .await;
    assert!(l[0].starts_with("250 "), "{l:?}");
    assert!(c.cmd("QUIT\r\n", "221").await[0].starts_with("221 "));

    let got = smtp.messages();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].auth_user, "wharf@oceanmail.test");
    assert_eq!(got[0].mail_from, "alice@oceanmail.test");
    assert_eq!(got[0].rcpt_to, ["carol@example.org", "dave@example.net"]);
    assert_eq!(got[0].data, b"Subject: hi\r\n\r\n.leading dot\r\nend\r\n");
}

async fn http(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn http_fake_answers_stubs_and_records_requests() {
    let api = FakeHttp::start().await;
    api.route(
        Method::POST,
        "/api/v1/add/mailbox",
        StatusCode::OK,
        r#"[{"type":"success","msg":["mailbox_added","alice@oceanmail.test"]}]"#,
    );
    let body = r#"{"local_part":"alice","domain":"oceanmail.test"}"#;
    let resp = http(
        api.addr,
        &format!(
            "POST /api/v1/add/mailbox HTTP/1.1\r\nHost: mailcow\r\nX-API-Key: k-123\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(
        resp.ends_with(r#""mailbox_added","alice@oceanmail.test"]}]"#),
        "{resp}"
    );

    let resp = http(
        api.addr,
        "GET /api/v1/get/mailbox/all?x=1 HTTP/1.1\r\nHost: mailcow\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404 "), "{resp}");

    let reqs = api.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, Method::POST);
    assert_eq!(reqs[0].path, "/api/v1/add/mailbox");
    assert_eq!(reqs[0].api_key.as_deref(), Some("k-123"));
    assert_eq!(reqs[0].body, body.as_bytes());
    assert_eq!(reqs[1].path, "/api/v1/get/mailbox/all?x=1");
    assert_eq!(reqs[1].api_key, None);
    assert!(api.base_url().starts_with("http://127.0.0.1:"));
}

#[tokio::test]
async fn a_dropped_fake_stops_listening() {
    let smtp = FakeSmtp::start("u", "p").await;
    let addr = smtp.addr;
    let mut c = Client::connect(addr).await;
    assert!(c.line().await.starts_with("220 "));
    drop(smtp);
    tokio::task::yield_now().await;
    // The open session is aborted with the fake.
    assert_eq!(c.line().await, "");
}
