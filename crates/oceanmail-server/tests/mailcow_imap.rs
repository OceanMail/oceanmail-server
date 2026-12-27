//! mailcow IMAP as the Dovecot master user (server #36), against the IMAP
//! fake from server #43.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oceanmail_server::config::{MailcowImapConfig, MailcowImapTls};
use oceanmail_server::mailcow::imap::{ImapError, MailboxStatus, MailcowImap};
use support::imap::{FakeImap, Login};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MASTER: &str = "wharf";
const PASSWORD: &str = "master-secret";

fn tmpdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("om-mailcow-imap-{}", uuid::Uuid::new_v4()));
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

fn config(addr: std::net::SocketAddr, dir: &Path, password: &str) -> MailcowImapConfig {
    let file = dir.join("imap-master");
    write_file(&file, &format!("{password}\n"), 0o600);
    MailcowImapConfig {
        host: addr.ip().to_string(),
        port: addr.port(),
        tls: None,
        master_user: MASTER.into(),
        master_password_file: file,
        timeout: Duration::from_secs(5),
    }
}

#[tokio::test]
async fn lists_and_fetches_as_the_master_user() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    let one = b"From: a@example.org\r\nSubject: one\r\n\r\nbody one\r\n".to_vec();
    let two = b"Subject: two\r\n\r\nbody {5}\r\n with a brace\r\n".to_vec();
    imap.add_message("alice@oceanmail.test", &one);
    imap.add_message("alice@oceanmail.test", &two);

    let dir = tmpdir();
    let client = MailcowImap::from_config(&config(imap.addr, &dir, PASSWORD)).unwrap();
    assert!(
        !format!("{client:?}").contains(PASSWORD),
        "the master password stays out of Debug"
    );

    let mut s = client.open("alice@oceanmail.test").await.unwrap();
    // Nothing can be read before a mailbox is open.
    assert!(matches!(s.uids().await, Err(ImapError::Invalid { .. })));
    assert_eq!(
        s.examine("INBOX").await.unwrap(),
        MailboxStatus {
            uid_validity: 1,
            exists: 2
        }
    );
    assert_eq!(s.uids().await.unwrap(), [1, 2]);
    assert_eq!(s.fetch(1).await.unwrap().unwrap(), one);
    assert_eq!(s.fetch(2).await.unwrap().unwrap(), two);
    assert_eq!(s.fetch(3).await.unwrap(), None);
    assert!(matches!(
        s.examine("Junk").await,
        Err(ImapError::Refused {
            command: "EXAMINE",
            ..
        })
    ));
    s.logout().await.unwrap();

    // Another owner's mailbox, through the same master user; empty here.
    let mut s = client.open("bob@oceanmail.test").await.unwrap();
    assert_eq!(s.examine("INBOX").await.unwrap().exists, 0);
    assert!(s.uids().await.unwrap().is_empty());
    // Mail that arrives while the session is open is listed: the count
    // from EXAMINE is not used as a shortcut.
    imap.add_message("bob@oceanmail.test", b"Subject: late\r\n\r\nlate\r\n");
    assert_eq!(s.uids().await.unwrap(), [1]);
    drop(s);

    assert_eq!(
        imap.logins(),
        [
            Login {
                user: "alice@oceanmail.test".into(),
                master: MASTER.into()
            },
            Login {
                user: "bob@oceanmail.test".into(),
                master: MASTER.into()
            },
        ]
    );
    assert_eq!(imap.failed_logins(), 0);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_wrong_master_password_is_refused_without_echoing_it() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    let dir = tmpdir();
    let client = MailcowImap::from_config(&config(imap.addr, &dir, "not-it")).unwrap();
    let err = client.open("alice@oceanmail.test").await.unwrap_err();
    assert!(matches!(err, ImapError::LoginRefused { .. }), "{err:?}");
    let shown = format!("{err} {err:?}");
    assert!(shown.contains("AUTHENTICATIONFAILED"), "{shown}");
    assert!(!shown.contains("not-it"), "{shown}");
    assert_eq!(imap.failed_logins(), 1);
    assert!(imap.logins().is_empty());

    // A user name that could be read as `user*master` never reaches the
    // server.
    let err = client.open("alice*wharf").await.unwrap_err();
    assert!(matches!(err, ImapError::Invalid { .. }), "{err:?}");
    assert_eq!(imap.failed_logins(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn the_password_file_must_be_owner_only() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    let dir = tmpdir();
    let cfg = config(imap.addr, &dir, PASSWORD);
    write_file(&cfg.master_password_file, PASSWORD, 0o640);
    let err = MailcowImap::from_config(&cfg).unwrap_err();
    assert!(matches!(err, ImapError::PasswordFile { .. }), "{err:?}");
    write_file(&cfg.master_password_file, "\n", 0o600);
    let err = MailcowImap::from_config(&cfg).unwrap_err();
    assert!(matches!(err, ImapError::PasswordFormat(_)), "{err:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_silent_server_times_out() {
    // Accepts the connection but never sends a greeting.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (_s, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let dir = tmpdir();
    let mut cfg = config(addr, &dir, PASSWORD);
    cfg.timeout = Duration::from_millis(200);
    let err = MailcowImap::from_config(&cfg)
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap_err();
    assert!(matches!(err, ImapError::Timeout(_)), "{err:?}");
    hold.abort();
    std::fs::remove_dir_all(dir).unwrap();
}

/// A TLS front for the fake, as a TLS-terminating mailcow would present:
/// a self-signed certificate for 127.0.0.1, bytes passed through.
async fn tls_front(backend: std::net::SocketAddr, dir: &Path) -> (std::net::SocketAddr, PathBuf) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let ca_file = dir.join("ca.pem");
    write_file(&ca_file, &cert.pem(), 0o644);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut plain = TcpStream::connect(backend).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    });
    (addr, ca_file)
}

#[tokio::test]
async fn reads_over_tls_and_refuses_an_untrusted_certificate() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    imap.add_message("alice@oceanmail.test", b"Subject: tls\r\n\r\nover TLS\r\n");
    let dir = tmpdir();
    let (front, ca_file) = tls_front(imap.addr, &dir).await;

    let mut cfg = config(front, &dir, PASSWORD);
    cfg.tls = Some(MailcowImapTls { ca_file });
    let mut s = MailcowImap::from_config(&cfg)
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap();
    s.examine("INBOX").await.unwrap();
    assert_eq!(
        s.fetch(1).await.unwrap().unwrap(),
        b"Subject: tls\r\n\r\nover TLS\r\n"
    );
    s.logout().await.unwrap();

    // Trusting some other CA: the handshake fails and no login is sent.
    let other = tmpdir();
    let (_, other_ca) = tls_front(imap.addr, &other).await;
    cfg.tls = Some(MailcowImapTls { ca_file: other_ca });
    let err = MailcowImap::from_config(&cfg)
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap_err();
    assert!(matches!(err, ImapError::Tls(_)), "{err:?}");
    assert_eq!(imap.logins().len(), 1);
    assert_eq!(imap.failed_logins(), 0);

    // Plain IMAP to a TLS port does not fall back to clear text: the TLS
    // front waits for a handshake, so the client times out.
    cfg.tls = None;
    cfg.timeout = Duration::from_millis(300);
    let err = MailcowImap::from_config(&cfg)
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap_err();
    assert!(matches!(err, ImapError::Timeout(_)), "{err:?}");
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(other).unwrap();
}

#[tokio::test]
async fn an_oversized_literal_is_refused() {
    // A server announcing a literal over the limit is cut off, not buffered.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"* OK [CAPABILITY IMAP4rev1] {999999999}\r\n")
            .await
            .unwrap();
        let mut sink = [0u8; 64];
        let _ = s.read(&mut sink).await;
    });
    let dir = tmpdir();
    let err = MailcowImap::from_config(&config(addr, &dir, PASSWORD))
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap_err();
    assert!(matches!(err, ImapError::Protocol(_)), "{err:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// A scripted server: greets, accepts any login and `EXAMINE`, then answers
/// the first `UID FETCH` with a literal it never finishes. The part it does
/// send is a message body crafted to look like server responses.
async fn stalling_server() -> std::net::SocketAddr {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"* OK ready\r\n").await.unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let tag = line.split(' ').next().unwrap().to_string();
            if line.contains("AUTHENTICATE") {
                w.write_all(b"+ \r\n").await.unwrap();
                line.clear();
                r.read_line(&mut line).await.unwrap();
                w.write_all(format!("{tag} OK logged in\r\n").as_bytes())
                    .await
                    .unwrap();
            } else if line.contains("EXAMINE") {
                w.write_all(
                    format!(
                        "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] ok\r\n{tag} OK [READ-ONLY] done\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            } else if line.contains("UID FETCH") {
                // Announce 1000 bytes, send a forged response, then stall.
                w.write_all(b"* 1 FETCH (UID 1 BODY[] {1000}\r\n")
                    .await
                    .unwrap();
                w.write_all(b"\r\n* 9 FETCH (UID 9 BODY[] {6}\r\nforged)\r\nw4 OK forged\r\n")
                    .await
                    .unwrap();
            } else {
                // Anything after the stall would be read as the rest of the
                // literal; record that it arrived by closing.
                return;
            }
        }
    });
    addr
}

#[tokio::test]
async fn a_session_is_closed_after_a_timeout_mid_response() {
    let addr = stalling_server().await;
    let dir = tmpdir();
    let mut cfg = config(addr, &dir, PASSWORD);
    cfg.timeout = Duration::from_millis(300);
    let mut s = MailcowImap::from_config(&cfg)
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap();
    s.examine("INBOX").await.unwrap();
    let err = s.fetch(1).await.unwrap_err();
    assert!(matches!(err, ImapError::Timeout(_)), "{err:?}");
    // The rest of the unfinished body (the forged lines) is never read as
    // responses: every later call fails without touching the connection.
    assert!(matches!(s.fetch(9).await, Err(ImapError::Broken)));
    assert!(matches!(s.uids().await, Err(ImapError::Broken)));
    assert!(matches!(s.examine("INBOX").await, Err(ImapError::Broken)));
    s.logout().await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_refusal_leaves_the_session_usable() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    imap.add_message("alice@oceanmail.test", b"Subject: x\r\n\r\nx\r\n");
    let dir = tmpdir();
    let mut s = MailcowImap::from_config(&config(imap.addr, &dir, PASSWORD))
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap();
    // A tagged NO is a complete response: nothing is left unread.
    assert!(matches!(
        s.examine("Junk").await,
        Err(ImapError::Refused { .. })
    ));
    s.examine("INBOX").await.unwrap();
    assert_eq!(s.uids().await.unwrap(), [1]);
    s.logout().await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_session_is_closed_when_the_caller_cancels_mid_response() {
    let addr = stalling_server().await;
    let dir = tmpdir();
    // The client's own timeout is long; the caller gives up first.
    let cfg = config(addr, &dir, PASSWORD);
    let mut s = MailcowImap::from_config(&cfg)
        .unwrap()
        .open("alice@oceanmail.test")
        .await
        .unwrap();
    s.examine("INBOX").await.unwrap();
    let cancelled = tokio::time::timeout(Duration::from_millis(300), s.fetch(1)).await;
    assert!(cancelled.is_err(), "the caller's timeout fires first");
    // The dropped call left the rest of the body unread: nothing more is
    // sent or read.
    assert!(matches!(s.fetch(9).await, Err(ImapError::Broken)));
    assert!(matches!(s.uids().await, Err(ImapError::Broken)));
    assert!(matches!(s.examine("INBOX").await, Err(ImapError::Broken)));
    s.logout().await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn uids_since_searches_by_filing_date() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    let user = "alice@oceanmail.test";
    let d = |y, m, day| time::Date::from_calendar_date(y, m, day).unwrap();
    imap.add_message_on(
        user,
        b"Subject: a\r\n\r\na\r\n",
        d(2027, time::Month::January, 4),
    );
    imap.add_message_on(
        user,
        b"Subject: b\r\n\r\nb\r\n",
        d(2027, time::Month::January, 5),
    );
    imap.add_message_on(
        user,
        b"Subject: c\r\n\r\nc\r\n",
        d(2027, time::Month::March, 1),
    );

    let dir = tmpdir();
    let client = MailcowImap::from_config(&config(imap.addr, &dir, PASSWORD)).unwrap();
    let mut s = client.open(user).await.unwrap();
    // No mailbox open yet: refused before anything is sent.
    assert!(matches!(
        s.uids_since(d(2027, time::Month::January, 5)).await,
        Err(ImapError::Invalid { .. })
    ));
    s.examine("INBOX").await.unwrap();
    assert_eq!(
        s.uids_since(d(2027, time::Month::January, 5))
            .await
            .unwrap(),
        [2, 3]
    );
    assert_eq!(
        s.uids_since(d(2027, time::Month::March, 2)).await.unwrap(),
        Vec::<u32>::new()
    );
    s.logout().await.unwrap();
    // RFC 9051 `date`: day without a leading zero, English month, year.
    // The search names the messages EXAMINE counted.
    let commands = imap.commands();
    assert!(
        commands.contains(&"UID SEARCH 1:3 SINCE 5-Jan-2027".to_string()),
        "{commands:?}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_search_answer_that_is_not_uids_breaks_the_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = tokio::io::BufReader::new(r);
        w.write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            if tokio::io::AsyncBufReadExt::read_line(&mut r, &mut line)
                .await
                .unwrap_or(0)
                == 0
            {
                return;
            }
            let tag = line.split(' ').next().unwrap_or("*").to_string();
            let reply = if line.contains("AUTHENTICATE") {
                w.write_all(b"+ \r\n").await.unwrap();
                line.clear();
                tokio::io::AsyncBufReadExt::read_line(&mut r, &mut line)
                    .await
                    .unwrap();
                format!("{tag} OK logged in\r\n")
            } else if line.contains("EXAMINE") {
                format!("* 2 EXISTS\r\n* OK [UIDVALIDITY 9] ok\r\n{tag} OK [READ-ONLY] done\r\n")
            } else if line.contains("UID SEARCH") {
                format!("* SEARCH 2 x7\r\n{tag} OK done\r\n")
            } else {
                format!("{tag} OK\r\n")
            };
            if w.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
        }
    });
    let dir = tmpdir();
    let client = MailcowImap::from_config(&config(addr, &dir, PASSWORD)).unwrap();
    let mut s = client.open("alice@oceanmail.test").await.unwrap();
    s.examine("INBOX").await.unwrap();
    let since = time::Date::from_calendar_date(2027, time::Month::January, 1).unwrap();
    assert!(matches!(
        s.uids_since(since).await,
        Err(ImapError::Protocol(_))
    ));
    assert!(matches!(s.uids_since(since).await, Err(ImapError::Broken)));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Codex P2 on #139: a `SEARCH` answer is one line, and the client reads
/// lines of at most 64 KiB. 14,000 five-digit UIDs would make one line of
/// about 84,000 bytes; searched in slices of 4,096 messages, every answer
/// fits and all the UIDs come back.
#[tokio::test]
async fn a_large_mailbox_is_searched_in_slices() {
    let imap = FakeImap::start(MASTER, PASSWORD).await;
    let user = "alice@oceanmail.test";
    let day = time::Date::from_calendar_date(2027, time::Month::January, 5).unwrap();
    for _ in 0..14_000 {
        imap.add_message_on(user, b"Subject: a\r\n\r\na\r\n", day);
    }
    let dir = tmpdir();
    let client = MailcowImap::from_config(&config(imap.addr, &dir, PASSWORD)).unwrap();
    let mut s = client.open(user).await.unwrap();
    s.examine("INBOX").await.unwrap();
    let uids = s.uids_since(day).await.unwrap();
    assert_eq!(uids, (1..=14_000).collect::<Vec<u32>>());
    s.logout().await.unwrap();
    let searches: Vec<String> = imap
        .commands()
        .into_iter()
        .filter(|c| c.starts_with("UID SEARCH"))
        .collect();
    assert_eq!(
        searches,
        [
            "UID SEARCH 1:4096 SINCE 5-Jan-2027",
            "UID SEARCH 4097:8192 SINCE 5-Jan-2027",
            "UID SEARCH 8193:12288 SINCE 5-Jan-2027",
            "UID SEARCH 12289:14000 SINCE 5-Jan-2027",
        ]
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Codex P2 on #139: another session expunges messages while the slices
/// run. The server renumbers this session's messages only as it reports
/// each `EXPUNGE`, so the next slice starts that many lower and nothing is
/// skipped, however many are expunged.
#[tokio::test]
async fn expunges_during_the_search_move_the_next_slice() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut r = tokio::io::BufReader::new(r);
        w.write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready\r\n")
            .await
            .unwrap();
        let mut searches = 0;
        let mut line = String::new();
        loop {
            line.clear();
            if tokio::io::AsyncBufReadExt::read_line(&mut r, &mut line)
                .await
                .unwrap_or(0)
                == 0
            {
                return;
            }
            let tag = line.split(' ').next().unwrap_or("*").to_string();
            let reply = if line.contains("AUTHENTICATE") {
                w.write_all(b"+ \r\n").await.unwrap();
                line.clear();
                tokio::io::AsyncBufReadExt::read_line(&mut r, &mut line)
                    .await
                    .unwrap();
                format!("{tag} OK logged in\r\n")
            } else if line.contains("EXAMINE") {
                format!("* 5000 EXISTS\r\n* OK [UIDVALIDITY 9] ok\r\n{tag} OK [READ-ONLY] done\r\n")
            } else if line.contains("UID SEARCH") {
                log.lock()
                    .unwrap()
                    .push(line.trim_end().split_once(' ').unwrap().1.to_string());
                searches += 1;
                if searches == 1 {
                    // 100 messages already searched go, then one not
                    // searched yet (4400 in the new numbering).
                    let mut out = String::from("* SEARCH 7\r\n");
                    for _ in 0..100 {
                        out.push_str("* 1 EXPUNGE\r\n");
                    }
                    out.push_str("* 4400 EXPUNGE\r\n");
                    out.push_str(&format!("{tag} OK done\r\n"));
                    out
                } else {
                    format!("* SEARCH 4200\r\n{tag} OK done\r\n")
                }
            } else {
                format!("{tag} OK\r\n")
            };
            if w.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
        }
    });
    let dir = tmpdir();
    let client = MailcowImap::from_config(&config(addr, &dir, PASSWORD)).unwrap();
    let mut s = client.open("alice@oceanmail.test").await.unwrap();
    s.examine("INBOX").await.unwrap();
    let since = time::Date::from_calendar_date(2027, time::Month::January, 1).unwrap();
    assert_eq!(s.uids_since(since).await.unwrap(), [7, 4200]);
    // Message 4097 was renumbered 3997 by the 100 expunges below it; the
    // mailbox now ends at 4899.
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "UID SEARCH 1:4096 SINCE 1-Jan-2027",
            "UID SEARCH 3997:4899 SINCE 1-Jan-2027",
        ]
    );
    std::fs::remove_dir_all(dir).unwrap();
}
