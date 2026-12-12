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
