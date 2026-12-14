//! SMTP submission of Internet-bound mail to mailcow (server #39), against
//! the SMTP fake from server #43.

mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use oceanmail_server::config::{MailcowSmtpConfig, MailcowSmtpTls};
use oceanmail_server::mail::submit::{Envelope, FailureClass, RetryPolicy, SubmitError, Submitter};
use support::smtp::FakeSmtp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const RELAY: &str = "wharf-relay@oceanmail.test";
const PASSWORD: &str = "relay-secret";

fn tmpdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("om-mail-submit-{}", uuid::Uuid::new_v4()));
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

fn config(addr: std::net::SocketAddr, dir: &Path, password: &str) -> MailcowSmtpConfig {
    let file = dir.join("smtp-relay");
    write_file(&file, &format!("{password}\n"), 0o600);
    MailcowSmtpConfig {
        host: addr.ip().to_string(),
        port: addr.port(),
        tls: MailcowSmtpTls::Off,
        user: RELAY.into(),
        password_file: file,
        timeout: Duration::from_secs(5),
        helo: "wharf.oceanmail.test".into(),
    }
}

/// A CA file holding one self-signed certificate, enough to build a TLS
/// client; the fake speaks no TLS.
fn ca_file(dir: &Path) -> PathBuf {
    let cert = rcgen::generate_simple_self_signed(vec!["mail.oceanmail.test".into()]).unwrap();
    let path = dir.join("ca.pem");
    std::fs::write(&path, cert.cert.pem()).unwrap();
    path
}

fn envelope(to: &[&str]) -> Envelope {
    Envelope {
        from: "alice@oceanmail.test".into(),
        to: to.iter().map(|s| (*s).to_string()).collect(),
    }
}

const FAST: RetryPolicy = RetryPolicy {
    max_attempts: 3,
    first_delay: Duration::from_millis(10),
    max_delay: Duration::from_millis(20),
};

#[tokio::test]
async fn submits_as_the_relay_account() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();
    assert!(
        !format!("{client:?}").contains(PASSWORD),
        "the relay password stays out of Debug"
    );

    let data = b"From: alice@oceanmail.test\nSubject: hi\n\n.leading dot\nbye";
    let s = client
        .submit(&envelope(&["bob@example.org", "carol@example.net"]), data)
        .await
        .unwrap();
    assert_eq!(s.accepted, ["bob@example.org", "carol@example.net"]);
    assert!(s.rejected.is_empty() && s.deferred.is_empty());

    let got = smtp.messages();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].auth_user, RELAY);
    assert_eq!(got[0].mail_from, "alice@oceanmail.test");
    assert_eq!(got[0].rcpt_to, ["bob@example.org", "carol@example.net"]);
    // CRLF line ends; the fake undoes the dot-stuffing.
    assert_eq!(
        got[0].data,
        b"From: alice@oceanmail.test\r\nSubject: hi\r\n\r\n.leading dot\r\nbye\r\n"
    );
}

#[tokio::test]
async fn recipients_are_accepted_rejected_or_deferred() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    smtp.reject_rcpt("busy@example.org", "450 4.2.1 try later");
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();

    let s = client
        .submit(
            &envelope(&["bob@example.org", "nobody@example.org", "busy@example.org"]),
            b"Subject: x\r\n\r\nx\r\n",
        )
        .await
        .unwrap();
    assert_eq!(s.accepted, ["bob@example.org"]);
    assert_eq!(s.rejected.len(), 1);
    assert_eq!(s.rejected[0].0, "nobody@example.org");
    assert_eq!(s.rejected[0].1.code, 550);
    assert_eq!(s.deferred.len(), 1);
    assert_eq!(s.deferred[0].1.code, 450);
    assert_eq!(smtp.messages()[0].rcpt_to, ["bob@example.org"]);

    // No recipient accepted: no DATA, no message.
    let s = client
        .submit(&envelope(&["nobody@example.org"]), b"x\r\n")
        .await
        .unwrap();
    assert!(s.accepted.is_empty());
    assert_eq!(smtp.messages().len(), 1);
}

#[tokio::test]
async fn retries_temporary_failures_and_records_permanent_ones() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    smtp.fail_next_data("451 4.3.0 queue full");
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();

    let out = client
        .submit_with_retry(
            &envelope(&["bob@example.org", "nobody@example.org"]),
            b"Subject: x\r\n\r\nx\r\n",
            FAST,
        )
        .await;
    // Attempt 1: nobody refused for good, DATA deferred for bob.
    // Attempt 2: bob delivered.
    assert_eq!(out.attempts, 2);
    assert_eq!(out.delivered, ["bob@example.org"]);
    assert_eq!(out.failed.len(), 1);
    assert_eq!(out.failed[0].0, "nobody@example.org");
    assert_eq!(out.failed[0].1.class, FailureClass::Permanent);
    assert!(out.failed[0].1.text.contains("no such user"));
    assert!(out.pending.is_empty());
    assert_eq!(smtp.messages().len(), 1);
    assert_eq!(smtp.messages()[0].rcpt_to, ["bob@example.org"]);
}

#[tokio::test]
async fn gives_up_after_the_attempt_limit() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("busy@example.org", "450 4.2.1 mailbox busy");
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();

    let out = client
        .submit_with_retry(&envelope(&["busy@example.org"]), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 3);
    assert_eq!(smtp.sessions(), 3);
    assert!(out.delivered.is_empty() && out.failed.is_empty());
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].1.class, FailureClass::Temporary);
    assert_eq!(out.pending[0].1.reply.as_ref().unwrap().code, 450);
}

#[tokio::test]
async fn data_refused_for_good_fails_every_recipient() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.fail_next_data("554 5.7.1 rejected by policy");
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();

    let out = client
        .submit_with_retry(
            &envelope(&["a@example.org", "b@example.org"]),
            b"x\r\n",
            FAST,
        )
        .await;
    assert_eq!(out.attempts, 1, "a permanent refusal is not retried");
    assert_eq!(out.failed.len(), 2);
    assert!(
        out.failed
            .iter()
            .all(|(_, f)| f.class == FailureClass::Permanent)
    );
    assert!(smtp.messages().is_empty());
}

#[tokio::test]
async fn a_refused_relay_login_is_a_setup_failure() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, "wrong")).unwrap();

    let err = client
        .submit(&envelope(&["bob@example.org"]), b"x\r\n")
        .await
        .unwrap_err();
    assert!(matches!(err, SubmitError::LoginRefused { .. }), "{err}");
    assert_eq!(err.class(), FailureClass::Setup);
    assert!(!err.to_string().contains("wrong"));

    let out = client
        .submit_with_retry(&envelope(&["bob@example.org"]), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 1, "a set-up failure is not retried");
    assert!(out.failed.is_empty(), "and is not the sender's failure");
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].1.class, FailureClass::Setup);
}

#[tokio::test]
async fn an_unreachable_server_is_temporary() {
    // A port with nothing listening.
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let dir = tmpdir();
    let client = Submitter::from_config(&config(addr, &dir, PASSWORD)).unwrap();
    let out = client
        .submit_with_retry(&envelope(&["bob@example.org"]), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 3);
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].1.class, FailureClass::Temporary);
}

#[tokio::test]
async fn starttls_is_required_before_the_password_is_sent() {
    let dir = tmpdir();
    let ca = ca_file(&dir);

    // The fake does not offer STARTTLS: refuse, never log in in clear.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let mut c = config(smtp.addr, &dir, PASSWORD);
    c.tls = MailcowSmtpTls::StartTls {
        ca_file: ca.clone(),
    };
    let client = Submitter::from_config(&c).unwrap();
    let err = client
        .submit(&envelope(&["bob@example.org"]), b"x\r\n")
        .await
        .unwrap_err();
    assert!(matches!(err, SubmitError::Missing("STARTTLS")), "{err}");
    assert_eq!(err.class(), FailureClass::Setup);
    assert_eq!(smtp.auth_attempts(), 0);

    // Offered but refused.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.starttls(b"454 4.7.0 TLS not available\r\n");
    c.port = smtp.addr.port();
    let client = Submitter::from_config(&c).unwrap();
    let err = client
        .submit(&envelope(&["bob@example.org"]), b"x\r\n")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SubmitError::Refused {
                stage: "STARTTLS",
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(smtp.auth_attempts(), 0);

    // Plaintext sent after the 220, before the handshake, is refused.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.starttls(b"220 2.0.0 go ahead\r\n250 injected\r\n");
    c.port = smtp.addr.port();
    let client = Submitter::from_config(&c).unwrap();
    let err = client
        .submit(&envelope(&["bob@example.org"]), b"x\r\n")
        .await
        .unwrap_err();
    assert!(matches!(err, SubmitError::Protocol(_)), "{err}");
    assert_eq!(smtp.auth_attempts(), 0);
}

#[tokio::test]
async fn a_tls_server_that_is_not_trusted_is_refused() {
    // A plain listener that answers like a server but speaks no TLS: the
    // handshake fails and nothing is sent.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"220 not tls\r\n").await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await;
        buf
    });
    let dir = tmpdir();
    let mut c = config(addr, &dir, PASSWORD);
    c.tls = MailcowSmtpTls::Implicit {
        ca_file: ca_file(&dir),
    };
    let client = Submitter::from_config(&c).unwrap();
    let err = client
        .submit(&envelope(&["bob@example.org"]), b"x\r\n")
        .await
        .unwrap_err();
    assert_eq!(err.class(), FailureClass::Setup, "{err}");
    let buf = seen.await.unwrap();
    assert!(
        !String::from_utf8_lossy(&buf).contains("AUTH"),
        "no login in clear"
    );
}

#[tokio::test]
async fn refuses_bad_input_before_connecting() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();
    for env in [
        envelope(&[]),
        envelope(&["bob@example.org>\r\nRCPT TO:<eve@example.org"]),
        Envelope {
            from: "alice".into(),
            to: vec!["bob@example.org".into()],
        },
    ] {
        let err = client.submit(&env, b"x\r\n").await.unwrap_err();
        assert!(matches!(err, SubmitError::Invalid { .. }), "{err}");
        assert_eq!(err.class(), FailureClass::Permanent);
    }
    assert_eq!(smtp.sessions(), 0);
}

#[tokio::test]
async fn the_password_file_must_be_owner_only() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let dir = tmpdir();
    let c = config(smtp.addr, &dir, PASSWORD);
    #[cfg(unix)]
    {
        write_file(&c.password_file, PASSWORD, 0o644);
        assert!(matches!(
            Submitter::from_config(&c),
            Err(SubmitError::PasswordFile { .. })
        ));
    }
    write_file(&c.password_file, "\n", 0o600);
    assert!(matches!(
        Submitter::from_config(&c),
        Err(SubmitError::PasswordFormat(_))
    ));
    write_file(&c.password_file, "one\ntwo\n", 0o600);
    assert!(matches!(
        Submitter::from_config(&c),
        Err(SubmitError::PasswordFormat(_))
    ));
}

#[tokio::test]
async fn a_data_failure_covers_only_the_recipients_rcpt_took() {
    // Server #80 B1: the RCPT results stand when DATA fails.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("busy@example.org", "450 4.2.1 mailbox busy");
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    smtp.fail_next_data("554 5.7.1 rejected by policy");
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();
    let to = ["a@example.org", "busy@example.org", "nobody@example.org"];

    let s = client.submit(&envelope(&to), b"x\r\n").await.unwrap();
    assert!(s.accepted.is_empty());
    let codes = |v: &[(String, oceanmail_server::mail::submit::Reply)]| {
        v.iter()
            .map(|(t, r)| (t.clone(), r.code))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        codes(&s.rejected),
        [
            ("nobody@example.org".into(), 550),
            ("a@example.org".into(), 554)
        ]
    );
    assert_eq!(codes(&s.deferred), [("busy@example.org".into(), 450)]);

    // With retries: the deferred recipient stays deferred (and is tried
    // again), the rejected ones are failed once each.
    smtp.fail_next_data("554 5.7.1 rejected by policy");
    let out = client
        .submit_with_retry(&envelope(&to), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 3);
    assert!(out.delivered.is_empty());
    let mut failed: Vec<_> = out
        .failed
        .iter()
        .map(|(t, f)| (t.as_str(), f.reply.as_ref().unwrap().code))
        .collect();
    failed.sort();
    assert_eq!(
        failed,
        [("a@example.org", 554), ("nobody@example.org", 550)]
    );
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].0, "busy@example.org");
    assert_eq!(out.pending[0].1.class, FailureClass::Temporary);
    assert_eq!(out.pending[0].1.reply.as_ref().unwrap().code, 450);
    assert!(smtp.messages().is_empty());
}

#[tokio::test]
async fn a_temporary_data_refusal_defers_only_the_taken_recipients() {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    smtp.fail_next_data("451 4.3.0 queue full");
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();
    let s = client
        .submit(
            &envelope(&["a@example.org", "nobody@example.org"]),
            b"x\r\n",
        )
        .await
        .unwrap();
    assert!(s.accepted.is_empty());
    assert_eq!(s.rejected.len(), 1);
    assert_eq!(s.rejected[0].0, "nobody@example.org");
    assert_eq!(s.deferred.len(), 1);
    assert_eq!(s.deferred[0].0, "a@example.org");
    assert_eq!(s.deferred[0].1.code, 451);
}

#[tokio::test]
async fn a_tls_connection_dropped_mid_handshake_is_temporary() {
    // Server #80 B2: a listener that accepts and closes is network trouble,
    // not the Server's set-up, so it is retried.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = tokio::spawn(async move {
        let mut n = 0;
        while let Ok(Ok((s, _))) =
            tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
        {
            drop(s);
            n += 1;
        }
        n
    });
    let dir = tmpdir();
    let mut c = config(addr, &dir, PASSWORD);
    c.tls = MailcowSmtpTls::Implicit {
        ca_file: ca_file(&dir),
    };
    let client = Submitter::from_config(&c).unwrap();
    let err = client
        .submit(&envelope(&["bob@example.org"]), b"x\r\n")
        .await
        .unwrap_err();
    assert!(matches!(err, SubmitError::Io(_)), "{err}");
    assert_eq!(err.class(), FailureClass::Temporary);

    let out = client
        .submit_with_retry(&envelope(&["bob@example.org"]), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 3);
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].1.class, FailureClass::Temporary);
    assert_eq!(accepts.await.unwrap(), 4);
}

#[tokio::test]
async fn a_slow_final_reply_is_waited_for_not_resent() {
    // Server #80 B3: the reply to the end of the data may take longer than
    // the command timeout (RFC 5321 4.5.3.2.6). Waiting delivers once.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.delay_next_data(Duration::from_millis(1500));
    let dir = tmpdir();
    let mut c = config(smtp.addr, &dir, PASSWORD);
    c.timeout = Duration::from_secs(1);
    let client = Submitter::from_config(&c).unwrap();
    let out = client
        .submit_with_retry(&envelope(&["bob@example.org"]), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 1);
    assert_eq!(out.delivered, ["bob@example.org"]);
    assert!(out.pending.is_empty() && out.failed.is_empty());
    assert_eq!(smtp.messages().len(), 1, "delivered exactly once");
}

#[tokio::test]
async fn no_final_reply_is_unknown_and_not_resent() {
    // When even the long limit runs out, mailcow may have the message:
    // report it as unknown and do not send it again.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    smtp.delay_next_data(Duration::from_secs(3));
    let dir = tmpdir();
    let mut c = config(smtp.addr, &dir, PASSWORD);
    c.timeout = Duration::from_millis(200);
    let client = Submitter::from_config(&c)
        .unwrap()
        .with_final_reply_timeout(Duration::from_millis(300));
    let out = client
        .submit_with_retry(
            &envelope(&["bob@example.org", "nobody@example.org"]),
            b"x\r\n",
            FAST,
        )
        .await;
    assert_eq!(out.attempts, 1, "never resent");
    assert!(out.delivered.is_empty());
    assert_eq!(out.failed.len(), 1);
    assert_eq!(out.failed[0].0, "nobody@example.org");
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].0, "bob@example.org");
    assert_eq!(out.pending[0].1.class, FailureClass::Unknown);
    assert!(
        out.pending[0].1.text.contains("not resent"),
        "{}",
        out.pending[0].1.text
    );
    assert_eq!(smtp.messages().len(), 1, "the server did take it");
    assert_eq!(smtp.sessions(), 1);
}

#[tokio::test]
async fn a_session_lost_at_data_is_retried_not_dropped() {
    // Gaeta's review of #80: recipients RCPT took are retried when the
    // session dies before the end of the data, and never go missing.
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    smtp.drop_next_data();
    let dir = tmpdir();
    let client = Submitter::from_config(&config(smtp.addr, &dir, PASSWORD)).unwrap();
    let to = ["bob@example.org", "nobody@example.org"];

    let s = client.submit(&envelope(&to), b"x\r\n").await.unwrap();
    assert!(s.accepted.is_empty() && s.unknown.is_empty());
    assert_eq!(s.rejected.len(), 1);
    assert_eq!(s.interrupted.len(), 1);
    assert_eq!(s.interrupted[0].0, "bob@example.org");
    assert_eq!(s.interrupted[0].1.class, FailureClass::Temporary);

    smtp.drop_next_data();
    let out = client
        .submit_with_retry(&envelope(&to), b"x\r\n", FAST)
        .await;
    assert_eq!(out.attempts, 2);
    assert_eq!(out.delivered, ["bob@example.org"]);
    assert_eq!(out.failed.len(), 1);
    assert_eq!(out.failed[0].0, "nobody@example.org");
    assert!(out.pending.is_empty());
    assert_eq!(smtp.sessions(), 3, "one for submit, two for the retries");
    assert_eq!(smtp.messages().len(), 1);
    assert_eq!(smtp.messages()[0].rcpt_to, ["bob@example.org"]);

    // With one attempt allowed, the recipient is pending, not missing.
    smtp.drop_next_data();
    let once = RetryPolicy {
        max_attempts: 1,
        ..FAST
    };
    let out = client
        .submit_with_retry(&envelope(&["bob@example.org"]), b"x\r\n", once)
        .await;
    assert_eq!(out.attempts, 1);
    assert!(out.delivered.is_empty() && out.failed.is_empty());
    assert_eq!(out.pending.len(), 1);
    assert_eq!(out.pending[0].0, "bob@example.org");
    assert_eq!(out.pending[0].1.class, FailureClass::Temporary);
}
