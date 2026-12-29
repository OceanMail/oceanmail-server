//! Outbound queue to mailcow (Forgejo server #19): enqueue with the account
//! check, one submission attempt per worker pass with per-recipient results
//! stored, backoff in the database, and no resend after a worker restart.
//! Against the SMTP fake from server #43.

mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::config::{MailcowSmtpConfig, MailcowSmtpTls};
use oceanmail_server::mail::crypto::MailKey;
use oceanmail_server::mail::outbound::{
    self, Message, OutboundError, RecipientState, RecipientStatus, Worker,
};
use oceanmail_server::mail::submit::{RetryPolicy, Submitter};
use sqlx::PgPool;
use support::smtp::FakeSmtp;
use uuid::Uuid;

const RELAY: &str = "wharf-relay@oceanmail.test";
const PASSWORD: &str = "relay-secret";
const DOMAIN: &str = "oceanmail.test";
const PW: &str = "correct horse battery staple";
const MAX: usize = 1 << 20;
const MSG: &[u8] = b"From: alice@oceanmail.test\r\nSubject: hi\r\n\r\nhello\r\n";

/// Short delays so a deferred message is due again within the test.
const FAST: RetryPolicy = RetryPolicy {
    max_attempts: 3,
    first_delay: Duration::from_millis(50),
    max_delay: Duration::from_millis(50),
};

/// A backoff no test outlives, for checks that a deferred message is *not*
/// due yet. With `FAST`, such a check races 50 ms of wall-clock time and
/// fails on a slow runner (#118); tests that need the wait to pass move
/// `next_attempt_at` instead of sleeping.
const SLOW: RetryPolicy = RetryPolicy {
    max_attempts: 3,
    first_delay: Duration::from_secs(3600),
    max_delay: Duration::from_secs(3600),
};

fn key() -> MailKey {
    MailKey::from_bytes([7; 32])
}

fn submitter(smtp: &FakeSmtp, password: &str) -> Submitter {
    let dir = std::env::temp_dir().join(format!("om-outbound-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    Submitter::from_config(&config(smtp.addr, &dir, password)).unwrap()
}

fn config(addr: std::net::SocketAddr, dir: &Path, password: &str) -> MailcowSmtpConfig {
    let file: PathBuf = dir.join("smtp-relay");
    std::fs::write(&file, format!("{password}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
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

/// A fresh worker, as after a restart.
fn worker(pool: &PgPool, smtp: &FakeSmtp) -> Worker {
    Worker::new(pool.clone(), key(), submitter(smtp, PASSWORD)).with_policy(FAST)
}

async fn alice(pool: &PgPool) -> Uuid {
    accounts::create(pool, "alice", AccountKind::Person, PW)
        .await
        .unwrap()
        .id
}

fn msg<'a>(from: &'a str, to: &'a [String]) -> Message<'a> {
    Message { from, to, raw: MSG }
}

async fn enqueue(pool: &PgPool, account: Uuid, to: &[&str]) -> Uuid {
    let to: Vec<String> = to.iter().map(|s| (*s).to_string()).collect();
    outbound::enqueue(
        pool,
        &key(),
        DOMAIN,
        MAX,
        account,
        msg("alice@oceanmail.test", &to),
    )
    .await
    .unwrap()
}

async fn states(pool: &PgPool, id: Uuid) -> Vec<RecipientState> {
    outbound::recipients(pool, &key(), id).await.unwrap()
}

fn statuses(s: &[RecipientState]) -> Vec<(&str, RecipientStatus)> {
    s.iter().map(|r| (r.address.as_str(), r.status)).collect()
}

/// Wait until the deferred message is due again.
async fn past_backoff() {
    tokio::time::sleep(FAST.max_delay + Duration::from_millis(30)).await;
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn delivers_and_records_each_recipient(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org", "carol@example.net"]).await;

    let w = worker(&pool, &smtp);
    let done = w.drain().await.unwrap();
    assert_eq!(done.len(), 1);
    assert_eq!((done[0].attempt, done[0].delivered), (1, 2));
    assert!(done[0].finished);

    let m = smtp.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].auth_user, RELAY);
    assert_eq!(m[0].mail_from, "alice@oceanmail.test");
    assert_eq!(m[0].rcpt_to, ["bob@example.org", "carol@example.net"]);
    assert_eq!(m[0].data, MSG);
    assert_eq!(
        statuses(&states(&pool, id).await),
        [
            ("bob@example.org", RecipientStatus::Delivered),
            ("carol@example.net", RecipientStatus::Delivered)
        ]
    );
    // Nothing is due any more.
    assert!(w.run_once().await.unwrap().is_none());
    assert_eq!(smtp.messages().len(), 1);

    // Stored sealed: neither the body nor an address is in the tables.
    let dump: String = sqlx::query_scalar(
        "SELECT string_agg(encode(m.raw_sealed, 'escape') || encode(m.envelope_from_sealed, 'escape') \
           || encode(r.rcpt_sealed, 'escape'), '') \
         FROM outbound_messages m JOIN outbound_recipients r ON r.message_id = m.id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for plain in ["hello", "alice@", "bob@", "carol@"] {
        assert!(!dump.contains(plain), "{plain} stored in clear");
    }
    // Audit rows: size, digest and counts only.
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT detail::text FROM audit_events WHERE domain = 'mail' AND subject = $1 ORDER BY id",
    )
    .bind(id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(audit.len(), 2, "queued and one attempt");
    for d in &audit {
        assert!(d.contains("\"sha256\"") && d.contains("\"size\""), "{d}");
        for plain in ["alice", "bob", "carol", "hello", "example"] {
            assert!(!d.contains(plain), "{plain} in audit: {d}");
        }
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn deferred_then_delivered_without_resending_to_the_delivered(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("carol@example.net", "451 4.3.0 try later");
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org", "carol@example.net"]).await;

    // SLOW: the "not due yet" check below must not race the backoff (#118).
    let first = worker(&pool, &smtp)
        .with_policy(SLOW)
        .run_once()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (first.delivered, first.deferred, first.finished),
        (1, 1, false)
    );
    let s = states(&pool, id).await;
    assert_eq!(s[1].status, RecipientStatus::Deferred);
    assert_eq!(s[1].reply_code, Some(451));
    assert!(s[1].detail.as_deref().unwrap().contains("try later"));
    // Not due until the backoff has passed: the backoff is stored with the
    // message, so a restarted worker waits too.
    assert!(worker(&pool, &smtp).run_once().await.unwrap().is_none());

    // A restarted worker after the backoff: only the deferred recipient.
    smtp.accept_rcpt("carol@example.net");
    sqlx::query("UPDATE outbound_messages SET next_attempt_at = now() WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let second = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!(
        (second.attempt, second.delivered, second.finished),
        (2, 1, true)
    );
    let m = smtp.messages();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].rcpt_to, ["bob@example.org"]);
    assert_eq!(m[1].rcpt_to, ["carol@example.net"]);
    let s = states(&pool, id).await;
    assert_eq!(
        statuses(&s),
        [
            ("bob@example.org", RecipientStatus::Delivered),
            ("carol@example.net", RecipientStatus::Delivered)
        ]
    );
    assert_eq!((s[0].attempts, s[1].attempts), (1, 2));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn permanent_refusal_is_final(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("nobody@example.org", "550 5.1.1 no such user");
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["nobody@example.org"]).await;

    let w = worker(&pool, &smtp);
    let r = w.run_once().await.unwrap().unwrap();
    assert_eq!((r.rejected, r.finished), (1, true));
    let s = states(&pool, id).await;
    assert_eq!(s[0].status, RecipientStatus::Rejected);
    assert_eq!(s[0].reply_code, Some(550));
    past_backoff().await;
    assert!(w.run_once().await.unwrap().is_none(), "never retried");
    assert!(smtp.messages().is_empty());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mixed_recipients_and_the_attempt_cap(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("gone@example.org", "550 5.1.1 no such user");
    smtp.reject_rcpt("busy@example.org", "452 4.2.2 mailbox full");
    let a = alice(&pool).await;
    let id = enqueue(
        &pool,
        a,
        &["bob@example.org", "gone@example.org", "busy@example.org"],
    )
    .await;

    let w = worker(&pool, &smtp).with_policy(RetryPolicy {
        max_attempts: 2,
        ..FAST
    });
    let first = w.run_once().await.unwrap().unwrap();
    assert_eq!((first.delivered, first.rejected, first.deferred), (1, 1, 1));
    past_backoff().await;
    let second = w.run_once().await.unwrap().unwrap();
    assert_eq!(
        (second.attempt, second.expired, second.finished),
        (2, 1, true)
    );
    assert_eq!(
        statuses(&states(&pool, id).await),
        [
            ("bob@example.org", RecipientStatus::Delivered),
            ("gone@example.org", RecipientStatus::Rejected),
            ("busy@example.org", RecipientStatus::Expired)
        ]
    );
    assert_eq!(smtp.messages().len(), 1, "only bob ever got it");
    past_backoff().await;
    assert!(w.run_once().await.unwrap().is_none());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn interrupted_session_is_retried(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.drop_next_data();
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;

    let first = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!(first.deferred, 1);
    assert!(smtp.messages().is_empty());
    past_backoff().await;
    let second = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!((second.delivered, second.finished), (1, true));
    assert_eq!(smtp.messages().len(), 1);
    assert_eq!(
        states(&pool, id).await[0].status,
        RecipientStatus::Delivered
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn worker_stopped_mid_send_never_resends(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    // mailcow takes the message but answers late; the worker is killed
    // while it waits.
    smtp.delay_next_data(Duration::from_secs(30));
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;

    let lease = Duration::from_millis(300);
    let w = worker(&pool, &smtp).with_lease(lease);
    let running = tokio::spawn(async move { w.run_once().await });
    for _ in 0..200 {
        if !smtp.messages().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(smtp.messages().len(), 1, "mailcow has the message");
    running.abort();
    let _ = running.await;
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Sending);

    // Still leased: nobody touches it.
    assert!(worker(&pool, &smtp).run_once().await.unwrap().is_none());

    tokio::time::sleep(lease + Duration::from_millis(50)).await;
    let r = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!((r.interrupted, r.unknown, r.finished), (1, 1, true));
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Unknown);
    assert_eq!(smtp.messages().len(), 1, "not sent a second time");
    assert_eq!(smtp.sessions(), 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn setup_failure_is_held(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;

    let w = Worker::new(pool.clone(), key(), submitter(&smtp, "wrong")).with_policy(FAST);
    let r = w.run_once().await.unwrap().unwrap();
    assert_eq!((r.setup, r.finished), (1, true));
    let s = states(&pool, id).await;
    assert_eq!(s[0].status, RecipientStatus::Setup);
    let detail = s[0].detail.as_deref().unwrap();
    assert!(
        !detail.contains("wrong"),
        "no password in the record: {detail}"
    );
    past_backoff().await;
    assert!(w.run_once().await.unwrap().is_none());
    assert_eq!(smtp.auth_attempts(), 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn enqueue_checks_the_sender(pool: PgPool) {
    let a = alice(&pool).await;
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let to = vec!["x@example.org".to_string()];
    let try_from = |account, from: &'static str, to: Vec<String>| {
        let pool = pool.clone();
        async move { outbound::enqueue(&pool, &key(), DOMAIN, MAX, account, msg(from, &to)).await }
    };

    // Own address, any case, and a sub-address.
    try_from(a, "alice@oceanmail.test", to.clone())
        .await
        .unwrap();
    try_from(a, "Alice@OceanMail.test", to.clone())
        .await
        .unwrap();
    try_from(a, "alice+boat@oceanmail.test", to.clone())
        .await
        .unwrap();

    for from in [
        "bob@oceanmail.test",
        "alice@example.org",
        "alice@sub.oceanmail.test",
    ] {
        assert!(
            matches!(
                try_from(a, from, to.clone()).await,
                Err(OutboundError::NotOwnAddress)
            ),
            "{from}"
        );
    }
    assert!(matches!(
        try_from(Uuid::new_v4(), "alice@oceanmail.test", to.clone()).await,
        Err(OutboundError::NoAccount)
    ));
    assert!(matches!(
        try_from(a, "alice@oceanmail.test", vec![]).await,
        Err(OutboundError::Invalid { .. })
    ));
    assert!(matches!(
        try_from(a, "alice@oceanmail.test", vec!["not an address".into()]).await,
        Err(OutboundError::Invalid { .. })
    ));
    accounts::disable(&pool, &bob.name).await.unwrap();
    assert!(matches!(
        try_from(bob.id, "bob@oceanmail.test", to.clone()).await,
        Err(OutboundError::AccountDisabled)
    ));

    // Duplicates are dropped, first one kept.
    let id = try_from(
        a,
        "alice@oceanmail.test",
        vec![
            "x@example.org".into(),
            "y@example.org".into(),
            "x@example.org".into(),
        ],
    )
    .await
    .unwrap();
    let s = states(&pool, id).await;
    assert_eq!(
        statuses(&s),
        [
            ("x@example.org", RecipientStatus::Pending),
            ("y@example.org", RecipientStatus::Pending)
        ]
    );
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM outbound_messages")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(queued, 4);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_message_that_cannot_be_opened_does_not_stall_the_queue(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let a = alice(&pool).await;
    let bad = enqueue(&pool, a, &["bob@example.org"]).await;
    sqlx::query("UPDATE outbound_messages SET raw_sealed = 'broken', queued_at = queued_at - interval '1 hour', next_attempt_at = next_attempt_at - interval '1 hour' WHERE id = $1")
        .bind(bad)
        .execute(&pool)
        .await
        .unwrap();
    let good = enqueue(&pool, a, &["carol@example.net"]).await;

    let w = worker(&pool, &smtp);
    // The broken one is held for the operator, not retried.
    let held = w.run_once().await.unwrap().unwrap();
    assert_eq!((held.message_id, held.setup, held.finished), (bad, 1, true));
    let next = w.run_once().await.unwrap().unwrap();
    assert_eq!((next.message_id, next.delivered), (good, 1));
    assert!(w.run_once().await.unwrap().is_none());
    let status: String =
        sqlx::query_scalar("SELECT status FROM outbound_recipients WHERE message_id = $1")
            .bind(bad)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "setup");
    assert_eq!(smtp.messages().len(), 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn disabling_the_account_cancels_waiting_mail(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("carol@example.net", "451 4.3.0 try later");
    let a = alice(&pool).await;
    let queued = enqueue(&pool, a, &["dave@example.org"]).await;
    let first = enqueue(&pool, a, &["bob@example.org", "carol@example.net"]).await;
    // Send only `first` (bob delivered, carol deferred) before the disable.
    sqlx::query(
        "UPDATE outbound_messages SET next_attempt_at = now() + interval '1 hour' WHERE id = $1",
    )
    .bind(queued)
    .execute(&pool)
    .await
    .unwrap();
    let w = worker(&pool, &smtp);
    assert_eq!(w.run_once().await.unwrap().unwrap().deferred, 1);
    sqlx::query("UPDATE outbound_messages SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .unwrap();

    accounts::disable(&pool, "alice").await.unwrap();
    smtp.accept_rcpt("carol@example.net");
    let done = w.drain().await.unwrap();
    assert_eq!(done.len(), 2);
    assert!(
        done.iter()
            .all(|d| d.finished && d.cancelled == 1 && d.attempt == 0)
    );
    assert_eq!(
        statuses(&states(&pool, first).await),
        [
            ("bob@example.org", RecipientStatus::Delivered),
            ("carol@example.net", RecipientStatus::Cancelled)
        ]
    );
    assert_eq!(
        states(&pool, queued).await[0].status,
        RecipientStatus::Cancelled
    );
    assert_eq!(smtp.messages().len(), 1, "nothing sent after the disable");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn enqueue_refuses_a_message_over_the_limit(pool: PgPool) {
    let a = alice(&pool).await;
    let to = vec!["x@example.org".to_string()];
    let r = outbound::enqueue(
        &pool,
        &key(),
        DOMAIN,
        MSG.len() - 1,
        a,
        msg("alice@oceanmail.test", &to),
    )
    .await;
    assert!(matches!(
        r,
        Err(OutboundError::Invalid {
            what: "message",
            ..
        })
    ));
    outbound::enqueue(
        &pool,
        &key(),
        DOMAIN,
        MSG.len(),
        a,
        msg("alice@oceanmail.test", &to),
    )
    .await
    .unwrap();
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_long_send_keeps_its_lease(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    // The reply to the end of the data takes several lease lengths.
    smtp.delay_next_data(Duration::from_millis(1200));
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;

    let lease = Duration::from_millis(300);
    let w = worker(&pool, &smtp).with_lease(lease);
    let running = tokio::spawn(async move { w.run_once().await });
    // Well past the first lease: another worker must not take the message.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        worker(&pool, &smtp)
            .with_lease(lease)
            .run_once()
            .await
            .unwrap()
            .is_none()
    );
    let r = running.await.unwrap().unwrap().unwrap();
    assert_eq!((r.delivered, r.superseded, r.finished), (1, 0, true));
    assert_eq!(
        states(&pool, id).await[0].status,
        RecipientStatus::Delivered
    );
    assert_eq!(smtp.messages().len(), 1);
}

// --- Operator commands (Forgejo server #25) -------------------------------

/// A message whose one recipient is held as `setup` (wrong relay password).
async fn held_setup(pool: &PgPool, smtp: &FakeSmtp) -> Uuid {
    let a = alice(pool).await;
    let id = enqueue(pool, a, &["bob@example.org"]).await;
    let w = Worker::new(pool.clone(), key(), submitter(smtp, "wrong")).with_policy(FAST);
    assert_eq!(w.run_once().await.unwrap().unwrap().setup, 1);
    id
}

/// Audit details of `action`, oldest first.
async fn audit_details(pool: &PgPool, action: &str) -> Vec<serde_json::Value> {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT detail::text FROM audit_events WHERE action = $1 ORDER BY id")
            .bind(action)
            .fetch_all(pool)
            .await
            .unwrap();
    rows.iter()
        .map(|r| serde_json::from_str(r).unwrap())
        .collect()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn held_lists_without_addresses_unless_asked(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let id = held_setup(&pool, &smtp).await;

    let h = outbound::held(&pool, None).await.unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!(
        (
            h[0].message_id,
            h[0].account.as_str(),
            h[0].status,
            h[0].attempts
        ),
        (id, "alice", "setup", 1)
    );
    assert_eq!(
        (h[0].address.as_deref(), h[0].detail.as_deref()),
        (None, None)
    );
    let line = serde_json::to_string(&h[0]).unwrap();
    assert!(!line.contains("bob@"), "no address in the listing: {line}");

    let h = outbound::held(&pool, Some(&key())).await.unwrap();
    assert_eq!(h[0].address.as_deref(), Some("bob@example.org"));
    assert_eq!(h[0].message_id_header, None, "MSG has no Message-ID");
    assert!(h[0].detail.is_some());

    let audit = audit_details(&pool, "outbound.held_listed").await;
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0]["recipients"], 1);
    assert_eq!(audit[0]["addresses_shown"], false);
    assert_eq!(audit[1]["addresses_shown"], true);
    assert!(!audit[1].to_string().contains("bob@"));
}

/// Server #100: one message that cannot be opened is marked, and the
/// others keep their addresses and `Message-ID` headers.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn one_unreadable_held_message_does_not_hide_the_rest(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let a = alice(&pool).await;
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let good_raw: &[u8] =
        b"From: alice@oceanmail.test\r\nMessage-ID: <good@oceanmail.test>\r\n\r\nhi\r\n";
    let to_good = vec!["good@example.org".to_string()];
    let good = outbound::enqueue(
        &pool,
        &key(),
        DOMAIN,
        MAX,
        a,
        Message {
            from: "alice@oceanmail.test",
            to: &to_good,
            raw: good_raw,
        },
    )
    .await
    .unwrap();
    // Same account, its sealed fields broken later.
    let bad = enqueue(&pool, a, &["bad@example.org"]).await;
    // Another account, its account key broken later.
    let to_carol = vec!["c@example.org".to_string()];
    let lost = outbound::enqueue(
        &pool,
        &key(),
        DOMAIN,
        MAX,
        carol,
        msg("carol@oceanmail.test", &to_carol),
    )
    .await
    .unwrap();
    // A wrong relay password holds every recipient as `setup`.
    let w = Worker::new(pool.clone(), key(), submitter(&smtp, "wrong")).with_policy(FAST);
    let mut setup = 0;
    while let Some(r) = w.run_once().await.unwrap() {
        setup += r.setup;
    }
    assert_eq!(setup, 3);
    sqlx::query("UPDATE outbound_messages SET raw_sealed = 'broken' WHERE id = $1")
        .bind(bad)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE outbound_recipients SET rcpt_sealed = 'broken', detail_sealed = 'broken' \
         WHERE message_id = $1",
    )
    .bind(bad)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE account_mail_keys SET wrapped_key = 'broken' WHERE account_id = $1")
        .bind(carol)
        .execute(&pool)
        .await
        .unwrap();

    let h = outbound::held(&pool, Some(&key())).await.unwrap();
    assert_eq!(h.len(), 3);
    let row = |id: Uuid| h.iter().find(|r| r.message_id == id).unwrap();
    let g = row(good);
    assert!(!g.unreadable);
    assert_eq!(g.address.as_deref(), Some("good@example.org"));
    assert_eq!(
        g.message_id_header.as_deref(),
        Some("<good@oceanmail.test>")
    );
    assert!(g.detail.is_some());
    for id in [bad, lost] {
        let r = row(id);
        assert!(r.unreadable, "{id}");
        assert_eq!(
            (
                r.address.as_deref(),
                r.detail.as_deref(),
                r.message_id_header.as_deref()
            ),
            (None, None, None),
            "{id}"
        );
        assert_eq!(r.status, "setup");
        let line = serde_json::to_string(r).unwrap();
        assert!(line.contains("\"unreadable\":true"), "{line}");
    }
    assert!(!serde_json::to_string(g).unwrap().contains("unreadable"));

    let audit = audit_details(&pool, "outbound.held_listed").await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["recipients"], 3);
    assert_eq!(audit[0]["messages"], 3);
    assert_eq!(audit[0]["unreadable_messages"], 2);
    assert!(!audit[0].to_string().contains("@example.org"));

    // Without the key nothing is opened, so nothing is marked.
    let h = outbound::held(&pool, None).await.unwrap();
    assert!(h.iter().all(|r| !r.unreadable && r.address.is_none()));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn release_puts_setup_back_and_it_is_delivered(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let id = held_setup(&pool, &smtp).await;
    assert!(worker(&pool, &smtp).run_once().await.unwrap().is_none());

    // The set-up is fixed (right password); the operator releases it.
    let n = outbound::release(&pool, id, outbound::Release::Setup)
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Deferred);
    let r = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!((r.delivered, r.finished), (1, true));
    assert_eq!(smtp.messages().len(), 1);
    assert!(outbound::held(&pool, None).await.unwrap().is_empty());

    // Nothing left to release: nothing changes.
    let n = outbound::release(&pool, id, outbound::Release::Setup)
        .await
        .unwrap();
    assert_eq!(n, 0);
    assert!(worker(&pool, &smtp).run_once().await.unwrap().is_none());

    let audit = audit_details(&pool, "outbound.released").await;
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0]["released"], 1);
    assert_eq!(audit[0]["unknown_included"], false);
    assert_eq!(audit[1]["released"], 0);
    assert!(!audit[0].to_string().contains("bob@"));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn unknown_is_released_only_when_asked(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org", "carol@example.org"]).await;
    // As a worker leaves it after a send with no reply to the end of the
    // data (see worker_stopped_mid_send_never_resends).
    sqlx::query(
        "UPDATE outbound_recipients SET status = 'unknown', attempts = 1 WHERE message_id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE outbound_messages SET attempts = 1, finished_at = now() WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();

    let n = outbound::release(&pool, id, outbound::Release::Setup)
        .await
        .unwrap();
    assert_eq!(n, 0, "a plain release leaves unknown alone");
    assert!(worker(&pool, &smtp).run_once().await.unwrap().is_none());

    let n = outbound::release(&pool, id, outbound::Release::SetupAndUnknown)
        .await
        .unwrap();
    assert_eq!(n, 2);
    let r = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!((r.delivered, r.attempt), (2, 2));
    let audit = audit_details(&pool, "outbound.released").await;
    assert_eq!(audit[1]["unknown_included"], true);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn give_up_expires_held_and_waiting_recipients(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let id = held_setup(&pool, &smtp).await;
    assert_eq!(outbound::give_up(&pool, id).await.unwrap(), 1);
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Expired);
    assert!(outbound::held(&pool, None).await.unwrap().is_empty());
    // Final: a release finds nothing.
    assert_eq!(
        outbound::release(&pool, id, outbound::Release::SetupAndUnknown)
            .await
            .unwrap(),
        0
    );

    // A deferred message stops being tried, and delivered stays delivered.
    let a: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE name = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    smtp.reject_rcpt("carol@example.org", "450 4.2.1 try later");
    let id = enqueue(&pool, a, &["bob@example.org", "carol@example.org"]).await;
    let r = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!((r.delivered, r.deferred), (1, 1));
    assert_eq!(outbound::give_up(&pool, id).await.unwrap(), 1);
    assert_eq!(
        statuses(&states(&pool, id).await),
        vec![
            ("bob@example.org", RecipientStatus::Delivered),
            ("carol@example.org", RecipientStatus::Expired),
        ]
    );
    past_backoff().await;
    assert!(worker(&pool, &smtp).run_once().await.unwrap().is_none());
    let audit = audit_details(&pool, "outbound.given_up").await;
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1]["expired"], 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn operator_commands_leave_a_message_in_flight_alone(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let id = held_setup(&pool, &smtp).await;
    // A worker holds the message.
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = now() + interval '1 minute' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        outbound::release(&pool, id, outbound::Release::Setup).await,
        Err(OutboundError::Busy)
    ));
    assert!(matches!(
        outbound::give_up(&pool, id).await,
        Err(OutboundError::Busy)
    ));
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Setup);
    // A worker that stopped mid-send: its lease has passed, but its row is
    // still `sending` until the next pass records it as unknown.
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = now() - interval '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE outbound_recipients SET status = 'sending' WHERE message_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        outbound::give_up(&pool, id).await,
        Err(OutboundError::Busy)
    ));
    assert!(audit_details(&pool, "outbound.released").await.is_empty());
    assert!(audit_details(&pool, "outbound.given_up").await.is_empty());

    assert!(matches!(
        outbound::release(&pool, Uuid::new_v4(), outbound::Release::Setup).await,
        Err(OutboundError::NoMessage)
    ));
    assert!(matches!(
        outbound::give_up(&pool, Uuid::new_v4()).await,
        Err(OutboundError::NoMessage)
    ));
}

async fn exists(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM outbound_messages WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Forgejo server #26: the retention pass deletes a finished message and its
/// recipient rows after `OCEANMAIL_RETENTION_OUTBOUND_DAYS`, and keeps mail
/// still waiting or held for the operator (unknown or setup), however old.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn retention_deletes_finished_mail_and_keeps_held_mail(pool: PgPool) {
    use oceanmail_server::retention::{self, RetentionConfig};

    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.reject_rcpt("gone@example.org", "550 5.1.1 no such user");
    smtp.reject_rcpt("busy@example.org", "452 4.2.2 mailbox full");
    let a = alice(&pool).await;

    // Held as setup: the relay login fails.
    let setup = enqueue(&pool, a, &["bob@example.org"]).await;
    let wrong = Worker::new(pool.clone(), key(), submitter(&smtp, "wrong")).with_policy(FAST);
    assert!(wrong.run_once().await.unwrap().unwrap().finished);

    let done = enqueue(&pool, a, &["bob@example.org", "gone@example.org"]).await;
    let waiting = enqueue(&pool, a, &["busy@example.org"]).await;
    let unknown = enqueue(&pool, a, &["carol@example.net"]).await;
    worker(&pool, &smtp).drain().await.unwrap();
    // No reply to the end of the data is hard to stage with the fake; record
    // the outcome directly.
    sqlx::query("UPDATE outbound_recipients SET status = 'unknown' WHERE message_id = $1")
        .bind(unknown)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        statuses(&states(&pool, done).await),
        [
            ("bob@example.org", RecipientStatus::Delivered),
            ("gone@example.org", RecipientStatus::Rejected)
        ]
    );
    assert_eq!(
        states(&pool, waiting).await[0].status,
        RecipientStatus::Deferred
    );

    // Not old enough yet.
    let cfg = RetentionConfig::default();
    assert_eq!(cfg.outbound_after, time::Duration::days(7));
    let now = time::OffsetDateTime::now_utc();
    let r = retention::run_once(&pool, &cfg, now + time::Duration::days(6))
        .await
        .unwrap();
    assert_eq!(r.outbound, 0);

    let r = retention::run_once(&pool, &cfg, now + time::Duration::days(8))
        .await
        .unwrap();
    assert_eq!(r.outbound, 1);
    assert!(!exists(&pool, done).await, "finished mail is deleted");
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM outbound_recipients WHERE message_id = $1")
            .bind(done)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 0, "with its recipient rows");
    for (id, why) in [
        (setup, "held as setup"),
        (unknown, "held as unknown"),
        (waiting, "still waiting"),
    ] {
        assert!(exists(&pool, id).await, "{why}: kept");
    }

    // Audited with counts only.
    let detail: String = sqlx::query_scalar(
        "SELECT detail::text FROM audit_events WHERE action = 'retention.run' \
         ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(detail.contains("\"outbound\": 1"), "{detail}");
    for plain in ["alice", "bob", "gone", &done.to_string()] {
        assert!(!detail.contains(plain), "{plain} in audit: {detail}");
    }
}

/// Held mail is kept by retention (Forgejo server #26) until the operator
/// acts. After `give-up` it is kept for the full retention period from the
/// decision, not from when the attempt finished.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn give_up_starts_the_retention_period(pool: PgPool) {
    use oceanmail_server::retention::{self, RetentionConfig};

    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    let id = held_setup(&pool, &smtp).await;
    // The attempt finished long ago.
    sqlx::query(
        "UPDATE outbound_messages SET finished_at = now() - interval '30 days' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let cfg = RetentionConfig::default();
    let now = time::OffsetDateTime::now_utc();
    assert_eq!(
        retention::run_once(&pool, &cfg, now)
            .await
            .unwrap()
            .outbound,
        0
    );

    assert_eq!(outbound::give_up(&pool, id).await.unwrap(), 1);
    assert_eq!(
        retention::run_once(&pool, &cfg, now)
            .await
            .unwrap()
            .outbound,
        0
    );
    assert!(exists(&pool, id).await, "kept right after the decision");
    // A second give-up has nothing to mark and does not restart the period.
    let finished = |pool: PgPool| async move {
        sqlx::query_scalar::<_, time::OffsetDateTime>(
            "SELECT finished_at FROM outbound_messages WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let first = finished(pool.clone()).await;
    assert_eq!(outbound::give_up(&pool, id).await.unwrap(), 0);
    assert_eq!(finished(pool.clone()).await, first);
    let later = now + cfg.outbound_after + time::Duration::days(1);
    assert_eq!(
        retention::run_once(&pool, &cfg, later)
            .await
            .unwrap()
            .outbound,
        1
    );
    assert!(!exists(&pool, id).await);
}

/// A worker that overran its lease must not finish a message the operator
/// has released since (review of GitHub server #97): its results are
/// superseded and the released recipients stay in the queue.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_stale_worker_cannot_finish_a_released_message(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    // mailcow answers the end of the data late, so worker A is still
    // waiting when it loses the message.
    smtp.delay_next_data(Duration::from_millis(1500));
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;
    let w = worker(&pool, &smtp);
    let stale = tokio::spawn(async move { w.run_once().await });
    for _ in 0..200 {
        if !smtp.messages().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Sending);

    // What worker B does after A's lease has run out: A's row becomes
    // unknown and the message is finished.
    sqlx::query("UPDATE outbound_recipients SET status = 'unknown' WHERE message_id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL, \
           finished_at = now() WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    // The operator has checked mailcow and releases it.
    let n = outbound::release(&pool, id, outbound::Release::SetupAndUnknown)
        .await
        .unwrap();
    assert_eq!(n, 1);

    // A comes back: everything it has is superseded, and the message stays
    // due.
    let r = stale.await.unwrap().unwrap().unwrap();
    assert_eq!((r.superseded, r.delivered, r.finished), (1, 0, false));
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Deferred);
    let finished: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT finished_at FROM outbound_messages WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(finished, None, "still in the queue");

    let r = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!((r.delivered, r.finished), (1, true));
}

/// Forgejo server #32: worker A stalls past its lease (as a paused process
/// would: no renewal runs), worker B really claims the message, and A's
/// later writes are rejected. B records A's recipient as unknown and never
/// resends it; A's result for it does not overwrite that.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_worker_past_its_lease_cannot_write_after_another_claims(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    // mailcow answers the end of the data late, so A is still waiting when
    // B claims.
    smtp.delay_next_data(Duration::from_millis(1500));
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;

    // A long lease: no renewal tick comes during the test, so A behaves like
    // a worker that stalled.
    let wa = worker(&pool, &smtp).with_lease(Duration::from_secs(60));
    let stalled = tokio::spawn(async move { wa.run_once().await });
    for _ in 0..200 {
        if !smtp.messages().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Sending);
    let token_a: Option<Uuid> =
        sqlx::query_scalar("SELECT lease_token FROM outbound_messages WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();

    // A's lease runs out.
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = now() - interval '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    // B claims it for real: A's row becomes unknown, nothing is resent, and
    // the message is finished.
    let rb = worker(&pool, &smtp).run_once().await.unwrap().unwrap();
    assert_eq!(rb.message_id, id);
    assert_eq!((rb.interrupted, rb.unknown, rb.finished), (1, 1, true));
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Unknown);
    let token_after: Option<Uuid> =
        sqlx::query_scalar("SELECT lease_token FROM outbound_messages WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(token_after, token_a, "B's claim replaced A's token");

    // A comes back with "delivered": rejected, B's record stands.
    let ra = stalled.await.unwrap().unwrap().unwrap();
    assert_eq!((ra.superseded, ra.delivered, ra.finished), (1, 0, false));
    let s = states(&pool, id).await;
    assert_eq!((s[0].status, s[0].attempts), (RecipientStatus::Unknown, 1));
    assert_eq!(smtp.messages().len(), 1, "sent once, by A only");
    let attempts = audit_details(&pool, "outbound.attempt").await;
    assert_eq!(attempts.last().unwrap()["superseded"], 1);
}

/// Forgejo server #32: a renewal that finds the message is no longer this
/// worker's stops the send at once instead of waiting for mailcow, and the
/// worker stores nothing.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_worker_stops_sending_once_its_claim_is_gone(pool: PgPool) {
    let smtp = FakeSmtp::start(RELAY, PASSWORD).await;
    smtp.delay_next_data(Duration::from_secs(5));
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org"]).await;

    let lease = Duration::from_millis(300);
    let w = worker(&pool, &smtp).with_lease(lease);
    let started = std::time::Instant::now();
    let running = tokio::spawn(async move { w.run_once().await });
    for _ in 0..200 {
        if !smtp.messages().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Another claim replaces the token, as `run_once` does.
    sqlx::query("UPDATE outbound_messages SET lease_token = $2 WHERE id = $1")
        .bind(id)
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();

    let r = running.await.unwrap().unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "stopped at the next renewal, not after mailcow's reply: {:?}",
        started.elapsed()
    );
    assert_eq!((r.superseded, r.delivered, r.finished), (1, 0, false));
    // Nothing stored: the row is left for whoever holds the message now.
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Sending);
}

/// Set recipient `idx` of `id` to `status`, as a restore can leave it.
async fn set_status(pool: &PgPool, id: Uuid, idx: i16, status: &str) {
    sqlx::query("UPDATE outbound_recipients SET status = $3 WHERE message_id = $1 AND idx = $2")
        .bind(id)
        .bind(idx)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
}

async fn finished(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT finished_at IS NOT NULL FROM outbound_messages WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// After a restore (server #162): give up chosen recipients only, and record
/// rows left `sending` as unknown without SMTP.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn give_up_chosen_recipients_and_reconcile_sending_rows(pool: PgPool) {
    let a = alice(&pool).await;
    let id = enqueue(
        &pool,
        a,
        &[
            "bob@example.org",
            "carol@example.org",
            "dave@example.org",
            "erin@example.org",
            "frank@example.org",
        ],
    )
    .await;
    // A restored state: mailcow took the message for Bob before the dump,
    // Carol's send was in flight, Dave and Frank wait, Erin is held.
    set_status(&pool, id, 0, "delivered").await;
    set_status(&pool, id, 1, "sending").await;
    set_status(&pool, id, 3, "unknown").await;

    // `held` lists Erin only; with waiting recipients it adds Dave and
    // Frank, so the operator has every idx to choose from. Carol, `sending`,
    // is in neither list.
    let idx = |h: Vec<outbound::HeldRecipient>| h.iter().map(|r| r.idx).collect::<Vec<_>>();
    assert_eq!(idx(outbound::held(&pool, None).await.unwrap()), [3]);
    let mut all = idx(outbound::held_with(&pool, Some(&key()), true)
        .await
        .unwrap());
    all.sort_unstable();
    assert_eq!(all, [2, 3, 4]);
    let listed = audit_details(&pool, "outbound.held_listed").await;
    assert_eq!(
        (
            listed[0]["waiting_included"].clone(),
            listed[1]["waiting_included"].clone()
        ),
        (false.into(), true.into())
    );
    assert!(!listed[1].to_string().contains("example.org"));

    // Refusals change nothing and audit nothing.
    for (idxs, ok) in [
        (vec![2, 1], "sending"),
        (vec![0], "delivered"),
        (vec![2, 9], "no recipient"),
    ] {
        let err = outbound::give_up_recipients(&pool, id, &idxs)
            .await
            .expect_err(ok);
        match (ok, err) {
            ("sending", OutboundError::RecipientFinal { idx: 1, status }) => {
                assert_eq!(status, "sending")
            }
            ("delivered", OutboundError::RecipientFinal { idx: 0, status }) => {
                assert_eq!(status, "delivered")
            }
            ("no recipient", OutboundError::NoRecipient(9)) => {}
            (what, err) => panic!("{what}: {err:?}"),
        }
    }
    assert!(audit_details(&pool, "outbound.given_up").await.is_empty());

    // Dave only. Carol being `sending` does not block it, and the message is
    // not finished while Carol and Frank are still open.
    assert_eq!(
        outbound::give_up_recipients(&pool, id, &[2]).await.unwrap(),
        1
    );
    let s = states(&pool, id).await;
    assert_eq!(
        s.iter().map(|r| r.status).collect::<Vec<_>>(),
        [
            RecipientStatus::Delivered,
            RecipientStatus::Sending,
            RecipientStatus::Expired,
            RecipientStatus::Unknown,
            RecipientStatus::Pending,
        ]
    );
    assert!(!finished(&pool, id).await);
    // The message-wide command still waits for the `sending` row.
    assert!(matches!(
        outbound::give_up(&pool, id).await,
        Err(OutboundError::Busy)
    ));

    // Reconcile records Carol as unknown, without SMTP.
    assert_eq!(outbound::reconcile(&pool).await.unwrap(), 1);
    assert_eq!(states(&pool, id).await[1].status, RecipientStatus::Unknown);
    let audit = audit_details(&pool, "outbound.reconciled").await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["unknown"], 1);
    assert!(!audit[0].to_string().contains("example.org"));
    // Nothing left to reconcile.
    assert_eq!(outbound::reconcile(&pool).await.unwrap(), 0);
    assert_eq!(audit_details(&pool, "outbound.reconciled").await.len(), 1);

    // Carol (named twice) and Frank: nothing is left open, so the message
    // finishes now. Erin stays held for the operator.
    assert_eq!(
        outbound::give_up_recipients(&pool, id, &[4, 1, 1])
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        states(&pool, id)
            .await
            .iter()
            .map(|r| r.status)
            .collect::<Vec<_>>(),
        [
            RecipientStatus::Delivered,
            RecipientStatus::Expired,
            RecipientStatus::Expired,
            RecipientStatus::Unknown,
            RecipientStatus::Expired,
        ]
    );
    assert!(finished(&pool, id).await);
    let audit = audit_details(&pool, "outbound.given_up").await;
    assert_eq!(audit.len(), 2);
    assert_eq!(
        (audit[0]["expired"].clone(), audit[0]["chosen"].clone()),
        (1.into(), 1.into())
    );
    assert_eq!(
        (audit[1]["expired"].clone(), audit[1]["chosen"].clone()),
        (2.into(), 2.into())
    );
    assert!(!audit[1].to_string().contains("example.org"));

    assert!(matches!(
        outbound::give_up_recipients(&pool, Uuid::new_v4(), &[0]).await,
        Err(OutboundError::NoMessage)
    ));
}

/// A worker holds the message: neither command touches it.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn reconcile_and_chosen_give_up_leave_a_leased_message_alone(pool: PgPool) {
    let a = alice(&pool).await;
    let id = enqueue(&pool, a, &["bob@example.org", "carol@example.org"]).await;
    set_status(&pool, id, 0, "sending").await;
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = now() + interval '1 minute' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(outbound::reconcile(&pool).await.unwrap(), 0);
    assert!(matches!(
        outbound::give_up_recipients(&pool, id, &[1]).await,
        Err(OutboundError::Busy)
    ));
    assert_eq!(
        statuses(&states(&pool, id).await),
        vec![
            ("bob@example.org", RecipientStatus::Sending),
            ("carol@example.org", RecipientStatus::Pending),
        ]
    );
    assert!(audit_details(&pool, "outbound.reconciled").await.is_empty());
    assert!(audit_details(&pool, "outbound.given_up").await.is_empty());

    // Once the lease has passed, reconcile acts as a worker taking over would,
    // and takes the lease token, so a worker that was only paused fails its
    // next renewal and stops instead of sending on.
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = now() - interval '1 second', \
           lease_token = gen_random_uuid() WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(outbound::reconcile(&pool).await.unwrap(), 1);
    assert_eq!(states(&pool, id).await[0].status, RecipientStatus::Unknown);
    let token: Option<Uuid> =
        sqlx::query_scalar("SELECT lease_token FROM outbound_messages WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(token, None);

    // The same for a chosen give-up after a lease has passed.
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = now() - interval '1 second', \
           lease_token = gen_random_uuid() WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        outbound::give_up_recipients(&pool, id, &[1]).await.unwrap(),
        1
    );
    let token: Option<Uuid> =
        sqlx::query_scalar("SELECT lease_token FROM outbound_messages WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(token, None);
}
