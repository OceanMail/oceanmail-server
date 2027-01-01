//! Activation fills read the mailcow mailbox, and queue rows reference the
//! mailcow message (server #106), against the IMAP fake.

/// New mail after the fill (server #107).
#[path = "fill/pickup.rs"]
mod pickup;
mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::config::MailcowImapConfig;
use oceanmail_server::home::store::{self as home, EventKind};
use oceanmail_server::mail::fill::{self, FillReport};
use oceanmail_server::mail::queue::{self, CancelReason};
use oceanmail_server::mailcow::imap::MailcowImap;
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::store as stations;
use rcgen::{CertificateParams, KeyPair};
use sqlx::PgPool;
use support::imap::{FakeImap, Outage};
use time::OffsetDateTime;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";
const MASTER: &str = "wharf";
const MASTER_PW: &str = "master-secret";
const DOMAIN: &str = "mail.test";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmpdir() -> Dir {
    let dir = std::env::temp_dir().join(format!("om-fill-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

fn imap_client(fake: &FakeImap, dir: &Path, password: &str) -> MailcowImap {
    let file = dir.join("imap-master");
    std::fs::write(&file, format!("{password}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    MailcowImap::from_config(&MailcowImapConfig {
        host: fake.addr.ip().to_string(),
        port: fake.addr.port(),
        tls: None,
        master_user: MASTER.into(),
        master_password_file: file,
        timeout: Duration::from_secs(5),
    })
    .unwrap()
}

async fn approve(pool: &PgPool, ca: &StationCa, call_sign: &str) -> Uuid {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let r = stations::request(pool, call_sign, &csr).await.unwrap();
    stations::approve(pool, ca, r.id).await.unwrap().station_id
}

async fn join(pool: &PgPool, station_id: Uuid, account: &str) {
    home::station_event(
        pool,
        station_id,
        Uuid::new_v4(),
        account,
        EventKind::Joined,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
}

/// (folder, UIDVALIDITY, UID, status, cancel reason) of the mailcow rows for
/// one Station, by UID.
type Row = (String, i64, i64, String, Option<String>);

async fn rows(pool: &PgPool, station_id: Uuid) -> Vec<Row> {
    sqlx::query_as(
        "SELECT mailcow_folder, mailcow_uid_validity, mailcow_uid, status, cancel_reason \
         FROM station_delivery_queue WHERE station_id = $1 AND message_id IS NULL \
         ORDER BY mailcow_uid",
    )
    .bind(station_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn requests(pool: &PgPool) -> Vec<(Uuid, Uuid, i32)> {
    sqlx::query_as(
        "SELECT account_id, station_id, attempts FROM station_fill_requests \
         ORDER BY account_id, station_id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

fn queued(uids: &[i64]) -> Vec<Row> {
    uids.iter()
        .map(|u| ("INBOX".to_string(), 1, *u, "queued".to_string(), None))
        .collect()
}

/// A fake with Bob's INBOX: UID 1 filed 30 days ago, UIDs 2 and 3 today.
async fn bobs_mailbox() -> FakeImap {
    let fake = FakeImap::start(MASTER, MASTER_PW).await;
    let today = OffsetDateTime::now_utc().date();
    let user = format!("bob@{DOMAIN}");
    fake.add_message_on(
        &user,
        b"Subject: old\r\n\r\nold\r\n",
        today - time::Duration::days(30),
    );
    fake.add_message_on(&user, b"Subject: one\r\n\r\none\r\n", today);
    fake.add_message_on(&user, b"Subject: two\r\n\r\ntwo\r\n", today);
    fake
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_confirmed_grant_is_filled_from_the_mailcow_inbox(pool: PgPool) {
    let dir = tmpdir();
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca, "kd7aaa").await;

    // Pending: no request. Confirming records one and reads nothing yet.
    join(&pool, a, "bob").await;
    assert!(requests(&pool).await.is_empty());
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    assert_eq!(requests(&pool).await, [(bob, a, 0)]);
    assert!(rows(&pool, a).await.is_empty());
    assert!(
        fake.logins().is_empty(),
        "no IMAP inside the grant transaction"
    );

    // The fill reads Bob's INBOX as the master user and queues the two
    // messages inside the 14-day window, by mailcow reference.
    let report = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(
        report,
        FillReport {
            done: 1,
            queued: 2,
            ..FillReport::default()
        }
    );
    assert_eq!(rows(&pool, a).await, queued(&[2, 3]));
    assert!(requests(&pool).await.is_empty());
    let logins = fake.logins();
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].user, format!("bob@{DOMAIN}"));
    // One day before the UTC date of the window's start, the year in four
    // digits.
    let since = (OffsetDateTime::now_utc() - time::Duration::days(15)).date();
    let commands = fake.commands();
    assert!(
        commands.iter().any(|c| c.starts_with("EXAMINE"))
            && commands
                .iter()
                .any(|c| c.starts_with("UID SEARCH 1:3 SINCE")
                    && c.contains(&format!("SINCE {}-", since.day()))
                    && c.ends_with(&format!("-{:04}", since.year()))),
        "{commands:?}"
    );
    assert!(
        !commands.iter().any(|c| c.contains("FETCH")),
        "a fill reads no message: {commands:?}"
    );
    let (detail,): (serde_json::Value,) = sqlx::query_as(
        "SELECT detail FROM audit_events WHERE action = 'fill.queued' AND subject = $1",
    )
    .bind(bob.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(detail["queued"], 2);
    assert_eq!(detail["found"], 2);
    assert_eq!(detail["uid_validity"], 1);

    // Nothing more is due.
    assert_eq!(
        fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap(),
        FillReport::default()
    );
}

/// mailcow dates a message in its own time zone. West of UTC, a message
/// filed just after the window's start can carry the day before that start's
/// UTC date, so the search starts a day early: that message is queued, and one
/// a day older still is not.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_message_dated_west_of_utc_at_the_window_start_is_queued(pool: PgPool) {
    let dir = tmpdir();
    let start = (OffsetDateTime::now_utc() - time::Duration::days(14)).date();
    let fake = FakeImap::start(MASTER, MASTER_PW).await;
    let user = format!("bob@{DOMAIN}");
    fake.add_message_on(
        &user,
        b"Subject: before\r\n\r\nbefore\r\n",
        start - time::Duration::days(2),
    );
    fake.add_message_on(
        &user,
        b"Subject: edge\r\n\r\nedge\r\n",
        start - time::Duration::days(1),
    );
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let (_, a) = confirmed(&pool, &dir).await;

    let report = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(report.queued, 1);
    assert_eq!(rows(&pool, a).await, queued(&[2]));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn departure_cancels_and_a_new_confirmation_queues_again(pool: PgPool) {
    let dir = tmpdir();
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca, "kd7aaa").await;
    join(&pool, a, "bob").await;
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();

    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    let cancelled: Vec<Row> = [2, 3]
        .iter()
        .map(|u| {
            (
                "INBOX".to_string(),
                1,
                *u,
                "cancelled".to_string(),
                Some("departed".to_string()),
            )
        })
        .collect();
    assert_eq!(rows(&pool, a).await, cancelled);

    // Back again: the same rows are queued again, not duplicated.
    join(&pool, a, "bob").await;
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    let report = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(report.queued, 2);
    assert_eq!(rows(&pool, a).await, queued(&[2, 3]));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_departure_or_revocation_before_the_fill_queues_nothing(pool: PgPool) {
    let dir = tmpdir();
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca, "kd7aaa").await;
    let b = approve(&pool, &ca, "kd7bbb").await;
    join(&pool, a, "bob").await;
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    join(&pool, b, "bob").await;
    home::confirm(&pool, bob, "kd7bbb").await.unwrap();
    assert_eq!(requests(&pool).await.len(), 2);

    // The departure from A and the revocation of B drop their requests.
    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    assert_eq!(stations::revoke(&pool, "kd7bbb").await.unwrap(), 1);
    assert!(requests(&pool).await.is_empty());
    assert_eq!(
        fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap(),
        FillReport::default()
    );
    assert!(rows(&pool, a).await.is_empty());
    assert!(rows(&pool, b).await.is_empty());

    // New hardware for B asks for a fill again (B keeps Bob's grant).
    assert_eq!(approve(&pool, &ca, "kd7bbb").await, b);
    assert_eq!(requests(&pool).await, [(bob, b, 0)]);
    fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(rows(&pool, b).await, queued(&[2, 3]));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_request_whose_grant_ended_unseen_is_dropped(pool: PgPool) {
    // A grant that is no longer active when the fill runs, with the request
    // still there (as if the departure had not dropped it): nothing queued,
    // the request goes.
    let dir = tmpdir();
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca, "kd7aaa").await;
    join(&pool, a, "bob").await;
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    sqlx::query("UPDATE stations SET disabled_at = now() WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .unwrap();
    let report = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(report.skipped, 1);
    assert!(rows(&pool, a).await.is_empty());
    assert!(requests(&pool).await.is_empty());
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_failed_read_is_kept_and_retried_later(pool: PgPool) {
    let dir = tmpdir();
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let fake = bobs_mailbox().await;
    let wrong = imap_client(&fake, &dir.0, "not-the-master-password");
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca, "kd7aaa").await;
    join(&pool, a, "bob").await;
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();

    let report = fill::run_due(&pool, &wrong, DOMAIN, 10).await.unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(requests(&pool).await, [(bob, a, 1)]);
    let wait: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM next_attempt_at - now())::float8 FROM station_fill_requests",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((50.0..=61.0).contains(&wait), "{wait}");
    // Not due yet: the next pass does nothing.
    assert_eq!(
        fill::run_due(&pool, &wrong, DOMAIN, 10).await.unwrap(),
        FillReport::default()
    );

    // Due again with the right password: queued.
    sqlx::query("UPDATE station_fill_requests SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let dir2 = tmpdir();
    let right = imap_client(&fake, &dir2.0, MASTER_PW);
    let report = fill::run_due(&pool, &right, DOMAIN, 10).await.unwrap();
    assert_eq!(report.queued, 2);
    assert_eq!(rows(&pool, a).await, queued(&[2, 3]));
}

async fn make_due(pool: &PgPool) {
    sqlx::query("UPDATE station_fill_requests SET next_attempt_at = now()")
        .execute(pool)
        .await
        .unwrap();
}

/// (action, detail) of the fill events about a hold, in order.
async fn hold_events(pool: &PgPool) -> Vec<(String, serde_json::Value)> {
    sqlx::query_as(
        "SELECT action, detail FROM audit_events \
         WHERE action IN ('fill.held', 'fill.retried') ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Server #142: mailcow refuses the mailbox again and again.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_request_refused_too_often_is_held_for_the_operator(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let wrong = imap_client(&fake, &dir.0, "not-the-master-password");
    let (_, a) = confirmed(&pool, &dir).await;

    for n in 1..=fill::MAX_REFUSALS {
        assert!(fill::held(&pool).await.unwrap().is_empty(), "before {n}");
        make_due(&pool).await;
        let report = fill::run_due(&pool, &wrong, DOMAIN, 10).await.unwrap();
        let held = usize::from(n == fill::MAX_REFUSALS);
        assert_eq!((report.failed, report.held), (1, held), "refusal {n}");
    }
    // Held: a pass finds nothing to do, even when the wait is over.
    make_due(&pool).await;
    assert_eq!(
        fill::run_due(&pool, &wrong, DOMAIN, 10).await.unwrap(),
        FillReport::default()
    );
    let held = fill::held(&pool).await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(
        (held[0].account.as_str(), held[0].call_sign.as_str()),
        ("bob", "kd7aaa")
    );
    assert_eq!(held[0].error.as_deref(), Some("login_refused"));
    assert_eq!(held[0].attempts, fill::MAX_REFUSALS);
    // Ids and the error's name only: not the mailbox address.
    assert_eq!(
        hold_events(&pool).await,
        [(
            "fill.held".to_owned(),
            serde_json::json!({
                "station_id": a, "error": "login_refused", "attempts": fill::MAX_REFUSALS,
            })
        )]
    );

    // The operator fixed the cause and asks for another try.
    assert_eq!(
        fill::retry(&pool, Some(("bob", "kd7bbb"))).await.unwrap(),
        0
    );
    assert_eq!(
        fill::retry(&pool, Some(("bob", "KD7AAA"))).await.unwrap(),
        1
    );
    assert_eq!(hold_events(&pool).await[1].0, "fill.retried");
    // It starts from the first refusal again, not from the last one.
    fill::run_due(&pool, &wrong, DOMAIN, 10).await.unwrap();
    assert!(fill::held(&pool).await.unwrap().is_empty());
    make_due(&pool).await;
    let dir2 = tmpdir();
    let right = imap_client(&fake, &dir2.0, MASTER_PW);
    let report = fill::run_due(&pool, &right, DOMAIN, 10).await.unwrap();
    assert_eq!(report.queued, 2);
    assert_eq!(rows(&pool, a).await, queued(&[2, 3]));
    assert_eq!(fill::retry(&pool, None).await.unwrap(), 0);
}

/// Server #142: a new activation tries a held request again by itself, and a
/// departure takes it away.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_new_activation_or_a_departure_ends_a_hold(pool: PgPool) {
    let dir = tmpdir();
    let (bob, a) = confirmed(&pool, &dir).await;
    let hold = "UPDATE station_fill_requests \
                SET held_at = now(), refusals = 12, attempts = 12, last_error = 'refused'";
    sqlx::query(hold).execute(&pool).await.unwrap();
    stations::set_disabled(&pool, "kd7aaa", true).await.unwrap();
    stations::set_disabled(&pool, "kd7aaa", false)
        .await
        .unwrap();
    assert!(fill::held(&pool).await.unwrap().is_empty());
    assert_eq!(requests(&pool).await, [(bob, a, 0)]);

    sqlx::query(hold).execute(&pool).await.unwrap();
    assert_eq!(fill::held(&pool).await.unwrap().len(), 1);
    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    assert!(fill::held(&pool).await.unwrap().is_empty());
}

/// Server #142: a mailcow that is not there refuses nothing.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn an_outage_of_mailcow_never_holds_a_request(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let gone = imap_client(&fake, &dir.0, MASTER_PW);
    drop(fake);
    let (bob, a) = confirmed(&pool, &dir).await;
    let tries = fill::MAX_REFUSALS + 3;
    for _ in 0..tries {
        make_due(&pool).await;
        let report = fill::run_due(&pool, &gone, DOMAIN, 10).await.unwrap();
        assert_eq!((report.failed, report.held), (1, 0));
    }
    assert_eq!(requests(&pool).await, [(bob, a, tries)]);
    assert!(fill::held(&pool).await.unwrap().is_empty());
    assert!(hold_events(&pool).await.is_empty());
}

/// Codex on #180: nor does a mailcow that answers but serves nobody now.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_mailcow_out_of_service_never_holds_a_request(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let client = imap_client(&fake, &dir.0, MASTER_PW);
    let (_, a) = confirmed(&pool, &dir).await;
    for (outage, kind) in [
        (Outage::ByeGreeting, "bye"),
        (Outage::ByeAtLogin, "bye"),
        (Outage::LoginUnavailable, "login_refused"),
    ] {
        fake.set_outage(Some(outage));
        for _ in 0..=fill::MAX_REFUSALS {
            make_due(&pool).await;
            let report = fill::run_due(&pool, &client, DOMAIN, 10).await.unwrap();
            assert_eq!((report.failed, report.held), (1, 0), "{outage:?}");
        }
        let (error, refusals): (Option<String>, i32) =
            sqlx::query_as("SELECT last_error, refusals FROM station_fill_requests")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!((error.as_deref(), refusals), (Some(kind), 0), "{outage:?}");
    }
    assert!(hold_events(&pool).await.is_empty());
    // Back in service: the same request is filled.
    fake.set_outage(None);
    make_due(&pool).await;
    let report = fill::run_due(&pool, &client, DOMAIN, 10).await.unwrap();
    assert_eq!(report.queued, 2);
    assert_eq!(rows(&pool, a).await, queued(&[2, 3]));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn no_row_can_reference_a_message_in_another_account(pool: PgPool) {
    let dir = tmpdir();
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca, "kd7aaa").await;
    let bobs = oceanmail_server::mail::store::deliver_inbound(
        &pool,
        &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        bob,
        "a@example.org",
        "bob@x",
        b"Subject: x\r\n\r\nx\r\n",
    )
    .await
    .unwrap();

    let insert = |message: Option<Uuid>,
                  account: Uuid,
                  folder: Option<&'static str>,
                  uid: Option<i64>| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO station_delivery_queue \
                   (message_id, account_id, station_id, mailcow_folder, mailcow_uid_validity, mailcow_uid) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(message)
            .bind(account)
            .bind(a)
            .bind(folder)
            .bind(uid.map(|_| 1_i64))
            .bind(uid)
            .execute(&pool)
            .await
        }
    };
    let code = |r: Result<sqlx::postgres::PgQueryResult, sqlx::Error>| {
        r.unwrap_err()
            .as_database_error()
            .and_then(|e| e.code().map(|c| c.into_owned()))
    };
    // Bob's lab message under Carol's account: the composite foreign key.
    assert_eq!(
        code(insert(Some(bobs), carol, None, None).await).as_deref(),
        Some("23503")
    );
    // Both forms at once, or neither: the check.
    assert_eq!(
        code(insert(Some(bobs), bob, Some("INBOX"), Some(1)).await).as_deref(),
        Some("23514")
    );
    assert_eq!(
        code(insert(None, bob, None, None).await).as_deref(),
        Some("23514")
    );
    assert_eq!(
        code(insert(None, bob, Some("INBOX"), Some(0)).await).as_deref(),
        Some("23514")
    );
    // A mailcow reference needs the folder and both UIDs (Codex P2 on
    // #139): a NULL would make the check NULL, which a check lets pass.
    for (uid_validity, uid) in [(None, Some(7_i64)), (Some(1_i64), None), (None, None)] {
        let r = sqlx::query(
            "INSERT INTO station_delivery_queue \
               (account_id, station_id, mailcow_folder, mailcow_uid_validity, mailcow_uid) \
             VALUES ($1, $2, 'INBOX', $3, $4)",
        )
        .bind(bob)
        .bind(a)
        .bind(uid_validity)
        .bind(uid)
        .execute(&pool)
        .await;
        assert_eq!(
            code(r).as_deref(),
            Some("23514"),
            "{uid_validity:?} {uid:?}"
        );
    }
    // A mailcow row is per account: the same UID for Carol is her own row.
    insert(None, bob, Some("INBOX"), Some(7)).await.unwrap();
    insert(None, carol, Some("INBOX"), Some(7)).await.unwrap();
    assert_eq!(
        code(insert(None, bob, Some("INBOX"), Some(7)).await).as_deref(),
        Some("23505")
    );
}

/// Make the transaction that writes the audit event `action` sleep right
/// after it, before it commits.
async fn pause_after_audit(pool: &PgPool, action: &'static str) {
    sqlx::query(
        "CREATE FUNCTION test_pause() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_sleep(1); RETURN NEW; END $$",
    )
    .execute(pool)
    .await
    .unwrap();
    let trigger = match action {
        "fill.queued" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'fill.queued') EXECUTE FUNCTION test_pause()"
        }
        "grant.departed_by_holder" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'grant.departed_by_holder') EXECUTE FUNCTION test_pause()"
        }
        "station.revoked" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'station.revoked') EXECUTE FUNCTION test_pause()"
        }
        "pickup.queued" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'pickup.queued') EXECUTE FUNCTION test_pause()"
        }
        "station.disabled" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'station.disabled') EXECUTE FUNCTION test_pause()"
        }
        other => panic!("no pause for {other}"),
    };
    sqlx::query(trigger).execute(pool).await.unwrap();
}

/// Wait until a session of this database sleeps in `test_pause`.
async fn paused(pool: &PgPool) {
    for _ in 0..500 {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event = 'PgSleep'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if n > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no transaction reached the pause");
}

fn cancelled(uids: &[i64], reason: &str) -> Vec<Row> {
    uids.iter()
        .map(|u| {
            (
                "INBOX".to_string(),
                1,
                *u,
                "cancelled".to_string(),
                Some(reason.to_string()),
            )
        })
        .collect()
}

/// Ready for a fill: Bob's grant on kd7aaa confirmed, a request waiting.
async fn confirmed(pool: &PgPool, dir: &Dir) -> (Uuid, Uuid) {
    let ca = StationCa::init(&dir.0.join("ca")).unwrap();
    let bob = accounts::create(pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(pool, &ca, "kd7aaa").await;
    join(pool, a, "bob").await;
    home::confirm(pool, bob, "kd7aaa").await.unwrap();
    (bob, a)
}

/// The fill has queued the rows and not committed when the holder leaves:
/// the departure waits for the grant lock and cancels what the fill queued.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn departure_during_a_fill_cancels_its_rows(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let (bob, a) = confirmed(&pool, &dir).await;

    pause_after_audit(&pool, "fill.queued").await;
    let run = {
        let pool = pool.clone();
        tokio::spawn(async move { fill::run_due(&pool, &imap, DOMAIN, 10).await })
    };
    paused(&pool).await;
    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    assert_eq!(run.await.unwrap().unwrap().queued, 2);
    assert_eq!(rows(&pool, a).await, cancelled(&[2, 3], "departed"));
    assert!(requests(&pool).await.is_empty());
}

/// The departure has dropped the request and not committed when the fill
/// queues: the fill waits for the grant lock, then finds the grant ended
/// and the request gone, and queues nothing.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_fill_during_a_departure_queues_nothing(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let (bob, a) = confirmed(&pool, &dir).await;

    pause_after_audit(&pool, "grant.departed_by_holder").await;
    let departure = {
        let pool = pool.clone();
        tokio::spawn(async move { home::holder_depart(&pool, bob, "kd7aaa").await })
    };
    paused(&pool).await;
    let report = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    departure.await.unwrap().unwrap();
    assert_eq!(report.queued, 0);
    assert!(rows(&pool, a).await.is_empty());
    assert!(requests(&pool).await.is_empty());
}

/// A revocation takes no grant lock: the request lock orders it with the
/// fill. Fill first: the revocation waits and cancels the rows.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn revocation_during_a_fill_cancels_its_rows(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let (_, a) = confirmed(&pool, &dir).await;

    pause_after_audit(&pool, "fill.queued").await;
    let run = {
        let pool = pool.clone();
        tokio::spawn(async move { fill::run_due(&pool, &imap, DOMAIN, 10).await })
    };
    paused(&pool).await;
    assert_eq!(stations::revoke(&pool, "kd7aaa").await.unwrap(), 1);
    assert_eq!(run.await.unwrap().unwrap().queued, 2);
    assert_eq!(rows(&pool, a).await, cancelled(&[2, 3], "revoked"));
}

/// Revocation first: it has dropped the request and not committed when the
/// fill queues. The fill waits for the request lock and queues nothing.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_fill_during_a_revocation_queues_nothing(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let (_, a) = confirmed(&pool, &dir).await;

    pause_after_audit(&pool, "station.revoked").await;
    let revoke = {
        let pool = pool.clone();
        tokio::spawn(async move { stations::revoke(&pool, "kd7aaa").await })
    };
    paused(&pool).await;
    let report = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(revoke.await.unwrap().unwrap(), 1);
    assert_eq!(report.queued, 0);
    assert!(rows(&pool, a).await.is_empty());
}

/// Codex P2 on #139: revocation locks the Station row `FOR UPDATE` and then
/// deletes the fill requests. A fill that locked its request first and only
/// then needed the Station row (the queue rows' foreign key) would deadlock
/// with it. The fill takes the Station row first, so it waits for the
/// revocation, then finds its request gone and queues nothing.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_fill_waits_for_a_revocation_holding_the_station(pool: PgPool) {
    let dir = tmpdir();
    let fake = bobs_mailbox().await;
    let imap = imap_client(&fake, &dir.0, MASTER_PW);
    let (_, a) = confirmed(&pool, &dir).await;

    // A revocation in flight: the Station row is held `FOR UPDATE`.
    let mut revoke = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM stations WHERE id = $1 FOR UPDATE")
        .bind(a)
        .execute(&mut *revoke)
        .await
        .unwrap();
    let fill = tokio::spawn({
        let pool = pool.clone();
        async move { fill::run_due(&pool, &imap, DOMAIN, 10).await }
    });
    // Wait until the fill has read the mailbox and is waiting on a lock.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting > 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the fill never waited"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The revocation goes on: it cancels, which deletes the request. Were
    // the fill holding the request, Postgres would end one of the two with
    // a deadlock error.
    queue::cancel(&mut revoke, a, None, CancelReason::Revoked)
        .await
        .unwrap();
    revoke.commit().await.unwrap();

    let report = fill.await.unwrap().unwrap();
    assert_eq!(
        report,
        FillReport {
            skipped: 1,
            ..FillReport::default()
        }
    );
    assert!(rows(&pool, a).await.is_empty());
    assert!(requests(&pool).await.is_empty());
}
