//! The Station delivery queue follows grant changes (ADR-015, server #26).

use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::home::store::{self as home, EventKind};
use oceanmail_server::mail::store as mail;
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::store as stations;
use rcgen::{CertificateParams, KeyPair};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";

struct Ca {
    ca: StationCa,
    dir: std::path::PathBuf,
}

impl Drop for Ca {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ca() -> Ca {
    let dir = std::env::temp_dir().join(format!("om-queue-ca-{}", Uuid::new_v4()));
    Ca {
        ca: StationCa::init(&dir).unwrap(),
        dir,
    }
}

/// Register and approve a Station (or new hardware for an existing one).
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

/// Joined and confirmed: an active grant.
async fn grant(pool: &PgPool, station_id: Uuid, account: &str, account_id: Uuid, call_sign: &str) {
    let at = OffsetDateTime::now_utc();
    home::station_event(
        pool,
        station_id,
        Uuid::new_v4(),
        account,
        EventKind::Joined,
        at,
    )
    .await
    .unwrap();
    home::confirm(pool, account_id, call_sign).await.unwrap();
}

async fn deliver(pool: &PgPool, account_id: Uuid, n: usize) -> Vec<Uuid> {
    let mut ids = Vec::new();
    for i in 0..n {
        let raw = format!("Subject: {i}\r\n\r\nbody {i}\r\n");
        ids.push(
            mail::deliver_inbound(
                pool,
                &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
                account_id,
                "a@example.org",
                "bob@x",
                raw.as_bytes(),
            )
            .await
            .unwrap(),
        );
    }
    ids
}

/// (status, cancel_reason) per message, for one Station, oldest first.
async fn queue(pool: &PgPool, station_id: Uuid) -> Vec<(Uuid, String, Option<String>)> {
    sqlx::query_as(
        "SELECT q.message_id, q.status, q.cancel_reason FROM station_delivery_queue q \
         JOIN mailbox_messages m ON m.id = q.message_id \
         WHERE q.station_id = $1 ORDER BY m.received_at, m.id",
    )
    .bind(station_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn statuses(q: &[(Uuid, String, Option<String>)]) -> Vec<(&str, Option<&str>)> {
    q.iter()
        .map(|(_, s, r)| (s.as_str(), r.as_deref()))
        .collect()
}

async fn age(pool: &PgPool, id: Uuid, days: i64) {
    sqlx::query("UPDATE mailbox_messages SET received_at = now() - make_interval(days => $2::int) WHERE id = $1")
        .bind(id)
        .bind(days as i32)
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn departure_cancels_and_a_new_confirmation_fills_the_window(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let b = approve(&pool, &ca.ca, "kd7bbb").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    grant(&pool, a, "carol", carol, "kd7aaa").await;

    // Mail before Station B exists for Bob: one old, two recent.
    let ids = deliver(&pool, bob, 3).await;
    age(&pool, ids[0], 30).await;
    deliver(&pool, carol, 1).await;
    assert_eq!(queue(&pool, a).await.len(), 4);
    assert!(queue(&pool, b).await.is_empty());

    // Bob joins B: pending queues nothing; confirming fills the 14-day window.
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, b, Uuid::new_v4(), "bob", EventKind::Joined, at)
        .await
        .unwrap();
    assert!(
        queue(&pool, b).await.is_empty(),
        "pending grant: nothing yet"
    );
    home::confirm(&pool, bob, "kd7bbb").await.unwrap();
    let qb = queue(&pool, b).await;
    assert_eq!(
        qb.iter().map(|r| r.0).collect::<Vec<_>>(),
        ids[1..],
        "the recent two, not the 30-day-old one"
    );
    // Confirming again changes nothing.
    home::confirm(&pool, bob, "kd7bbb").await.unwrap();
    assert_eq!(queue(&pool, b).await.len(), 2);

    // Bob departs A (holder): his rows at A are cancelled, Carol's stay.
    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    let qa = queue(&pool, a).await;
    let bob_rows: Vec<_> = qa.iter().filter(|r| ids.contains(&r.0)).collect();
    assert_eq!(bob_rows.len(), 3);
    assert!(
        bob_rows
            .iter()
            .all(|r| r.1 == "cancelled" && r.2.as_deref() == Some("departed"))
    );
    assert!(
        qa.iter()
            .filter(|r| !ids.contains(&r.0))
            .all(|r| r.1 == "queued")
    );
    // The holder's list no longer names A for those messages.
    let listed = mail::list(
        &pool,
        &oceanmail_server::mail::crypto::MailKey::from_bytes([7; 32]),
        bob,
        10,
    )
    .await
    .unwrap();
    for m in &listed {
        let want: &[&str] = if m.id == ids[0] { &[] } else { &["kd7bbb"] };
        assert_eq!(m.queued_for, want, "{listed:?}");
    }
    // New mail goes to B only, the delivery set.
    assert_eq!(
        home::delivery_stations(&pool, bob).await.unwrap(),
        ["kd7bbb"]
    );
    deliver(&pool, bob, 1).await;
    assert_eq!(queue(&pool, a).await.len(), 4);
    assert_eq!(queue(&pool, b).await.len(), 3);

    // A Station-sent departure from B cancels there too.
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, b, Uuid::new_v4(), "bob", EventKind::Departed, at)
        .await
        .unwrap();
    assert!(
        statuses(&queue(&pool, b).await)
            .iter()
            .all(|s| *s == ("cancelled", Some("departed")))
    );

    // Rejoining A and confirming queues the window again, reusing the
    // cancelled rows (the old message stays out).
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, a, Uuid::new_v4(), "bob", EventKind::Joined, at)
        .await
        .unwrap();
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    let qa = queue(&pool, a).await;
    let state = |id: Uuid| {
        qa.iter()
            .find(|r| r.0 == id)
            .map(|r| (r.1.as_str(), r.2.as_deref()))
    };
    assert_eq!(
        state(ids[0]),
        Some(("cancelled", Some("departed"))),
        "outside the window"
    );
    assert_eq!(state(ids[1]), Some(("queued", None)));
    assert_eq!(state(ids[2]), Some(("queued", None)));
    // Those two, the one Bob received while only at B, and Carol's.
    assert_eq!(qa.iter().filter(|r| r.1 == "queued").count(), 4, "{qa:?}");
    let queued: i64 = sqlx::query_scalar(
        "SELECT (detail->>'queued')::bigint FROM audit_events \
         WHERE action = 'grant.confirmed' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(queued, 3);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn revocation_cancels_and_new_hardware_refills(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let b = approve(&pool, &ca.ca, "kd7bbb").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    grant(&pool, b, "bob", bob, "kd7bbb").await;
    let ids = deliver(&pool, bob, 2).await;
    age(&pool, ids[0], 30).await;

    assert_eq!(stations::revoke(&pool, "kd7aaa").await.unwrap(), 1);
    assert_eq!(
        statuses(&queue(&pool, a).await),
        [
            ("cancelled", Some("revoked")),
            ("cancelled", Some("revoked"))
        ]
    );
    assert!(
        statuses(&queue(&pool, b).await)
            .iter()
            .all(|s| s.0 == "queued")
    );

    // New hardware for A: the recent message is queued again, the old one not.
    assert_eq!(approve(&pool, &ca.ca, "kd7aaa").await, a);
    assert_eq!(
        statuses(&queue(&pool, a).await),
        [("cancelled", Some("revoked")), ("queued", None)]
    );

    // A disabled Station is not filled.
    sqlx::query("UPDATE stations SET disabled_at = now() WHERE id = $1")
        .bind(b)
        .execute(&pool)
        .await
        .unwrap();
    home::holder_depart(&pool, bob, "kd7bbb").await.unwrap();
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, b, Uuid::new_v4(), "bob", EventKind::Joined, at)
        .await
        .unwrap();
    home::confirm(&pool, bob, "kd7bbb").await.unwrap();
    assert!(
        statuses(&queue(&pool, b).await)
            .iter()
            .all(|s| s.0 == "cancelled")
    );
}

/// Make the transaction that writes the audit event `action` sleep right
/// after it, before it commits: a window in which another transaction runs.
async fn pause_after_audit(pool: &PgPool, action: &str) {
    sqlx::query(
        "CREATE FUNCTION test_pause() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_sleep(1); RETURN NEW; END $$",
    )
    .execute(pool)
    .await
    .unwrap();
    let trigger = match action {
        "inbound.accepted" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'inbound.accepted') EXECUTE FUNCTION test_pause()"
        }
        "grant.confirmed" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'grant.confirmed') EXECUTE FUNCTION test_pause()"
        }
        "station.enabled" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'station.enabled') EXECUTE FUNCTION test_pause()"
        }
        "grant.departed_by_holder" => {
            "CREATE TRIGGER test_pause AFTER INSERT ON audit_events FOR EACH ROW \
             WHEN (NEW.action = 'grant.departed_by_holder') EXECUTE FUNCTION test_pause()"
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
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no transaction reached the pause");
}

/// Forgejo server #33: mail that arrives while the account holder confirms
/// a join still reaches the Station queue, whichever transaction commits
/// first. Before, the delivery could see the grant as pending while the
/// confirmation's fill could not see the message yet, and both committed.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mail_during_confirmation_is_queued_when_delivery_commits_last(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, a, Uuid::new_v4(), "bob", EventKind::Joined, at)
        .await
        .unwrap();

    // The delivery has inserted the message and found no active grant, and
    // has not committed yet, when the holder confirms.
    pause_after_audit(&pool, "inbound.accepted").await;
    let delivery = {
        let pool = pool.clone();
        tokio::spawn(async move { deliver(&pool, bob, 1).await })
    };
    paused(&pool).await;
    home::confirm(&pool, bob, "kd7aaa").await.unwrap();
    let ids = delivery.await.unwrap();

    let q = queue(&pool, a).await;
    assert_eq!(q.len(), 1, "the message is queued for the Station");
    assert_eq!((q[0].0, q[0].1.as_str()), (ids[0], "queued"));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mail_during_confirmation_is_queued_when_confirmation_commits_last(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, a, Uuid::new_v4(), "bob", EventKind::Joined, at)
        .await
        .unwrap();

    // The confirmation has activated the grant and filled the queue, and
    // has not committed yet, when the mail arrives.
    pause_after_audit(&pool, "grant.confirmed").await;
    let confirmation = {
        let pool = pool.clone();
        tokio::spawn(async move { home::confirm(&pool, bob, "kd7aaa").await })
    };
    paused(&pool).await;
    let ids = deliver(&pool, bob, 1).await;
    confirmation.await.unwrap().unwrap();

    let q = queue(&pool, a).await;
    assert_eq!(q.len(), 1, "the message is queued for the Station");
    assert_eq!((q[0].0, q[0].1.as_str()), (ids[0], "queued"));
}

async fn enabled_queued(pool: &PgPool, station_id: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar(
        "SELECT detail->'queued' FROM audit_events \
         WHERE action = 'station.enabled' AND subject = $1 ORDER BY id",
    )
    .bind(station_id.to_string())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Server #130: mail received while a Station was disabled is queued for it
/// when it is enabled again, within its fill window, and the audit event
/// says how many rows were queued.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn enabling_a_station_queues_the_mail_it_missed(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    grant(&pool, a, "carol", carol, "kd7aaa").await;
    let before = deliver(&pool, bob, 1).await;

    assert!(stations::set_disabled(&pool, "kd7aaa", true).await.unwrap());
    let missed = deliver(&pool, bob, 2).await;
    let carols = deliver(&pool, carol, 1).await;
    // Older than the 14-day fill window: not queued on enable.
    age(&pool, missed[0], 30).await;
    assert_eq!(queue(&pool, a).await.len(), 1, "skipped while disabled");

    assert!(
        stations::set_disabled(&pool, "kd7aaa", false)
            .await
            .unwrap()
    );
    let mut q: Vec<(Uuid, String)> = queue(&pool, a)
        .await
        .into_iter()
        .map(|(id, s, _)| (id, s))
        .collect();
    q.sort();
    let mut want = vec![
        (before[0], "queued".to_string()),
        (missed[1], "queued".to_string()),
        (carols[0], "queued".to_string()),
    ];
    want.sort();
    assert_eq!(q, want);
    assert_eq!(enabled_queued(&pool, a).await, [serde_json::json!(2)]);

    // Enabling an enabled Station changes nothing and audits nothing.
    assert!(
        !stations::set_disabled(&pool, "kd7aaa", false)
            .await
            .unwrap()
    );
    assert_eq!(queue(&pool, a).await.len(), 3);
    assert_eq!(enabled_queued(&pool, a).await.len(), 1);
}

/// Server #130: mail that arrives while the Station is enabled is queued,
/// whichever transaction commits first. The delivery has filed the message
/// and seen the Station disabled, and has not committed, when the operator
/// enables it: the enable waits for it and its fill sees the message.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mail_during_enable_is_queued_when_delivery_commits_last(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    assert!(stations::set_disabled(&pool, "kd7aaa", true).await.unwrap());

    pause_after_audit(&pool, "inbound.accepted").await;
    let delivery = {
        let pool = pool.clone();
        tokio::spawn(async move { deliver(&pool, bob, 1).await })
    };
    paused(&pool).await;
    assert!(
        stations::set_disabled(&pool, "kd7aaa", false)
            .await
            .unwrap()
    );
    let ids = delivery.await.unwrap();

    let q = queue(&pool, a).await;
    assert_eq!(q.len(), 1, "the message is queued for the Station");
    assert_eq!((q[0].0, q[0].1.as_str()), (ids[0], "queued"));
    assert_eq!(enabled_queued(&pool, a).await, [serde_json::json!(1)]);
}

/// The enable has filled the queue and has not committed when the mail
/// arrives: the delivery waits for it and then sees the Station enabled.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mail_during_enable_is_queued_when_enable_commits_last(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    assert!(stations::set_disabled(&pool, "kd7aaa", true).await.unwrap());

    pause_after_audit(&pool, "station.enabled").await;
    let enable = {
        let pool = pool.clone();
        tokio::spawn(async move { stations::set_disabled(&pool, "kd7aaa", false).await })
    };
    paused(&pool).await;
    let ids = deliver(&pool, bob, 1).await;
    assert!(enable.await.unwrap().unwrap());

    let q = queue(&pool, a).await;
    assert_eq!(q.len(), 1, "the message is queued for the Station");
    assert_eq!((q[0].0, q[0].1.as_str()), (ids[0], "queued"));
    assert_eq!(enabled_queued(&pool, a).await, [serde_json::json!(0)]);
}

/// A holder confirms a join while the Station is enabled. The confirmation
/// has activated the grant and found the Station disabled, so its own fill
/// queued nothing, and has not committed: the enable waits for it and its
/// fill sees the new grant.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mail_is_queued_when_a_confirmation_runs_during_enable(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let at = OffsetDateTime::now_utc();
    home::station_event(&pool, a, Uuid::new_v4(), "bob", EventKind::Joined, at)
        .await
        .unwrap();
    assert!(stations::set_disabled(&pool, "kd7aaa", true).await.unwrap());
    let ids = deliver(&pool, bob, 1).await;

    pause_after_audit(&pool, "grant.confirmed").await;
    let confirmation = {
        let pool = pool.clone();
        tokio::spawn(async move { home::confirm(&pool, bob, "kd7aaa").await })
    };
    paused(&pool).await;
    assert!(
        stations::set_disabled(&pool, "kd7aaa", false)
            .await
            .unwrap()
    );
    confirmation.await.unwrap().unwrap();

    let q = queue(&pool, a).await;
    assert_eq!(q.len(), 1, "the message is queued for the Station");
    assert_eq!((q[0].0, q[0].1.as_str()), (ids[0], "queued"));
    assert_eq!(enabled_queued(&pool, a).await, [serde_json::json!(1)]);
}

/// Server #132 (Codex review): a holder who leaves while the Station is
/// enabled ends with no queued mail there, whichever commits first. Here the
/// departure has cancelled the queue and not committed when the enable runs.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn departure_during_enable_is_not_refilled_when_departure_commits_last(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    deliver(&pool, bob, 1).await;
    assert!(stations::set_disabled(&pool, "kd7aaa", true).await.unwrap());
    deliver(&pool, bob, 1).await;

    pause_after_audit(&pool, "grant.departed_by_holder").await;
    let departure = {
        let pool = pool.clone();
        tokio::spawn(async move { home::holder_depart(&pool, bob, "kd7aaa").await })
    };
    paused(&pool).await;
    assert!(
        stations::set_disabled(&pool, "kd7aaa", false)
            .await
            .unwrap()
    );
    departure.await.unwrap().unwrap();

    assert!(
        statuses(&queue(&pool, a).await)
            .iter()
            .all(|s| *s == ("cancelled", Some("departed"))),
        "{:?}",
        queue(&pool, a).await
    );
    assert_eq!(enabled_queued(&pool, a).await, [serde_json::json!(0)]);
}

/// The enable has filled the queue and not committed when the holder
/// leaves: the departure waits for it and cancels what it queued.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn departure_during_enable_cancels_the_fill_when_enable_commits_first(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    assert!(stations::set_disabled(&pool, "kd7aaa", true).await.unwrap());
    deliver(&pool, bob, 2).await;

    pause_after_audit(&pool, "station.enabled").await;
    let enable = {
        let pool = pool.clone();
        tokio::spawn(async move { stations::set_disabled(&pool, "kd7aaa", false).await })
    };
    paused(&pool).await;
    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    assert!(enable.await.unwrap().unwrap());

    assert_eq!(enabled_queued(&pool, a).await, [serde_json::json!(2)]);
    assert_eq!(
        statuses(&queue(&pool, a).await),
        [
            ("cancelled", Some("departed")),
            ("cancelled", Some("departed"))
        ]
    );
}

/// Wait until some other session is blocked on a row lock.
async fn wait_for_lock_waiter(pool: &PgPool) {
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE wait_event_type = 'Lock' AND pid <> pg_backend_pid()",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no session ever waited on a lock");
}

async fn purge_events(pool: &PgPool) -> Vec<(Option<String>, serde_json::Value)> {
    sqlx::query_as(
        "SELECT subject, detail FROM audit_events \
         WHERE domain = 'mail' AND action = 'message.purged' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Server #108, part 1: a purge that deletes a message while a grant
/// confirmation fills the queue does not roll the confirmation back. The
/// fill waits for the purge, then skips the deleted message; before the fix
/// its insert failed the queue foreign key and the confirmation failed.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_purge_racing_a_confirmation_does_not_roll_it_back(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let ids = deliver(&pool, bob, 2).await;
    home::station_event(
        &pool,
        a,
        Uuid::new_v4(),
        "bob",
        EventKind::Joined,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();

    // A purge has deleted the first message and not yet committed.
    let mut purge = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM mailbox_messages WHERE id = $1")
        .bind(ids[0])
        .execute(&mut *purge)
        .await
        .unwrap();

    // The confirmation's fill selects the account's mail meanwhile.
    let confirm = tokio::spawn({
        let pool = pool.clone();
        async move { home::confirm(&pool, bob, "kd7aaa").await }
    });
    wait_for_lock_waiter(&pool).await;
    purge.commit().await.unwrap();

    confirm
        .await
        .unwrap()
        .expect("the confirmation survives the purge");
    let q = queue(&pool, a).await;
    assert_eq!(q.len(), 1, "only the message that still exists is queued");
    assert_eq!((q[0].0, q[0].1.as_str()), (ids[1], "queued"));
    let status: String = sqlx::query_scalar(
        "SELECT status FROM account_station_grants WHERE account_id = $1 AND station_id = $2",
    )
    .bind(bob)
    .bind(a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "active");
}

/// The other order: a fill that holds the message makes the purge skip it
/// for that pass, and a later pass removes it with the new queue row on
/// record.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_purge_skips_a_message_a_fill_holds(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let ids = deliver(&pool, bob, 1).await;
    mail::flag_delete(&pool, bob, ids[0])
        .await
        .unwrap()
        .unwrap();
    let later = OffsetDateTime::now_utc() + time::Duration::days(365);

    let mut fill = pool.begin().await.unwrap();
    assert_eq!(
        oceanmail_server::mail::queue::fill(&mut fill, bob, a)
            .await
            .unwrap(),
        1
    );
    let purged = mail::purge_flagged(&pool, time::Duration::days(1), later, 10)
        .await
        .unwrap();
    assert_eq!(purged, 0, "the message is locked by the fill");
    fill.commit().await.unwrap();

    let purged = mail::purge_flagged(&pool, time::Duration::days(1), later, 10)
        .await
        .unwrap();
    assert_eq!(purged, 1);
    let events = purge_events(&pool).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1["deliveries"][0]["station_id"], a.to_string());
    assert_eq!(events[0].1["deliveries"][0]["status"], "queued");
}

/// Server #108, part 2: the purge event keeps each Station delivery that
/// the delete cascades away, with the cancellation reason and time.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_purge_event_records_the_station_deliveries(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let b = approve(&pool, &ca.ca, "kd7bbb").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    grant(&pool, b, "bob", bob, "kd7bbb").await;
    let ids = deliver(&pool, bob, 2).await;
    home::station_event(
        &pool,
        b,
        Uuid::new_v4(),
        "bob",
        EventKind::Departed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let cancelled_at: OffsetDateTime = sqlx::query_scalar(
        "SELECT cancelled_at FROM station_delivery_queue WHERE message_id = $1 AND station_id = $2",
    )
    .bind(ids[0])
    .bind(b)
    .fetch_one(&pool)
    .await
    .unwrap();

    mail::flag_delete(&pool, bob, ids[0])
        .await
        .unwrap()
        .unwrap();
    let later = OffsetDateTime::now_utc() + time::Duration::days(365);
    let purged = mail::purge_flagged(&pool, time::Duration::days(1), later, 10)
        .await
        .unwrap();
    assert_eq!(purged, 1);

    let events = purge_events(&pool).await;
    assert_eq!(events.len(), 1);
    let (subject, detail) = &events[0];
    assert_eq!(subject.as_deref(), Some(ids[0].to_string().as_str()));
    assert_eq!(detail["account_id"], bob.to_string());
    let mut want = vec![
        serde_json::json!({
            "station_id": a, "status": "queued",
            "cancel_reason": null, "cancelled_at": null,
        }),
        serde_json::json!({
            "station_id": b, "status": "cancelled",
            "cancel_reason": "departed", "cancelled_at": cancelled_at.unix_timestamp(),
        }),
    ];
    want.sort_by_key(|d| d["station_id"].as_str().unwrap().to_string());
    assert_eq!(detail["deliveries"], serde_json::Value::Array(want));

    // The other message and its queue rows are untouched.
    assert_eq!(queue(&pool, a).await.len(), 1);
    assert_eq!(queue(&pool, b).await.len(), 1);
    assert_eq!(queue(&pool, a).await[0].0, ids[1]);
}

/// Server #106: a confirmation and a Station notice for the same grant take
/// their locks in one order (Station, then grant). With the grant first, the
/// confirmation's fill request waited for the Station the notice held, and
/// the notice for the grant the confirmation held: PostgreSQL aborted one.
/// No mail is needed for that; the account here has none.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_confirmation_and_a_notice_for_the_same_grant_do_not_deadlock(pool: PgPool) {
    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let notice = |kind| {
        let pool = pool.clone();
        let at = OffsetDateTime::now_utc();
        async move { home::station_event(&pool, a, Uuid::new_v4(), "bob", kind, at).await }
    };
    notice(EventKind::Joined).await.unwrap();

    // Hold the grant until both wait: the confirmation first, then the
    // notice, so that the confirmation gets the grant before it.
    let mut hold = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM account_station_grants WHERE account_id = $1 FOR UPDATE")
        .bind(bob)
        .execute(&mut *hold)
        .await
        .unwrap();
    let confirm = tokio::spawn({
        let pool = pool.clone();
        async move { home::confirm(&pool, bob, "kd7aaa").await }
    });
    wait_for_lock_waiters(&pool, 1).await;
    let depart = tokio::spawn(notice(EventKind::Departed));
    wait_for_lock_waiters(&pool, 2).await;
    hold.commit().await.unwrap();

    confirm.await.unwrap().expect("the confirmation commits");
    assert_eq!(depart.await.unwrap().unwrap(), home::EventResult::Departed);
    let (status, confirmed): (String, bool) = sqlx::query_as(
        "SELECT status, confirmed_at IS NOT NULL FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2",
    )
    .bind(bob)
    .bind(a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((status.as_str(), confirmed), ("departed", true));
}

/// Until `n` sessions of this test's database wait on a lock.
async fn wait_for_lock_waiters(pool: &PgPool, n: i64) {
    for _ in 0..200 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{n} sessions never waited on a lock");
}

/// `oceanmail-server home depart` (server #161): the operator ends a grant
/// the way the holder does, the account's queue at that Station is
/// cancelled, and the audit event says the operator did it.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn operator_departure_cancels_like_the_holders(pool: PgPool) {
    use oceanmail_server::home::store::HomeError;

    let ca = ca();
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let carol = accounts::create(&pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    let a = approve(&pool, &ca.ca, "kd7aaa").await;
    let b = approve(&pool, &ca.ca, "kd7bbb").await;
    grant(&pool, a, "bob", bob, "kd7aaa").await;
    grant(&pool, b, "bob", bob, "kd7bbb").await;
    grant(&pool, a, "carol", carol, "kd7aaa").await;
    let ids = deliver(&pool, bob, 2).await;
    deliver(&pool, carol, 1).await;

    // Names as an operator types them: case and spaces do not matter.
    home::operator_depart(&pool, " BOB ", "KD7AAA")
        .await
        .unwrap();
    let qa = queue(&pool, a).await;
    assert!(
        qa.iter()
            .filter(|r| ids.contains(&r.0))
            .all(|r| r.1 == "cancelled" && r.2.as_deref() == Some("departed"))
    );
    assert!(
        qa.iter()
            .filter(|r| !ids.contains(&r.0))
            .all(|r| r.1 == "queued"),
        "Carol's row stays"
    );
    assert_eq!(
        statuses(&queue(&pool, b).await),
        [("queued", None), ("queued", None)],
        "the other Station's grant is untouched"
    );
    assert_eq!(
        home::delivery_stations(&pool, bob).await.unwrap(),
        ["kd7bbb"]
    );

    let (subject, detail): (Option<String>, serde_json::Value) = sqlx::query_as(
        "SELECT subject, detail FROM audit_events \
         WHERE domain = 'home' AND action = 'grant.departed_by_operator'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(subject, Some(bob.to_string()));
    assert_eq!(detail, serde_json::json!({ "station_id": a }));

    // Refusals change nothing.
    assert!(matches!(
        home::operator_depart(&pool, "bob", "kd7aaa").await,
        Err(HomeError::NoGrant)
    ));
    assert!(matches!(
        home::operator_depart(&pool, "nobody", "kd7aaa").await,
        Err(HomeError::NoAccount)
    ));
    assert!(matches!(
        home::operator_depart(&pool, "not a name!", "kd7aaa").await,
        Err(HomeError::NoAccount)
    ));
    assert!(matches!(
        home::operator_depart(&pool, "bob", "n0call").await,
        Err(HomeError::NoStation)
    ));
    let operator_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'grant.departed_by_operator'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(operator_events, 1);

    // A disabled account keeps its grants, and the operator can still end them.
    accounts::disable(&pool, "carol").await.unwrap();
    assert_eq!(
        home::delivery_stations(&pool, carol).await.unwrap(),
        ["kd7aaa"]
    );
    home::operator_depart(&pool, "carol", "kd7aaa")
        .await
        .unwrap();
    assert!(
        home::delivery_stations(&pool, carol)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        queue(&pool, a).await.iter().all(|r| r.1 == "cancelled"),
        "Carol's row is cancelled too"
    );
}
