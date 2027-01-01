//! Pickup of new mail from mailcow (server #107), against the IMAP fake.

use super::*;
use oceanmail_server::mail::pickup::{self, PickupReport};

struct Lab {
    pool: PgPool,
    dir: Dir,
    ca: StationCa,
    fake: FakeImap,
    imap: MailcowImap,
    bob: Uuid,
}

impl Lab {
    /// Bob, with two messages in his INBOX.
    async fn start(pool: PgPool) -> Self {
        let dir = tmpdir();
        let ca = StationCa::init(&dir.0.join("ca")).unwrap();
        let fake = FakeImap::start(MASTER, MASTER_PW).await;
        let imap = imap_client(&fake, &dir.0, MASTER_PW);
        let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
            .await
            .unwrap()
            .id;
        let lab = Self {
            pool,
            dir,
            ca,
            fake,
            imap,
            bob,
        };
        lab.mail(2);
        lab
    }

    async fn station(&self, call_sign: &str) -> Uuid {
        let id = approve(&self.pool, &self.ca, call_sign).await;
        join(&self.pool, id, "bob").await;
        home::confirm(&self.pool, self.bob, call_sign)
            .await
            .unwrap();
        id
    }

    /// `n` more messages for Bob, filed today.
    fn mail(&self, n: usize) {
        for _ in 0..n {
            self.fake
                .add_message(&format!("bob@{DOMAIN}"), b"Subject: x\r\n\r\nx\r\n");
        }
    }

    async fn pickup(&self) -> PickupReport {
        pickup::run_once(&self.pool, &self.imap, DOMAIN)
            .await
            .unwrap()
    }

    async fn fill(&self) -> FillReport {
        fill::run_due(&self.pool, &self.imap, DOMAIN, 10)
            .await
            .unwrap()
    }

    /// Bob's (UIDVALIDITY, highest UID, failures).
    async fn seen(&self) -> Option<(Option<i64>, i64, i32)> {
        sqlx::query_as(
            "SELECT uid_validity, highest_uid, attempts FROM mailcow_folder_state \
             WHERE account_id = $1 AND folder = 'INBOX'",
        )
        .bind(self.bob)
        .fetch_optional(&self.pool)
        .await
        .unwrap()
    }
}

/// `found` new messages of one account, `queued` rows.
fn new(found: usize, queued: u64) -> PickupReport {
    PickupReport {
        read: 1,
        found,
        queued,
        ..PickupReport::default()
    }
}

const BASELINE: PickupReport = PickupReport {
    read: 1,
    found: 0,
    queued: 0,
    baselined: 1,
    failed: 0,
    unreachable: false,
};

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn new_mail_is_queued_once_for_each_active_station(pool: PgPool) {
    let lab = Lab::start(pool).await;
    // Nobody to serve: mailcow is not asked.
    assert_eq!(lab.pickup().await, PickupReport::default());
    assert!(lab.fake.logins().is_empty());

    let a = lab.station("kd7aaa").await;
    let b = lab.station("kd7bbb").await;
    let off = lab.station("kd7off").await;
    stations::set_disabled(&lab.pool, "kd7off", true)
        .await
        .unwrap();

    // The first pass takes the folder as it is. The fills find what is there,
    // and what came in between.
    assert_eq!(lab.pickup().await, BASELINE);
    assert_eq!(lab.seen().await, Some((Some(1), 2, 0)));
    lab.mail(1);
    assert_eq!(lab.fill().await.queued, 6);
    assert_eq!(lab.pickup().await, new(1, 0), "the fills had it already");

    lab.mail(2);
    assert_eq!(lab.pickup().await, new(2, 4));
    for station in [a, b] {
        assert_eq!(rows(&lab.pool, station).await, queued(&[1, 2, 3, 4, 5]));
    }
    assert!(rows(&lab.pool, off).await.is_empty());

    // Nothing twice, also with another process.
    assert_eq!(lab.pickup().await, new(0, 0));
    let imap = imap_client(&lab.fake, &lab.dir.0, MASTER_PW);
    let again = pickup::run_once(&lab.pool, &imap, DOMAIN).await.unwrap();
    assert_eq!(again, new(0, 0));
    assert_eq!(lab.seen().await, Some((Some(1), 5, 0)));

    let commands = lab.fake.commands();
    assert!(
        !commands
            .iter()
            .any(|c| c.contains("BODY") || c.starts_with("SELECT")),
        "a pickup reads no message and changes no flag: {commands:?}"
    );
    let details: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT detail FROM audit_events WHERE action = 'pickup.queued' AND subject = $1 \
         ORDER BY id",
    )
    .bind(lab.bob.to_string())
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(details.len(), 2);
    assert_eq!(details[1]["found"], 2);
    assert_eq!(details[1]["stations"], 2);
    assert_eq!(details[1]["queued"], 4);
}

/// The rows and the highest UID commit together: if the transaction fails,
/// the next pass finds the same mail again.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_pass_that_does_not_commit_is_repeated(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let a = lab.station("kd7aaa").await;
    lab.pickup().await;
    lab.fill().await;
    lab.mail(1);
    for table in [
        "station_delivery_queue",
        "audit_events",
        "mailcow_folder_state",
    ] {
        let event = match table {
            "mailcow_folder_state" => "UPDATE",
            _ => "INSERT",
        };
        for statement in [
            "CREATE OR REPLACE FUNCTION broken() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'crash'; END $$"
                .to_string(),
            format!(
                "CREATE TRIGGER broken BEFORE {event} ON {table} \
                 FOR EACH ROW EXECUTE FUNCTION broken()"
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .execute(&lab.pool)
                .await
                .unwrap();
        }
        pickup::run_once(&lab.pool, &lab.imap, DOMAIN)
            .await
            .unwrap_err();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP TRIGGER broken ON {table}"
        )))
        .execute(&lab.pool)
        .await
        .unwrap();
        assert_eq!(lab.seen().await, Some((Some(1), 2, 0)), "{table}");
        assert_eq!(rows(&lab.pool, a).await, queued(&[1, 2]), "{table}");
    }
    assert_eq!(lab.pickup().await, new(1, 1));
    assert_eq!(rows(&lab.pool, a).await, queued(&[1, 2, 3]));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_renumbered_folder_is_read_again_within_the_window(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let user = format!("bob@{DOMAIN}");
    let old = OffsetDateTime::now_utc().date() - time::Duration::days(40);
    let a = lab.station("kd7aaa").await;
    lab.pickup().await;
    lab.fill().await;
    lab.fake
        .add_message_on(&user, b"Subject: old\r\n\r\nx\r\n", old);
    assert_eq!(lab.pickup().await, new(1, 1), "new, whatever its date");

    lab.fake.set_uid_validity(&user, 7);
    assert_eq!(lab.pickup().await, BASELINE);
    assert_eq!(lab.seen().await, Some((Some(7), 3, 0)));
    assert_eq!(
        lab.fill().await.queued,
        2,
        "only the window, not the old mail"
    );
    let now = rows(&lab.pool, a).await;
    let live: Vec<_> = now
        .iter()
        .filter(|row| row.3 == "queued")
        .map(|row| (row.1, row.2))
        .collect();
    assert_eq!(live, [(7, 1), (7, 2)]);
    let gone = now
        .iter()
        .filter(|row| row.4.as_deref() == Some("renumbered"));
    assert_eq!(gone.map(|row| row.1).collect::<Vec<_>>(), [1, 1, 1]);

    // Back to normal, and the same UIDs under the new number are other mail.
    lab.mail(1);
    assert_eq!(lab.pickup().await, new(1, 1));
}

/// Without an active grant nothing is read, and a later grant starts from
/// its fill and not from all the mail that came in between.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn an_account_without_a_station_is_left_alone(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let a = lab.station("kd7aaa").await;
    lab.pickup().await;
    lab.fill().await;
    home::holder_depart(&lab.pool, lab.bob, "kd7aaa")
        .await
        .unwrap();
    let logins = lab.fake.logins().len();
    let old = OffsetDateTime::now_utc().date() - time::Duration::days(40);
    lab.fake
        .add_message_on(&format!("bob@{DOMAIN}"), b"Subject: old\r\n\r\nx\r\n", old);
    assert_eq!(lab.pickup().await, PickupReport::default());
    assert_eq!(lab.fake.logins().len(), logins);
    assert_eq!(lab.seen().await, None);

    join(&lab.pool, a, "bob").await;
    home::confirm(&lab.pool, lab.bob, "kd7aaa").await.unwrap();
    assert_eq!(lab.pickup().await, BASELINE);
    lab.fill().await;
    assert_eq!(rows(&lab.pool, a).await, queued(&[1, 2]));
}

/// A departure during the pickup waits for its grant lock, and then cancels
/// what the pickup queued.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_departure_during_a_pickup_cancels_its_rows(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let a = lab.station("kd7aaa").await;
    lab.pickup().await;
    lab.fill().await;
    lab.mail(1);
    pause_after_audit(&lab.pool, "pickup.queued").await;
    let (pool, bob) = (lab.pool.clone(), lab.bob);
    let run = tokio::spawn(async move { lab.pickup().await });
    paused(&pool).await;
    home::holder_depart(&pool, bob, "kd7aaa").await.unwrap();
    assert_eq!(run.await.unwrap(), new(1, 1));
    assert_eq!(rows(&pool, a).await, cancelled(&[1, 2, 3], "departed"));
}

/// The Station is being disabled when the pickup queues: the pickup waits for
/// the Station row, then finds it disabled and queues nothing for it.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_pickup_while_a_station_is_disabled_queues_nothing(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let a = lab.station("kd7aaa").await;
    lab.pickup().await;
    lab.fill().await;
    lab.mail(1);
    pause_after_audit(&lab.pool, "station.disabled").await;
    let pool = lab.pool.clone();
    let disabled = tokio::spawn(async move { stations::set_disabled(&pool, "kd7aaa", true).await });
    paused(&lab.pool).await;
    assert_eq!(lab.pickup().await, new(1, 0));
    assert!(disabled.await.unwrap().unwrap());
    assert_eq!(rows(&lab.pool, a).await, queued(&[1, 2]));

    // The fill of the enabled Station finds what the pickup passed over.
    stations::set_disabled(&lab.pool, "kd7aaa", false)
        .await
        .unwrap();
    lab.pickup().await;
    lab.fill().await;
    assert_eq!(rows(&lab.pool, a).await, queued(&[1, 2, 3]));
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_failed_read_waits_and_loses_nothing(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let a = lab.station("kd7aaa").await;
    lab.pickup().await;
    lab.fill().await;
    lab.mail(1);
    let failed = PickupReport {
        failed: 1,
        ..PickupReport::default()
    };
    let wrong = imap_client(&lab.fake, &lab.dir.0, "wrong");
    let report = pickup::run_once(&lab.pool, &wrong, DOMAIN).await.unwrap();
    assert_eq!(report, failed);
    assert_eq!(lab.seen().await, Some((Some(1), 2, 1)));
    // Not due before the backoff is over.
    assert_eq!(lab.pickup().await, PickupReport::default());
    let due = "UPDATE mailcow_folder_state SET next_attempt_at = now()";
    sqlx::query(due).execute(&lab.pool).await.unwrap();
    assert_eq!(lab.pickup().await, new(1, 1));
    assert_eq!(lab.seen().await, Some((Some(1), 3, 0)));
    assert_eq!(rows(&lab.pool, a).await, queued(&[1, 2, 3]));

    // mailcow down: one account shows it, the others are not tried.
    let carol = accounts::create(&lab.pool, "carol", AccountKind::Person, PW)
        .await
        .unwrap()
        .id;
    join(&lab.pool, a, "carol").await;
    home::confirm(&lab.pool, carol, "kd7aaa").await.unwrap();
    let Lab {
        pool,
        fake,
        imap,
        bob,
        ..
    } = lab;
    drop(fake);
    let report = pickup::run_once(&pool, &imap, DOMAIN).await.unwrap();
    assert_eq!(
        report,
        PickupReport {
            unreachable: true,
            ..failed
        }
    );
    let tried: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailcow_folder_state WHERE attempts > 0")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tried, 1, "the second account is left for a later pass");

    // The fills stop at the first sign of it too (Codex on #177): two are
    // due, one is tried.
    sqlx::query("UPDATE station_fill_requests SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO station_fill_requests (account_id, station_id) VALUES ($1, $2), ($3, $2) \
         ON CONFLICT (account_id, station_id) DO UPDATE SET next_attempt_at = now()",
    )
    .bind(bob)
    .bind(a)
    .bind(carol)
    .execute(&pool)
    .await
    .unwrap();
    let filled = fill::run_due(&pool, &imap, DOMAIN, 10).await.unwrap();
    assert_eq!(
        filled,
        FillReport {
            failed: 1,
            unreachable: true,
            ..FillReport::default()
        }
    );
    let tried: i64 =
        sqlx::query_scalar("SELECT count(*) FROM station_fill_requests WHERE attempts > 0")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tried, 1);
}

/// The task that `serve` runs does both the pickup and the fills, and ends
/// when it is told to.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_poll_task_queues_mail_until_it_is_stopped(pool: PgPool) {
    let lab = Lab::start(pool).await;
    let a = lab.station("kd7aaa").await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(pickup::run_periodically(
        lab.pool.clone(),
        imap_client(&lab.fake, &lab.dir.0, MASTER_PW),
        DOMAIN.into(),
        Duration::from_millis(50),
        stopped,
    ));
    for expected in [&[1, 2][..], &[1, 2, 3]] {
        for tries in 0.. {
            if rows(&lab.pool, a).await == queued(expected) {
                break;
            }
            assert!(tries < 200, "{expected:?} never queued");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        lab.mail(1);
    }
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("stops")
        .unwrap();
}
