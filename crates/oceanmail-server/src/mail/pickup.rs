//! Pickup of new mail from the mailcow mailboxes (server #107).
//!
//! mailcow files a message first; the Wharf then finds it over IMAP and
//! queues it for the account's Stations (SYNC.md open question 3). So the
//! copy that is never deleted always exists before any Station hears of the
//! mail. INBOX only in this step.
//!
//! [`run_once`] reads the INBOX of every account with an active grant on an
//! enabled Station, as the master user, and queues the messages above the
//! highest UID seen (`mailcow_folder_state`), one row per Station. The IMAP
//! read runs outside any transaction. One transaction then queues the rows
//! and moves the highest UID, so a crash before its commit repeats the read
//! and never skips mail. It takes the locks of [`super::fill`], in the same
//! order: the Station rows, the grants, then the queue.
//!
//! **First read, and a changed `UIDVALIDITY`.** There is no highest UID to
//! compare with. The pass takes the folder as it is now, and asks for a fill
//! ([`super::queue::fill`]) for each Station. The fill reads the folder after
//! this commit, so mail filed in between is in it. Rows with the former
//! `UIDVALIDITY` name messages that can't be fetched any more, and are
//! cancelled as `renumbered`. A Station may then be offered mail again that it
//! holds; it knows it by its content.
//!
//! **A grant that becomes active** asks for a fill of its own, which reads the
//! folder after the grant's commit. So it does not matter whether a pass that
//! runs meanwhile sees the grant. Without an active grant the account is not
//! read and its state is dropped: a later grant starts from its fill, not from
//! everything filed in between.
//!
//! A failed read is retried with the backoff of [`super::fill`]. If mailcow
//! doesn't answer at all, the pass ends there and does no fills, so that a
//! mailcow that is down does not cost one timeout for every account or fill
//! request. The fills stop the same way. Logs carry ids and an error
//! kind, never the mailbox address.

use std::time::Duration;

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::fill::{self, FOLDER, backoff_secs, error_kind};
use super::queue;
use crate::audit;
use crate::mailcow::imap::{ImapError, MailcowImap};

/// Fill requests done after each pass of [`run_periodically`].
const FILLS_PER_PASS: i64 = 100;

/// What one [`run_once`] pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PickupReport {
    /// Accounts read, with or without new mail.
    pub read: usize,
    /// New messages found.
    pub found: usize,
    /// Rows queued: one per message and Station.
    pub queued: u64,
    /// Accounts read for the first time or after a `UIDVALIDITY` change.
    pub baselined: usize,
    /// Accounts whose read failed; they are retried later.
    pub failed: usize,
    /// mailcow did not answer, so the pass ended there, and
    /// [`run_periodically`] does no fills after it.
    pub unreachable: bool,
}

/// What the last pass saw of an account's folder.
struct Seen {
    account_id: Uuid,
    account: String,
    uid_validity: Option<i64>,
    highest_uid: i64,
    attempts: i32,
}

/// What this pass found.
enum Found {
    /// Take the folder as it is: its highest UID.
    Baseline(u32),
    /// UIDs above the highest one seen, ascending.
    New(Vec<u32>),
}

/// Poll every `interval` until `stop`, and do the due fills after each pass.
pub async fn run_periodically(
    db: PgPool,
    imap: MailcowImap,
    mail_domain: String,
    interval: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.wait_for(|v| *v) => return,
            _ = ticks.tick() => {}
        }
        let pass = async {
            let picked = run_once(&db, &imap, &mail_domain).await?;
            // mailcow is down: the fills would only time out one by one.
            let filled = if picked.unreachable {
                fill::FillReport::default()
            } else {
                fill::run_due(&db, &imap, &mail_domain, FILLS_PER_PASS).await?
            };
            Ok::<_, sqlx::Error>((picked, filled))
        };
        // A pass cut off at any point repeats what it had not committed.
        let done = tokio::select! {
            _ = stop.wait_for(|v| *v) => return,
            done = pass => done,
        };
        match done {
            Ok((picked, filled)) if picked.queued + filled.queued > 0 => tracing::info!(
                messages = picked.found,
                queued = picked.queued,
                filled = filled.queued,
                "new mail queued for Stations"
            ),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "mail pickup failed; will retry"),
        }
    }
}

/// Read every account that is due, once.
pub async fn run_once(
    db: &PgPool,
    imap: &MailcowImap,
    mail_domain: &str,
) -> Result<PickupReport, sqlx::Error> {
    follow_grants(db).await?;
    let due: Vec<(Uuid, String, Option<i64>, i64, i32)> = sqlx::query_as(
        "SELECT f.account_id, a.name, f.uid_validity, f.highest_uid, f.attempts \
         FROM mailcow_folder_state f JOIN accounts a ON a.id = f.account_id \
         WHERE f.folder = $1 AND f.next_attempt_at <= now() \
         ORDER BY f.next_attempt_at, f.account_id",
    )
    .bind(FOLDER)
    .fetch_all(db)
    .await?;
    let mut report = PickupReport::default();
    for (account_id, account, uid_validity, highest_uid, attempts) in due {
        let seen = Seen {
            account_id,
            account,
            uid_validity,
            highest_uid,
            attempts,
        };
        let owner = format!("{}@{mail_domain}", seen.account);
        match read(imap, &owner, &seen).await {
            Ok((uid_validity, found)) => {
                report.read += 1;
                match &found {
                    Found::Baseline(_) => report.baselined += 1,
                    Found::New(uids) => report.found += uids.len(),
                }
                report.queued += store(db, &seen, uid_validity, &found).await?;
            }
            Err(e) => {
                report.failed += 1;
                tracing::warn!(
                    account_id = %seen.account_id,
                    error = error_kind(&e),
                    attempts = seen.attempts + 1,
                    "mail pickup from mailcow failed; will retry"
                );
                retry_later(db, &seen).await?;
                if fill::unreachable(&e) {
                    report.unreachable = true;
                    break;
                }
            }
        }
    }
    Ok(report)
}

/// Keep a state row for each account with an active grant on an enabled
/// Station, and for no other.
async fn follow_grants(db: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM mailcow_folder_state f WHERE NOT EXISTS ( \
           SELECT 1 FROM account_station_grants g JOIN stations s ON s.id = g.station_id \
           WHERE g.account_id = f.account_id AND g.status = 'active' AND s.disabled_at IS NULL)",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "INSERT INTO mailcow_folder_state (account_id, folder) \
         SELECT DISTINCT g.account_id, $1 \
         FROM account_station_grants g JOIN stations s ON s.id = g.station_id \
         WHERE g.status = 'active' AND s.disabled_at IS NULL ON CONFLICT DO NOTHING",
    )
    .bind(FOLDER)
    .execute(db)
    .await?;
    Ok(())
}

/// The folder's `UIDVALIDITY`, and what is new in it.
async fn read(imap: &MailcowImap, owner: &str, seen: &Seen) -> Result<(u32, Found), ImapError> {
    let mut session = imap.open(owner).await?;
    let status = session.examine(FOLDER).await?;
    let found = if seen.uid_validity == Some(i64::from(status.uid_validity)) {
        let highest = u32::try_from(seen.highest_uid).unwrap_or(u32::MAX);
        Found::New(session.uids_above(highest).await?)
    } else {
        Found::Baseline(session.highest_uid().await?)
    };
    // The answer is complete; a failed LOGOUT does not undo it.
    let _ = session.logout().await;
    Ok((status.uid_validity, found))
}

/// Queue what was found and move the highest UID, together. Returns the rows
/// queued.
async fn store(
    db: &PgPool,
    seen: &Seen,
    uid_validity: u32,
    found: &Found,
) -> Result<u64, sqlx::Error> {
    let mut tx = db.begin().await?;
    // Nothing new changes nothing, except after failures.
    if matches!(found, Found::New(uids) if uids.is_empty()) {
        if seen.attempts > 0 {
            advance(&mut tx, seen, uid_validity, seen.highest_uid).await?;
            tx.commit().await?;
        }
        return Ok(0);
    }
    let stations = lock_stations(&mut tx, seen.account_id).await?;
    let (queued, highest) = match found {
        Found::New(uids) => {
            let queued = enqueue(&mut tx, seen.account_id, &stations, uid_validity, uids).await?;
            let highest = uids.last().map_or(seen.highest_uid, |uid| i64::from(*uid));
            (queued, highest)
        }
        Found::Baseline(highest) => {
            baseline(&mut tx, seen, &stations, uid_validity).await?;
            (0, i64::from(*highest))
        }
    };
    if !advance(&mut tx, seen, uid_validity, highest).await? {
        // The state is not the one this read started from: another Wharf
        // process was here, or the grant ended. Nothing of this pass counts.
        tx.rollback().await?;
        return Ok(0);
    }
    tx.commit().await?;
    Ok(queued)
}

/// The enabled Stations with an active grant of the account, locked against
/// disabling, revocation and departure until the caller commits. The Station
/// rows come first and in one order, as in [`super::fill`]; `disabled_at` and
/// `status` are read under their locks.
async fn lock_stations(
    conn: &mut PgConnection,
    account_id: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let enabled: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.id FROM stations s \
         WHERE s.disabled_at IS NULL \
           AND s.id IN (SELECT station_id FROM account_station_grants WHERE account_id = $1) \
         ORDER BY s.id FOR KEY SHARE",
    )
    .bind(account_id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query_scalar(
        "SELECT station_id FROM account_station_grants \
         WHERE account_id = $1 AND status = 'active' AND station_id = ANY($2) \
         ORDER BY station_id FOR SHARE",
    )
    .bind(account_id)
    .bind(&enabled)
    .fetch_all(conn)
    .await
}

async fn enqueue(
    conn: &mut PgConnection,
    account_id: Uuid,
    stations: &[Uuid],
    uid_validity: u32,
    uids: &[u32],
) -> Result<u64, sqlx::Error> {
    let uids: Vec<i64> = uids.iter().map(|uid| i64::from(*uid)).collect();
    // A fill that ran since the last pass may have queued some of them.
    let queued = sqlx::query(
        "INSERT INTO station_delivery_queue \
           (account_id, station_id, mailcow_folder, mailcow_uid_validity, mailcow_uid) \
         SELECT $1, s, $3, $4, u FROM unnest($5::bigint[]) AS u, unnest($2::uuid[]) AS s \
         ORDER BY u, s ON CONFLICT DO NOTHING",
    )
    .bind(account_id)
    .bind(stations)
    .bind(FOLDER)
    .bind(i64::from(uid_validity))
    .bind(&uids)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    audit::record(
        &mut *conn,
        "mail",
        "pickup.queued",
        Some(&account_id.to_string()),
        serde_json::json!({
            "folder": FOLDER,
            "uid_validity": uid_validity,
            "found": uids.len(),
            "stations": stations.len(),
            "queued": queued,
        }),
    )
    .await?;
    Ok(queued)
}

/// Take the folder as it is: drop the rows that a `UIDVALIDITY` change made
/// useless, and let fills find the recent mail.
async fn baseline(
    conn: &mut PgConnection,
    seen: &Seen,
    stations: &[Uuid],
    uid_validity: u32,
) -> Result<(), sqlx::Error> {
    // Also on a first read: the state may have been dropped since the rows
    // were queued.
    let cancelled = sqlx::query(
        "UPDATE station_delivery_queue \
         SET status = 'cancelled', cancelled_at = now(), cancel_reason = 'renumbered' \
         WHERE account_id = $1 AND status = 'queued' \
           AND mailcow_folder = $2 AND mailcow_uid_validity <> $3",
    )
    .bind(seen.account_id)
    .bind(FOLDER)
    .bind(i64::from(uid_validity))
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if seen.uid_validity.is_some() || cancelled > 0 {
        tracing::warn!(
            account_id = %seen.account_id,
            uid_validity,
            cancelled,
            "mailcow renumbered a folder (UIDVALIDITY changed); reading it again"
        );
        audit::record(
            &mut *conn,
            "mail",
            "pickup.renumbered",
            Some(&seen.account_id.to_string()),
            serde_json::json!({
                "folder": FOLDER,
                "uid_validity": uid_validity,
                "cancelled": cancelled,
            }),
        )
        .await?;
    }
    for station_id in stations {
        queue::request_fill(&mut *conn, seen.account_id, *station_id).await?;
    }
    Ok(())
}

/// Record how far the folder is read. `false` when the state is no longer
/// the one that `seen` holds.
async fn advance(
    conn: &mut PgConnection,
    seen: &Seen,
    uid_validity: u32,
    highest_uid: i64,
) -> Result<bool, sqlx::Error> {
    let moved = sqlx::query(
        "UPDATE mailcow_folder_state \
         SET uid_validity = $3, highest_uid = $4, attempts = 0, next_attempt_at = now() \
         WHERE account_id = $1 AND folder = $2 \
           AND uid_validity IS NOT DISTINCT FROM $5 AND highest_uid = $6",
    )
    .bind(seen.account_id)
    .bind(FOLDER)
    .bind(i64::from(uid_validity))
    .bind(highest_uid)
    .bind(seen.uid_validity)
    .bind(seen.highest_uid)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(moved == 1)
}

async fn retry_later(db: &PgPool, seen: &Seen) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE mailcow_folder_state \
         SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => $3) \
         WHERE account_id = $1 AND folder = $2",
    )
    .bind(seen.account_id)
    .bind(FOLDER)
    .bind(backoff_secs(seen.attempts))
    .execute(db)
    .await?;
    Ok(())
}
