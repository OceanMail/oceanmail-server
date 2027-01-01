//! Activation fills from the mailcow mailbox (server #106).
//!
//! When a grant becomes active, a Station is enabled again or gets new
//! hardware, [`super::queue::fill`] records a request in
//! `station_fill_requests`. [`run_due`] takes the due requests, reads the
//! account's mailcow INBOX over IMAP as the master user (ADR-027 decision 6),
//! and queues one `station_delivery_queue` row per message filed within the
//! Station's fill window. A row names its message as (account, folder,
//! `UIDVALIDITY`, UID): the Wharf stores no mail (ADR-029 decision 10).
//!
//! The IMAP read runs outside any transaction. The rows are then queued in a
//! transaction of their own that:
//!
//! 1. locks the Station row `FOR KEY SHARE` and checks that the Station is
//!    enabled. Revocation, disabling and Station notices hold that row `FOR
//!    UPDATE` before they touch grants or requests, so one in flight is
//!    waited for first, and one that starts later waits for this transaction.
//! 2. locks the grant `FOR SHARE` and checks that it is still active. A
//!    departure in flight is waited for, and its grant is then no longer
//!    active, so nothing is queued. A departure that starts later waits for
//!    this transaction, and its cancel then sees the rows.
//! 3. locks the request `FOR UPDATE` and checks that it is the one read. A
//!    cancel (departure or revocation) deletes the request, so a fill it
//!    overtook queues nothing. A newer request (another activation) is left
//!    for the next pass, which reads the mailbox again.
//! 4. queues the rows (a row cancelled earlier is queued again), deletes the
//!    request and records `mail` / `fill.queued` with ids and counts only.
//!
//! Locks are taken in the order Station, grant, request: the Station first
//! as revocation and disabling take it, and grant before request as a
//! departure does (grant update, then [`super::queue::cancel`]).
//!
//! INBOX only in this step, as in [`super::pickup`]. IMAP's
//! `SINCE` compares dates only, in mailcow's own time zone, so the search
//! starts one day before the UTC date of the window's start: the window may
//! hold up to two days more than `stations.fill_window_days`, never less,
//! whatever mailcow's time zone.
//!
//! A failed read (mailcow down, login refused) keeps the request and retries
//! it with backoff: 1 minute, doubling, at most 1 hour. Logs carry ids and an
//! error kind, never the mailbox address.
//!
//! A read that mailcow itself refuses (no such mailbox, login refused) will
//! usually be refused again. After [`MAX_REFUSALS`] of them the request is
//! held (server #142): no more retries, an audit event `mail` / `fill.held`,
//! and a line in [`held`] until the operator calls [`retry`] or a new
//! activation replaces the request. A mailcow that is down or unreachable
//! refuses nothing, so an outage never holds a request, however long it lasts.
//!
//! [`super::pickup::run_periodically`] calls [`run_due`] after each of its
//! passes.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit;
use crate::mailcow::imap::{ImapError, MailcowImap};

/// The folder this step reads.
pub const FOLDER: &str = "INBOX";
/// Longest wait between retries of a failed read.
pub const MAX_BACKOFF_SECS: i64 = 3600;
/// Refused reads before a request is held: about 7 hours with this backoff.
pub const MAX_REFUSALS: i32 = 12;

/// What one [`run_due`] pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FillReport {
    /// Requests whose rows were queued (or that had nothing left to queue).
    pub done: usize,
    /// Rows queued, new or queued again.
    pub queued: u64,
    /// Requests skipped: cancelled, replaced or no longer active.
    pub skipped: usize,
    /// Requests whose mailbox read failed; they are retried later.
    pub failed: usize,
    /// Of those, requests held for the operator from now on.
    pub held: usize,
    /// mailcow did not answer (connect, TLS or timeout), so the pass ended
    /// there and left the other due requests for a later pass.
    pub unreachable: bool,
}

/// A request that is no longer retried, for the operator.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HeldFill {
    pub account: String,
    pub call_sign: String,
    pub error: Option<String>,
    pub attempts: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub held_at: OffsetDateTime,
}

struct Request {
    account_id: Uuid,
    station_id: Uuid,
    requested_at: OffsetDateTime,
    attempts: i32,
    account: String,
    window_days: i32,
}

/// Do up to `limit` due fill requests. `mail_domain` makes the mailbox owner
/// `name@mail_domain` (the account's own address, as in `mail::outbound`).
pub async fn run_due(
    db: &PgPool,
    imap: &MailcowImap,
    mail_domain: &str,
    limit: i64,
) -> Result<FillReport, sqlx::Error> {
    let due: Vec<(Uuid, Uuid, OffsetDateTime, i32, String, i32)> = sqlx::query_as(
        "SELECT r.account_id, r.station_id, r.requested_at, r.attempts, a.name, s.fill_window_days \
         FROM station_fill_requests r \
         JOIN accounts a ON a.id = r.account_id \
         JOIN stations s ON s.id = r.station_id \
         WHERE r.held_at IS NULL AND r.next_attempt_at <= now() \
         ORDER BY r.next_attempt_at, r.requested_at LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await?;
    let mut report = FillReport::default();
    for (account_id, station_id, requested_at, attempts, account, window_days) in due {
        let req = Request {
            account_id,
            station_id,
            requested_at,
            attempts,
            account,
            window_days,
        };
        // One day early: mailcow compares dates in its own zone, which may be
        // west of UTC, and the window must never lose mail at its start.
        let since = (OffsetDateTime::now_utc()
            - time::Duration::days(i64::from(req.window_days) + 1))
        .date();
        let owner = format!("{}@{mail_domain}", req.account);
        match read(imap, &owner, since).await {
            Ok((uid_validity, uids)) => match queue(db, &req, uid_validity, &uids).await? {
                Some(n) => {
                    report.done += 1;
                    report.queued += n;
                }
                None => report.skipped += 1,
            },
            Err(e) => {
                report.failed += 1;
                let held = retry_later(db, &req, &e).await?;
                report.held += usize::from(held);
                tracing::warn!(
                    account_id = %req.account_id,
                    station_id = %req.station_id,
                    error = error_kind(&e),
                    attempts = req.attempts + 1,
                    "{}",
                    if held {
                        "fill from mailcow refused too often; held for the operator (`fill held`)"
                    } else {
                        "fill from mailcow failed; will retry"
                    }
                );
                // A mailcow that is down would cost one timeout per request.
                if unreachable(&e) {
                    report.unreachable = true;
                    break;
                }
            }
        }
    }
    Ok(report)
}

/// mailcow did not answer at all, as opposed to refusing this one mailbox.
pub(super) fn unreachable(e: &ImapError) -> bool {
    matches!(
        e,
        ImapError::Io(_) | ImapError::Tls(_) | ImapError::Timeout(_)
    )
}

/// The INBOX's `UIDVALIDITY` and the UIDs filed on or after `since`.
async fn read(
    imap: &MailcowImap,
    owner: &str,
    since: time::Date,
) -> Result<(u32, Vec<u32>), ImapError> {
    let mut session = imap.open(owner).await?;
    let status = session.examine(FOLDER).await?;
    let uids = session.uids_since(since).await?;
    // The answer is complete; a failed LOGOUT does not undo it.
    let _ = session.logout().await;
    Ok((status.uid_validity, uids))
}

/// Queue the rows for one request. `None` when the request was cancelled or
/// replaced, or the grant is no longer active.
async fn queue(
    db: &PgPool,
    req: &Request,
    uid_validity: u32,
    uids: &[u32],
) -> Result<Option<u64>, sqlx::Error> {
    let mut tx = db.begin().await?;
    // The Station row first, `FOR KEY SHARE` (the lock the rows' foreign key
    // takes anyway). Revocation, disabling and Station notices lock it `FOR
    // UPDATE` before they touch grants or requests; taking it after the
    // request would deadlock against them. Its `disabled_at` only changes
    // under `FOR UPDATE`, so the value read here holds until commit.
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT disabled_at IS NULL FROM stations WHERE id = $1 FOR KEY SHARE")
            .bind(req.station_id)
            .fetch_optional(&mut *tx)
            .await?;
    let active: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2 AND status = 'active' \
         FOR SHARE",
    )
    .bind(req.account_id)
    .bind(req.station_id)
    .fetch_optional(&mut *tx)
    .await?
    .filter(|_| enabled == Some(true));
    let current: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT requested_at FROM station_fill_requests \
         WHERE account_id = $1 AND station_id = $2 FOR UPDATE",
    )
    .bind(req.account_id)
    .bind(req.station_id)
    .fetch_optional(&mut *tx)
    .await?;
    if current != Some(req.requested_at) {
        // Cancelled (gone) or replaced by a newer activation (done next pass).
        return Ok(None);
    }
    if active.is_none() {
        sqlx::query("DELETE FROM station_fill_requests WHERE account_id = $1 AND station_id = $2")
            .bind(req.account_id)
            .bind(req.station_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    }
    let uids: Vec<i64> = uids.iter().map(|u| i64::from(*u)).collect();
    let queued = sqlx::query(
        "INSERT INTO station_delivery_queue \
           (account_id, station_id, mailcow_folder, mailcow_uid_validity, mailcow_uid) \
         SELECT $1, $2, $3, $4, u FROM unnest($5::bigint[]) AS u \
         ON CONFLICT (station_id, account_id, mailcow_folder, mailcow_uid_validity, mailcow_uid) \
           WHERE message_id IS NULL DO UPDATE \
           SET status = 'queued', queued_at = now(), cancelled_at = NULL, cancel_reason = NULL \
           WHERE station_delivery_queue.status = 'cancelled'",
    )
    .bind(req.account_id)
    .bind(req.station_id)
    .bind(FOLDER)
    .bind(i64::from(uid_validity))
    .bind(&uids)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM station_fill_requests WHERE account_id = $1 AND station_id = $2")
        .bind(req.account_id)
        .bind(req.station_id)
        .execute(&mut *tx)
        .await?;
    audit::record(
        &mut *tx,
        "mail",
        "fill.queued",
        Some(&req.account_id.to_string()),
        serde_json::json!({
            "station_id": req.station_id,
            "folder": FOLDER,
            "uid_validity": uid_validity,
            "found": uids.len(),
            "queued": queued,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(queued))
}

/// Keep a request whose read failed, due again after the backoff, or held
/// when mailcow refused it for the [`MAX_REFUSALS`]th time. A request replaced
/// or cancelled meanwhile is left alone. Returns whether it is held now.
async fn retry_later(db: &PgPool, req: &Request, e: &ImapError) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let held: Option<bool> = sqlx::query_scalar(
        "UPDATE station_fill_requests \
         SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => $4), \
             refusals = refusals + $5, last_error = $6, \
             held_at = CASE WHEN refusals + $5 >= $7 THEN now() END \
         WHERE account_id = $1 AND station_id = $2 AND requested_at = $3 AND held_at IS NULL \
         RETURNING held_at IS NOT NULL",
    )
    .bind(req.account_id)
    .bind(req.station_id)
    .bind(req.requested_at)
    .bind(backoff_secs(req.attempts))
    .bind(i32::from(refused(e)))
    .bind(error_kind(e))
    .bind(MAX_REFUSALS)
    .fetch_optional(&mut *tx)
    .await?;
    let held = held == Some(true);
    if held {
        audit::record(
            &mut *tx,
            "mail",
            "fill.held",
            Some(&req.account_id.to_string()),
            serde_json::json!({
                "station_id": req.station_id,
                "error": error_kind(e),
                "attempts": req.attempts + 1,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(held)
}

/// mailcow was there and said no, or gave an answer that makes no sense.
/// Everything else says nothing about this request: no connection, `* BYE`,
/// and a `NO` that says it is for now (RFC 5530 `UNAVAILABLE`, as Dovecot
/// gives when its login backend is down, and `INUSE`).
fn refused(e: &ImapError) -> bool {
    match e {
        ImapError::LoginRefused { text, .. } | ImapError::Refused { text, .. } => {
            let text = text.to_ascii_uppercase();
            !["[UNAVAILABLE]", "[INUSE]"]
                .iter()
                .any(|code| text.contains(code))
        }
        ImapError::Protocol(_) | ImapError::Invalid { .. } => true,
        _ => false,
    }
}

/// The held requests, oldest first.
pub async fn held(db: &PgPool) -> Result<Vec<HeldFill>, sqlx::Error> {
    let rows: Vec<(
        String,
        String,
        Option<String>,
        i32,
        OffsetDateTime,
        OffsetDateTime,
    )> = sqlx::query_as(
        "SELECT a.name, s.call_sign, r.last_error, r.attempts, r.requested_at, r.held_at \
             FROM station_fill_requests r \
             JOIN accounts a ON a.id = r.account_id \
             JOIN stations s ON s.id = r.station_id \
             WHERE r.held_at IS NOT NULL ORDER BY r.held_at, a.name, s.call_sign",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(account, call_sign, error, attempts, requested_at, held_at)| HeldFill {
                account,
                call_sign,
                error,
                attempts,
                requested_at,
                held_at,
            },
        )
        .collect())
}

/// Try held requests again from the start: the one of `only` (account name,
/// call sign), or all of them. Returns how many; each is audited.
pub async fn retry(db: &PgPool, only: Option<(&str, &str)>) -> Result<usize, sqlx::Error> {
    let (account, call_sign) = only.unzip();
    let mut tx = db.begin().await?;
    let released: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE station_fill_requests r \
         SET attempts = 0, refusals = 0, held_at = NULL, next_attempt_at = now() \
         FROM accounts a, stations s \
         WHERE a.id = r.account_id AND s.id = r.station_id AND r.held_at IS NOT NULL \
           AND ($1::text IS NULL OR (a.name = lower($1) AND s.call_sign = lower($2))) \
         RETURNING r.account_id, r.station_id",
    )
    .bind(account)
    .bind(call_sign)
    .fetch_all(&mut *tx)
    .await?;
    for (account_id, station_id) in &released {
        audit::record(
            &mut *tx,
            "mail",
            "fill.retried",
            Some(&account_id.to_string()),
            serde_json::json!({ "station_id": station_id }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(released.len())
}

/// The wait after a failed read that had `attempts` failures before it.
pub(super) fn backoff_secs(attempts: i32) -> f64 {
    let shift = u32::try_from(attempts.clamp(0, 12)).unwrap_or(12);
    (60_i64 << shift).min(MAX_BACKOFF_SECS) as f64
}

/// A short name for the log. Never the error text, which can hold the
/// mailbox address or text from mailcow.
pub(super) fn error_kind(e: &ImapError) -> &'static str {
    match e {
        ImapError::PasswordFile { .. }
        | ImapError::PasswordFormat(_)
        | ImapError::CaFile { .. } => "setup",
        ImapError::Io(_) => "io",
        ImapError::Tls(_) => "tls",
        ImapError::Timeout(_) => "timeout",
        ImapError::Closed => "closed",
        ImapError::Bye(_) => "bye",
        ImapError::Protocol(_) => "protocol",
        ImapError::LoginRefused { .. } => "login_refused",
        ImapError::Refused { .. } => "refused",
        ImapError::Broken => "broken",
        ImapError::Invalid { .. } => "invalid",
    }
}
