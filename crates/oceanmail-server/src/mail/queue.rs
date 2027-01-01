//! The Station delivery queue follows grant changes (ADR-015).
//!
//! - A departure (by the Station or the holder) cancels the account's queued
//!   rows for that Station; a certificate revocation cancels the Station's
//!   queued rows for every account. Cancelled rows keep the reason and time.
//! - A grant that becomes active queues the account's mail received within
//!   the Station's fill window (`stations.fill_window_days`), so a new
//!   Station fills its working copy from the Server (section 4). Rows
//!   cancelled earlier are queued again. Approving new hardware for an
//!   existing Station does the same for every account active on it, since
//!   the new hardware starts empty. Re-enabling a disabled Station does the
//!   same, since delivery skipped it while it was disabled (server #130).
//!
//! A revoked Station keeps its grants, so mail that arrives after the
//! revocation is still queued for it, to be collected if it is approved
//! again. Disabling a Station (when that command exists) will cancel with
//! `CancelReason::Disabled`.
//!
//! Each function runs in the caller's transaction, next to the grant or
//! certificate change it follows.
//!
//! Rows name their message in the account's mailcow mailbox (folder,
//! `UIDVALIDITY`, UID; server #106), or, for the lab table only, by
//! `mailbox_messages` id. Reading mailcow is network I/O, so it never runs in
//! these transactions: a fill records a request in `station_fill_requests`,
//! and [`super::fill`] reads the mailbox and queues the rows later, in a
//! transaction of its own that re-checks the grant. A cancel deletes the
//! requests it covers, so a fill still waiting cannot queue the rows again.

use sqlx::PgConnection;
use uuid::Uuid;

/// Why queued rows were cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    Departed,
    Revoked,
    Disabled,
}

impl CancelReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Departed => "departed",
            Self::Revoked => "revoked",
            Self::Disabled => "disabled",
        }
    }
}

/// Cancel the queued rows of `station_id`, for one account or (with `None`)
/// for all, and drop the fill requests not yet done for the same scope.
/// Returns how many rows were cancelled.
///
/// The requests are deleted first. A fill that holds one (server #106) is
/// waited for: its rows then commit before this update runs, and are
/// cancelled with the rest.
pub async fn cancel(
    conn: &mut PgConnection,
    station_id: Uuid,
    account_id: Option<Uuid>,
    reason: CancelReason,
) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "DELETE FROM station_fill_requests \
         WHERE station_id = $1 AND ($2::uuid IS NULL OR account_id = $2)",
    )
    .bind(station_id)
    .bind(account_id)
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query(
        "UPDATE station_delivery_queue \
         SET status = 'cancelled', cancelled_at = now(), cancel_reason = $3 \
         WHERE station_id = $1 AND status = 'queued' \
           AND ($2::uuid IS NULL OR account_id = $2)",
    )
    .bind(station_id)
    .bind(account_id)
    .bind(reason.as_str())
    .execute(conn)
    .await?
    .rows_affected())
}

/// Queue the account's mail received within the Station's fill window for
/// that Station. Nothing for a disabled Station. Returns how many lab rows
/// were queued (new, or cancelled before and queued again).
///
/// The account's mailcow mail is not read here: this records a fill request
/// (a newer one replaces an older one), and [`super::fill`] queues that mail
/// later. A disabled Station gets no request.
///
/// The selected mailbox rows are locked `FOR KEY SHARE` (server #108). A
/// retention purge of the same message then waits for this transaction, or
/// this one waits for the purge and skips the deleted row. Without the lock a
/// purge that commits between the select and the insert fails the queue
/// foreign key, and the grant confirmation around it rolls back.
pub async fn fill(
    conn: &mut PgConnection,
    account_id: Uuid,
    station_id: Uuid,
) -> Result<u64, sqlx::Error> {
    request_fill(&mut *conn, account_id, station_id).await?;
    Ok(sqlx::query(
        "INSERT INTO station_delivery_queue (message_id, account_id, station_id) \
         SELECT m.id, m.account_id, s.id FROM mailbox_messages m \
         JOIN stations s ON s.id = $2 AND s.disabled_at IS NULL \
         WHERE m.account_id = $1 \
           AND m.received_at >= now() - make_interval(days => s.fill_window_days) \
         FOR KEY SHARE OF m \
         ON CONFLICT (message_id, station_id) WHERE message_id IS NOT NULL DO UPDATE \
           SET status = 'queued', queued_at = now(), cancelled_at = NULL, cancel_reason = NULL \
           WHERE station_delivery_queue.status = 'cancelled'",
    )
    .bind(account_id)
    .bind(station_id)
    .execute(conn)
    .await?
    .rows_affected())
}

/// Ask for a fill from the account's mailcow mailbox. A newer request
/// replaces an older one; a disabled Station gets none.
pub(super) async fn request_fill(
    conn: &mut PgConnection,
    account_id: Uuid,
    station_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO station_fill_requests (account_id, station_id) \
         SELECT $1, s.id FROM stations s WHERE s.id = $2 AND s.disabled_at IS NULL \
         ON CONFLICT (account_id, station_id) DO UPDATE \
           SET requested_at = now(), attempts = 0, next_attempt_at = now(), \
               refusals = 0, last_error = NULL, held_at = NULL",
    )
    .bind(account_id)
    .bind(station_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// [`fill`] for every account with an active grant on `station_id`.
///
/// The active grants are locked `FOR SHARE` until the caller commits (server
/// #132). A departure updates its grant row first: one in flight is waited
/// for and its grant is then no longer active, so its mail is not queued
/// again; one that starts later waits for this transaction, and its cancel
/// then sees the rows queued here.
pub async fn fill_station(conn: &mut PgConnection, station_id: Uuid) -> Result<u64, sqlx::Error> {
    let accounts: Vec<Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM account_station_grants \
         WHERE station_id = $1 AND status = 'active' ORDER BY account_id FOR SHARE",
    )
    .bind(station_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut queued = 0;
    for account_id in accounts {
        queued += fill(&mut *conn, account_id, station_id).await?;
    }
    Ok(queued)
}
