//! Retention and cleanup of short-lived operational rows.
//!
//! Each run deletes, in bounded batches:
//!
//! - bearer sessions that expired or were revoked more than `sessions_after` ago;
//! - failed-login rows older than `login_failures_after` (never shorter than the
//!   throttle window, so throttling is unaffected);
//! - Station registration requests still pending after `registrations_after`
//!   (never approved or rejected), so unanswered requests cannot hold the
//!   pending queue full;
//! - Station telemetry older than `telemetry_after`, and only events the Server has
//!   already acknowledged (`seq <= acked_through`). Off unless configured, because
//!   telemetry retention is not decided (oceanmail-project #47);
//! - mailbox messages the user flagged for deletion more than
//!   `flagged_mail_after` ago (ADR-015, server #25). Unflagged mail is never
//!   deleted;
//! - outbound messages that finished more than `outbound_after` ago (server
//!   #26), except those with a recipient still held for the operator;
//! - the rows of items that Stations pushed more than [`ITEMS_DAYS`] ago
//!   (server #178), which hold receipts and message IDs, not mail.
//!
//! The periods are policy, so they are settings (see `docs/ARCHITECTURE.md`).
//! Audit events are never deleted here.

use serde::Serialize;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

use crate::accounts::store::THROTTLE_WINDOW;
use crate::audit;

/// Rows deleted per statement, so one run never holds long locks.
pub const BATCH: i64 = 5000;

/// How long an item that a Station pushed is remembered: the owner's period
/// for logs, one year. After it the same item would be new again.
pub const ITEMS_DAYS: i64 = 365;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionConfig {
    /// `OCEANMAIL_RETENTION_INTERVAL_SECS`: how often `serve` runs cleanup.
    pub interval: std::time::Duration,
    /// `OCEANMAIL_RETENTION_SESSIONS_DAYS`: keep ended sessions this long.
    pub sessions_after: Duration,
    /// `OCEANMAIL_RETENTION_LOGIN_FAILURES_DAYS`.
    pub login_failures_after: Duration,
    /// `OCEANMAIL_RETENTION_REGISTRATIONS_DAYS`: drop pending Station
    /// registration requests this old.
    pub registrations_after: Duration,
    /// `OCEANMAIL_RETENTION_TELEMETRY_DAYS`; `None` keeps telemetry.
    pub telemetry_after: Option<Duration>,
    /// `OCEANMAIL_RETENTION_FLAGGED_MAIL_DAYS`: how long a message flagged for
    /// deletion stays (and can be unflagged) before it is purged.
    pub flagged_mail_after: Duration,
    /// `OCEANMAIL_RETENTION_OUTBOUND_DAYS`: keep a finished outbound message
    /// (sealed body and per-recipient results) this long.
    pub outbound_after: Duration,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            interval: std::time::Duration::from_secs(3600),
            sessions_after: Duration::days(30),
            login_failures_after: Duration::days(1),
            registrations_after: Duration::days(7),
            telemetry_after: None,
            flagged_mail_after: Duration::days(30),
            // Lab placeholder: the retention periods are not decided.
            outbound_after: Duration::days(7),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RetentionReport {
    pub sessions: u64,
    pub login_failures: u64,
    pub registrations: u64,
    pub telemetry: u64,
    pub flagged_mail: u64,
    pub outbound: u64,
    pub items: u64,
}

impl RetentionReport {
    pub fn total(&self) -> u64 {
        self.sessions
            + self.login_failures
            + self.registrations
            + self.telemetry
            + self.flagged_mail
            + self.outbound
            + self.items
    }
}

/// Run one cleanup pass as of `now`. Records one audit event when anything
/// was deleted.
pub async fn run_once(
    db: &PgPool,
    cfg: &RetentionConfig,
    now: OffsetDateTime,
) -> Result<RetentionReport, sqlx::Error> {
    let mut report = RetentionReport::default();

    let cutoff = now - cfg.sessions_after;
    loop {
        let n = sqlx::query(
            "DELETE FROM account_sessions WHERE token_sha256 IN ( \
               SELECT token_sha256 FROM account_sessions \
               WHERE least(expires_at, coalesce(revoked_at, expires_at)) < $1 LIMIT $2)",
        )
        .bind(cutoff)
        .bind(BATCH)
        .execute(db)
        .await?
        .rows_affected();
        report.sessions += n;
        if n < BATCH as u64 {
            break;
        }
    }

    let cutoff = now - cfg.login_failures_after.max(THROTTLE_WINDOW);
    loop {
        let n = sqlx::query(
            "DELETE FROM account_login_failures WHERE ctid IN ( \
               SELECT ctid FROM account_login_failures WHERE failed_at < $1 LIMIT $2)",
        )
        .bind(cutoff)
        .bind(BATCH)
        .execute(db)
        .await?
        .rows_affected();
        report.login_failures += n;
        if n < BATCH as u64 {
            break;
        }
    }

    let cutoff = now - cfg.registrations_after;
    loop {
        let n = sqlx::query(
            // The outer conditions repeat the inner ones (server #28): if an
            // approval commits while this waits on the row's lock, PostgreSQL
            // re-checks only the outer WHERE on the new row version, so
            // without them the just-approved registration would be deleted.
            "DELETE FROM station_registrations WHERE id IN ( \
               SELECT id FROM station_registrations \
               WHERE status = 'pending' AND created_at < $1 LIMIT $2) \
             AND status = 'pending' AND created_at < $1",
        )
        .bind(cutoff)
        .bind(BATCH)
        .execute(db)
        .await?
        .rows_affected();
        report.registrations += n;
        if n < BATCH as u64 {
            break;
        }
    }

    if let Some(after) = cfg.telemetry_after {
        let cutoff = now - after;
        loop {
            let n = sqlx::query(
                "DELETE FROM station_telemetry WHERE (station_id, seq) IN ( \
                   SELECT t.station_id, t.seq FROM station_telemetry t \
                   JOIN station_telemetry_cursor c ON c.station_id = t.station_id \
                   WHERE t.received_at < $1 AND t.seq <= c.acked_through LIMIT $2)",
            )
            .bind(cutoff)
            .bind(BATCH)
            .execute(db)
            .await?
            .rows_affected();
            report.telemetry += n;
            if n < BATCH as u64 {
                break;
            }
        }
    }

    report.flagged_mail =
        crate::mail::store::purge_flagged(db, cfg.flagged_mail_after, now, BATCH).await?;
    report.outbound =
        crate::mail::outbound::purge_finished(db, cfg.outbound_after, now, BATCH).await?;

    let cutoff = now - Duration::days(ITEMS_DAYS);
    loop {
        let n = sqlx::query(
            "DELETE FROM gateway_items WHERE item_id IN ( \
               SELECT item_id FROM gateway_items WHERE stored_at < $1 LIMIT $2)",
        )
        .bind(cutoff)
        .bind(BATCH)
        .execute(db)
        .await?
        .rows_affected();
        report.items += n;
        if n < BATCH as u64 {
            break;
        }
    }

    if report.total() > 0 {
        audit::record(
            db,
            "retention",
            "retention.run",
            None,
            serde_json::to_value(report).unwrap_or_default(),
        )
        .await?;
    }
    Ok(report)
}

/// Run `run_once` every `cfg.interval` until `stop` becomes true. Errors are
/// logged and the loop continues.
pub async fn run_periodically(
    db: PgPool,
    cfg: RetentionConfig,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(cfg.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = stop.wait_for(|v| *v) => return,
        }
        match run_once(&db, &cfg, OffsetDateTime::now_utc()).await {
            Ok(r) if r.total() > 0 => tracing::info!(
                sessions = r.sessions,
                login_failures = r.login_failures,
                registrations = r.registrations,
                telemetry = r.telemetry,
                flagged_mail = r.flagged_mail,
                outbound = r.outbound,
                "retention cleanup"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!("retention cleanup failed: {e}"),
        }
    }
}
