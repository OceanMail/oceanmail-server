//! Append-only, non-content audit events (table `audit_events`).
//!
//! Callers must never put message content, credentials or tokens in an event.

use serde_json::Value;
use sqlx::PgExecutor;

/// Record one audit event. `domain` and `action` are checked by the database
/// (`[a-z][a-z0-9_]*` and `[a-z][a-z0-9_.]*`).
pub async fn record<'e>(
    db: impl PgExecutor<'e>,
    domain: &str,
    action: &str,
    subject: Option<&str>,
    detail: Value,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO audit_events (domain, action, subject, detail) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(domain)
    .bind(action)
    .bind(subject)
    .bind(detail)
    .fetch_one(db)
    .await
}
