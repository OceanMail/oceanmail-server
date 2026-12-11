//! Mailbox and Station delivery queue persistence.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit;

/// File one inbound Internet message for `account_id` and queue it for every
/// Station in the account's delivery set. All or nothing.
pub async fn deliver_inbound(
    db: &PgPool,
    account_id: Uuid,
    envelope_from: &str,
    envelope_rcpt: &str,
    raw: &[u8],
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    let sha: [u8; 32] = Sha256::digest(raw).into();
    let size = i32::try_from(raw.len()).unwrap_or(i32::MAX);
    let mut tx = db.begin().await?;
    sqlx::query(
        "INSERT INTO mailbox_messages \
           (id, account_id, source, envelope_from, envelope_rcpt, size_bytes, sha256, raw) \
         VALUES ($1, $2, 'internet', $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(account_id)
    .bind(envelope_from)
    .bind(envelope_rcpt)
    .bind(size)
    .bind(&sha[..])
    .bind(raw)
    .execute(&mut *tx)
    .await?;
    let queued = sqlx::query(
        "INSERT INTO station_delivery_queue (message_id, station_id) \
         SELECT $1, g.station_id FROM account_station_grants g \
         JOIN stations s ON s.id = g.station_id \
         WHERE g.account_id = $2 AND g.status = 'active' AND s.disabled_at IS NULL \
         FOR SHARE OF g",
    )
    .bind(id)
    .bind(account_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Non-content audit: size and digest only, never addresses or body.
    audit::record(
        &mut *tx,
        "mail",
        "inbound.accepted",
        Some(&id.to_string()),
        serde_json::json!({ "size": size, "sha256": crate::stations::ca::hex(&sha), "stations": queued }),
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Look up an enabled account by name for RCPT checks.
pub async fn account_for_rcpt(db: &PgPool, name: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM accounts WHERE name = $1 AND disabled_at IS NULL")
        .bind(name)
        .fetch_optional(db)
        .await
}

type SummaryRow = (
    Uuid,
    OffsetDateTime,
    String,
    String,
    i32,
    Vec<u8>,
    Vec<String>,
);

#[derive(Debug, Serialize)]
pub struct MessageSummary {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub received_at: OffsetDateTime,
    pub source: String,
    pub envelope_from: String,
    pub size_bytes: i32,
    pub sha256: String,
    /// Call signs the message is queued for.
    pub queued_for: Vec<String>,
}

pub async fn list(
    db: &PgPool,
    account_id: Uuid,
    limit: i64,
) -> Result<Vec<MessageSummary>, sqlx::Error> {
    let rows: Vec<SummaryRow> = sqlx::query_as(
        "SELECT m.id, m.received_at, m.source, m.envelope_from, m.size_bytes, m.sha256, \
           COALESCE(array_agg(s.call_sign ORDER BY s.call_sign) \
                    FILTER (WHERE s.call_sign IS NOT NULL), '{}') \
         FROM mailbox_messages m \
         LEFT JOIN station_delivery_queue q ON q.message_id = m.id AND q.status = 'queued' \
         LEFT JOIN stations s ON s.id = q.station_id \
         WHERE m.account_id = $1 \
         GROUP BY m.id ORDER BY m.received_at DESC LIMIT $2",
    )
    .bind(account_id)
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, received_at, source, envelope_from, size_bytes, sha, queued_for)| {
                MessageSummary {
                    id,
                    received_at,
                    source,
                    envelope_from,
                    size_bytes,
                    sha256: crate::stations::ca::hex(&sha),
                    queued_for,
                }
            },
        )
        .collect())
}

/// The raw message, only if it belongs to `account_id`.
pub async fn raw(db: &PgPool, account_id: Uuid, id: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT raw FROM mailbox_messages WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .fetch_optional(db)
        .await
}
