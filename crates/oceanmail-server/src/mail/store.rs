//! Mailbox and Station delivery queue persistence.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::crypto::{ContentKey, CryptoError, Field, MailKey};
use crate::audit;

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The account's content key, creating it on first use. Runs in the
/// caller's transaction so a new key commits with the first message.
async fn content_key(
    tx: &mut sqlx::PgConnection,
    key: &MailKey,
    account_id: Uuid,
) -> Result<ContentKey, MailError> {
    let existing: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_key FROM account_mail_keys WHERE account_id = $1")
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(wrapped) = existing {
        return Ok(key.content_key(account_id, &wrapped)?);
    }
    // First mail for this account. A concurrent first delivery may insert
    // too; ON CONFLICT keeps one key and both read it back.
    let fresh = key.new_wrapped_content_key(account_id)?;
    sqlx::query(
        "INSERT INTO account_mail_keys (account_id, wrapped_key) VALUES ($1, $2) \
         ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account_id)
    .bind(&fresh)
    .execute(&mut *tx)
    .await?;
    let wrapped: Vec<u8> =
        sqlx::query_scalar("SELECT wrapped_key FROM account_mail_keys WHERE account_id = $1")
            .bind(account_id)
            .fetch_one(&mut *tx)
            .await?;
    Ok(key.content_key(account_id, &wrapped)?)
}

/// The account's existing content key, if it has one.
async fn existing_content_key(
    db: &PgPool,
    key: &MailKey,
    account_id: Uuid,
) -> Result<Option<ContentKey>, MailError> {
    let wrapped: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_key FROM account_mail_keys WHERE account_id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?;
    match wrapped {
        None => Ok(None),
        Some(w) => Ok(Some(key.content_key(account_id, &w)?)),
    }
}

/// File one inbound Internet message for `account_id` and queue it for every
/// Station in the account's delivery set. All or nothing. The body and
/// envelope are stored sealed (see `super::crypto`).
pub async fn deliver_inbound(
    db: &PgPool,
    key: &MailKey,
    account_id: Uuid,
    envelope_from: &str,
    envelope_rcpt: &str,
    raw: &[u8],
) -> Result<Uuid, MailError> {
    let id = Uuid::new_v4();
    let sha: [u8; 32] = Sha256::digest(raw).into();
    let size = i32::try_from(raw.len()).unwrap_or(i32::MAX);
    let mut tx = db.begin().await?;
    let ck = content_key(&mut tx, key, account_id).await?;
    let from_sealed = ck.seal(
        Field::EnvelopeFrom,
        account_id,
        id,
        envelope_from.as_bytes(),
    )?;
    let rcpt_sealed = ck.seal(
        Field::EnvelopeRcpt,
        account_id,
        id,
        envelope_rcpt.as_bytes(),
    )?;
    let raw_sealed = ck.seal(Field::Raw, account_id, id, raw)?;
    sqlx::query(
        "INSERT INTO mailbox_messages \
           (id, account_id, source, envelope_from_sealed, envelope_rcpt_sealed, size_bytes, \
            sha256, raw_sealed) \
         VALUES ($1, $2, 'internet', $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(account_id)
    .bind(&from_sealed)
    .bind(&rcpt_sealed)
    .bind(size)
    .bind(&sha[..])
    .bind(&raw_sealed)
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
    Vec<u8>,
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
    key: &MailKey,
    account_id: Uuid,
    limit: i64,
) -> Result<Vec<MessageSummary>, MailError> {
    let Some(ck) = existing_content_key(db, key, account_id).await? else {
        return Ok(Vec::new());
    };
    let rows: Vec<SummaryRow> = sqlx::query_as(
        "SELECT m.id, m.received_at, m.source, m.envelope_from_sealed, m.size_bytes, m.sha256, \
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
    rows.into_iter()
        .map(
            |(id, received_at, source, from_sealed, size_bytes, sha, queued_for)| {
                let from = ck.open(Field::EnvelopeFrom, account_id, id, &from_sealed)?;
                Ok(MessageSummary {
                    id,
                    received_at,
                    source,
                    envelope_from: String::from_utf8_lossy(&from).into_owned(),
                    size_bytes,
                    sha256: crate::stations::ca::hex(&sha),
                    queued_for,
                })
            },
        )
        .collect()
}

/// The raw message, only if it belongs to `account_id`.
pub async fn raw(
    db: &PgPool,
    key: &MailKey,
    account_id: Uuid,
    id: Uuid,
) -> Result<Option<Vec<u8>>, MailError> {
    let sealed: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT raw_sealed FROM mailbox_messages WHERE id = $1 AND account_id = $2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let ck = existing_content_key(db, key, account_id)
        .await?
        .ok_or(CryptoError::Open)?;
    Ok(Some(ck.open(Field::Raw, account_id, id, &sealed)?))
}
