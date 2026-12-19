//! Mailbox and Station delivery queue persistence.
//!
//! ADR-015 (server #25): the Server copy is kept until the user flags it for
//! deletion. Delivery, Station purges and Station departures never remove it.
//! [`purge_flagged`] is the only code that deletes mailbox rows, and it removes
//! only messages flagged longer than the configured delay. The account FK is
//! `RESTRICT`, so an account cannot be deleted while it still has mail.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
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

type WrappedRow = (Vec<u8>, Option<Vec<u8>>);

const SELECT_WRAPPED: &str =
    "SELECT wrapped_key, mail_key_id FROM account_mail_keys WHERE account_id = $1";

/// Unwrap a stored account key, checking first that the loaded mail key is
/// the one that wrapped it (server #51). A row from before migration 0017
/// has no id: it is unwrapped, and on success the loaded key's id is stored.
async fn unwrap_account_key(
    conn: &mut sqlx::PgConnection,
    key: &MailKey,
    account_id: Uuid,
    (wrapped, stored_id): WrappedRow,
) -> Result<ContentKey, MailError> {
    if let Some(stored) = &stored_id
        && let Err(e) = key.check_key_id(stored)
    {
        tracing::error!(%account_id, error = %e, "account mail key wrapped under another mail key");
        return Err(e.into());
    }
    let ck = key.content_key(account_id, &wrapped).inspect_err(|_| {
        tracing::error!(
            %account_id,
            mail_key_id = %key.key_id_hex(),
            "account mail key does not open under the loaded mail key"
        );
    })?;
    if stored_id.is_none() {
        sqlx::query(
            "UPDATE account_mail_keys SET mail_key_id = $2 \
             WHERE account_id = $1 AND mail_key_id IS NULL",
        )
        .bind(account_id)
        .bind(&key.key_id()[..])
        .execute(&mut *conn)
        .await?;
    }
    Ok(ck)
}

/// The account's content key, creating it on first use. Runs in the
/// caller's transaction so a new key commits with the first message.
pub(crate) async fn content_key(
    tx: &mut sqlx::PgConnection,
    key: &MailKey,
    account_id: Uuid,
) -> Result<ContentKey, MailError> {
    let existing: Option<WrappedRow> = sqlx::query_as(SELECT_WRAPPED)
        .bind(account_id)
        .fetch_optional(&mut *tx)
        .await?;
    if let Some(row) = existing {
        return unwrap_account_key(tx, key, account_id, row).await;
    }
    // First mail for this account. A concurrent first delivery may insert
    // too; ON CONFLICT keeps one key and both read it back.
    let fresh = key.new_wrapped_content_key(account_id)?;
    sqlx::query(
        "INSERT INTO account_mail_keys (account_id, wrapped_key, mail_key_id) \
         VALUES ($1, $2, $3) ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account_id)
    .bind(&fresh)
    .bind(&key.key_id()[..])
    .execute(&mut *tx)
    .await?;
    let row: WrappedRow = sqlx::query_as(SELECT_WRAPPED)
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await?;
    unwrap_account_key(tx, key, account_id, row).await
}

/// The account's existing content key, if it has one.
pub(crate) async fn existing_content_key(
    db: &PgPool,
    key: &MailKey,
    account_id: Uuid,
) -> Result<Option<ContentKey>, MailError> {
    let mut conn = db.acquire().await?;
    let row: Option<WrappedRow> = sqlx::query_as(SELECT_WRAPPED)
        .bind(account_id)
        .fetch_optional(&mut *conn)
        .await?;
    match row {
        None => Ok(None),
        Some(row) => Ok(Some(
            unwrap_account_key(&mut conn, key, account_id, row).await?,
        )),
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
    // Serialize with a grant confirmation for this account (Forgejo server
    // #33): `home::store::confirm` takes this row `FOR NO KEY UPDATE` before
    // it activates the grant and fills the queue. Either this delivery
    // commits first and the fill sees the message, or the confirmation
    // commits first and the grant query below sees the active grant.
    // Deliveries to one account share the lock and do not wait for each
    // other.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR SHARE")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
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
    Option<OffsetDateTime>,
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
    /// When the user flagged the message for deletion; `None` if not flagged.
    #[serde(with = "time::serde::rfc3339::option")]
    pub delete_flagged_at: Option<OffsetDateTime>,
    /// Call signs the message is queued for.
    pub queued_for: Vec<String>,
}

/// The account's newest `limit` messages. A message whose sealed envelope
/// does not open (damaged, or sealed under another key) is left out and
/// logged at `error` with ids only, so it cannot hide the rest of the
/// mailbox (server #51); `raw` for it keeps failing. A wrong or missing
/// account key still fails the whole call, since then no message opens.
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
           m.delete_flagged_at, \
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
        .filter_map(
            |(id, received_at, source, from_sealed, size_bytes, sha, flagged, queued_for)| {
                let from = match ck.open(Field::EnvelopeFrom, account_id, id, &from_sealed) {
                    Ok(from) => from,
                    Err(e) => {
                        tracing::error!(
                            %account_id,
                            message_id = %id,
                            error = %e,
                            "stored message does not open; left out of the list"
                        );
                        return None;
                    }
                };
                Some(MessageSummary {
                    id,
                    received_at,
                    source,
                    envelope_from: String::from_utf8_lossy(&from).into_owned(),
                    size_bytes,
                    sha256: crate::stations::ca::hex(&sha),
                    delete_flagged_at: flagged,
                    queued_for,
                })
            },
        )
        .collect())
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

/// Flag a message of `account_id` for deletion. Idempotent: flagging again
/// keeps the first flag time, so the purge delay is not restarted. Returns
/// the flag time, or `None` if the message is not this account's.
pub async fn flag_delete(
    db: &PgPool,
    account_id: Uuid,
    id: Uuid,
) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    let mut tx = db.begin().await?;
    let row: Option<(OffsetDateTime, bool)> = sqlx::query_as(
        "UPDATE mailbox_messages m SET delete_flagged_at = coalesce(m.delete_flagged_at, now()) \
         FROM (SELECT id, delete_flagged_at IS NULL AS was_unflagged FROM mailbox_messages \
               WHERE id = $1 AND account_id = $2 FOR UPDATE) old \
         WHERE m.id = old.id \
         RETURNING m.delete_flagged_at, old.was_unflagged",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((flagged_at, changed)) = row else {
        return Ok(None);
    };
    if changed {
        // Non-content audit: ids only.
        audit::record(
            &mut *tx,
            "mail",
            "message.delete_flagged",
            Some(&id.to_string()),
            serde_json::json!({ "account_id": account_id }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Some(flagged_at))
}

/// Clear the delete flag on a message of `account_id`. Idempotent. Returns
/// `false` if the message is not this account's (or is already purged).
pub async fn unflag_delete(db: &PgPool, account_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let row: Option<bool> = sqlx::query_scalar(
        "UPDATE mailbox_messages m SET delete_flagged_at = NULL \
         FROM (SELECT id, delete_flagged_at IS NOT NULL AS was_flagged FROM mailbox_messages \
               WHERE id = $1 AND account_id = $2 FOR UPDATE) old \
         WHERE m.id = old.id \
         RETURNING old.was_flagged",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(changed) = row else {
        return Ok(false);
    };
    if changed {
        audit::record(
            &mut *tx,
            "mail",
            "message.delete_unflagged",
            Some(&id.to_string()),
            serde_json::json!({ "account_id": account_id }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// A Station queue row as the purge records it: message, Station, status,
/// cancel reason and cancel time.
type PurgedDelivery = (Uuid, Uuid, String, Option<String>, Option<OffsetDateTime>);

/// Delete messages the user flagged at least `after` before `now`, at most
/// `batch` per transaction, with their Station queue rows. Unflagged messages
/// are never touched. Records one non-content `message.purged` audit event
/// per message. Returns how many were removed.
///
/// The delete cascades to the message's Station queue rows, so the event
/// keeps them first (server #108): each Station, its status and, for a
/// cancelled row, the reason and time. The messages are locked before the
/// queue rows are read, and the queue rows are locked too, so a concurrent
/// fill (which takes `FOR KEY SHARE` on the message) or cancellation cannot
/// change them between the read and the delete.
pub async fn purge_flagged(
    db: &PgPool,
    after: Duration,
    now: OffsetDateTime,
    batch: i64,
) -> Result<u64, sqlx::Error> {
    let cutoff = now - after;
    let mut total = 0;
    loop {
        let mut tx = db.begin().await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM mailbox_messages \
             WHERE delete_flagged_at IS NOT NULL AND delete_flagged_at <= $1 \
             ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED",
        )
        .bind(cutoff)
        .bind(batch)
        .fetch_all(&mut *tx)
        .await?;
        let deliveries: Vec<PurgedDelivery> = sqlx::query_as(
            "SELECT message_id, station_id, status, cancel_reason, cancelled_at \
                 FROM station_delivery_queue WHERE message_id = ANY($1) \
                 ORDER BY message_id, station_id FOR UPDATE",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let purged: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "DELETE FROM mailbox_messages WHERE id = ANY($1) \
             RETURNING id, account_id",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        for (id, account_id) in &purged {
            let stations: Vec<serde_json::Value> = deliveries
                .iter()
                .filter(|d| d.0 == *id)
                .map(|(_, station_id, status, reason, at)| {
                    serde_json::json!({
                        "station_id": station_id,
                        "status": status,
                        "cancel_reason": reason,
                        "cancelled_at": at.map(|t| t.unix_timestamp()),
                    })
                })
                .collect();
            audit::record(
                &mut *tx,
                "mail",
                "message.purged",
                Some(&id.to_string()),
                serde_json::json!({ "account_id": account_id, "deliveries": stations }),
            )
            .await?;
        }
        tx.commit().await?;
        let n = purged.len() as u64;
        total += n;
        if n < batch.max(1) as u64 {
            return Ok(total);
        }
    }
}
