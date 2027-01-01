//! Outbound queue: Internet-bound mail waiting for SMTP submission to
//! mailcow (Forgejo server #19, ADR-027). mailcow signs and relays it; the
//! Wharf only submits, through [`super::submit`].
//!
//! [`enqueue`] stores one message for an account. The sender must be the
//! account's own address (`name@<mail domain>` or a `name+tag@` sub-address,
//! ADR-011 section 4) and the account must not be disabled. The body, the
//! sender and every recipient are sealed with the account's content key
//! (`super::crypto`), as stored inbound mail is. Mail from Stations comes
//! through `crate::gateway::items`, which queues it with its receipt in one
//! transaction ([`enqueue_in`]).
//!
//! A [`Worker`] takes one due message at a time and makes **one** submission
//! attempt for the recipients still waiting, then stores each recipient's
//! result before anything else happens. Retries are rows in the database,
//! not a loop in memory, so a restart loses nothing and never resends to a
//! recipient already recorded as delivered:
//!
//! - delivered (mailcow took it) and rejected (5xx) are final;
//! - deferred (4xx, or the session broke before the end of the data) is
//!   tried again after an exponential backoff, up to
//!   [`RetryPolicy::max_attempts`] attempts in all, then expired (final);
//! - unknown (the whole message was sent but no reply to its end came) and
//!   setup (relay login, TLS or a missing extension) are held for the
//!   operator and never retried automatically;
//! - cancelled: the account was disabled while the recipient was waiting
//!   (final), so a disable stops mail already queued.
//!
//! A message that cannot be opened (sealed data or account key) is held as
//! setup for every recipient without a final result, not retried.
//!
//! Before it connects, the worker marks the recipients it is about to send
//! to as `sending` and holds a lease on the message. If the worker stops
//! mid-send, the next worker to take the message after the lease runs out
//! finds those rows still `sending` and records them as unknown: mailcow may
//! already have the message, and resending could deliver it twice. An
//! attempt can take longer than any fixed lease (up to 1000 RCPT commands,
//! each with its own timeout, then the long wait for the reply to the end of
//! the data, [`super::submit::FINAL_REPLY_MIN`]), so the worker renews the
//! lease every third of its length while the attempt runs. A lease runs out
//! only when its worker has stopped (or cannot reach the database).
//! Every state change after the claim is conditional on the worker's lease
//! token: a worker that comes back after another one claimed the message
//! stores nothing, and a renewal that finds the token gone stops the send
//! there (Forgejo server #32).
//!
//! The operator decides what happens to held recipients (Forgejo server
//! #25): [`held`] lists them, [`release`] puts them back in the queue
//! (`unknown` only when the operator has confirmed mailcow does not have the
//! message) and [`give_up`] marks them expired.
//!
//! Audit rows carry size, SHA-256, attempt number and recipient counts only:
//! never addresses, reply text or the body.
//!
//! [`purge_finished`] (run by the retention pass, Forgejo server #26) deletes
//! a message and its recipient rows a while after it finished. The copy that
//! is kept is mailcow's (ADR-027 decision 5); the Wharf keeps state only. A
//! message with a recipient still held for the operator (unknown or setup) is
//! kept until the operator acts on it.

use std::collections::HashMap;
use std::time::Duration;

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::address::recipient_account;
use super::crypto::{ContentKey, CryptoError, Field, MailKey};
use super::store::{MailError, content_key};
use super::submit::{
    Envelope, Failure, FailureClass, MAX_RECIPIENTS, RetryPolicy, Submitter, check_address,
};
use crate::audit;

/// Backoff and attempt cap for the queue. Lab placeholders, not a decision:
/// 1 minute doubling to 1 hour, 12 attempts (about 7 hours in all).
pub const DEFAULT_RETRY: RetryPolicy = RetryPolicy {
    max_attempts: 12,
    first_delay: Duration::from_secs(60),
    max_delay: Duration::from_secs(60 * 60),
};

/// How long a worker's lease on a message lasts without renewal. The worker
/// renews it every third of this while an attempt runs, so it bounds how
/// long a stopped worker's message waits before it is recorded as unknown.
pub const DEFAULT_LEASE: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("no such account")]
    NoAccount,
    #[error("account is disabled")]
    AccountDisabled,
    #[error("sender is not the account's own address")]
    NotOwnAddress,
    #[error("no such outbound message")]
    NoMessage,
    #[error("a worker is sending this message now; try again when it is done")]
    Busy,
    #[error("message has no recipient {0}")]
    NoRecipient(i16),
    #[error("recipient {idx} is {status}: only a waiting or held recipient can be given up")]
    RecipientFinal { idx: i16, status: &'static str },
    #[error("invalid {what}: {reason}")]
    Invalid {
        what: &'static str,
        reason: &'static str,
    },
}

impl From<MailError> for OutboundError {
    fn from(e: MailError) -> Self {
        match e {
            MailError::Db(e) => Self::Db(e),
            MailError::Crypto(e) => Self::Crypto(e),
        }
    }
}

/// Where one recipient stands. Stored as text in `outbound_recipients`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecipientStatus {
    Pending,
    Deferred,
    Sending,
    Delivered,
    Rejected,
    Expired,
    Unknown,
    Setup,
    Cancelled,
}

impl RecipientStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Deferred => "deferred",
            Self::Sending => "sending",
            Self::Delivered => "delivered",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Unknown => "unknown",
            Self::Setup => "setup",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "deferred" => Self::Deferred,
            "sending" => Self::Sending,
            "delivered" => Self::Delivered,
            "rejected" => Self::Rejected,
            "expired" => Self::Expired,
            "unknown" => Self::Unknown,
            "setup" => Self::Setup,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }

    /// Will a worker try this recipient again?
    pub fn is_waiting(self) -> bool {
        matches!(self, Self::Pending | Self::Deferred)
    }
}

/// One outbound message as handed to [`enqueue`].
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    /// Envelope sender: the account's own address.
    pub from: &'a str,
    /// Envelope recipients.
    pub to: &'a [String],
    /// The whole message as it will be submitted.
    pub raw: &'a [u8],
}

/// Store one outbound message for `account_id` and queue it for
/// submission. All or nothing. `raw` is the whole message as it will be
/// submitted, at most `max_bytes` (the caller's size limit); `to` is
/// deduplicated (exact match), keeping the first.
pub async fn enqueue(
    db: &PgPool,
    key: &MailKey,
    mail_domain: &str,
    max_bytes: usize,
    account_id: Uuid,
    msg: Message<'_>,
) -> Result<Uuid, OutboundError> {
    let mut tx = db.begin().await?;
    let id = enqueue_in(&mut tx, key, mail_domain, max_bytes, account_id, msg).await?;
    tx.commit().await?;
    Ok(id)
}

/// [`enqueue`] inside the caller's transaction.
pub async fn enqueue_in(
    tx: &mut PgConnection,
    key: &MailKey,
    mail_domain: &str,
    max_bytes: usize,
    account_id: Uuid,
    msg: Message<'_>,
) -> Result<Uuid, OutboundError> {
    let Message { from, to, raw } = msg;
    let invalid = |what, reason| OutboundError::Invalid { what, reason };
    check_address(from, "sender").map_err(|_| invalid("sender", "not an address"))?;
    let mut rcpts: Vec<&str> = Vec::with_capacity(to.len());
    for t in to {
        check_address(t, "recipient").map_err(|_| invalid("recipient", "not an address"))?;
        if !rcpts.contains(&t.as_str()) {
            rcpts.push(t);
        }
    }
    if rcpts.is_empty() || rcpts.len() > MAX_RECIPIENTS {
        return Err(invalid("recipients", "expected 1 to 1000"));
    }
    if raw.len() > max_bytes {
        return Err(invalid("message", "larger than the message size limit"));
    }
    let size = i32::try_from(raw.len()).map_err(|_| invalid("message", "too large"))?;
    let sender = recipient_account(from, mail_domain).ok_or(OutboundError::NotOwnAddress)?;

    // FOR SHARE: a concurrent disable waits for this message, or this
    // enqueue sees the account disabled.
    let account: Option<(String, bool)> = sqlx::query_as(
        "SELECT name, disabled_at IS NOT NULL FROM accounts WHERE id = $1 FOR SHARE",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((name, disabled)) = account else {
        return Err(OutboundError::NoAccount);
    };
    if disabled {
        return Err(OutboundError::AccountDisabled);
    }
    if name != sender.as_str() {
        return Err(OutboundError::NotOwnAddress);
    }

    let id = Uuid::new_v4();
    let sha: [u8; 32] = Sha256::digest(raw).into();
    let ck = content_key(tx, key, account_id).await?;
    let from_sealed = ck.seal(Field::OutboundFrom, account_id, id, from.as_bytes())?;
    let raw_sealed = ck.seal(Field::OutboundRaw, account_id, id, raw)?;
    sqlx::query(
        "INSERT INTO outbound_messages \
           (id, account_id, size_bytes, sha256, envelope_from_sealed, raw_sealed) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(account_id)
    .bind(size)
    .bind(&sha[..])
    .bind(&from_sealed)
    .bind(&raw_sealed)
    .execute(&mut *tx)
    .await?;
    for (i, rcpt) in rcpts.iter().enumerate() {
        // MAX_RECIPIENTS (1000) fits in a u16 and a SMALLINT.
        let idx = i as u16;
        let sealed = ck.seal_part(Field::OutboundRcpt, account_id, id, idx, rcpt.as_bytes())?;
        sqlx::query(
            "INSERT INTO outbound_recipients (message_id, idx, rcpt_sealed) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(idx as i16)
        .bind(&sealed)
        .execute(&mut *tx)
        .await?;
    }
    audit::record(
        &mut *tx,
        "mail",
        "outbound.queued",
        Some(&id.to_string()),
        serde_json::json!({
            "size": size,
            "sha256": crate::stations::ca::hex(&sha),
            "recipients": rcpts.len(),
        }),
    )
    .await?;
    Ok(id)
}

/// How many recipients of one message ended an attempt in each state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attempt {
    pub message_id: Uuid,
    /// This message's attempt number, from 1. Zero when the worker only
    /// settled the message (nothing left to send).
    pub attempt: u32,
    pub delivered: usize,
    pub rejected: usize,
    pub deferred: usize,
    pub expired: usize,
    pub unknown: usize,
    pub setup: usize,
    /// Rows a stopped worker left `sending`, now recorded as unknown.
    pub interrupted: usize,
    /// Waiting recipients cancelled because the account is disabled.
    pub cancelled: usize,
    /// Results not stored because this worker no longer held the message
    /// when the attempt ended: it overran its lease and another worker took
    /// the message over, or the operator released or gave up on it.
    pub superseded: usize,
    /// No recipient is waiting any more.
    pub finished: bool,
}

/// Takes due messages from the queue and submits them. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Worker {
    db: PgPool,
    key: MailKey,
    submitter: Submitter,
    policy: RetryPolicy,
    lease: Duration,
}

/// A message this worker holds the lease on.
struct Claimed {
    id: Uuid,
    account_id: Uuid,
    from_sealed: Vec<u8>,
    raw_sealed: Vec<u8>,
    attempts: i32,
    /// This worker's lease token (migration 0020).
    token: Uuid,
}

/// id, account, sealed sender, sealed body, size, SHA-256, attempts.
type ClaimedRow = (Uuid, Uuid, Vec<u8>, Vec<u8>, i32, Vec<u8>, i32);
/// idx, sealed address, status, attempts, reply code, sealed detail.
type RecipientRow = (i16, Vec<u8>, String, i32, Option<i16>, Option<Vec<u8>>);

struct Recipient {
    idx: i16,
    addr: String,
}

impl Worker {
    pub fn new(db: PgPool, key: MailKey, submitter: Submitter) -> Self {
        Self {
            db,
            key,
            submitter,
            policy: DEFAULT_RETRY,
            lease: DEFAULT_LEASE,
        }
    }

    /// Backoff and attempt cap between attempts. `max_attempts` counts every
    /// attempt of a message, the first included.
    pub fn with_policy(mut self, policy: RetryPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// How long a message is held during one attempt; see the module notes.
    pub fn with_lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// Take one due message, if any, and make one attempt for it.
    pub async fn run_once(&self) -> Result<Option<Attempt>, OutboundError> {
        let token = Uuid::new_v4();
        let mut tx = self.db.begin().await?;
        let claimed: Option<ClaimedRow> = sqlx::query_as(
            "UPDATE outbound_messages \
             SET lease_until = now() + make_interval(secs => $1), lease_token = $2 \
             WHERE id = ( \
               SELECT id FROM outbound_messages \
               WHERE finished_at IS NULL AND next_attempt_at <= now() \
                 AND (lease_until IS NULL OR lease_until <= now()) \
               ORDER BY next_attempt_at, queued_at \
               LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING id, account_id, envelope_from_sealed, raw_sealed, size_bytes, sha256, \
               attempts",
        )
        .bind(self.lease.as_secs_f64())
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((id, account_id, from_sealed, raw_sealed, size, sha, attempts)) = claimed else {
            return Ok(None);
        };
        // Commit the lease on its own: if anything below fails, this message
        // stays held until the lease passes and the next pass takes another
        // one, so one bad message cannot stall the queue.
        tx.commit().await?;
        let audit_base = AuditBase {
            id,
            size,
            sha256: crate::stations::ca::hex(&sha),
        };
        let claimed = Claimed {
            id,
            account_id,
            from_sealed,
            raw_sealed,
            attempts,
            token,
        };
        match self.attempt(&claimed, &audit_base).await {
            // The message, or the account key, cannot be opened. Retrying
            // will not help: hold it for the operator.
            Err(OutboundError::Crypto(e)) => {
                tracing::warn!(message = %id, "outbound message cannot be opened: {e}");
                Ok(Some(hold_unreadable(&self.db, &audit_base, token).await?))
            }
            other => other.map(Some),
        }
    }

    async fn attempt(&self, c: &Claimed, audit_base: &AuditBase) -> Result<Attempt, OutboundError> {
        let Claimed {
            id,
            account_id,
            ref from_sealed,
            ref raw_sealed,
            attempts,
            token,
        } = *c;
        let mut tx = self.db.begin().await?;
        let mut report = Attempt {
            message_id: id,
            ..Attempt::default()
        };
        if !holds(&mut tx, id, token).await? {
            // Lost before it started (the lease ran out first): do nothing.
            return Ok(report);
        }
        let ck = content_key(&mut tx, &self.key, account_id).await?;

        // A worker that stopped mid-send left these. mailcow may have the
        // message for them: never resend.
        let stale = sqlx::query(
            "UPDATE outbound_recipients SET status = 'unknown', reply_code = NULL, \
               detail_sealed = NULL, updated_at = now() \
             WHERE message_id = $1 AND status = 'sending'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        report.interrupted = stale as usize;
        report.unknown = report.interrupted;
        if stale > 0 {
            audit_base
                .record(
                    &mut tx,
                    "outbound.interrupted",
                    serde_json::json!({ "unknown": stale }),
                )
                .await?;
        }

        // A disabled account sends nothing more: what is still waiting is
        // cancelled (final), so an abuse disable stops queued mail too.
        let disabled: bool =
            sqlx::query_scalar("SELECT disabled_at IS NOT NULL FROM accounts WHERE id = $1")
                .bind(account_id)
                .fetch_one(&mut *tx)
                .await?;
        if disabled {
            let n = sqlx::query(
                "UPDATE outbound_recipients SET status = 'cancelled', updated_at = now() \
                 WHERE message_id = $1 AND status IN ('pending', 'deferred')",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            report.cancelled = n as usize;
            if n > 0 {
                audit_base
                    .record(
                        &mut tx,
                        "outbound.cancelled",
                        serde_json::json!({ "cancelled": n, "reason": "account_disabled" }),
                    )
                    .await?;
            }
        }

        let rows: Vec<(i16, Vec<u8>)> = sqlx::query_as(
            "SELECT idx, rcpt_sealed FROM outbound_recipients \
             WHERE message_id = $1 AND status IN ('pending', 'deferred') ORDER BY idx",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            finish(&mut tx, id).await?;
            tx.commit().await?;
            report.finished = true;
            return Ok(report);
        }
        let mut waiting = Vec::with_capacity(rows.len());
        for (idx, sealed) in rows {
            let addr = open_text(&ck, Field::OutboundRcpt, account_id, id, idx, &sealed)?;
            waiting.push(Recipient { idx, addr });
        }
        let from = String::from_utf8(ck.open(Field::OutboundFrom, account_id, id, from_sealed)?)
            .map_err(|_| CryptoError::Open)?;
        let raw = ck.open(Field::OutboundRaw, account_id, id, raw_sealed)?;

        let attempt = attempts + 1;
        sqlx::query("UPDATE outbound_messages SET attempts = $2 WHERE id = $1")
            .bind(id)
            .bind(attempt)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE outbound_recipients SET status = 'sending', attempts = attempts + 1, \
               updated_at = now() \
             WHERE message_id = $1 AND status IN ('pending', 'deferred')",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        // The `sending` marks must be durable before any byte goes out.
        tx.commit().await?;

        // One attempt; the backoff between attempts is in the database.
        let envelope = Envelope {
            from,
            to: waiting.iter().map(|r| r.addr.clone()).collect(),
        };
        let one = RetryPolicy {
            max_attempts: 1,
            ..self.policy
        };
        let outcome = {
            let send = self.submitter.submit_with_retry(&envelope, &raw, one);
            tokio::pin!(send);
            let mut renew = tokio::time::interval(self.lease / 3);
            renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            renew.tick().await; // the first tick is immediate
            loop {
                tokio::select! {
                    o = &mut send => break Some(o),
                    // Another worker has claimed the message, or the
                    // operator has acted on it (Forgejo server #32): stop
                    // here. Dropping the send closes the connection, so a
                    // message whose data has not ended is not taken.
                    _ = renew.tick() => if !self.renew_lease(id, token).await {
                        break None;
                    },
                }
            }
        };

        let last = u32::try_from(attempt).unwrap_or(u32::MAX) >= self.policy.max_attempts.max(1);
        let mut result: HashMap<&str, (RecipientStatus, Option<&Failure>)> = HashMap::new();
        // `None`: the lease was lost mid-send and the send was stopped.
        let lost = outcome.is_none();
        let outcome = outcome.unwrap_or_default();
        for to in &outcome.delivered {
            result.insert(to, (RecipientStatus::Delivered, None));
        }
        for (to, f) in &outcome.failed {
            result.insert(to, (RecipientStatus::Rejected, Some(f)));
        }
        for (to, f) in &outcome.pending {
            let status = match f.class {
                FailureClass::Temporary if last => RecipientStatus::Expired,
                FailureClass::Temporary => RecipientStatus::Deferred,
                // Only `failed` carries permanent failures; treat a stray one
                // the same way.
                FailureClass::Permanent => RecipientStatus::Rejected,
                FailureClass::Setup => RecipientStatus::Setup,
                FailureClass::Unknown => RecipientStatus::Unknown,
            };
            result.insert(to, (status, Some(f)));
        }

        let mut tx = self.db.begin().await?;
        report.attempt = u32::try_from(attempt).unwrap_or(u32::MAX);
        if lost || !holds(&mut tx, id, token).await? {
            // This worker overran its lease and the message was taken over
            // (its rows recorded as unknown) or released or given up by the
            // operator since. Store nothing and leave the message alone.
            report.superseded = waiting.len();
            audit_base
                .record(
                    &mut tx,
                    "outbound.attempt",
                    serde_json::json!({
                        "attempt": attempt,
                        "recipients": waiting.len(),
                        "superseded": waiting.len(),
                    }),
                )
                .await?;
            tx.commit().await?;
            return Ok(report);
        }
        for r in &waiting {
            // Every recipient sent is in the outcome. If one is missing, the
            // attempt's result for it is not known: hold it.
            let (status, failure) = result
                .get(r.addr.as_str())
                .copied()
                .unwrap_or((RecipientStatus::Unknown, None));
            let code = failure
                .and_then(|f| f.reply.as_ref())
                .map(|r| r.code as i16);
            let detail = match failure {
                Some(f) => Some(ck.seal_part(
                    Field::OutboundDetail,
                    account_id,
                    id,
                    r.idx as u16,
                    f.text.as_bytes(),
                )?),
                None => None,
            };
            // Only rows still `sending`: if this worker overran its lease and
            // another worker has recorded them as unknown, that stands.
            let stored = sqlx::query(
                "UPDATE outbound_recipients SET status = $3, reply_code = $4, \
                   detail_sealed = $5, updated_at = now() \
                 WHERE message_id = $1 AND idx = $2 AND status = 'sending'",
            )
            .bind(id)
            .bind(r.idx)
            .bind(status.as_str())
            .bind(code)
            .bind(detail)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if stored == 0 {
                report.superseded += 1;
                continue;
            }
            // The sender hears of it only here: mailcow took nothing, so it
            // sends no bounce.
            if matches!(status, RecipientStatus::Rejected | RecipientStatus::Expired) {
                crate::gateway::items::failed(&mut tx, id, &r.addr, status.as_str(), code).await?;
            }
            match status {
                RecipientStatus::Delivered => report.delivered += 1,
                RecipientStatus::Rejected => report.rejected += 1,
                RecipientStatus::Deferred => report.deferred += 1,
                RecipientStatus::Expired => report.expired += 1,
                RecipientStatus::Unknown => report.unknown += 1,
                RecipientStatus::Setup => report.setup += 1,
                _ => unreachable!("not an attempt result"),
            }
        }
        if report.deferred > 0 {
            let delay = backoff(&self.policy, attempt);
            sqlx::query(
                "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL, \
                   next_attempt_at = now() + make_interval(secs => $2) \
                 WHERE id = $1",
            )
            .bind(id)
            .bind(delay.as_secs_f64())
            .execute(&mut *tx)
            .await?;
        } else {
            finish(&mut tx, id).await?;
            report.finished = true;
        }
        audit_base
            .record(
                &mut tx,
                "outbound.attempt",
                serde_json::json!({
                    "attempt": attempt,
                    "recipients": waiting.len(),
                    "delivered": report.delivered,
                    "rejected": report.rejected,
                    "deferred": report.deferred,
                    "expired": report.expired,
                    "unknown": report.unknown - report.interrupted,
                    "setup": report.setup,
                    "superseded": report.superseded,
                }),
            )
            .await?;
        tx.commit().await?;
        Ok(report)
    }

    /// Extend this worker's lease on `id` while an attempt runs. Only while
    /// the token is still this worker's: once another worker has claimed the
    /// message, or the operator has acted on it, it is not this worker's to
    /// extend. Returns false only when the lease is known to be lost, and
    /// the attempt then stops. A database error is logged and the attempt
    /// goes on; if the lease was lost meanwhile, its results are counted as
    /// superseded when it ends.
    async fn renew_lease(&self, id: Uuid, token: Uuid) -> bool {
        let r = sqlx::query(
            "UPDATE outbound_messages SET lease_until = now() + make_interval(secs => $2) \
             WHERE id = $1 AND finished_at IS NULL AND lease_token = $3",
        )
        .bind(id)
        .bind(self.lease.as_secs_f64())
        .bind(token)
        .execute(&self.db)
        .await;
        match r {
            Ok(r) if r.rows_affected() == 1 => true,
            Ok(_) => {
                tracing::warn!(message = %id, "outbound lease lost during a send; stopping it");
                false
            }
            Err(e) => {
                tracing::warn!(message = %id, "outbound lease renewal failed: {e}");
                true
            }
        }
    }

    /// [`Self::run_once`] until no message is due. Returns the attempts.
    pub async fn drain(&self) -> Result<Vec<Attempt>, OutboundError> {
        let mut done = Vec::new();
        while let Some(a) = self.run_once().await? {
            done.push(a);
        }
        Ok(done)
    }

    /// Drain the queue every `interval` until `stop` turns true. Errors are
    /// logged and the loop goes on.
    pub async fn run(self, interval: Duration, mut stop: tokio::sync::watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.wait_for(|v| *v) => return,
            }
            loop {
                match self.run_once().await {
                    Ok(Some(a)) => {
                        if a.unknown > 0 || a.setup > 0 {
                            tracing::warn!(
                                message = %a.message_id,
                                unknown = a.unknown,
                                setup = a.setup,
                                "outbound mail held for the operator"
                            );
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!("outbound queue: {e}");
                        break;
                    }
                }
                if *stop.borrow() {
                    return;
                }
            }
        }
    }
}

/// One recipient's stored state, for the operator and for tests. The
/// address and failure text are opened with the account's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientState {
    pub address: String,
    pub status: RecipientStatus,
    pub attempts: i32,
    pub reply_code: Option<i16>,
    pub detail: Option<String>,
}

/// The recipients of one outbound message, in envelope order.
pub async fn recipients(
    db: &PgPool,
    key: &MailKey,
    message_id: Uuid,
) -> Result<Vec<RecipientState>, OutboundError> {
    let account_id: Option<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM outbound_messages WHERE id = $1")
            .bind(message_id)
            .fetch_optional(db)
            .await?;
    let Some(account_id) = account_id else {
        return Ok(Vec::new());
    };
    let mut conn = db.acquire().await?;
    let ck = content_key(&mut conn, key, account_id).await?;
    let rows: Vec<RecipientRow> = sqlx::query_as(
        "SELECT idx, rcpt_sealed, status, attempts, reply_code, detail_sealed \
         FROM outbound_recipients WHERE message_id = $1 ORDER BY idx",
    )
    .bind(message_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (idx, rcpt, status, attempts, reply_code, detail) in rows {
        out.push(RecipientState {
            address: open_text(&ck, Field::OutboundRcpt, account_id, message_id, idx, &rcpt)?,
            status: RecipientStatus::parse(&status).ok_or(CryptoError::Open)?,
            attempts,
            reply_code,
            detail: match detail {
                Some(d) => Some(open_text(
                    &ck,
                    Field::OutboundDetail,
                    account_id,
                    message_id,
                    idx,
                    &d,
                )?),
                None => None,
            },
        });
    }
    Ok(out)
}

fn open_text(
    ck: &ContentKey,
    field: Field,
    account_id: Uuid,
    message_id: Uuid,
    idx: i16,
    sealed: &[u8],
) -> Result<String, CryptoError> {
    let part = u16::try_from(idx).map_err(|_| CryptoError::Open)?;
    let bytes = ck.open_part(field, account_id, message_id, part, sealed)?;
    String::from_utf8(bytes).map_err(|_| CryptoError::Open)
}

/// The wait after attempt `attempt` (from 1): `first_delay`, doubling, at
/// most `max_delay`.
fn backoff(policy: &RetryPolicy, attempt: i32) -> Duration {
    let doublings = u32::try_from(attempt.saturating_sub(1))
        .unwrap_or(0)
        .min(30);
    policy
        .first_delay
        .saturating_mul(1u32 << doublings)
        .min(policy.max_delay)
}

/// A message that cannot be opened: hold every recipient that has not had a
/// final result as `setup`, for the operator, and stop taking the message.
async fn hold_unreadable(
    db: &PgPool,
    audit_base: &AuditBase,
    token: Uuid,
) -> Result<Attempt, OutboundError> {
    let mut tx = db.begin().await?;
    if !holds(&mut tx, audit_base.id, token).await? {
        return Ok(Attempt {
            message_id: audit_base.id,
            ..Attempt::default()
        });
    }
    let held = sqlx::query(
        "UPDATE outbound_recipients SET status = 'setup', updated_at = now() \
         WHERE message_id = $1 AND status IN ('pending', 'deferred', 'sending')",
    )
    .bind(audit_base.id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    finish(&mut tx, audit_base.id).await?;
    audit_base
        .record(
            &mut tx,
            "outbound.unreadable",
            serde_json::json!({ "setup": held }),
        )
        .await?;
    tx.commit().await?;
    Ok(Attempt {
        message_id: audit_base.id,
        setup: held as usize,
        finished: true,
        ..Attempt::default()
    })
}

// ---------------------------------------------------------------------------
// Operator commands (Forgejo server #25): see what is held and decide.
// ---------------------------------------------------------------------------

/// One recipient held for the operator (`unknown` or `setup`), or with
/// [`held_with`]'s `waiting` also one still waiting to be sent. The address
/// and the last failure text are filled in only when asked for.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct HeldRecipient {
    pub message_id: Uuid,
    pub account: String,
    pub idx: i16,
    pub status: &'static str,
    pub attempts: i32,
    pub reply_code: Option<i16>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: time::OffsetDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The message's `Message-ID` header, as mailcow's Postfix log records
    /// it: what to look for before releasing an `unknown` recipient. Only
    /// with the key; `None` when the message has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id_header: Option<String>,
    /// With the key: the account key, this address, this failure text or
    /// the message could not be opened, so what could not be opened is left
    /// out (server #100). The other rows are listed in full.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

type HeldRow = (
    Uuid,
    Uuid,
    String,
    i16,
    String,
    i32,
    Option<i16>,
    time::OffsetDateTime,
    Vec<u8>,
    Option<Vec<u8>>,
);

/// Every recipient held as `unknown` or `setup`, oldest first. With `key`,
/// each address, failure text and `Message-ID` header is opened and
/// included; without it, none is. A field that cannot be opened (a sealed
/// value or the account key that fails authentication) is left out and its
/// row marked `unreadable`, so one corrupt message never hides the others
/// (server #100). Audited as `outbound.held_listed` with counts only.
pub async fn held(db: &PgPool, key: Option<&MailKey>) -> Result<Vec<HeldRecipient>, OutboundError> {
    held_with(db, key, false).await
}

/// [`held`], and with `waiting` also the recipients still waiting to be
/// sent (`pending`, `deferred`): after a restore some of them may already be
/// in mailcow, and the operator gives those up by their `idx` (server #162).
pub async fn held_with(
    db: &PgPool,
    key: Option<&MailKey>,
    waiting: bool,
) -> Result<Vec<HeldRecipient>, OutboundError> {
    let statuses: &[&str] = if waiting {
        &["unknown", "setup", "pending", "deferred"]
    } else {
        &["unknown", "setup"]
    };
    let mut conn = db.acquire().await?;
    let rows: Vec<HeldRow> = sqlx::query_as(
        "SELECT m.id, m.account_id, a.name, r.idx, r.status, r.attempts, r.reply_code, \
           r.updated_at, r.rcpt_sealed, r.detail_sealed \
         FROM outbound_recipients r \
         JOIN outbound_messages m ON m.id = r.message_id \
         JOIN accounts a ON a.id = m.account_id \
         WHERE r.status = ANY($1) \
         ORDER BY r.updated_at, m.id, r.idx",
    )
    .bind(statuses)
    .fetch_all(&mut *conn)
    .await?;
    // `None`: the account key, or the message, could not be opened.
    let mut keys: HashMap<Uuid, Option<ContentKey>> = HashMap::new();
    let mut header_ids: HashMap<Uuid, Option<Option<String>>> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for (
        message_id,
        account_id,
        account,
        idx,
        status,
        attempts,
        reply_code,
        updated_at,
        rcpt,
        detail,
    ) in rows
    {
        let status = RecipientStatus::parse(&status)
            .ok_or(CryptoError::Open)?
            .as_str();
        let mut unreadable = false;
        let (address, detail, message_id_header) = match key {
            None => (None, None, None),
            Some(key) => {
                if let std::collections::hash_map::Entry::Vacant(e) = keys.entry(account_id) {
                    e.insert(match content_key(&mut conn, key, account_id).await {
                        Ok(ck) => Some(ck),
                        Err(MailError::Crypto(_)) => None,
                        Err(MailError::Db(e)) => return Err(e.into()),
                    });
                }
                match &keys[&account_id] {
                    None => {
                        unreadable = true;
                        (None, None, None)
                    }
                    Some(ck) => {
                        let mut opened = |r: Result<String, CryptoError>| match r {
                            Ok(v) => Some(v),
                            Err(_) => {
                                unreadable = true;
                                None
                            }
                        };
                        let address = opened(open_text(
                            ck,
                            Field::OutboundRcpt,
                            account_id,
                            message_id,
                            idx,
                            &rcpt,
                        ));
                        let detail = detail.and_then(|d| {
                            opened(open_text(
                                ck,
                                Field::OutboundDetail,
                                account_id,
                                message_id,
                                idx,
                                &d,
                            ))
                        });
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            header_ids.entry(message_id)
                        {
                            let raw: Vec<u8> = sqlx::query_scalar(
                                "SELECT raw_sealed FROM outbound_messages WHERE id = $1",
                            )
                            .bind(message_id)
                            .fetch_one(&mut *conn)
                            .await?;
                            e.insert(
                                ck.open(Field::OutboundRaw, account_id, message_id, &raw)
                                    .ok()
                                    .map(|raw| message_id_header(&raw)),
                            );
                        }
                        let header = match &header_ids[&message_id] {
                            Some(h) => h.clone(),
                            None => {
                                unreadable = true;
                                None
                            }
                        };
                        (address, detail, header)
                    }
                }
            }
        };
        out.push(HeldRecipient {
            message_id,
            account,
            idx,
            status,
            attempts,
            reply_code,
            updated_at,
            address,
            detail,
            message_id_header,
            unreadable,
        });
    }
    let messages = out
        .iter()
        .map(|h| h.message_id)
        .collect::<std::collections::HashSet<_>>()
        .len();
    let unreadable = out
        .iter()
        .filter(|h| h.unreadable)
        .map(|h| h.message_id)
        .collect::<std::collections::HashSet<_>>()
        .len();
    audit::record(
        &mut *conn,
        "mail",
        "outbound.held_listed",
        None,
        serde_json::json!({
            "recipients": out.len(),
            "messages": messages,
            "waiting_included": waiting,
            "unreadable_messages": unreadable,
            "addresses_shown": key.is_some(),
        }),
    )
    .await?;
    Ok(out)
}

/// The value of the first `Message-ID` header in the header section of
/// `raw`, unfolded and trimmed, or `None` if there is none.
pub fn message_id_header(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    while let Some(line) = lines.next() {
        if line.is_empty() {
            return None;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim_end().eq_ignore_ascii_case("message-id") {
            continue;
        }
        let mut value = value.trim().to_string();
        // Folded continuation lines start with white space.
        for more in lines.by_ref() {
            if !more.starts_with([' ', '\t']) {
                break;
            }
            value.push(' ');
            value.push_str(more.trim());
        }
        let value = value.trim().to_string();
        return (!value.is_empty()).then_some(value);
    }
    None
}

/// Which held recipients [`release`] puts back in the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// `setup` only: for use once the Server's set-up is fixed.
    Setup,
    /// `setup` and `unknown`. mailcow may already have the message for an
    /// `unknown` recipient, so a resend can deliver it twice: the caller
    /// must have the operator confirm that mailcow does not have it.
    SetupAndUnknown,
}

/// Put the held recipients of `message_id` back to `deferred`, due now.
/// Returns how many were released; with none to release, nothing changes.
/// The message's attempt count is kept, so a message released after its
/// last allowed attempt gets one more and then expires if refused for now.
/// Refused with [`OutboundError::Busy`] while a worker holds the message.
pub async fn release(db: &PgPool, message_id: Uuid, which: Release) -> Result<u64, OutboundError> {
    let statuses: &[&str] = match which {
        Release::Setup => &["setup"],
        Release::SetupAndUnknown => &["setup", "unknown"],
    };
    let mut tx = db.begin().await?;
    let base = lock_for_operator(&mut tx, message_id).await?;
    let released = sqlx::query(
        "UPDATE outbound_recipients SET status = 'deferred', updated_at = now() \
         WHERE message_id = $1 AND status = ANY($2)",
    )
    .bind(message_id)
    .bind(statuses)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if released > 0 {
        sqlx::query(
            "UPDATE outbound_messages SET finished_at = NULL, lease_until = NULL, lease_token = NULL, \
               next_attempt_at = now() \
             WHERE id = $1",
        )
        .bind(message_id)
        .execute(&mut *tx)
        .await?;
    }
    base.record(
        &mut tx,
        "outbound.released",
        serde_json::json!({
            "released": released,
            "unknown_included": which == Release::SetupAndUnknown,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(released)
}

/// Mark every recipient of `message_id` without a final result (waiting or
/// held) as `expired`, which is final, and stop taking the message. Returns
/// how many were marked. The message counts as finished from now, so the
/// retention pass keeps it for its full period after the decision; with
/// nothing to mark, the message is left as it is (the call is still
/// audited). Refused
/// with [`OutboundError::Busy`] while a worker holds the message.
pub async fn give_up(db: &PgPool, message_id: Uuid) -> Result<u64, OutboundError> {
    let mut tx = db.begin().await?;
    let base = lock_for_operator(&mut tx, message_id).await?;
    let expired = sqlx::query(
        "UPDATE outbound_recipients SET status = 'expired', updated_at = now() \
         WHERE message_id = $1 AND status IN ('pending', 'deferred', 'unknown', 'setup')",
    )
    .bind(message_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if expired > 0 {
        sqlx::query(
            "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL, \
               finished_at = now() \
             WHERE id = $1",
        )
        .bind(message_id)
        .execute(&mut *tx)
        .await?;
    }
    base.record(
        &mut tx,
        "outbound.given_up",
        serde_json::json!({ "expired": expired }),
    )
    .await?;
    tx.commit().await?;
    Ok(expired)
}

/// Mark the chosen recipients of `message_id` (by `idx`, as `outbound held`
/// lists them) as `expired`, which is final, and leave the others as they
/// are (server #162): after a restore, mailcow may have a message for some
/// recipients only. Returns how many were marked.
///
/// The whole call is refused, with nothing changed, if a chosen recipient
/// does not exist, is `sending`, or already has a final result, and with
/// [`OutboundError::Busy`] while a worker holds the message (an unexpired
/// lease). A recipient that was not chosen being `sending` does not block it.
/// When no recipient is left waiting or sending, the message counts as
/// finished from now, so the retention period starts from the decision.
pub async fn give_up_recipients(
    db: &PgPool,
    message_id: Uuid,
    idxs: &[i16],
) -> Result<u64, OutboundError> {
    let mut tx = db.begin().await?;
    let base = lock_message(&mut tx, message_id).await?;
    let mut chosen: Vec<i16> = idxs.to_vec();
    chosen.sort_unstable();
    chosen.dedup();
    for &idx in &chosen {
        let status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM outbound_recipients WHERE message_id = $1 AND idx = $2",
        )
        .bind(message_id)
        .bind(idx)
        .fetch_optional(&mut *tx)
        .await?;
        let status = status
            .as_deref()
            .and_then(RecipientStatus::parse)
            .ok_or(OutboundError::NoRecipient(idx))?;
        if !matches!(
            status,
            RecipientStatus::Pending
                | RecipientStatus::Deferred
                | RecipientStatus::Unknown
                | RecipientStatus::Setup
        ) {
            return Err(OutboundError::RecipientFinal {
                idx,
                status: status.as_str(),
            });
        }
    }
    let expired = sqlx::query(
        "UPDATE outbound_recipients SET status = 'expired', updated_at = now() \
         WHERE message_id = $1 AND idx = ANY($2)",
    )
    .bind(message_id)
    .bind(&chosen)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let open: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM outbound_recipients \
                        WHERE message_id = $1 AND status IN ('pending', 'deferred', 'sending'))",
    )
    .bind(message_id)
    .fetch_one(&mut *tx)
    .await?;
    if expired > 0 && !open {
        sqlx::query(
            "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL, \
               finished_at = now() \
             WHERE id = $1",
        )
        .bind(message_id)
        .execute(&mut *tx)
        .await?;
    }
    base.record(
        &mut tx,
        "outbound.given_up",
        serde_json::json!({ "expired": expired, "chosen": chosen.len() }),
    )
    .await?;
    tx.commit().await?;
    Ok(expired)
}

/// Record as `unknown` (held for the operator) every `sending` recipient of
/// a message no worker holds, without SMTP (server #162). It is the rule a
/// worker applies when it takes over a message whose lease has passed, so it
/// is safe next to a running worker: a message with an unexpired lease, or
/// one another transaction has locked, is left alone. After a restore every
/// lease from the dump has long passed. mailcow may have the message for
/// those recipients, so they are never sent again unless the operator
/// releases them. Returns how many recipients were recorded.
pub async fn reconcile(db: &PgPool) -> Result<u64, OutboundError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT message_id FROM outbound_recipients WHERE status = 'sending'",
    )
    .fetch_all(db)
    .await?;
    let mut total = 0;
    for id in ids {
        let mut tx = db.begin().await?;
        let row: Option<(i32, Vec<u8>)> = sqlx::query_as(
            "SELECT size_bytes, sha256 FROM outbound_messages \
             WHERE id = $1 AND (lease_until IS NULL OR lease_until <= now()) \
             FOR UPDATE SKIP LOCKED",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((size, sha)) = row else {
            continue;
        };
        // Take the lease from a worker whose lease has passed but which may
        // still be running (a pause, a database outage): its renewal checks
        // the token, so it stops instead of sending on, as after another
        // worker's takeover.
        sqlx::query(
            "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let n = sqlx::query(
            "UPDATE outbound_recipients SET status = 'unknown', reply_code = NULL, \
               detail_sealed = NULL, updated_at = now() \
             WHERE message_id = $1 AND status = 'sending'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n > 0 {
            AuditBase {
                id,
                size,
                sha256: crate::stations::ca::hex(&sha),
            }
            .record(
                &mut tx,
                "outbound.reconciled",
                serde_json::json!({ "unknown": n }),
            )
            .await?;
        }
        tx.commit().await?;
        total += n;
    }
    Ok(total)
}

/// Lock `message_id` for an operator change that names recipients: refused
/// with [`OutboundError::Busy`] only while a worker's lease is unexpired.
async fn lock_message(tx: &mut PgConnection, message_id: Uuid) -> Result<AuditBase, OutboundError> {
    let row: Option<(i32, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT size_bytes, sha256, (lease_until IS NOT NULL AND lease_until > now()) \
         FROM outbound_messages WHERE id = $1 FOR UPDATE",
    )
    .bind(message_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((size, sha, leased)) = row else {
        return Err(OutboundError::NoMessage);
    };
    if leased {
        return Err(OutboundError::Busy);
    }
    // A worker whose lease has passed may still be running: take its token,
    // so its next renewal fails and it stops.
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL WHERE id = $1",
    )
    .bind(message_id)
    .execute(&mut *tx)
    .await?;
    Ok(AuditBase {
        id: message_id,
        size,
        sha256: crate::stations::ca::hex(&sha),
    })
}

/// Lock `message_id` for an operator change. A message a worker holds (an
/// unexpired lease, or recipients still `sending`) is refused: the worker
/// stores its own results when its attempt ends and would overwrite the
/// change. A `sending` row left by a stopped worker turns `unknown` on the
/// next pass after its lease passes; the operator acts after that.
async fn lock_for_operator(
    tx: &mut PgConnection,
    message_id: Uuid,
) -> Result<AuditBase, OutboundError> {
    let row: Option<(i32, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT size_bytes, sha256, (lease_until IS NOT NULL AND lease_until > now()) \
         FROM outbound_messages WHERE id = $1 FOR UPDATE",
    )
    .bind(message_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((size, sha, leased)) = row else {
        return Err(OutboundError::NoMessage);
    };
    let sending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM outbound_recipients \
                        WHERE message_id = $1 AND status = 'sending')",
    )
    .bind(message_id)
    .fetch_one(&mut *tx)
    .await?;
    if leased || sending {
        return Err(OutboundError::Busy);
    }
    Ok(AuditBase {
        id: message_id,
        size,
        sha256: crate::stations::ca::hex(&sha),
    })
}

/// Lock `id` and say whether `token` still holds it (migration 0020).
async fn holds(conn: &mut PgConnection, id: Uuid, token: Uuid) -> Result<bool, sqlx::Error> {
    let current: Option<Option<Uuid>> =
        sqlx::query_scalar("SELECT lease_token FROM outbound_messages WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(conn)
            .await?;
    Ok(current.flatten() == Some(token))
}

async fn finish(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE outbound_messages SET lease_until = NULL, lease_token = NULL, finished_at = now() \
         WHERE id = $1",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

struct AuditBase {
    id: Uuid,
    size: i32,
    sha256: String,
}

impl AuditBase {
    async fn record(
        &self,
        conn: &mut PgConnection,
        action: &str,
        extra: serde_json::Value,
    ) -> Result<(), sqlx::Error> {
        let mut detail = serde_json::json!({ "size": self.size, "sha256": self.sha256 });
        if let (Some(d), serde_json::Value::Object(e)) = (detail.as_object_mut(), extra) {
            d.extend(e);
        }
        audit::record(conn, "mail", action, Some(&self.id.to_string()), detail).await?;
        Ok(())
    }
}

/// Delete outbound messages (and their recipient rows) that finished at
/// least `after` before `now`, in batches of `batch`. A message with a
/// recipient still held for the operator (`unknown` or `setup`) is kept,
/// however old. Returns how many messages were deleted.
///
/// The outer conditions repeat the inner ones, and a message locked by
/// another transaction is skipped, so a message that something else is
/// changing right now is left for the next pass. A command that changes a
/// held recipient must lock its message row first.
pub async fn purge_finished(
    db: &PgPool,
    after: time::Duration,
    now: time::OffsetDateTime,
    batch: i64,
) -> Result<u64, sqlx::Error> {
    let cutoff = now - after;
    let mut total = 0;
    loop {
        let n = sqlx::query(
            "DELETE FROM outbound_messages m WHERE m.id IN ( \
               SELECT o.id FROM outbound_messages o \
               WHERE o.finished_at IS NOT NULL AND o.finished_at <= $1 \
                 AND NOT EXISTS (SELECT 1 FROM outbound_recipients r \
                   WHERE r.message_id = o.id AND r.status IN ('unknown', 'setup')) \
               LIMIT $2 FOR UPDATE SKIP LOCKED) \
             AND m.finished_at IS NOT NULL AND m.finished_at <= $1 \
             AND NOT EXISTS (SELECT 1 FROM outbound_recipients r \
               WHERE r.message_id = m.id AND r.status IN ('unknown', 'setup'))",
        )
        .bind(cutoff)
        .bind(batch)
        .execute(db)
        .await?
        .rows_affected();
        total += n;
        if n < batch.max(1) as u64 {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_the_cap() {
        let p = RetryPolicy {
            max_attempts: 10,
            first_delay: Duration::from_secs(60),
            max_delay: Duration::from_secs(600),
        };
        let secs: Vec<u64> = (1..=6).map(|a| backoff(&p, a).as_secs()).collect();
        assert_eq!(secs, [60, 120, 240, 480, 600, 600]);
        assert_eq!(backoff(&p, 1000).as_secs(), 600);
    }

    #[test]
    fn message_id_header_is_found_in_the_header_section_only() {
        let m = b"From: a@x\r\nmessage-id:  <1@x>\r\nSubject: s\r\n\r\nbody";
        assert_eq!(message_id_header(m).as_deref(), Some("<1@x>"));
        let folded = b"Message-ID:\r\n <2@x>\r\nTo: b@y\r\n\r\n";
        assert_eq!(message_id_header(folded).as_deref(), Some("<2@x>"));
        let in_body = b"From: a@x\n\nMessage-ID: <3@x>\n";
        assert_eq!(message_id_header(in_body), None);
        assert_eq!(message_id_header(b"Message-ID:\r\n\r\n"), None);
    }

    #[test]
    fn status_round_trip() {
        for s in [
            RecipientStatus::Pending,
            RecipientStatus::Deferred,
            RecipientStatus::Sending,
            RecipientStatus::Delivered,
            RecipientStatus::Rejected,
            RecipientStatus::Expired,
            RecipientStatus::Unknown,
            RecipientStatus::Setup,
            RecipientStatus::Cancelled,
        ] {
            assert_eq!(RecipientStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(RecipientStatus::parse("queued"), None);
    }
}
