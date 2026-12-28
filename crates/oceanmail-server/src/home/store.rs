//! Grant-set persistence.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::accounts::names::AccountName;
use crate::audit;
use crate::stations::store::station_name;

/// How far in the future a Station's event clock may be before the event is
/// refused (boats' clocks drift; GPS usually keeps them close).
pub const MAX_CLOCK_SKEW: time::Duration = time::Duration::minutes(10);

/// Most unconfirmed join notices one Station may have open at a time. Further
/// joins are refused until the holders confirm, the Station reports
/// departures, or the claims expire.
pub const MAX_PENDING_GRANTS_PER_STATION: i64 = 50;

/// How long an unconfirmed join stays open. After this it is not listed, not
/// confirmable and not counted against the Station; a new notice starts a new
/// claim.
pub const PENDING_GRANT_TTL: time::Duration = time::Duration::days(7);

fn pending_cutoff() -> OffsetDateTime {
    OffsetDateTime::now_utc() - PENDING_GRANT_TTL
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Joined,
    Departed,
}

impl EventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Joined => "joined",
            Self::Departed => "departed",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HomeError {
    #[error("no such station")]
    NoStation,
    #[error("no such account")]
    NoAccount,
    #[error("no grant for this account on that station")]
    NoGrant,
    #[error("too many unconfirmed join notices from this station")]
    TooManyPending,
    #[error("event time is too far in the future")]
    FutureEvent,
    #[error("event id was already used for a different event")]
    EventIdReused,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Outcome of a Station notice, also returned again for a repeated event id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventResult {
    /// Join recorded; waits for the account holder to confirm.
    PendingConfirmation,
    /// Join for a grant that is already active.
    AlreadyActive,
    Departed,
    /// Departure for an account that was never on this Station.
    NotOnStation,
    /// Older than the latest event already applied; nothing changed.
    Stale,
}

impl EventResult {
    fn as_str(self) -> &'static str {
        match self {
            Self::PendingConfirmation => "pending_confirmation",
            Self::AlreadyActive => "already_active",
            Self::Departed => "departed",
            Self::NotOnStation => "not_on_station",
            Self::Stale => "stale",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending_confirmation" => Self::PendingConfirmation,
            "already_active" => Self::AlreadyActive,
            "departed" => Self::Departed,
            "not_on_station" => Self::NotOnStation,
            "stale" => Self::Stale,
            _ => return None,
        })
    }
}

/// The enabled account with this name, if any.
async fn account_id(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let Ok(name) = AccountName::for_lookup(name) else {
        return Ok(None);
    };
    sqlx::query_scalar("SELECT id FROM accounts WHERE name = $1 AND disabled_at IS NULL")
        .bind(name.as_str())
        .fetch_optional(&mut **tx)
        .await
}

/// Identifies the name a notice gave, whether or not it matches an account:
/// SHA-256 over a fixed label and the name in lookup form, or the raw text
/// when it is not a valid name. Migration 0009 computes the same value in SQL
/// for notices stored before it.
fn subject_key(name: &str) -> [u8; 32] {
    let lookup = AccountName::for_lookup(name).map(|n| n.as_str().to_owned());
    let mut h = Sha256::new();
    h.update(b"oceanmail-station-notice-subject-v1\n");
    h.update(lookup.as_deref().unwrap_or(name).as_bytes());
    h.finalize().into()
}

/// Refuse a new pending claim when the Station already has the maximum
/// number of unexpired ones for other names. Claims for names that match no
/// account count the same as grants for real accounts, so the cap answers
/// alike whichever names exist.
async fn check_pending_cap(
    tx: &mut Transaction<'_, Postgres>,
    station_id: Uuid,
    subject: Subject,
    subject_sha256: &[u8; 32],
) -> Result<(), HomeError> {
    let own_account = match subject {
        Subject::Account(id) => Some(id),
        Subject::Unmatched => None,
    };
    let open: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM account_station_grants \
                 WHERE station_id = $1 AND status = 'pending' AND claimed_at > $2 \
                   AND account_id IS DISTINCT FROM $3) \
              + (SELECT count(*) FROM station_unmatched_claims \
                 WHERE station_id = $1 AND status = 'pending' AND claimed_at > $2 \
                   AND subject_sha256 <> $4)",
    )
    .bind(station_id)
    .bind(pending_cutoff())
    .bind(own_account)
    .bind(&subject_sha256[..])
    .fetch_one(&mut **tx)
    .await?;
    if open >= MAX_PENDING_GRANTS_PER_STATION {
        return Err(HomeError::TooManyPending);
    }
    Ok(())
}

/// What a notice names: an enabled account, or a name that matches none
/// (unknown, disabled or invalid).
#[derive(Debug, Clone, Copy)]
enum Subject {
    Account(Uuid),
    Unmatched,
}

/// Apply a join/departure notice from an authenticated Station. Idempotent
/// by `event_id`; out-of-order events older than the last applied one are
/// ignored.
///
/// A notice naming an unknown, disabled or invalid account follows the same
/// rules as one naming a real account (pending claim, departure, stale
/// ordering, expiry, the per-Station cap, event-id replay), with its state
/// kept in `station_unmatched_claims` instead of a grant. A Station therefore
/// gets the same answers whether or not a name is an account. Only the
/// holder's own actions (confirming, or leaving from their side) differ.
pub async fn station_event(
    db: &PgPool,
    station_id: Uuid,
    event_id: Uuid,
    account: &str,
    kind: EventKind,
    occurred_at: OffsetDateTime,
) -> Result<EventResult, HomeError> {
    if occurred_at > OffsetDateTime::now_utc() + MAX_CLOCK_SKEW {
        return Err(HomeError::FutureEvent);
    }
    let mut tx = db.begin().await?;
    // Serialize notices per Station so the pending cap holds under concurrency.
    sqlx::query("SELECT 1 FROM stations WHERE id = $1 FOR UPDATE")
        .bind(station_id)
        .execute(&mut *tx)
        .await?;
    let subject = match account_id(&mut tx, account).await? {
        Some(id) => Subject::Account(id),
        None => Subject::Unmatched,
    };
    let subject_sha256 = subject_key(account);

    // Replay of an event already applied: same answer, no change. The
    // comparison is by the name the notice gave, so it does not depend on
    // whether that name is an account.
    let prior: Option<(Uuid, Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT station_id, subject_sha256, kind, result FROM station_grant_events \
         WHERE event_id = $1 FOR UPDATE",
    )
    .bind(event_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((s, subj, k, result)) = prior {
        if s != station_id || subj != subject_sha256 || k != kind.as_str() {
            return Err(HomeError::EventIdReused);
        }
        return EventResult::parse(&result).ok_or(HomeError::EventIdReused);
    }

    let current: Option<(String, OffsetDateTime)> = match subject {
        Subject::Account(account_id) => {
            sqlx::query_as(
                "SELECT status, last_event_at FROM account_station_grants \
                 WHERE account_id = $1 AND station_id = $2 FOR UPDATE",
            )
            .bind(account_id)
            .bind(station_id)
            .fetch_optional(&mut *tx)
            .await?
        }
        Subject::Unmatched => {
            sqlx::query_as(
                "SELECT status, last_event_at FROM station_unmatched_claims \
                 WHERE station_id = $1 AND subject_sha256 = $2 FOR UPDATE",
            )
            .bind(station_id)
            .bind(&subject_sha256[..])
            .fetch_optional(&mut *tx)
            .await?
        }
    };

    let result = match (kind, &current) {
        (_, Some((_, last))) if occurred_at < *last => EventResult::Stale,
        (EventKind::Joined, Some((status, _))) if status == "active" => {
            // Only a real account's grant can be active.
            if let Subject::Account(account_id) = subject {
                touch(&mut tx, account_id, station_id, occurred_at).await?;
            }
            EventResult::AlreadyActive
        }
        (EventKind::Joined, _) => {
            check_pending_cap(&mut tx, station_id, subject, &subject_sha256).await?;
            claim(&mut tx, station_id, subject, &subject_sha256, occurred_at).await?;
            EventResult::PendingConfirmation
        }
        (EventKind::Departed, None) => EventResult::NotOnStation,
        (EventKind::Departed, Some(_)) => {
            match subject {
                Subject::Account(account_id) => {
                    depart(&mut tx, account_id, station_id, occurred_at).await?
                }
                Subject::Unmatched => {
                    sqlx::query(
                        "UPDATE station_unmatched_claims SET status = 'departed', \
                           last_event_at = GREATEST(last_event_at, $3), updated_at = now() \
                         WHERE station_id = $1 AND subject_sha256 = $2",
                    )
                    .bind(station_id)
                    .bind(&subject_sha256[..])
                    .bind(occurred_at)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            EventResult::Departed
        }
    };

    let account_id = match subject {
        Subject::Account(id) => Some(id),
        Subject::Unmatched => None,
    };
    record_event(
        &mut tx,
        event_id,
        station_id,
        account_id,
        &subject_sha256,
        kind,
        occurred_at,
        result,
    )
    .await?;
    let (action, account_ref) = match account_id {
        Some(id) => (
            format!("station_event.{}", kind.as_str()),
            Some(id.to_string()),
        ),
        None => ("station_event.unknown_account".to_owned(), None),
    };
    audit::record(
        &mut *tx,
        "home",
        &action,
        account_ref.as_deref(),
        serde_json::json!({
            "station_id": station_id,
            "kind": kind.as_str(),
            "result": result.as_str(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(result)
}

/// Open (or reopen) a pending claim. `claimed_at` is the Server's receive
/// time: it is what the holder is shown and what expiry counts from, so the
/// Station's clock cannot extend a claim.
async fn claim(
    tx: &mut Transaction<'_, Postgres>,
    station_id: Uuid,
    subject: Subject,
    subject_sha256: &[u8; 32],
    occurred_at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    match subject {
        Subject::Account(account_id) => sqlx::query(
            "INSERT INTO account_station_grants \
               (account_id, station_id, status, claimed_at, last_event_at) \
             VALUES ($1, $2, 'pending', now(), $3) \
             ON CONFLICT (account_id, station_id) DO UPDATE SET \
               status = 'pending', claimed_at = now(), confirmed_at = NULL, \
               departed_at = NULL, last_event_at = $3, updated_at = now()",
        )
        .bind(account_id)
        .bind(station_id)
        .bind(occurred_at),
        Subject::Unmatched => sqlx::query(
            "INSERT INTO station_unmatched_claims \
               (station_id, subject_sha256, status, claimed_at, last_event_at) \
             VALUES ($1, $2, 'pending', now(), $3) \
             ON CONFLICT (station_id, subject_sha256) DO UPDATE SET \
               status = 'pending', claimed_at = now(), last_event_at = $3, \
               updated_at = now()",
        )
        .bind(station_id)
        .bind(&subject_sha256[..])
        .bind(occurred_at),
    }
    .execute(&mut **tx)
    .await
    .map(|_| ())
}

/// Keep a notice for event-id idempotency.
#[allow(clippy::too_many_arguments)]
async fn record_event(
    tx: &mut Transaction<'_, Postgres>,
    event_id: Uuid,
    station_id: Uuid,
    account_id: Option<Uuid>,
    subject: &[u8; 32],
    kind: EventKind,
    occurred_at: OffsetDateTime,
    result: EventResult,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO station_grant_events \
           (event_id, station_id, account_id, subject_sha256, kind, occurred_at, result) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(event_id)
    .bind(station_id)
    .bind(account_id)
    .bind(&subject[..])
    .bind(kind.as_str())
    .bind(occurred_at)
    .bind(result.as_str())
    .execute(&mut **tx)
    .await
    .map(|_| ())
}

async fn touch(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    station_id: Uuid,
    at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE account_station_grants SET last_event_at = $3, updated_at = now() \
         WHERE account_id = $1 AND station_id = $2",
    )
    .bind(account_id)
    .bind(station_id)
    .bind(at)
    .execute(&mut **tx)
    .await
    .map(|_| ())
}

/// End the grant and cancel the mail still queued for the account at that
/// Station (ADR-015 section 5). The grant is updated first: a delivery
/// holds `FOR SHARE` on the grant, so this waits for one in flight, and the
/// cancel that follows sees its queued row.
async fn depart(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    station_id: Uuid,
    at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    // A Station may still report usage from this time (gateway API 0.1), also
    // after the account joined again and the grant row started over.
    sqlx::query(
        "INSERT INTO account_station_past_grants \
             (account_id, station_id, confirmed_at, departed_at) \
         SELECT account_id, station_id, confirmed_at, GREATEST(confirmed_at, $3) \
         FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2 AND status = 'active' \
         FOR UPDATE",
    )
    .bind(account_id)
    .bind(station_id)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE account_station_grants SET status = 'departed', departed_at = $3, \
           last_event_at = GREATEST(last_event_at, $3), updated_at = now() \
         WHERE account_id = $1 AND station_id = $2",
    )
    .bind(account_id)
    .bind(station_id)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    crate::mail::queue::cancel(
        tx,
        station_id,
        Some(account_id),
        crate::mail::queue::CancelReason::Departed,
    )
    .await
    .map(|_| ())
}

async fn station_id(
    tx: &mut Transaction<'_, Postgres>,
    call_sign: &str,
) -> Result<Uuid, HomeError> {
    let Ok(cs) = station_name(call_sign) else {
        return Err(HomeError::NoStation);
    };
    sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1")
        .bind(cs)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(HomeError::NoStation)
}

/// The account holder confirms a pending join (option A of #11). A pending
/// join older than [`PENDING_GRANT_TTL`] cannot be confirmed. A grant that
/// becomes active queues the account's recent mail for the Station (ADR-015
/// section 4); confirming an active grant again changes nothing.
pub async fn confirm(db: &PgPool, account_id: Uuid, call_sign: &str) -> Result<(), HomeError> {
    let mut tx = db.begin().await?;
    // The Station row first, `FOR KEY SHARE`: the lock the foreign keys of
    // the rows `fill` inserts below take anyway. Notices, revocation and
    // disabling lock it `FOR UPDATE` before they touch the grant; taking it
    // after the grant would deadlock against them (server #106).
    let station_id = station_id(&mut tx, call_sign).await?;
    sqlx::query("SELECT 1 FROM stations WHERE id = $1 FOR KEY SHARE")
        .bind(station_id)
        .execute(&mut *tx)
        .await?;
    // Wait for inbound deliveries to this account that are in flight, and
    // hold new ones until this commits (Forgejo server #33): otherwise a
    // delivery that still saw the grant as pending, and that `fill` below
    // cannot see yet, would reach no Station queue. `deliver_inbound` takes
    // this row `FOR SHARE`. Taken first, before the grant row, so both take
    // their locks in the same order.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR NO KEY UPDATE")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2 \
           AND (status <> 'pending' OR claimed_at > $3) FOR UPDATE",
    )
    .bind(account_id)
    .bind(station_id)
    .bind(pending_cutoff())
    .fetch_optional(&mut *tx)
    .await?;
    let activated = match status.as_deref() {
        Some("pending") => true,
        Some("active") => false,
        _ => return Err(HomeError::NoGrant),
    };
    sqlx::query(
        "UPDATE account_station_grants SET status = 'active', confirmed_at = now(), \
           updated_at = now() \
         WHERE account_id = $1 AND station_id = $2 AND status = 'pending'",
    )
    .bind(account_id)
    .bind(station_id)
    .execute(&mut *tx)
    .await?;
    let queued = if activated {
        crate::mail::queue::fill(&mut tx, account_id, station_id).await?
    } else {
        0
    };
    audit::record(
        &mut *tx,
        "home",
        "grant.confirmed",
        Some(&account_id.to_string()),
        serde_json::json!({ "station_id": station_id, "queued": queued }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The account holder leaves a Station (ADR-015: the user may set their own
/// departure). Takes effect at once.
pub async fn holder_depart(
    db: &PgPool,
    account_id: Uuid,
    call_sign: &str,
) -> Result<(), HomeError> {
    depart_now(db, account_id, call_sign, "grant.departed_by_holder").await
}

/// An operator ends an account's grant on a Station (server #161), for
/// example after a restore brought back a grant that had ended after the
/// dump. The same path as [`holder_depart`]: the grant ends at once and the
/// mail queued for the account at that Station is cancelled. A disabled
/// account can be departed too.
pub async fn operator_depart(db: &PgPool, account: &str, call_sign: &str) -> Result<(), HomeError> {
    let Ok(name) = AccountName::for_lookup(account) else {
        return Err(HomeError::NoAccount);
    };
    let account_id: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE name = $1")
        .bind(name.as_str())
        .fetch_optional(db)
        .await?
        .ok_or(HomeError::NoAccount)?;
    depart_now(db, account_id, call_sign, "grant.departed_by_operator").await
}

/// End a grant that has not ended yet, now, and audit it as `action`.
async fn depart_now(
    db: &PgPool,
    account_id: Uuid,
    call_sign: &str,
    action: &str,
) -> Result<(), HomeError> {
    let mut tx = db.begin().await?;
    let station_id = station_id(&mut tx, call_sign).await?;
    // Before the grant, as `station_event` does: `depart` adds a row that
    // refers to the Station.
    sqlx::query("SELECT 1 FROM stations WHERE id = $1 FOR KEY SHARE")
        .bind(station_id)
        .execute(&mut *tx)
        .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2 AND status <> 'departed')",
    )
    .bind(account_id)
    .bind(station_id)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(HomeError::NoGrant);
    }
    depart(&mut tx, account_id, station_id, OffsetDateTime::now_utc()).await?;
    audit::record(
        &mut *tx,
        "home",
        action,
        Some(&account_id.to_string()),
        serde_json::json!({ "station_id": station_id }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct Grant {
    /// Names the account in the gateway API: the name can change, this cannot.
    pub account_id: Uuid,
    pub account: String,
    pub call_sign: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub claimed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub confirmed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub departed_at: Option<OffsetDateTime>,
}

type GrantRow = (
    Uuid,
    String,
    String,
    String,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
);

fn grant(
    (account_id, account, call_sign, status, claimed_at, confirmed_at, departed_at): GrantRow,
) -> Grant {
    Grant {
        account_id,
        account,
        call_sign,
        status,
        claimed_at,
        confirmed_at,
        departed_at,
    }
}

/// Grants as listed to holders and Stations. Expired pending joins
/// (`$2` is the cutoff) are left out.
macro_rules! grant_select {
    () => {
        "SELECT a.id, a.name, s.call_sign, g.status, g.claimed_at, g.confirmed_at, \
     g.departed_at FROM account_station_grants g \
     JOIN accounts a ON a.id = g.account_id JOIN stations s ON s.id = g.station_id \
     WHERE NOT (g.status = 'pending' AND g.claimed_at <= $2)"
    };
}

pub async fn grants_for_account(db: &PgPool, account_id: Uuid) -> Result<Vec<Grant>, sqlx::Error> {
    let rows: Vec<GrantRow> = sqlx::query_as(concat!(
        grant_select!(),
        " AND g.account_id = $1 ORDER BY s.call_sign"
    ))
    .bind(account_id)
    .bind(pending_cutoff())
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(grant).collect())
}

/// A Station's grants, for reconciliation. Only grants the holder has
/// confirmed are listed (active, or departed after confirmation): unconfirmed
/// joins become grants only for real accounts, so listing them would tell the
/// Station which names are accounts. The Station already knows which joins it
/// sent.
pub async fn grants_for_station(db: &PgPool, station_id: Uuid) -> Result<Vec<Grant>, sqlx::Error> {
    let rows: Vec<GrantRow> = sqlx::query_as(concat!(
        grant_select!(),
        " AND g.station_id = $1 AND g.confirmed_at IS NOT NULL ORDER BY a.name"
    ))
    .bind(station_id)
    .bind(pending_cutoff())
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(grant).collect())
}

/// The delivery set: call signs of Stations where the account holds an
/// active grant on an enabled Station. Inbound mail for the account goes to
/// each of these (and always stays at the Server, the account home).
/// `mail::store::deliver_inbound` queues to the same set in SQL; this is the
/// readable form for the holder and operator views and tests.
pub async fn delivery_stations(db: &PgPool, account_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.call_sign FROM account_station_grants g JOIN stations s ON s.id = g.station_id \
         WHERE g.account_id = $1 AND g.status = 'active' AND s.disabled_at IS NULL \
         ORDER BY s.call_sign",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
}
