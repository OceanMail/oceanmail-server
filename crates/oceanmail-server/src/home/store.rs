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

/// Refuse a new pending grant when the Station already has the maximum
/// number of unexpired ones for other accounts.
async fn check_pending_cap(
    tx: &mut Transaction<'_, Postgres>,
    station_id: Uuid,
    account_id: Option<Uuid>,
) -> Result<(), HomeError> {
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM account_station_grants \
         WHERE station_id = $1 AND status = 'pending' AND claimed_at > $2 \
           AND account_id IS DISTINCT FROM $3",
    )
    .bind(station_id)
    .bind(pending_cutoff())
    .bind(account_id)
    .fetch_one(&mut **tx)
    .await?;
    if open >= MAX_PENDING_GRANTS_PER_STATION {
        return Err(HomeError::TooManyPending);
    }
    Ok(())
}

/// Apply a join/departure notice from an authenticated Station. Idempotent
/// by `event_id`; out-of-order events older than the last applied one are
/// ignored.
///
/// A notice naming an unknown, disabled or invalid account gets the answer a
/// real account with nothing on this Station would get (`pending_confirmation`
/// for a join, `not_on_station` for a departure), so a Station cannot use
/// this route to learn which accounts exist. Its event id is recorded like
/// any other, so a replay of that id is answered the same way too.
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
    let account_id = account_id(&mut tx, account).await?;
    let subject = subject_key(account);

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
        if s != station_id || subj != subject || k != kind.as_str() {
            return Err(HomeError::EventIdReused);
        }
        return EventResult::parse(&result).ok_or(HomeError::EventIdReused);
    }

    let Some(account_id) = account_id else {
        let result = match kind {
            EventKind::Joined => {
                check_pending_cap(&mut tx, station_id, None).await?;
                EventResult::PendingConfirmation
            }
            EventKind::Departed => EventResult::NotOnStation,
        };
        record_event(
            &mut tx,
            event_id,
            station_id,
            None,
            &subject,
            kind,
            occurred_at,
            result,
        )
        .await?;
        audit::record(
            &mut *tx,
            "home",
            "station_event.unknown_account",
            None,
            serde_json::json!({ "station_id": station_id, "kind": kind.as_str() }),
        )
        .await?;
        tx.commit().await?;
        return Ok(result);
    };

    let current: Option<(String, OffsetDateTime)> = sqlx::query_as(
        "SELECT status, last_event_at FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2 FOR UPDATE",
    )
    .bind(account_id)
    .bind(station_id)
    .fetch_optional(&mut *tx)
    .await?;

    let result = match (kind, &current) {
        (_, Some((_, last))) if occurred_at < *last => EventResult::Stale,
        (EventKind::Joined, Some((status, _))) if status == "active" => {
            touch(&mut tx, account_id, station_id, occurred_at).await?;
            EventResult::AlreadyActive
        }
        (EventKind::Joined, _) => {
            check_pending_cap(&mut tx, station_id, Some(account_id)).await?;
            // `claimed_at` is the Server's receive time: it is what the holder
            // is shown and what expiry counts from, so the Station's clock
            // cannot extend a claim.
            sqlx::query(
                "INSERT INTO account_station_grants \
                   (account_id, station_id, status, claimed_at, last_event_at) \
                 VALUES ($1, $2, 'pending', now(), $3) \
                 ON CONFLICT (account_id, station_id) DO UPDATE SET \
                   status = 'pending', claimed_at = now(), confirmed_at = NULL, \
                   departed_at = NULL, last_event_at = $3, updated_at = now()",
            )
            .bind(account_id)
            .bind(station_id)
            .bind(occurred_at)
            .execute(&mut *tx)
            .await?;
            EventResult::PendingConfirmation
        }
        (EventKind::Departed, None) => EventResult::NotOnStation,
        (EventKind::Departed, Some(_)) => {
            depart(&mut tx, account_id, station_id, occurred_at).await?;
            EventResult::Departed
        }
    };

    record_event(
        &mut tx,
        event_id,
        station_id,
        Some(account_id),
        &subject,
        kind,
        occurred_at,
        result,
    )
    .await?;
    audit::record(
        &mut *tx,
        "home",
        &format!("station_event.{}", kind.as_str()),
        Some(&account_id.to_string()),
        serde_json::json!({ "station_id": station_id, "result": result.as_str() }),
    )
    .await?;
    tx.commit().await?;
    Ok(result)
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

async fn depart(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    station_id: Uuid,
    at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE account_station_grants SET status = 'departed', departed_at = $3, \
           last_event_at = GREATEST(last_event_at, $3), updated_at = now() \
         WHERE account_id = $1 AND station_id = $2",
    )
    .bind(account_id)
    .bind(station_id)
    .bind(at)
    .execute(&mut **tx)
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
/// join older than [`PENDING_GRANT_TTL`] cannot be confirmed.
pub async fn confirm(db: &PgPool, account_id: Uuid, call_sign: &str) -> Result<(), HomeError> {
    let mut tx = db.begin().await?;
    let station_id = station_id(&mut tx, call_sign).await?;
    let n = sqlx::query(
        "UPDATE account_station_grants SET status = 'active', confirmed_at = now(), \
           updated_at = now() \
         WHERE account_id = $1 AND station_id = $2 \
           AND (status = 'active' OR (status = 'pending' AND claimed_at > $3))",
    )
    .bind(account_id)
    .bind(station_id)
    .bind(pending_cutoff())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(HomeError::NoGrant);
    }
    audit::record(
        &mut *tx,
        "home",
        "grant.confirmed",
        Some(&account_id.to_string()),
        serde_json::json!({ "station_id": station_id }),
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
    let mut tx = db.begin().await?;
    let station_id = station_id(&mut tx, call_sign).await?;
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
        "grant.departed_by_holder",
        Some(&account_id.to_string()),
        serde_json::json!({ "station_id": station_id }),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct Grant {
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
    String,
    String,
    String,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
);

fn grant((account, call_sign, status, claimed_at, confirmed_at, departed_at): GrantRow) -> Grant {
    Grant {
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
        "SELECT a.name, s.call_sign, g.status, g.claimed_at, g.confirmed_at, \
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
/// confirmed are listed (active, or departed after confirmation): an
/// unconfirmed join is stored only for a real account, so listing it would
/// tell the Station which names exist. The Station already knows which joins
/// it sent.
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
