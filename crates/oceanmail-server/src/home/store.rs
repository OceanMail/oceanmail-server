//! Grant-set persistence.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::accounts::names::AccountName;
use crate::audit;
use crate::stations::store::station_name;

/// How far in the future a Station's event clock may be before the event is
/// refused (boats' clocks drift; GPS usually keeps them close).
pub const MAX_CLOCK_SKEW: time::Duration = time::Duration::minutes(10);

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
    #[error("no such account")]
    NoAccount,
    #[error("no such station")]
    NoStation,
    #[error("no grant for this account on that station")]
    NoGrant,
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

async fn account_id(tx: &mut Transaction<'_, Postgres>, name: &str) -> Result<Uuid, HomeError> {
    let Ok(name) = AccountName::for_lookup(name) else {
        return Err(HomeError::NoAccount);
    };
    sqlx::query_scalar("SELECT id FROM accounts WHERE name = $1 AND disabled_at IS NULL")
        .bind(name.as_str())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(HomeError::NoAccount)
}

/// Apply a join/departure notice from an authenticated Station. Idempotent
/// by `event_id`; out-of-order events older than the last applied one are
/// ignored.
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
    let account_id = account_id(&mut tx, account).await?;

    // Replay of an event already applied: same answer, no change.
    let prior: Option<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT station_id, account_id, kind, result FROM station_grant_events \
         WHERE event_id = $1 FOR UPDATE",
    )
    .bind(event_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((s, a, k, result)) = prior {
        if s != station_id || a != account_id || k != kind.as_str() {
            return Err(HomeError::EventIdReused);
        }
        return EventResult::parse(&result).ok_or(HomeError::EventIdReused);
    }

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
            sqlx::query(
                "INSERT INTO account_station_grants \
                   (account_id, station_id, status, claimed_at, last_event_at) \
                 VALUES ($1, $2, 'pending', $3, $3) \
                 ON CONFLICT (account_id, station_id) DO UPDATE SET \
                   status = 'pending', claimed_at = $3, confirmed_at = NULL, \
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

    sqlx::query(
        "INSERT INTO station_grant_events \
           (event_id, station_id, account_id, kind, occurred_at, result) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(event_id)
    .bind(station_id)
    .bind(account_id)
    .bind(kind.as_str())
    .bind(occurred_at)
    .bind(result.as_str())
    .execute(&mut *tx)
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

/// The account holder confirms a pending join (option A of #11). A grant
/// that becomes active queues the account's recent mail for the Station
/// (ADR-015 section 4); confirming an active grant again changes nothing.
pub async fn confirm(db: &PgPool, account_id: Uuid, call_sign: &str) -> Result<(), HomeError> {
    let mut tx = db.begin().await?;
    let station_id = station_id(&mut tx, call_sign).await?;
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM account_station_grants \
         WHERE account_id = $1 AND station_id = $2 FOR UPDATE",
    )
    .bind(account_id)
    .bind(station_id)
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
         WHERE account_id = $1 AND station_id = $2",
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

macro_rules! grant_select {
    () => {
        "SELECT a.name, s.call_sign, g.status, g.claimed_at, g.confirmed_at, \
     g.departed_at FROM account_station_grants g \
     JOIN accounts a ON a.id = g.account_id JOIN stations s ON s.id = g.station_id"
    };
}

pub async fn grants_for_account(db: &PgPool, account_id: Uuid) -> Result<Vec<Grant>, sqlx::Error> {
    let rows: Vec<GrantRow> = sqlx::query_as(concat!(
        grant_select!(),
        " WHERE g.account_id = $1 ORDER BY s.call_sign"
    ))
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(grant).collect())
}

pub async fn grants_for_station(db: &PgPool, station_id: Uuid) -> Result<Vec<Grant>, sqlx::Error> {
    let rows: Vec<GrantRow> = sqlx::query_as(concat!(
        grant_select!(),
        " WHERE g.station_id = $1 ORDER BY a.name"
    ))
    .bind(station_id)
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
