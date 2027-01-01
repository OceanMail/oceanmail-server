//! `POST /v0/station/exchange` (gateway API 0.1, sections 4, 7 and 8).
//!
//! One transaction applies the Station's entries, takes its acknowledgement
//! and builds the answer, so either all of it happened or none. The answer is
//! kept for a day: a Station that lost it asks again with the same ID and
//! gets the same bytes.
//!
//! `applied` says that the Wharf has the entry and will not need it again.
//! Acting on it (flags and deletes in the mailcow mailbox, usage in the
//! account's tally) is separate work, and so is checking receipts.

use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::log;
use super::request::{
    Confirmation, Confirmed, Delete, Exchange, Fingerprint, Flag, Relay, RelayState, Usage,
};
use crate::stations::answer::{Body, Code, error, limit_body, refused, unavailable};
use crate::stations::api::{AuthenticatedStation, StationState};
use crate::stations::version::versioned;

/// Room for [`super::request::MAX_ENTRIES`] confirmations with receipts.
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Hours an answer is kept to be given again (`exchange_replay_keep`).
const REPLAY_HOURS: i32 = 24;
/// Days after a grant ended in which usage from its time is still taken
/// (`usage_after_grant_keep`).
const USAGE_AFTER_GRANT_DAYS: i32 = 30;

#[derive(Serialize)]
struct Answer {
    exchange_id: Uuid,
    next_cursor: String,
    more: bool,
    /// Empty: the sealed summary of an entry has no decided format yet.
    available: Vec<Value>,
    statuses: Vec<Value>,
    results: Vec<Value>,
    /// Empty: limits come from Harbormaster.
    limits: Vec<Value>,
    directory: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    account_names: Vec<Value>,
    /// Of the items in `relay`, those the Wharf has stored.
    wharf_holds: Vec<Fingerprint>,
}

#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("this exchange_id was used for a different request")]
    Conflict,
    #[error("the entries after this cursor are no longer kept: exchange without one")]
    CursorExpired,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// What became of one entry.
#[derive(Clone, Copy)]
enum Outcome {
    Applied,
    Duplicate,
    NoGrant,
}

impl Outcome {
    /// From how many rows an insert that skips repeats wrote.
    fn of(rows: u64) -> Self {
        if rows == 0 {
            Self::Duplicate
        } else {
            Self::Applied
        }
    }

    /// The entry of `results`: the key of the request's entry, and this.
    fn result(self, mut key: Value) -> Value {
        key["result"] = match self {
            Self::Applied => "applied",
            Self::Duplicate => "duplicate",
            Self::NoGrant => "no_grant",
        }
        .into();
        key
    }
}

/// One exchange with the Station. The answer is JSON.
pub async fn exchange(
    db: &PgPool,
    station_id: Uuid,
    request: &Exchange,
) -> Result<Vec<u8>, ExchangeError> {
    let sha256 = Sha256::digest(serde_json::to_vec(request).expect("a request is plain JSON"));
    let mut tx = db.begin().await?;
    // The Station's own row comes before the grants, as in
    // `home::store::station_event`: the entries below refer to it, and taking
    // it only then could deadlock with a join or a departure.
    sqlx::query("SELECT 1 FROM stations WHERE id = $1 FOR KEY SHARE")
        .bind(station_id)
        .execute(&mut *tx)
        .await?;
    let span = log::lock(&mut tx, station_id).await?;

    sqlx::query(
        "DELETE FROM gateway_exchanges \
         WHERE station_id = $1 AND answered_at < now() - make_interval(hours => $2)",
    )
    .bind(station_id)
    .bind(REPLAY_HOURS)
    .execute(&mut *tx)
    .await?;
    let given: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT request_sha256, answer FROM gateway_exchanges \
         WHERE station_id = $1 AND exchange_id = $2",
    )
    .bind(station_id)
    .bind(request.exchange_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((asked, answer)) = given {
        return if asked == sha256[..] {
            Ok(answer)
        } else {
            Err(ExchangeError::Conflict)
        };
    }

    let span = log::expire(&mut tx, station_id, span).await?;
    let ack = request.ack_cursor.as_deref();
    let acknowledged = log::acknowledge(&mut tx, station_id, span, ack).await?;
    let Ok(span) = acknowledged else {
        // What was too old stays forgotten; nothing else has happened.
        tx.commit().await?;
        return Err(ExchangeError::CursorExpired);
    };

    // Shared locks: a departure waits until this exchange is through, or this
    // waits and sees that the grant ended.
    let granted: Vec<Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM account_station_grants \
         WHERE station_id = $1 AND status = 'active' ORDER BY account_id FOR SHARE",
    )
    .bind(station_id)
    .fetch_all(&mut *tx)
    .await?;
    let results = apply(&mut tx, station_id, &granted, request).await?;
    let page = log::page(&mut tx, station_id, span, &granted).await?;
    let answer = Answer {
        exchange_id: request.exchange_id,
        next_cursor: page.next_cursor,
        more: page.more,
        available: Vec::new(),
        statuses: page.entries,
        results,
        limits: Vec::new(),
        directory: directory(&mut tx, request.directory_version).await?,
        // Names do not change here yet, so a Station beginning needs them,
        // and nobody else.
        account_names: match ack {
            None => names(&mut tx, &granted).await?,
            Some(_) => Vec::new(),
        },
        wharf_holds: super::items::held(&mut tx, &request.relay).await?,
    };
    let answer = serde_json::to_vec(&answer).expect("an answer is plain JSON");
    sqlx::query(
        "INSERT INTO gateway_exchanges (station_id, exchange_id, request_sha256, answer) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(station_id)
    .bind(request.exchange_id)
    .bind(&sha256[..])
    .bind(&answer)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(answer)
}

/// Every entry on its own, in the order of the request.
async fn apply(
    conn: &mut PgConnection,
    station_id: Uuid,
    granted: &[Uuid],
    request: &Exchange,
) -> Result<Vec<Value>, sqlx::Error> {
    let mut results = Vec::new();
    for entry in &request.confirmations {
        let outcome = if granted.contains(&entry.account) {
            confirm(conn, station_id, entry).await?
        } else {
            Outcome::NoGrant
        };
        results.push(outcome.result(json!({
            "content_id": entry.content_id,
            "account": entry.account,
            "msg_id": entry.msg_id,
        })));
    }
    for entry in &request.deletes {
        let outcome = if granted.contains(&entry.account) {
            delete(conn, station_id, entry).await?
        } else {
            Outcome::NoGrant
        };
        results.push(outcome.result(json!({ "delete_id": entry.delete_id })));
    }
    for entry in &request.flags {
        let outcome = if granted.contains(&entry.account) {
            flag(conn, station_id, entry).await?
        } else {
            Outcome::NoGrant
        };
        results.push(outcome.result(json!({ "flag_id": entry.flag_id })));
    }
    for entry in &request.usage {
        let outcome =
            if granted.contains(&entry.account) || had_grant(conn, station_id, entry).await? {
                tally(conn, station_id, entry).await?
            } else {
                Outcome::NoGrant
            };
        results.push(outcome.result(json!({
            "account": entry.account,
            "period": entry.period,
            "seq": entry.seq,
        })));
    }
    for entry in &request.relay {
        let outcome = relay(conn, station_id, entry).await?;
        results.push(outcome.result(json!({ "item_id": entry.item_id })));
    }
    Ok(results)
}

async fn confirm(
    conn: &mut PgConnection,
    station_id: Uuid,
    entry: &Confirmation,
) -> Result<Outcome, sqlx::Error> {
    let status = match entry.status {
        Confirmed::DestinationStationStored => "destination_station_stored",
    };
    let done = sqlx::query(
        "INSERT INTO gateway_confirmations \
             (station_id, account_id, msg_id, content_id, status, item_id, at, receipt) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(station_id)
    .bind(entry.account)
    .bind(&entry.msg_id)
    .bind(&entry.content_id.0[..])
    .bind(status)
    .bind(&entry.item_id.0[..])
    .bind(entry.at)
    .bind(&entry.receipt.0)
    .execute(conn)
    .await?;
    Ok(Outcome::of(done.rows_affected()))
}

async fn delete(
    conn: &mut PgConnection,
    station_id: Uuid,
    entry: &Delete,
) -> Result<Outcome, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO gateway_deletes (station_id, delete_id, account_id, msg_id, at) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(station_id)
    .bind(entry.delete_id)
    .bind(entry.account)
    .bind(&entry.msg_id)
    .bind(entry.at)
    .execute(conn)
    .await?;
    Ok(Outcome::of(done.rows_affected()))
}

async fn flag(
    conn: &mut PgConnection,
    station_id: Uuid,
    entry: &Flag,
) -> Result<Outcome, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO gateway_flags (station_id, flag_id, account_id, msg_id, seen, flagged, at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
    )
    .bind(station_id)
    .bind(entry.flag_id)
    .bind(entry.account)
    .bind(&entry.msg_id)
    .bind(entry.seen)
    .bind(entry.flagged)
    .bind(entry.at)
    .execute(conn)
    .await?;
    Ok(Outcome::of(done.rows_affected()))
}

/// A grant of the account here ended not long ago, and covered some of the
/// period: the Station counted radio bytes the Wharf could not see. The grant
/// row itself does not say it, as joining again starts that one over.
async fn had_grant(
    conn: &mut PgConnection,
    station_id: Uuid,
    entry: &Usage,
) -> Result<bool, sqlx::Error> {
    let Some((start, next)) = entry.days() else {
        return Ok(false);
    };
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM account_station_past_grants \
         WHERE station_id = $1 AND account_id = $2 \
           AND departed_at > now() - make_interval(days => $3) \
           AND confirmed_at < $5 AND departed_at >= $4)",
    )
    .bind(station_id)
    .bind(entry.account)
    .bind(USAGE_AFTER_GRANT_DAYS)
    .bind(start.midnight().assume_utc())
    .bind(next.midnight().assume_utc())
    .fetch_one(conn)
    .await
}

async fn tally(
    conn: &mut PgConnection,
    station_id: Uuid,
    entry: &Usage,
) -> Result<Outcome, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO gateway_usage \
             (station_id, account_id, period, seq, radio_send_bytes, radio_receive_bytes, at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (station_id, account_id, period) DO UPDATE \
             SET seq = EXCLUDED.seq, radio_send_bytes = EXCLUDED.radio_send_bytes, \
                 radio_receive_bytes = EXCLUDED.radio_receive_bytes, at = EXCLUDED.at, \
                 received_at = now() \
             WHERE gateway_usage.seq < EXCLUDED.seq",
    )
    .bind(station_id)
    .bind(entry.account)
    .bind(&entry.period)
    .bind(entry.seq)
    .bind(entry.radio_send_bytes)
    .bind(entry.radio_receive_bytes)
    .bind(entry.at)
    .execute(conn)
    .await?;
    Ok(Outcome::of(done.rows_affected()))
}

/// The latest report of an item holds, by the Station's time and not by the
/// order of arrival. A time ahead of the Wharf's clock counts as now, so it
/// cannot shut out later reports. Of two at the same time, the deletion holds.
async fn relay(
    conn: &mut PgConnection,
    station_id: Uuid,
    entry: &Relay,
) -> Result<Outcome, sqlx::Error> {
    let state = match entry.state {
        RelayState::Held => "held",
        RelayState::DeletedUnconfirmed => "deleted_unconfirmed",
    };
    let changed: bool = sqlx::query_scalar(
        "WITH before AS ( \
             SELECT state FROM gateway_relays WHERE station_id = $1 AND item_id = $2), \
         kept AS ( \
             INSERT INTO gateway_relays (station_id, item_id, state, at) \
             VALUES ($1, $2, $3, LEAST($4, now())) \
             ON CONFLICT (station_id, item_id) DO UPDATE \
                 SET state = EXCLUDED.state, at = EXCLUDED.at, received_at = now() \
                 WHERE (gateway_relays.at, gateway_relays.state = 'deleted_unconfirmed') \
                     < (EXCLUDED.at, EXCLUDED.state = 'deleted_unconfirmed') \
             RETURNING state) \
         SELECT EXISTS (SELECT 1 FROM kept) \
             AND (SELECT state FROM before) IS DISTINCT FROM $3",
    )
    .bind(station_id)
    .bind(&entry.item_id.0[..])
    .bind(state)
    .bind(entry.at)
    .fetch_one(conn)
    .await?;
    Ok(Outcome::of(changed.into()))
}

/// The directory's version is how many records it ever had: records are only
/// added. A Station with another version reads the whole directory, as signed
/// deltas have no decided format yet.
async fn directory(conn: &mut PgConnection, has: i64) -> Result<Value, sqlx::Error> {
    let version: i64 = sqlx::query_scalar("SELECT count(*) FROM station_key_records")
        .fetch_one(conn)
        .await?;
    Ok(if has == version {
        json!({ "current": version })
    } else {
        json!({ "full": true, "version": version })
    })
}

async fn names(conn: &mut PgConnection, accounts: &[Uuid]) -> Result<Vec<Value>, sqlx::Error> {
    let rows: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, name FROM accounts WHERE id = ANY($1) ORDER BY name")
            .bind(accounts)
            .fetch_all(conn)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name)| json!({ "account": id, "username": name }))
        .collect())
}

pub fn router() -> Router<StationState> {
    limit_body(
        versioned(Router::new().route("/v0/station/exchange", post(post_exchange))),
        MAX_BODY_BYTES,
    )
}

async fn post_exchange(
    State(s): State<StationState>,
    AuthenticatedStation(station): AuthenticatedStation,
    Body(request): Body<Exchange>,
) -> Response {
    if let Err(text) = request.check() {
        return error(Code::Malformed, text);
    }
    match exchange(&s.db, station.station_id, &request).await {
        Ok(answer) => ([(header::CONTENT_TYPE, "application/json")], answer).into_response(),
        Err(e @ ExchangeError::Conflict) => error(Code::Conflict, e.to_string()),
        Err(e @ ExchangeError::CursorExpired) => refused("cursor_expired", e.to_string()),
        Err(ExchangeError::Db(e)) => {
            tracing::error!(error = %e, "exchange failed");
            unavailable()
        }
    }
}
