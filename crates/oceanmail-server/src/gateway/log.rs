//! What the Wharf has to tell each Station (gateway API 0.1, sections 4.3
//! and 8.3).
//!
//! Entries are numbered per Station and wait until the Station acknowledges
//! them with a cursor, or until [`KEEP_DAYS`] after they were first sent. A
//! cursor is the number of the last entry of an answer.
//!
//! Everything here locks the Station's `gateway_stations` row first, and
//! several of them in the order of their IDs.

use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::request::MAX_ENTRIES;

/// Days an entry is kept after it was first sent (`cursor_keep`).
pub const KEEP_DAYS: i32 = 30;

/// News of a message that an account sent (section 4.2).
#[derive(Clone, Debug, Serialize)]
pub struct Notice {
    pub msg_id: String,
    #[serde(flatten)]
    pub status: Status,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// The labels of the sender mail status spec. Never more than was seen:
/// `LeftOutbox` is mailcow's word that the next server took the mail.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Status {
    LeftOutbox {
        recipient: String,
    },
    /// Grid recipients only.
    Received {
        recipient: String,
    },
    /// A note on the label, which stays.
    Amended {
        recipient: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(
            with = "time::serde::rfc3339::option",
            skip_serializing_if = "Option::is_none"
        )]
        until: Option<OffsetDateTime>,
    },
}

/// Keep `notice` for every Station the sender has an active grant on: any of
/// them may serve the sender next. Returns how many that is.
pub async fn notify(
    conn: &mut PgConnection,
    account_id: Uuid,
    notice: &Notice,
) -> Result<usize, sqlx::Error> {
    let mut entry = serde_json::to_value(notice).expect("a notice is plain JSON");
    entry["account"] = account_id.to_string().into();
    let stations: Vec<Uuid> = sqlx::query_scalar(
        "SELECT station_id FROM account_station_grants \
         WHERE account_id = $1 AND status = 'active' ORDER BY station_id",
    )
    .bind(account_id)
    .fetch_all(&mut *conn)
    .await?;
    for station_id in &stations {
        // One statement: the number and the entry are seen together, whether
        // or not the caller has a transaction open.
        sqlx::query(
            "WITH next AS ( \
                 INSERT INTO gateway_stations (station_id, last_seq) VALUES ($1, 1) \
                 ON CONFLICT (station_id) DO UPDATE SET last_seq = gateway_stations.last_seq + 1 \
                 RETURNING last_seq) \
             INSERT INTO gateway_log (station_id, seq, account_id, kind, entry) \
             SELECT $1, last_seq, $2, 'status', $3 FROM next",
        )
        .bind(station_id)
        .bind(account_id)
        .bind(&entry)
        .execute(&mut *conn)
        .await?;
    }
    Ok(stations.len())
}

/// How far a Station's log goes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Span {
    last: i64,
    /// Entries up to this one are forgotten.
    floor: i64,
}

/// Lock the Station's log until the caller commits.
pub(super) async fn lock(conn: &mut PgConnection, station_id: Uuid) -> Result<Span, sqlx::Error> {
    sqlx::query("INSERT INTO gateway_stations (station_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(station_id)
        .execute(&mut *conn)
        .await?;
    let (last, floor) = sqlx::query_as(
        "SELECT last_seq, floor_seq FROM gateway_stations WHERE station_id = $1 FOR UPDATE",
    )
    .bind(station_id)
    .fetch_one(conn)
    .await?;
    Ok(Span { last, floor })
}

/// Forget the entries the Station did not acknowledge in time.
pub(super) async fn expire(
    conn: &mut PgConnection,
    station_id: Uuid,
    span: Span,
) -> Result<Span, sqlx::Error> {
    // Entries are first sent in order, so what is too old is at the front.
    let old: Option<i64> = sqlx::query_scalar(
        "SELECT max(seq) FROM gateway_log \
         WHERE station_id = $1 AND first_sent_at < now() - make_interval(days => $2)",
    )
    .bind(station_id)
    .bind(KEEP_DAYS)
    .fetch_one(&mut *conn)
    .await?;
    match old {
        Some(seq) => forget(conn, station_id, span, seq).await,
        None => Ok(span),
    }
}

async fn forget(
    conn: &mut PgConnection,
    station_id: Uuid,
    span: Span,
    through: i64,
) -> Result<Span, sqlx::Error> {
    if through <= span.floor {
        return Ok(span);
    }
    sqlx::query("DELETE FROM gateway_log WHERE station_id = $1 AND seq <= $2")
        .bind(station_id)
        .bind(through)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE gateway_stations SET floor_seq = $2 WHERE station_id = $1")
        .bind(station_id)
        .bind(through)
        .execute(conn)
        .await?;
    Ok(Span {
        floor: through,
        ..span
    })
}

fn cursor(seq: i64) -> String {
    format!("c{seq}")
}

/// The Station has stored everything up to its cursor. `Err` when what comes
/// after it is no longer known here: the entries were forgotten, or the
/// cursor is not one this Wharf gave out (it lost its database, say).
/// Without a cursor the Station begins again, and gets what is still here.
pub(super) async fn acknowledge(
    conn: &mut PgConnection,
    station_id: Uuid,
    span: Span,
    ack: Option<&str>,
) -> Result<Result<Span, Expired>, sqlx::Error> {
    let Some(ack) = ack else {
        return Ok(Ok(span));
    };
    let seq = ack
        .strip_prefix('c')
        .and_then(|n| n.parse().ok())
        .filter(|seq| cursor(*seq) == ack && (span.floor..=span.last).contains(seq));
    match seq {
        Some(seq) => forget(conn, station_id, span, seq).await.map(Ok),
        None => Ok(Err(Expired)),
    }
}

#[derive(Debug)]
pub(super) struct Expired;

pub(super) struct Page {
    pub entries: Vec<Value>,
    pub next_cursor: String,
    pub more: bool,
}

/// The first entries still here. One for an account that has no active grant
/// on the Station any more is passed over.
pub(super) async fn page(
    conn: &mut PgConnection,
    station_id: Uuid,
    span: Span,
    granted: &[Uuid],
) -> Result<Page, sqlx::Error> {
    let rows: Vec<(i64, Uuid, Value)> = sqlx::query_as(
        "UPDATE gateway_log SET first_sent_at = COALESCE(first_sent_at, now()) \
         WHERE station_id = $1 AND seq IN \
             (SELECT seq FROM gateway_log WHERE station_id = $1 ORDER BY seq LIMIT $2) \
         RETURNING seq, account_id, entry",
    )
    .bind(station_id)
    .bind(MAX_ENTRIES as i64)
    .fetch_all(conn)
    .await?;
    let end = rows.iter().map(|row| row.0).max().unwrap_or(span.last);
    let mut rows = rows;
    rows.sort_by_key(|row| row.0);
    Ok(Page {
        entries: rows
            .into_iter()
            .filter(|(_, account, _)| granted.contains(account))
            .map(|(_, _, entry)| entry)
            .collect(),
        next_cursor: cursor(end),
        more: end < span.last,
    })
}
