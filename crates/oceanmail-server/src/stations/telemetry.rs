//! Station telemetry ingestion (provisional contract).
//!
//! `POST /v0/station/telemetry` with `{"events": [{seq, occurred_at, kind,
//! data}, ...]}`. Idempotent per (Station, seq). The response's
//! `acked_through` is the highest seq for which every earlier event is
//! stored; the Station may delete its local copies up to it.
//!
//! Telemetry is operational data. It must never carry message content or
//! credentials; the Server cannot check that, so the Station contract must.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::api::{AuthenticatedStation, StationState};

pub const MAX_EVENTS: usize = 500;
pub const MAX_EVENT_DATA_BYTES: usize = 4096;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Largest jump ahead of `acked_through` accepted, so a buggy Station cannot
/// create an unbounded gap.
pub const MAX_SEQ_AHEAD: i64 = 100_000;

#[derive(Debug, Deserialize)]
pub struct Event {
    pub seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub kind: String,
    pub data: Value,
}

#[derive(Debug, Deserialize)]
pub struct Batch {
    pub events: Vec<Event>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Ack {
    pub accepted: u64,
    pub duplicates: u64,
    pub acked_through: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

fn valid_kind(k: &str) -> bool {
    let b = k.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.'))
}

pub async fn ingest(db: &PgPool, station_id: Uuid, batch: &Batch) -> Result<Ack, TelemetryError> {
    if batch.events.is_empty() || batch.events.len() > MAX_EVENTS {
        return Err(TelemetryError::Invalid(format!(
            "send 1 to {MAX_EVENTS} events"
        )));
    }
    let mut tx = db.begin().await?;
    sqlx::query(
        "INSERT INTO station_telemetry_cursor (station_id) VALUES ($1) ON CONFLICT DO NOTHING",
    )
    .bind(station_id)
    .execute(&mut *tx)
    .await?;
    let acked: i64 = sqlx::query_scalar(
        "SELECT acked_through FROM station_telemetry_cursor WHERE station_id = $1 FOR UPDATE",
    )
    .bind(station_id)
    .fetch_one(&mut *tx)
    .await?;

    for e in &batch.events {
        if e.seq < 1 || e.seq > acked + MAX_SEQ_AHEAD {
            return Err(TelemetryError::Invalid(format!(
                "seq {} out of range",
                e.seq
            )));
        }
        if !valid_kind(&e.kind) {
            return Err(TelemetryError::Invalid(format!(
                "bad kind for seq {}",
                e.seq
            )));
        }
        if !e.data.is_object() || e.data.to_string().len() > MAX_EVENT_DATA_BYTES {
            return Err(TelemetryError::Invalid(format!(
                "data for seq {} must be an object of at most {MAX_EVENT_DATA_BYTES} bytes",
                e.seq
            )));
        }
    }

    let mut accepted = 0u64;
    for e in &batch.events {
        accepted += sqlx::query(
            "INSERT INTO station_telemetry (station_id, seq, occurred_at, kind, data) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (station_id, seq) DO NOTHING",
        )
        .bind(station_id)
        .bind(e.seq)
        .bind(e.occurred_at)
        .bind(&e.kind)
        .bind(&e.data)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    }
    let duplicates = batch.events.len() as u64 - accepted;

    // Advance the contiguous cursor.
    let next: Vec<i64> = sqlx::query_scalar(
        "SELECT seq FROM station_telemetry WHERE station_id = $1 AND seq > $2 \
         ORDER BY seq LIMIT $3",
    )
    .bind(station_id)
    .bind(acked)
    .bind((MAX_EVENTS * 4) as i64)
    .fetch_all(&mut *tx)
    .await?;
    let mut through = acked;
    for s in next {
        if s == through + 1 {
            through = s;
        } else {
            break;
        }
    }
    sqlx::query("UPDATE station_telemetry_cursor SET acked_through = $2 WHERE station_id = $1")
        .bind(station_id)
        .bind(through)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ack {
        accepted,
        duplicates,
        acked_through: through,
    })
}

pub fn router() -> Router<StationState> {
    Router::new()
        .route("/v0/station/telemetry", post(post_batch))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
}

async fn post_batch(
    State(s): State<StationState>,
    AuthenticatedStation(station): AuthenticatedStation,
    Json(batch): Json<Batch>,
) -> Response {
    match ingest(&s.db, station.station_id, &batch).await {
        Ok(ack) => Json(ack).into_response(),
        Err(TelemetryError::Invalid(m)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": m })),
        )
            .into_response(),
        Err(TelemetryError::Db(e)) => {
            tracing::error!(error = %e, "telemetry ingest failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::valid_kind;

    #[test]
    fn kinds() {
        for ok in ["link.up", "radio.tx_minutes", "a"] {
            assert!(valid_kind(ok), "{ok}");
        }
        for bad in ["", "Link", "1x", "a-b", "a b", &"a".repeat(65)] {
            assert!(!valid_kind(bad), "{bad}");
        }
    }
}
