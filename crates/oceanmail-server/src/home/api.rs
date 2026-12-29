//! Grant-set routes.
//!
//! Station listener (Station certificate required):
//! - `POST /v0/station/grant-events` — a join or departure notice
//! - `GET  /v0/station/grants` — this Station's confirmed grants, for reconciliation
//!
//! Client API (account session required):
//! - `GET  /v0/me/stations`
//! - `POST /v0/me/stations/{call_sign}/confirm`
//! - `POST /v0/me/stations/{call_sign}/depart`

use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::store::{self, EventKind, HomeError};
use crate::accounts::api::Authenticated;
use crate::http::AppState;
use crate::stations::answer::{Body, Code, error, rate_limited, refused, unavailable};
use crate::stations::api::{AuthenticatedStation, StationState};

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

/// When a Station may send a join again that met the cap on open ones.
const PENDING_RETRY: Duration = Duration::from_secs(3600);

fn error_response(e: HomeError) -> Response {
    let status = match e {
        HomeError::NoStation | HomeError::NoAccount | HomeError::NoGrant => StatusCode::NOT_FOUND,
        HomeError::TooManyPending => StatusCode::TOO_MANY_REQUESTS,
        HomeError::FutureEvent => StatusCode::UNPROCESSABLE_ENTITY,
        HomeError::EventIdReused => StatusCode::CONFLICT,
        HomeError::Db(ref err) => {
            tracing::error!(error = %err, "grant store failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    (
        status,
        Json(ErrorBody {
            error: e.to_string(),
        }),
    )
        .into_response()
}

/// The same for a Station, in the Station listener's error shape.
fn station_error(e: HomeError) -> Response {
    let text = e.to_string();
    match e {
        HomeError::NoStation | HomeError::NoAccount | HomeError::NoGrant => {
            error(Code::NotFound, text)
        }
        // Holders confirming their joins end this too, usually sooner.
        HomeError::TooManyPending => rate_limited(text, PENDING_RETRY),
        HomeError::FutureEvent => refused("future_event", text),
        HomeError::EventIdReused => error(Code::Conflict, text),
        HomeError::Db(err) => {
            tracing::error!(error = %err, "grant store failed");
            unavailable()
        }
    }
}

pub fn station_router() -> Router<StationState> {
    Router::new()
        .route("/v0/station/grant-events", post(station_event))
        .route("/v0/station/grants", get(station_grants))
}

pub fn client_router() -> Router<AppState> {
    Router::new()
        .route("/v0/me/stations", get(my_stations))
        .route("/v0/me/stations/{call_sign}/confirm", post(confirm))
        .route("/v0/me/stations/{call_sign}/depart", post(depart))
}

#[derive(Deserialize)]
struct StationEvent {
    event_id: Uuid,
    account: String,
    kind: EventKind,
    #[serde(with = "time::serde::rfc3339")]
    occurred_at: OffsetDateTime,
}

#[derive(Serialize)]
struct StationEventResponse {
    event_id: Uuid,
    result: store::EventResult,
}

async fn station_event(
    State(s): State<StationState>,
    AuthenticatedStation(station): AuthenticatedStation,
    Body(ev): Body<StationEvent>,
) -> Response {
    match store::station_event(
        &s.db,
        station.station_id,
        ev.event_id,
        &ev.account,
        ev.kind,
        ev.occurred_at,
    )
    .await
    {
        Ok(result) => Json(StationEventResponse {
            event_id: ev.event_id,
            result,
        })
        .into_response(),
        Err(e) => station_error(e),
    }
}

async fn station_grants(
    State(s): State<StationState>,
    AuthenticatedStation(station): AuthenticatedStation,
) -> Response {
    match store::grants_for_station(&s.db, station.station_id).await {
        Ok(g) => Json(g).into_response(),
        Err(e) => station_error(e.into()),
    }
}

async fn my_stations(State(s): State<AppState>, auth: Authenticated) -> Response {
    match store::grants_for_account(&s.db, auth.account_id).await {
        Ok(g) => Json(g).into_response(),
        Err(e) => error_response(e.into()),
    }
}

async fn confirm(
    State(s): State<AppState>,
    auth: Authenticated,
    Path(call_sign): Path<String>,
) -> Response {
    match store::confirm(&s.db, auth.account_id, &call_sign).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => error_response(e),
    }
}

async fn depart(
    State(s): State<AppState>,
    auth: Authenticated,
    Path(call_sign): Path<String>,
) -> Response {
    match store::holder_depart(&s.db, auth.account_id, &call_sign).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => error_response(e),
    }
}
