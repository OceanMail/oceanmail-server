//! Key directory routes, served only on the mutual-TLS Station listener
//! (registered client certificate required):
//!
//! - `PUT /v0/station/keys/sealing` — submit this Station's sealing public key
//! - `GET /v0/station/key-directory` — every Station's newest signed record

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::record::SignedRecord;
use super::store::{self, KeysError, Submitted};
use crate::stations::api::{AuthenticatedStation, StationState};

pub fn station_router() -> Router<StationState> {
    Router::new()
        .route("/v0/station/keys/sealing", put(submit))
        .route("/v0/station/key-directory", get(directory))
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Deserialize)]
struct SubmitRequest {
    alg: String,
    public_key: String,
}

#[derive(Serialize)]
struct SubmitResponse {
    status: Submitted,
}

async fn submit(
    State(s): State<StationState>,
    AuthenticatedStation(id): AuthenticatedStation,
    Json(req): Json<SubmitRequest>,
) -> Response {
    match store::submit(&s.db, id.station_id, &req.alg, &req.public_key).await {
        Ok(status @ Submitted::Pending) => {
            (StatusCode::ACCEPTED, Json(SubmitResponse { status })).into_response()
        }
        Ok(status @ Submitted::Current) => {
            (StatusCode::OK, Json(SubmitResponse { status })).into_response()
        }
        Err(e @ KeysError::BadKey(_)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(ErrorBody {
                error: e.to_string(),
            }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "sealing key submission failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[derive(Serialize)]
struct DirectoryResponse {
    records: Vec<SignedRecord>,
}

async fn directory(State(s): State<StationState>, _station: AuthenticatedStation) -> Response {
    match store::directory(&s.db).await {
        Ok(records) => (
            [(header::CACHE_CONTROL, "no-cache")],
            Json(DirectoryResponse { records }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "key directory read failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
