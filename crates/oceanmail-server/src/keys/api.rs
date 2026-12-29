//! Key directory routes, served only on the mutual-TLS Station listener
//! (registered client certificate required):
//!
//! - `PUT /v0/station/keys/sealing` — submit this Station's sealing public key,
//!   and with it its Ed25519 signing key for a v2 record (server #163)
//! - `GET /v0/station/key-directory` — every Station's newest signed record

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use super::record::SignedRecord;
use super::store::{self, KeysError, Submitted};
use crate::stations::answer::{Body, refused, unavailable};
use crate::stations::api::{AuthenticatedStation, StationState};

pub fn station_router() -> Router<StationState> {
    Router::new()
        .route("/v0/station/keys/sealing", put(submit))
        .route("/v0/station/key-directory", get(directory))
}

#[derive(Deserialize)]
struct SubmitRequest {
    alg: String,
    public_key: String,
    /// Optional: without it the next record stays v1.
    #[serde(default)]
    signing_key: Option<SigningKeyRequest>,
}

#[derive(Deserialize)]
struct SigningKeyRequest {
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
    Body(req): Body<SubmitRequest>,
) -> Response {
    let signing = req
        .signing_key
        .as_ref()
        .map(|k| (k.alg.as_str(), k.public_key.as_str()));
    match store::submit(&s.db, id.station_id, &req.alg, &req.public_key, signing).await {
        Ok(status @ Submitted::Pending) => {
            (StatusCode::ACCEPTED, Json(SubmitResponse { status })).into_response()
        }
        Ok(status @ Submitted::Current) => {
            (StatusCode::OK, Json(SubmitResponse { status })).into_response()
        }
        Err(e @ (KeysError::BadKey(_) | KeysError::BadSigningKey(_))) => {
            refused("bad_key", e.to_string())
        }
        Err(e) => {
            tracing::error!(error = %e, "sealing key submission failed");
            unavailable()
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
            unavailable()
        }
    }
}
