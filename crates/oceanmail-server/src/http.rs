//! HTTP surface. Each domain contributes its own router under `/v0/...`.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use sqlx::PgPool;

use crate::stations::ca::{ServerCertResolver, ServerCertStatus};

/// Shared state handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    /// Wraps the account content keys of stored mail (`mail::crypto`).
    pub mail_key: crate::mail::crypto::MailKey,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v0/version", get(version))
        .merge(crate::accounts::api::router())
        .merge(crate::home::api::client_router())
        .merge(crate::mail::api::client_router())
        .with_state(state)
}

/// Operator status on the client listener (loopback only):
/// `GET /statusz` reports the Station listener's Server certificate and its
/// rotations, or `null` when the Station listener is off. Merge it onto
/// [`router`].
pub fn status_router(station_certs: Option<Arc<ServerCertResolver>>) -> Router {
    Router::new()
        .route("/statusz", get(statusz))
        .with_state(station_certs)
}

#[derive(Serialize)]
struct Status {
    station_listener: Option<ServerCertStatus>,
}

async fn statusz(State(certs): State<Option<Arc<ServerCertResolver>>>) -> Json<Status> {
    Json(Status {
        station_listener: certs.map(|c| c.status(time::OffsetDateTime::now_utc())),
    })
}

/// Liveness: the process is up. Never touches the database.
async fn healthz() -> &'static str {
    "ok"
}

/// Readiness: the database answers.
async fn readyz(State(state): State<AppState>) -> (StatusCode, &'static str) {
    if crate::db::is_ready(&state.db, Duration::from_secs(2)).await {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
    }
}

#[derive(Serialize)]
struct Version {
    name: &'static str,
    version: &'static str,
    api: &'static str,
}

async fn version() -> Json<Version> {
    Json(Version {
        name: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        api: "v0",
    })
}
