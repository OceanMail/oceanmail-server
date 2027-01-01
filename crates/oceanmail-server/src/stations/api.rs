//! Station ↔ Server API, served only on the mutual-TLS Station listener.
//!
//! - `POST /v0/stations/registrations` (no client certificate needed; limited
//!   per source address, see [`super::limit`])
//! - `GET  /v0/stations/registrations/{id}` (poll token as Bearer)
//! - `GET  /v0/station/whoami` (registered client certificate required)
//! - `POST /v0/station/certificate/renew` (current client certificate and a
//!   new CSR; see [`super::renew`])
//!
//! Errors are answered as [`super::answer`] says. Key directory routes are in `crate::keys::api`.

use std::sync::Arc;

use axum::extract::rejection::PathRejection;
use axum::extract::{ConnectInfo, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::StationCa;
use super::answer::{self, Body, Code, error, error_with, rate_limited, refused, unavailable};
use super::limit::{self, SourceLimiter};
use super::renew::{self, RenewError};
use super::store::{self, StationIdentity, StationsError};
use super::tls::StationPeer;
use crate::gateway::items::Items;

#[derive(Clone)]
pub struct StationState {
    pub db: PgPool,
    pub ca: Arc<StationCa>,
    /// Takes mail from Stations; `None` without Wharf keys.
    pub items: Option<Arc<Items>>,
}

/// Largest body of the control routes.
const MAX_BODY_BYTES: usize = 16 * 1024;

pub fn router(state: StationState) -> Router {
    let limiter = Arc::new(SourceLimiter::default());
    let control = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/v0/stations/registrations",
            post(register).layer(Extension(limiter)),
        )
        .route("/v0/stations/registrations/{id}", get(poll))
        .route("/v0/station/whoami", get(whoami))
        .route("/v0/station/certificate/renew", post(renew_certificate))
        .merge(crate::home::api::station_router())
        .merge(crate::keys::api::station_router())
        .merge(crate::gateway::items::keys_router())
        .merge(super::version::router());
    answer::limit_body(control, MAX_BODY_BYTES)
        // Telemetry batches, exchanges and items carry their own, larger limits.
        .merge(super::telemetry::router())
        .merge(crate::gateway::exchange::router())
        .merge(crate::gateway::items::router())
        .fallback(answer::no_route)
        .method_not_allowed_fallback(answer::no_method)
        .with_state(state)
}

/// A request from a registered, unrevoked Station.
pub struct AuthenticatedStation(pub StationIdentity);

impl FromRequestParts<StationState> for AuthenticatedStation {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &StationState) -> Result<Self, Response> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<StationPeer>>()
            .map(|c| c.0);
        let Some(sha) = peer.and_then(|p| p.cert_sha256) else {
            return Err(error(Code::NoCertificate, "client certificate required"));
        };
        match store::identify(&state.db, &sha).await {
            Ok(Some(id)) => {
                if let Err(e) = store::touch_last_seen(&state.db, id.station_id).await {
                    tracing::warn!(error = %e, "could not record Station last contact");
                }
                // First use of a renewed certificate retires the one it
                // replaced. On failure the old one stays live until it
                // expires or the next request retries this.
                if id.predecessor_live
                    && let Err(e) = renew::complete_on_first_use(&state.db, &sha).await
                {
                    tracing::error!(error = %e, "could not retire a renewed Station certificate");
                }
                Ok(Self(id))
            }
            Ok(None) => Err(error(
                Code::StationRefused,
                "certificate not registered or revoked",
            )),
            Err(e) => {
                tracing::error!(error = %e, "station lookup failed");
                Err(unavailable())
            }
        }
    }
}

#[derive(Deserialize)]
struct RegisterRequest {
    call_sign: String,
    csr_pem: String,
}

#[derive(Serialize)]
struct RegisterResponse {
    registration_id: Uuid,
    poll_token: String,
    status: &'static str,
    /// Read this to the operator out of band so they approve the right request.
    csr_sha256: String,
    /// The Station pins this CA for the Server's certificate.
    server_ca_sha256: String,
    server_ca_pem: String,
}

async fn register(
    State(s): State<StationState>,
    Extension(limiter): Extension<Arc<SourceLimiter>>,
    ConnectInfo(peer): ConnectInfo<StationPeer>,
    Body(req): Body<RegisterRequest>,
) -> Response {
    if !limiter.allow(peer.addr.ip(), std::time::Instant::now()) {
        return rate_limited("try again later", limit::WINDOW);
    }
    match store::request(&s.db, &req.call_sign, &req.csr_pem).await {
        Ok(r) => (
            StatusCode::ACCEPTED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(RegisterResponse {
                registration_id: r.id,
                poll_token: r.poll_token,
                status: "pending",
                csr_sha256: r.csr_sha256,
                server_ca_sha256: s.ca.fingerprint(),
                server_ca_pem: s.ca.ca_pem.clone(),
            }),
        )
            .into_response(),
        Err(e @ StationsError::CallSign(_)) => refused("bad_call_sign", e.to_string()),
        Err(e @ StationsError::BadCsr) => refused("bad_csr", e.to_string()),
        Err(StationsError::Busy) => unavailable(),
        Err(e) => {
            tracing::error!(error = %e, "registration failed");
            unavailable()
        }
    }
}

async fn poll(
    State(s): State<StationState>,
    id: Result<Path<Uuid>, PathRejection>,
    headers: axum::http::HeaderMap,
) -> Response {
    let Ok(Path(id)) = id else {
        return error(Code::Malformed, "a registration id is a UUID");
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim().to_owned());
    let Some(token) = token else {
        return error(Code::NoPollToken, "poll token required");
    };
    match store::poll(&s.db, id, &token).await {
        Ok(Some(status)) => ([(header::CACHE_CONTROL, "no-store")], Json(status)).into_response(),
        // Unknown id and wrong token look the same.
        Ok(None) => error(Code::NotFound, "no such registration"),
        Err(e) => {
            tracing::error!(error = %e, "registration poll failed");
            unavailable()
        }
    }
}

async fn whoami(AuthenticatedStation(id): AuthenticatedStation) -> Json<StationIdentity> {
    Json(id)
}

#[derive(Deserialize)]
struct RenewRequest {
    csr_pem: String,
}

/// Renew the client certificate this request was made with. The Station
/// stores the returned certificate and uses it from its next connection; the
/// old one is revoked on that first use.
async fn renew_certificate(
    State(s): State<StationState>,
    AuthenticatedStation(_): AuthenticatedStation,
    ConnectInfo(peer): ConnectInfo<StationPeer>,
    Body(req): Body<RenewRequest>,
) -> Response {
    // AuthenticatedStation has already required a certificate.
    let Some(sha) = peer.cert_sha256 else {
        return error(Code::NoCertificate, "client certificate required");
    };
    match renew::renew(&s.db, &s.ca, &sha, &req.csr_pem).await {
        Ok(r) => ([(header::CACHE_CONTROL, "no-store")], Json(r)).into_response(),
        Err(RenewError::NotCurrent) => error(
            Code::StationRefused,
            "certificate not registered or revoked",
        ),
        Err(e @ RenewError::NotDue { renewable_from }) => match renewable_from.format(&Rfc3339) {
            Ok(at) => error_with(Code::NotDue, e.to_string(), [("renewable_from", at.into())]),
            Err(_) => unavailable(),
        },
        Err(RenewError::TooMany) => rate_limited("try again later", renew::LIMIT_WINDOW),
        Err(e @ RenewError::BadCsr) => refused("bad_csr", e.to_string()),
        Err(e @ RenewError::KeyReused) => refused("key_reused", e.to_string()),
        Err(e) => {
            tracing::error!(error = %e, "certificate renewal failed");
            unavailable()
        }
    }
}
