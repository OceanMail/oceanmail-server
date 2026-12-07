//! Client ↔ Server account API (`/v0/sessions`, `/v0/me`).

use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::store::{self, AccountsError};
use crate::http::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v0/sessions", post(create_session))
        .route("/v0/sessions/current", delete(delete_session))
        .route("/v0/me", get(me))
}

/// An authenticated account, from `Authorization: Bearer oms_...`.
pub struct Authenticated {
    pub account_id: Uuid,
    pub token: String,
}

fn bearer(parts: &Parts) -> Option<&str> {
    let v = parts.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
}

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let Some(token) = bearer(parts) else {
            return Err(unauthorized());
        };
        match store::authenticate(&state.db, token).await {
            Ok(Some(account_id)) => Ok(Self {
                account_id,
                token: token.to_owned(),
            }),
            Ok(None) => Err(unauthorized()),
            Err(e) => {
                tracing::error!(error = %e, "session lookup failed");
                Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
            }
        }
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(ErrorBody {
            error: "unauthorized",
        }),
    )
        .into_response()
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

#[derive(Deserialize)]
struct LoginRequest {
    name: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    token_type: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

async fn create_session(State(state): State<AppState>, Json(req): Json<LoginRequest>) -> Response {
    match store::login(&state.db, &req.name, &req.password).await {
        Ok(s) => (
            StatusCode::CREATED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(LoginResponse {
                token: s.token,
                token_type: "Bearer",
                expires_at: s.expires_at,
            }),
        )
            .into_response(),
        Err(AccountsError::LoginRefused) => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorBody {
                error: "login refused",
            }),
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "login failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn delete_session(State(state): State<AppState>, auth: Authenticated) -> Response {
    match store::logout(&state.db, &auth.token).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "logout failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn me(State(state): State<AppState>, auth: Authenticated) -> Response {
    match store::get(&state.db, auth.account_id).await {
        Ok(a) => Json(a).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "account lookup failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
