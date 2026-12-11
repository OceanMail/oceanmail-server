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
        .route("/v0/me/password", post(change_password))
        .route("/v0/me/mfa/totp", post(totp_enroll).delete(totp_disable))
        .route("/v0/me/mfa/totp/confirm", post(totp_confirm))
        .route("/v0/me/mfa/recovery-codes", post(regenerate_recovery_codes))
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
    /// Required when the account has TOTP enabled.
    totp: Option<String>,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    token_type: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

async fn create_session(State(state): State<AppState>, Json(req): Json<LoginRequest>) -> Response {
    match store::login(&state.db, &req.name, &req.password, req.totp.as_deref()).await {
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
        Err(AccountsError::MfaRequired) => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorBody {
                error: "totp required",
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

fn accounts_error(e: AccountsError) -> Response {
    let (status, msg): (StatusCode, &'static str) = match e {
        AccountsError::LoginRefused => (StatusCode::FORBIDDEN, "current password is wrong"),
        AccountsError::Password(super::password::PasswordError::TooShort) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "new password is too short",
        ),
        AccountsError::Password(super::password::PasswordError::TooLong) => {
            (StatusCode::UNPROCESSABLE_ENTITY, "new password is too long")
        }
        AccountsError::TotpAlreadyEnabled => (StatusCode::CONFLICT, "totp already enabled"),
        AccountsError::TotpNotEnabled => (StatusCode::CONFLICT, "totp not enabled"),
        AccountsError::BadCode => (StatusCode::FORBIDDEN, "code is wrong or already used"),
        AccountsError::Throttled => (StatusCode::TOO_MANY_REQUESTS, "too many failed attempts"),
        other => {
            tracing::error!(error = %other, "account operation failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    (status, Json(ErrorBody { error: msg })).into_response()
}

#[derive(Deserialize)]
struct PasswordChange {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(req): Json<PasswordChange>,
) -> Response {
    match store::change_password(
        &state.db,
        auth.account_id,
        &req.current_password,
        &req.new_password,
        &auth.token,
    )
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => accounts_error(e),
    }
}

#[derive(Serialize)]
struct EnrollResponse {
    secret_base32: String,
    otpauth_uri: String,
}

async fn totp_enroll(State(state): State<AppState>, auth: Authenticated) -> Response {
    match store::totp_enroll(&state.db, auth.account_id).await {
        Ok(e) => (
            StatusCode::CREATED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(EnrollResponse {
                secret_base32: e.secret_base32,
                otpauth_uri: e.otpauth_uri,
            }),
        )
            .into_response(),
        Err(e) => accounts_error(e),
    }
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

async fn totp_confirm(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(req): Json<CodeBody>,
) -> Response {
    match store::totp_confirm(&state.db, auth.account_id, &req.code).await {
        Ok(codes) => recovery_codes_response(codes),
        Err(e) => accounts_error(e),
    }
}

#[derive(Serialize)]
struct RecoveryCodes {
    recovery_codes: Vec<String>,
}

fn recovery_codes_response(recovery_codes: Vec<String>) -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(RecoveryCodes { recovery_codes }),
    )
        .into_response()
}

async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(req): Json<CodeBody>,
) -> Response {
    match store::regenerate_recovery_codes(&state.db, auth.account_id, &req.code).await {
        Ok(codes) => recovery_codes_response(codes),
        Err(e) => accounts_error(e),
    }
}

async fn totp_disable(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(req): Json<CodeBody>,
) -> Response {
    match store::totp_disable(&state.db, auth.account_id, &req.code).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => accounts_error(e),
    }
}
