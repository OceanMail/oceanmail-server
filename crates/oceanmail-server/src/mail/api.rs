//! Account-home mailbox read API (Client API, account session required).
//!
//! - `GET /v0/me/messages?limit=N`
//! - `GET /v0/me/messages/{id}/raw` (`message/rfc822`)
//! - `POST /v0/me/messages/{id}/delete-flag`: flag for deletion (ADR-015). The
//!   message stays readable and is purged only after the configured delay.
//! - `DELETE /v0/me/messages/{id}/delete-flag`: clear the flag before the purge.

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::store;
use crate::accounts::api::Authenticated;
use crate::http::AppState;

pub fn client_router() -> Router<AppState> {
    Router::new()
        .route("/v0/me/messages", get(list))
        .route("/v0/me/messages/{id}/raw", get(raw))
        .route(
            "/v0/me/messages/{id}/delete-flag",
            post(flag_delete).delete(unflag_delete),
        )
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<i64>,
}

async fn list(
    State(s): State<AppState>,
    auth: Authenticated,
    Query(q): Query<ListQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    match store::list(&s.db, &s.mail_key, auth.account_id, limit).await {
        Ok(m) => Json(m).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "mailbox list failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn raw(State(s): State<AppState>, auth: Authenticated, Path(id): Path<Uuid>) -> Response {
    match store::raw(&s.db, &s.mail_key, auth.account_id, id).await {
        Ok(Some(body)) => (
            [
                (header::CONTENT_TYPE, "message/rfc822"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        // Someone else's message and a missing one look the same.
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "mailbox read failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[derive(Serialize)]
struct Flagged {
    id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    delete_flagged_at: OffsetDateTime,
}

async fn flag_delete(
    State(s): State<AppState>,
    auth: Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    match store::flag_delete(&s.db, auth.account_id, id).await {
        Ok(Some(delete_flagged_at)) => Json(Flagged {
            id,
            delete_flagged_at,
        })
        .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "mailbox delete flag failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn unflag_delete(
    State(s): State<AppState>,
    auth: Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    match store::unflag_delete(&s.db, auth.account_id, id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "mailbox delete unflag failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
