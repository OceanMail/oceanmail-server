//! Account-home mailbox delete flag (Client API, account session required).
//! No route serves stored mail to clients: owner Q63 removed
//! `GET /v0/me/messages` and `GET /v0/me/messages/{id}/raw` (server #120,
//! ADR-029).
//!
//! - `POST /v0/me/messages/{id}/delete-flag`: flag for deletion (ADR-015). The
//!   message stays stored and is purged only after the configured delay.
//! - `DELETE /v0/me/messages/{id}/delete-flag`: clear the flag before the purge.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::store;
use crate::accounts::api::Authenticated;
use crate::http::AppState;

pub fn client_router() -> Router<AppState> {
    Router::new().route(
        "/v0/me/messages/{id}/delete-flag",
        post(flag_delete).delete(unflag_delete),
    )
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
