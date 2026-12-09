//! Account-home mailbox read API (Client API, account session required).
//!
//! - `GET /v0/me/messages?limit=N`
//! - `GET /v0/me/messages/{id}/raw` (`message/rfc822`)

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use super::store;
use crate::accounts::api::Authenticated;
use crate::http::AppState;

pub fn client_router() -> Router<AppState> {
    Router::new()
        .route("/v0/me/messages", get(list))
        .route("/v0/me/messages/{id}/raw", get(raw))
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
