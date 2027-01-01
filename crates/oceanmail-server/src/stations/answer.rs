//! Error answers of the Station listener (gateway API 0.1, section 2.4).
//!
//! Every error body is `{"error": "<text for people>", "code": "<code>"}`.
//! A Station acts on the status and the code, never on the text. `422` also
//! carries a `reason`, `413` the `limit_bytes`, and `429` a `Retry-After`
//! header in seconds.

use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, FromRequest, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Router};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// What a Station does with an error. The names are the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// No common gateway API version; the body lists the ones spoken here.
    VersionUnsupported,
    /// Not valid JSON, or the wrong shape.
    Malformed,
    NoCertificate,
    /// The certificate is not registered or is revoked, or the Station is
    /// disabled.
    StationRefused,
    /// A registration poll without its token.
    NoPollToken,
    /// Nothing by that name for this Station; never says whether it exists
    /// for another.
    NotFound,
    MethodNotAllowed,
    /// The same idempotency key with a different request.
    Conflict,
    /// The certificate cannot be renewed yet; the body has `renewable_from`.
    NotDue,
    TooLarge,
    /// Well formed but not acceptable; `reason` names why.
    Refused,
    RateLimited,
    Unavailable,
}

impl Code {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VersionUnsupported => "version_unsupported",
            Self::Malformed => "malformed",
            Self::NoCertificate => "no_certificate",
            Self::StationRefused => "station_refused",
            Self::NoPollToken => "no_poll_token",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Conflict => "conflict",
            Self::NotDue => "not_due",
            Self::TooLarge => "too_large",
            Self::Refused => "refused",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
        }
    }

    const fn status(self) -> StatusCode {
        match self {
            Self::VersionUnsupported | Self::Malformed => StatusCode::BAD_REQUEST,
            Self::NoCertificate | Self::NoPollToken => StatusCode::UNAUTHORIZED,
            Self::StationRefused => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::Conflict | Self::NotDue => StatusCode::CONFLICT,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Refused => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// An error answer.
pub fn error(code: Code, text: impl Into<String>) -> Response {
    error_with(code, text, [])
}

/// An error answer with further fields in its body.
pub fn error_with<const N: usize>(
    code: Code,
    text: impl Into<String>,
    fields: [(&str, Value); N],
) -> Response {
    let mut body = json!({ "error": text.into(), "code": code.as_str() });
    for (name, value) in fields {
        body[name] = value;
    }
    (code.status(), Json(body)).into_response()
}

/// `422`: well formed, not acceptable. `reason` is for the Station's code.
pub fn refused(reason: &str, text: impl Into<String>) -> Response {
    error_with(Code::Refused, text, [("reason", reason.into())])
}

/// `429` with the longest the Station may have to wait.
pub fn rate_limited(text: impl Into<String>, retry_after: Duration) -> Response {
    let mut res = error(Code::RateLimited, text);
    res.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from(retry_after.as_secs()),
    );
    res
}

/// `503`: the Wharf cannot answer now. The cause belongs in the log.
pub fn unavailable() -> Response {
    error(Code::Unavailable, "try again later")
}

/// The body limit of the routes it was set on, for the `413` answer.
#[derive(Clone, Copy)]
struct BodyLimit(usize);

/// Limits the request bodies of `router`'s routes to `bytes`.
pub fn limit_body<S: Clone + Send + Sync + 'static>(router: Router<S>, bytes: usize) -> Router<S> {
    router
        .layer(DefaultBodyLimit::max(bytes))
        .layer(Extension(BodyLimit(bytes)))
}

fn too_large(limit: Option<BodyLimit>) -> Response {
    match limit {
        Some(BodyLimit(bytes)) => error_with(
            Code::TooLarge,
            format!("the body is over {bytes} bytes"),
            [("limit_bytes", bytes.into())],
        ),
        None => error(Code::TooLarge, "the body is too large"),
    }
}

/// A request body of plain bytes, with the same answers as [`Body`].
pub struct RawBody(pub Bytes);

impl<S: Send + Sync> FromRequest<S> for RawBody {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        let limit = req.extensions().get::<BodyLimit>().copied();
        match Bytes::from_request(req, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(too_large(limit)),
            Err(_) => Err(error(Code::Malformed, "the body did not arrive whole")),
        }
    }
}

/// A JSON request body. A bad one is answered in the shape above.
pub struct Body<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for Body<T> {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        let limit = req.extensions().get::<BodyLimit>().copied();
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => Err(too_large(limit)),
            // Says what is wrong with the JSON, never what the JSON held.
            Err(JsonRejection::JsonDataError(_)) => Err(error(
                Code::Malformed,
                "the JSON does not have the expected shape",
            )),
            Err(JsonRejection::MissingJsonContentType(_)) => {
                Err(error(Code::Malformed, "send application/json"))
            }
            Err(_) => Err(error(Code::Malformed, "the body is not valid JSON")),
        }
    }
}

/// Answers for paths and methods no route has.
pub async fn no_route() -> Response {
    error(Code::NotFound, "no such route")
}

pub async fn no_method() -> Response {
    error(
        Code::MethodNotAllowed,
        "that route does not take this method",
    )
}
