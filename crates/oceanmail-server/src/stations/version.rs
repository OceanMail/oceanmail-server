//! Gateway API versions (gateway API 0.1, section 2.3).
//!
//! `GET /v0/station/api-versions` lists the versions the Wharf speaks,
//! newest first. The Station names the one it picked on every item and
//! exchange request in [`HEADER`], and the answer carries the same header.
//! The control routes do not need it.

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::{Next, from_fn};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use super::answer::{Code, error_with};
use super::api::{AuthenticatedStation, StationState};

pub const HEADER: &str = "oceanmail-gateway-version";

/// The versions spoken here, newest first. Only MAJOR.MINOR is negotiated,
/// and while MAJOR is 0 only the exact MINOR fits (ADR-021 section 5).
pub const VERSIONS: &[&str] = &["0.1"];

pub fn router() -> Router<StationState> {
    Router::new().route("/v0/station/api-versions", get(versions))
}

async fn versions(_station: AuthenticatedStation) -> Json<Value> {
    Json(json!({ "gateway": VERSIONS }))
}

/// Requires a version spoken here on every route of `router`, and names it in
/// every answer.
pub fn versioned<S: Clone + Send + Sync + 'static>(router: Router<S>) -> Router<S> {
    router.route_layer(from_fn(check))
}

async fn check(req: Request, next: Next) -> Response {
    let mut sent = req.headers().get_all(HEADER).iter();
    let version = match (sent.next(), sent.next()) {
        (Some(v), None) => VERSIONS.iter().find(|s| s.as_bytes() == v.as_bytes()),
        _ => None,
    };
    let Some(version) = version else {
        return error_with(
            Code::VersionUnsupported,
            "name a gateway API version this Wharf speaks in OceanMail-Gateway-Version",
            [("supported", json!(VERSIONS))],
        );
    };
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(HEADER, HeaderValue::from_static(version));
    res
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    async fn ask(headers: &[&str]) -> (StatusCode, Option<String>, Value) {
        let app: Router = versioned(Router::new().route(
            "/x",
            get(|| async { super::super::answer::error(Code::NotFound, "nothing here") }),
        ));
        let mut req = Request::get("/x");
        for h in headers {
            req = req.header(HEADER, *h);
        }
        let res = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let version = res
            .headers()
            .get(HEADER)
            .map(|v| v.to_str().unwrap().to_owned());
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, version, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn a_spoken_version_reaches_the_route_and_is_named_in_the_answer() {
        let (status, version, body) = ask(&["0.1"]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(version.as_deref(), Some("0.1"));
        assert_eq!(body["code"], "not_found");
    }

    #[tokio::test]
    async fn any_other_version_is_refused_with_the_ones_spoken() {
        for headers in [
            &[][..],
            &["0.2"],
            &["0.1.0"],
            &["1.0"],
            &[" "],
            &["0.1", "0.1"],
        ] {
            let (status, version, body) = ask(headers).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{headers:?}");
            assert_eq!(version, None, "{headers:?}");
            assert_eq!(body["code"], "version_unsupported", "{headers:?}");
            assert_eq!(body["supported"], json!(["0.1"]), "{headers:?}");
        }
    }
}
