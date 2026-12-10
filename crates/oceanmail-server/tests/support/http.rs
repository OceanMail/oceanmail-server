//! HTTP stub for the mailcow provisioning API: canned answers by method and
//! path, and a record of every request (with its `X-API-Key` header, which
//! mailcow's API uses for authentication). Unknown routes answer 404.
//!
//! Dropping the fake stops it accepting connections. A keep-alive
//! connection that is already open lives on until the test's runtime ends,
//! because `axum::serve` owns those tasks; send `Connection: close`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::Response;

use super::Running;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub method: Method,
    /// Path and query, as sent.
    pub path: String,
    pub api_key: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Default)]
struct Stub {
    routes: HashMap<(Method, String), (StatusCode, String)>,
    requests: Vec<Recorded>,
}

pub struct FakeHttp {
    pub addr: SocketAddr,
    state: Arc<Mutex<Stub>>,
    _running: Running,
}

impl FakeHttp {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(Stub::default()));
        let app = Router::new().fallback(answer).with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            addr,
            state,
            _running: Running(task),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Answers `method path` (path and query, exact match) with `status` and
    /// a JSON `body`. A later call for the same route replaces the answer.
    pub fn route(&self, method: Method, path: &str, status: StatusCode, body: &str) {
        self.state
            .lock()
            .unwrap()
            .routes
            .insert((method, path.into()), (status, body.into()));
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.state.lock().unwrap().requests.clone()
    }
}

async fn answer(
    State(state): State<Arc<Mutex<Stub>>>,
    method: Method,
    uri: Uri,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_string(), |p| p.to_string());
    let mut st = state.lock().unwrap();
    st.requests.push(Recorded {
        method: method.clone(),
        path: path.clone(),
        api_key: headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        body: body.to_vec(),
    });
    let (status, body) = st.routes.get(&(method, path)).cloned().unwrap_or((
        StatusCode::NOT_FOUND,
        r#"{"type":"error","msg":"no stub"}"#.into(),
    ));
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}
