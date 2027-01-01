//! The Station listener's routes with approved Stations, without TLS: a
//! request says which certificate it came with.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use oceanmail_server::gateway::items::Items;
use oceanmail_server::stations::StationCa;
use oceanmail_server::stations::api::{StationState, router};
use oceanmail_server::stations::store;
use oceanmail_server::stations::tls::StationPeer;
use rcgen::{CertificateParams, KeyPair};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

pub struct Wharf {
    app: Router,
    ca: Arc<StationCa>,
    /// The certificate of `kd7abc`.
    pub cert: [u8; 32],
    dir: std::path::PathBuf,
}

impl Drop for Wharf {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn csr() -> String {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    CertificateParams::default()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap()
}

/// A Wharf with one approved Station, `kd7abc`.
pub async fn wharf(pool: &PgPool) -> Wharf {
    wharf_with(pool, None).await
}

/// [`wharf`], which takes mail from Stations with `items`.
pub async fn wharf_with(pool: &PgPool, items: Option<Arc<Items>>) -> Wharf {
    let dir = std::env::temp_dir().join(format!("om-err-ca-{}", Uuid::new_v4()));
    let ca = Arc::new(StationCa::init(&dir).unwrap());
    let cert = register(pool, &ca, "kd7abc").await;
    Wharf {
        app: router(StationState {
            db: pool.clone(),
            ca: ca.clone(),
            items,
        }),
        ca,
        cert,
        dir,
    }
}

impl Wharf {
    /// Another approved Station; returns its certificate.
    pub async fn station(&self, pool: &PgPool, call_sign: &str) -> [u8; 32] {
        register(pool, &self.ca, call_sign).await
    }

    pub async fn raw(
        &self,
        cert: Option<[u8; 32]>,
        method: Method,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, content_type)
            .header("OceanMail-Gateway-Version", "0.1")
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(StationPeer {
            addr: "127.0.0.1:1".parse().unwrap(),
            cert_sha256: cert,
        }));
        let res = self.app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        if bytes.is_empty() {
            return (status, headers, Value::Null);
        }
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| panic!("not JSON: {:?}", String::from_utf8_lossy(&bytes)));
        (status, headers, body)
    }

    pub async fn ask(
        &self,
        method: Method,
        path: &str,
        body: &Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let body = body.to_string().into_bytes();
        self.raw(Some(self.cert), method, path, "application/json", body)
            .await
    }
}

async fn register(pool: &PgPool, ca: &StationCa, call_sign: &str) -> [u8; 32] {
    let r = store::request(pool, call_sign, &csr()).await.unwrap();
    store::approve(pool, ca, r.id).await.unwrap();
    let status = store::poll(pool, r.id, &r.poll_token)
        .await
        .unwrap()
        .unwrap();
    let der = pem::parse(status.certificate_pem.unwrap())
        .unwrap()
        .into_contents();
    Sha256::digest(&der).into()
}
