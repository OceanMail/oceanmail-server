//! The Server's Station CA: issues Station client certificates and the
//! Server's own certificate for the Station listener. Stations pin its
//! SHA-256 fingerprint.
//!
//! Only `ca.key` and `ca.pem` are kept on disk, in an owner-only directory
//! (file rules in [`crate::keyfile`]).
//! Where this key lives in production (HSM, Infrastructure custody) is open:
//! oceanmail-server #5.

use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType, SerialNumber,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::keyfile;

pub const CA_COMMON_NAME: &str = "OceanMail Server Station CA";
/// Station client certificate lifetime.
pub const STATION_CERT_DAYS: i64 = 365;
/// Lifetime of the Server's own certificate on the Station listener.
pub const SERVER_CERT_DAYS: i64 = 90;
/// The Server certificate is replaced this long before it expires.
pub const SERVER_CERT_RENEW_BEFORE_DAYS: i64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("certificate error: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("CSR is invalid or its signature does not verify")]
    BadCsr,
    #[error("random number generator failed")]
    Rng,
    #[error("no Station CA in {0}; create one with `oceanmail-server station-ca init`")]
    Missing(String),
}

pub struct StationCa {
    /// The CA's subject, key usages and key identifier, read from `ca.pem`,
    /// with the CA key that signs.
    issuer: Issuer<'static, KeyPair>,
    pub ca_der: Vec<u8>,
    pub ca_pem: String,
}

pub struct IssuedCert {
    pub der: Vec<u8>,
    pub pem: String,
    pub sha256: [u8; 32],
    pub serial_hex: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    /// SHA-256 of the certificate's subjectPublicKey bits; see
    /// [`csr_public_key_sha256`].
    pub public_key_sha256: [u8; 32],
}

/// SHA-256 of the public key in `csr_pem`: its subjectPublicKey bits, the key
/// itself without the AlgorithmIdentifier, so the same key hashes the same
/// however the CSR encodes its algorithm (oceanmail-server #59). The CSR's
/// self-signature is verified, as for issuing.
pub fn csr_public_key_sha256(csr_pem: &str) -> Result<[u8; 32], CaError> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| CaError::BadCsr)?;
    Ok(Sha256::digest(csr.public_key.der_bytes()).into())
}

/// Whether the certificate's subject is exactly the one [`ca_params`] writes:
/// O=OceanMail, then CN=[`CA_COMMON_NAME`], and nothing else.
fn is_station_ca_subject(ca_der: &[u8]) -> bool {
    use x509_parser::oid_registry::{OID_X509_COMMON_NAME, OID_X509_ORGANIZATION_NAME};
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(ca_der) else {
        return false;
    };
    let attrs: Vec<_> = cert
        .subject()
        .iter_attributes()
        .map(|a| (a.attr_type().clone(), a.as_str().ok()))
        .collect();
    attrs
        == [
            (OID_X509_ORGANIZATION_NAME, Some("OceanMail")),
            (OID_X509_COMMON_NAME, Some(CA_COMMON_NAME)),
        ]
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "OceanMail");
    dn.push(DnType::CommonName, CA_COMMON_NAME);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = OffsetDateTime::now_utc() + time::Duration::days(3650);
    params
}

pub fn sha256_hex(der: &[u8]) -> String {
    hex(&Sha256::digest(der))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn random_serial() -> Result<(SerialNumber, String), CaError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| CaError::Rng)?;
    b[0] &= 0x7f; // positive INTEGER
    b[0] |= 0x01; // no leading zero byte, so the hex form is canonical
    Ok((SerialNumber::from_slice(&b), hex(&b)))
}

impl StationCa {
    /// Create a new CA in `dir` (created 0700 if missing). Refuses to
    /// overwrite an existing CA.
    pub fn init(dir: &Path) -> Result<Self, CaError> {
        keyfile::create_owner_only_dir(dir, "Station CA directory")?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = ca_params().self_signed(&key)?;
        keyfile::write_new(&dir.join("ca.key"), key.serialize_pem().as_bytes())?;
        keyfile::write_new(&dir.join("ca.pem"), cert.pem().as_bytes())?;
        Self::load(dir)
    }

    /// Load the CA from `dir`. Fails closed on missing files or loose
    /// permissions.
    pub fn load(dir: &Path) -> Result<Self, CaError> {
        let key_path = dir.join("ca.key");
        if !key_path.exists() {
            return Err(CaError::Missing(dir.display().to_string()));
        }
        keyfile::check_owner_only(dir, "Station CA directory")?;
        let key = KeyPair::from_pem(&keyfile::read_owner_only(&key_path, "Station CA key")?)?;
        let ca_pem = fs::read_to_string(dir.join("ca.pem"))?;
        let ca_der = pem::parse(&ca_pem)
            .map_err(|e| CaError::Tls(e.to_string()))?
            .into_contents();
        if !is_station_ca_subject(&ca_der) {
            return Err(CaError::Tls(
                "ca.pem is not an OceanMail Server Station CA".into(),
            ));
        }
        // The issuer takes the stored subject and key; only those (and the
        // CA's key identifier) are used when signing.
        let issuer = Issuer::from_ca_cert_pem(&ca_pem, key)?;
        Ok(Self {
            issuer,
            ca_der,
            ca_pem,
        })
    }

    pub fn fingerprint(&self) -> String {
        sha256_hex(&self.ca_der)
    }

    /// Verify a CSR's self-signature and issue a client certificate for
    /// `call_sign`. Everything in the CSR except its public key is ignored.
    pub fn issue_station_cert(
        &self,
        csr_pem: &str,
        call_sign: &str,
    ) -> Result<IssuedCert, CaError> {
        let csr =
            CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| CaError::BadCsr)?;
        let (serial, serial_hex) = random_serial()?;
        let now = OffsetDateTime::now_utc();
        let not_before = now - time::Duration::hours(1);
        let not_after = now + time::Duration::days(STATION_CERT_DAYS);

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "OceanMail Station");
        dn.push(DnType::CommonName, call_sign);
        params.distinguished_name = dn;
        params.serial_number = Some(serial);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = not_before;
        params.not_after = not_after;
        params.use_authority_key_identifier_extension = true;

        let cert = params.signed_by(&csr.public_key, &self.issuer)?;
        let der = cert.der().to_vec();
        Ok(IssuedCert {
            public_key_sha256: Sha256::digest(csr.public_key.der_bytes()).into(),
            sha256: Sha256::digest(&der).into(),
            pem: cert.pem(),
            der,
            serial_hex,
            // Certificates carry whole seconds.
            not_before: not_before.replace_nanosecond(0).unwrap_or(not_before),
            not_after: not_after.replace_nanosecond(0).unwrap_or(not_after),
        })
    }
}

/// Lifetime of the Server's certificate on the Station listener, and how long
/// before expiry it is replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerCertLifetime {
    pub valid_for: time::Duration,
    pub renew_before: time::Duration,
}

impl Default for ServerCertLifetime {
    fn default() -> Self {
        Self {
            valid_for: time::Duration::days(SERVER_CERT_DAYS),
            renew_before: time::Duration::days(SERVER_CERT_RENEW_BEFORE_DAYS),
        }
    }
}

/// The Station listener's TLS configuration and the resolver that holds, and
/// rotates, its Server certificate.
pub struct ServerTls {
    pub config: Arc<rustls::ServerConfig>,
    pub certs: Arc<ServerCertResolver>,
}

struct CurrentCert {
    key: Arc<CertifiedKey>,
    sha256: [u8; 32],
    not_after: OffsetDateTime,
}

/// Serves the current Server certificate to every handshake. [`rotate`]
/// replaces it in memory; connections already open keep the old one, new
/// handshakes get the new one. No restart and no new `ServerConfig` needed.
///
/// [`rotate`]: ServerCertResolver::rotate
pub struct ServerCertResolver {
    ca: Arc<StationCa>,
    sans: Vec<SanType>,
    lifetime: ServerCertLifetime,
    provider: Arc<CryptoProvider>,
    current: RwLock<CurrentCert>,
    rotations: Mutex<Rotations>,
}

/// What the last rotations did, for operator status.
#[derive(Debug, Default)]
struct Rotations {
    last_attempt_at: Option<OffsetDateTime>,
    last_success_at: Option<OffsetDateTime>,
    consecutive_failures: u32,
    failing_since: Option<OffsetDateTime>,
}

/// Operator view of the Station listener's Server certificate (`GET
/// /statusz`), so monitoring can alert before Stations refuse the Server.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServerCertStatus {
    /// `ok`, `rotation_failing` (the last rotation failed; the current
    /// certificate is still served) or `expired`.
    pub state: &'static str,
    pub server_cert_sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub renew_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_rotation_attempt_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_rotation_success_at: Option<OffsetDateTime>,
    /// Failed rotations in a row; 0 after a success. The error itself is in
    /// the `error` log line, not here.
    pub consecutive_rotation_failures: u32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub rotation_failing_since: Option<OffsetDateTime>,
}

impl fmt::Debug for ServerCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCertResolver")
            .field("sha256", &hex(&self.current_sha256()))
            .field("not_after", &self.not_after())
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ServerCertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.read().key.clone())
    }
}

fn issue_server_cert(
    ca: &StationCa,
    sans: &[SanType],
    valid_for: time::Duration,
    provider: &CryptoProvider,
) -> Result<CurrentCert, CaError> {
    let server_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let (serial, _) = random_serial()?;
    let now = OffsetDateTime::now_utc();
    let not_after = now + valid_for;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "OceanMail Server");
    params.distinguished_name = dn;
    params.serial_number = Some(serial);
    params.subject_alt_names = sans.to_vec();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now - time::Duration::days(1);
    params.not_after = not_after;
    params.use_authority_key_identifier_extension = true;
    let cert = params.signed_by(&server_key, &ca.issuer)?;
    let der = cert.der().to_vec();
    let key = CertifiedKey::from_der(
        vec![
            CertificateDer::from(der.clone()),
            CertificateDer::from(ca.ca_der.clone()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        provider,
    )
    .map_err(|e| CaError::Tls(e.to_string()))?;
    Ok(CurrentCert {
        key: Arc::new(key),
        sha256: Sha256::digest(&der).into(),
        not_after: not_after.replace_nanosecond(0).unwrap_or(not_after),
    })
}

impl ServerCertResolver {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, CurrentCert> {
        // A panic while holding the lock cannot leave a half-written value:
        // the new certificate is built before the lock is taken.
        self.current.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Issue a new Server certificate and serve it from the next handshake.
    /// The outcome is recorded for [`status`](ServerCertResolver::status).
    pub fn rotate(&self) -> Result<(), CaError> {
        self.rotate_with(|| {
            issue_server_cert(
                &self.ca,
                &self.sans,
                self.lifetime.valid_for,
                &self.provider,
            )
        })
    }

    fn rotate_with(
        &self,
        issue: impl FnOnce() -> Result<CurrentCert, CaError>,
    ) -> Result<(), CaError> {
        let now = OffsetDateTime::now_utc();
        let result = issue();
        let mut r = self.rotations.lock().unwrap_or_else(|e| e.into_inner());
        r.last_attempt_at = Some(now);
        match result {
            Ok(next) => {
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = next;
                r.last_success_at = Some(now);
                r.consecutive_failures = 0;
                r.failing_since = None;
                Ok(())
            }
            Err(e) => {
                r.consecutive_failures = r.consecutive_failures.saturating_add(1);
                r.failing_since.get_or_insert(now);
                Err(e)
            }
        }
    }

    /// The certificate now served and how its rotations have gone.
    pub fn status(&self, now: OffsetDateTime) -> ServerCertStatus {
        // Both under one lock, taken in the order `rotate_with` takes them
        // (rotations, then the certificate): a rotation writes the new
        // certificate while it holds `rotations`, so one response always
        // describes one certificate generation (Forgejo server #29).
        let r = self.rotations.lock().unwrap_or_else(|e| e.into_inner());
        let (sha256, not_after) = {
            let c = self.read();
            (c.sha256, c.not_after)
        };
        let state = if now >= not_after {
            "expired"
        } else if r.consecutive_failures > 0 {
            "rotation_failing"
        } else {
            "ok"
        };
        ServerCertStatus {
            state,
            server_cert_sha256: hex(&sha256),
            not_after,
            renew_at: not_after - self.lifetime.renew_before,
            last_rotation_attempt_at: r.last_attempt_at,
            last_rotation_success_at: r.last_success_at,
            consecutive_rotation_failures: r.consecutive_failures,
            rotation_failing_since: r.failing_since,
        }
    }

    /// SHA-256 of the certificate now served.
    pub fn current_sha256(&self) -> [u8; 32] {
        self.read().sha256
    }

    pub fn not_after(&self) -> OffsetDateTime {
        self.read().not_after
    }

    /// When the current certificate is due to be replaced.
    pub fn renew_at(&self) -> OffsetDateTime {
        self.not_after() - self.lifetime.renew_before
    }

    /// Replace the certificate each time it reaches [`renew_at`], until `stop`
    /// turns true. The wait is re-checked at least hourly so a wall-clock
    /// change cannot carry the certificate past its expiry. A failed issue is
    /// logged and retried.
    ///
    /// [`renew_at`]: ServerCertResolver::renew_at
    pub async fn run(self: Arc<Self>, mut stop: tokio::sync::watch::Receiver<bool>) {
        let retry = (self.lifetime.renew_before / 4_i32)
            .clamp(time::Duration::seconds(1), time::Duration::minutes(1));
        let mut wait;
        loop {
            let until_renewal = self.renew_at() - OffsetDateTime::now_utc();
            if until_renewal <= time::Duration::ZERO {
                match self.rotate() {
                    Ok(()) => {
                        tracing::info!(
                            server_cert_sha256 = %hex(&self.current_sha256()),
                            not_after = %self.not_after(),
                            "Station listener Server certificate rotated"
                        );
                        continue;
                    }
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            not_after = %self.not_after(),
                            "could not rotate the Station listener Server certificate; retrying"
                        );
                        wait = retry;
                    }
                }
            } else {
                wait = until_renewal.min(time::Duration::hours(1));
            }
            let wait = std::time::Duration::try_from(wait).unwrap_or_default();
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                r = stop.wait_for(|v| *v) => {
                    let _ = r;
                    return;
                }
            }
        }
    }
}

/// TLS 1.3 server config for the Station listener. The Server certificate is
/// issued in memory for `names`, signed by the Station CA, and replaced by
/// [`ServerCertResolver::run`] before it expires. Client certificates are
/// optional at the TLS layer (a new Station has none while it registers);
/// handlers that need a Station require one and check it against the
/// registry.
pub fn server_tls(
    ca: Arc<StationCa>,
    names: &[String],
    lifetime: ServerCertLifetime,
) -> Result<ServerTls, CaError> {
    if lifetime.renew_before <= time::Duration::ZERO || lifetime.renew_before >= lifetime.valid_for
    {
        return Err(CaError::Tls(
            "Server certificate renewal must fall within its lifetime".into(),
        ));
    }
    let sans = names
        .iter()
        .map(|n| match n.parse::<IpAddr>() {
            Ok(ip) => Ok(SanType::IpAddress(ip)),
            Err(_) => n
                .as_str()
                .try_into()
                .map(SanType::DnsName)
                .map_err(|_| CaError::Tls(format!("invalid TLS name {n:?}"))),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if sans.is_empty() {
        return Err(CaError::Tls("at least one TLS name is required".into()));
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.ca_der.clone()))
        .map_err(|e| CaError::Tls(e.to_string()))?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| CaError::Tls(e.to_string()))?;

    let current = issue_server_cert(&ca, &sans, lifetime.valid_for, &provider)?;
    let certs = Arc::new(ServerCertResolver {
        ca,
        sans,
        lifetime,
        provider: provider.clone(),
        current: RwLock::new(current),
        rotations: Mutex::new(Rotations::default()),
    });

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| CaError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(certs.clone());
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(ServerTls {
        config: Arc::new(config),
        certs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        std::env::temp_dir().join(format!("om-ca-{tag}-{}", hex(&b)))
    }

    pub fn csr(cn: &str) -> (KeyPair, String) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, cn);
        let csr = p.serialize_request(&key).unwrap();
        (key, csr.pem().unwrap())
    }

    /// oceanmail-server #59: the key hash depends on the key only, and the
    /// issued certificate records the same hash as its CSR.
    #[test]
    fn csr_key_hash_is_per_key() {
        let dir = tmpdir("keyhash");
        let ca = StationCa::init(&dir).unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let csr_for = |cn: &str| {
            let mut p = CertificateParams::default();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.serialize_request(&key).unwrap().pem().unwrap()
        };
        let (a, b) = (csr_for("one"), csr_for("two"));
        let h = csr_public_key_sha256(&a).unwrap();
        assert_eq!(h, csr_public_key_sha256(&b).unwrap(), "same key, other CSR");
        assert_eq!(h, <[u8; 32]>::from(Sha256::digest(key.public_key_raw())));
        assert_eq!(
            ca.issue_station_cert(&a, "kd7abc")
                .unwrap()
                .public_key_sha256,
            h
        );
        let (_k, other) = csr("one");
        assert_ne!(h, csr_public_key_sha256(&other).unwrap(), "another key");
        assert!(matches!(
            csr_public_key_sha256("not a csr"),
            Err(CaError::BadCsr)
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn init_load_and_issue() {
        let dir = tmpdir("init");
        let ca = StationCa::init(&dir).unwrap();
        assert!(
            StationCa::init(&dir).is_err(),
            "must not overwrite an existing CA"
        );
        let again = StationCa::load(&dir).unwrap();
        assert_eq!(ca.fingerprint(), again.fingerprint());

        // The CN requested in the CSR is ignored; the call sign is used.
        let (_k, csr_pem) = csr("evil");
        let issued = again.issue_station_cert(&csr_pem, "kd7abc").unwrap();
        let text = String::from_utf8_lossy(&issued.der);
        assert!(text.contains("kd7abc") && !text.contains("evil"));
        assert_eq!(issued.serial_hex.len(), 32);
        assert!(issued.not_after > issued.not_before);
        assert!(
            server_tls(
                Arc::new(again),
                &["127.0.0.1".into(), "server.test".into()],
                ServerCertLifetime::default()
            )
            .is_ok()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_garbage_and_tampered_csrs() {
        let dir = tmpdir("csr");
        let ca = StationCa::init(&dir).unwrap();
        assert!(matches!(
            ca.issue_station_cert("nope", "kd7abc"),
            Err(CaError::BadCsr)
        ));
        let (_k, csr_pem) = csr("x");
        let mut der = pem::parse(&csr_pem).unwrap().into_contents();
        let n = der.len();
        der[n - 5] ^= 0xff; // corrupt the signature
        let tampered = pem::encode(&pem::Pem::new("CERTIFICATE REQUEST", der));
        assert!(matches!(
            ca.issue_station_cert(&tampered, "kd7abc"),
            Err(CaError::BadCsr)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("perm");
        StationCa::init(&dir).unwrap();
        fs::set_permissions(dir.join("ca.key"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(StationCa::load(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_a_ca_pem_with_another_subject() {
        let dir = tmpdir("subject");
        StationCa::init(&dir).unwrap();
        let key = KeyPair::from_pem(&fs::read_to_string(dir.join("ca.key")).unwrap()).unwrap();
        let other_cn = |params: &mut CertificateParams| {
            params.distinguished_name = DistinguishedName::new();
            params
                .distinguished_name
                .push(DnType::OrganizationName, "OceanMail");
            params
                .distinguished_name
                .push(DnType::CommonName, "Someone Else's CA");
        };
        let extra_attr = |params: &mut CertificateParams| {
            params.distinguished_name.push(DnType::CountryName, "US");
        };
        let reordered = |params: &mut CertificateParams| {
            params.distinguished_name = DistinguishedName::new();
            params
                .distinguished_name
                .push(DnType::CommonName, CA_COMMON_NAME);
            params
                .distinguished_name
                .push(DnType::OrganizationName, "OceanMail");
        };
        let changes: [&dyn Fn(&mut CertificateParams); 3] = [&other_cn, &extra_attr, &reordered];
        for change in changes {
            let mut params = ca_params();
            change(&mut params);
            let cert = params.self_signed(&key).unwrap();
            fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
            assert!(matches!(StationCa::load(&dir), Err(CaError::Tls(_))));
        }
        // The real subject, re-signed, still loads.
        let cert = ca_params().self_signed(&key).unwrap();
        fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
        assert!(StationCa::load(&dir).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_cert_rotates_in_place() {
        let dir = tmpdir("rotate");
        let ca = Arc::new(StationCa::init(&dir).unwrap());
        let lifetime = ServerCertLifetime::default();
        let tls = server_tls(ca, &["server.test".into()], lifetime).unwrap();
        let first = tls.certs.current_sha256();
        let first_not_after = tls.certs.not_after();
        let now = OffsetDateTime::now_utc();
        assert!(first_not_after > now + time::Duration::days(SERVER_CERT_DAYS - 1));
        assert_eq!(
            tls.certs.renew_at(),
            first_not_after - lifetime.renew_before
        );

        tls.certs.rotate().unwrap();
        assert_ne!(tls.certs.current_sha256(), first, "a new certificate");
        assert!(tls.certs.not_after() >= first_not_after);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Forgejo server #29: `status` never pairs one certificate with another
    /// rotation's success time. Each test certificate expires exactly `D`
    /// after it was issued, and issuing happens after the rotation's own
    /// timestamp, so in a consistent status `not_after - D` is never before
    /// `last_rotation_success_at`.
    #[test]
    fn status_describes_one_certificate_generation() {
        const D: time::Duration = time::Duration::days(30);
        let dir = tmpdir("status-gen");
        let ca = Arc::new(StationCa::init(&dir).unwrap());
        let tls = server_tls(ca, &["server.test".into()], ServerCertLifetime::default()).unwrap();
        let certs = tls.certs.clone();
        let key = certs.read().key.clone();
        let rotating = std::thread::spawn(move || {
            for i in 0u32..3000 {
                let mut sha256 = [0u8; 32];
                sha256[..4].copy_from_slice(&i.to_be_bytes());
                certs
                    .rotate_with(|| {
                        Ok(CurrentCert {
                            key: key.clone(),
                            sha256,
                            not_after: OffsetDateTime::now_utc() + D,
                        })
                    })
                    .unwrap();
            }
        });
        while !rotating.is_finished() {
            let s = tls.certs.status(OffsetDateTime::now_utc());
            if let Some(success) = s.last_rotation_success_at {
                assert!(
                    s.not_after - D >= success,
                    "certificate from before the reported rotation: {s:?}"
                );
            }
        }
        rotating.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_rotation_shows_in_the_status() {
        let dir = tmpdir("status");
        let ca = Arc::new(StationCa::init(&dir).unwrap());
        let tls = server_tls(ca, &["server.test".into()], ServerCertLifetime::default()).unwrap();
        let now = OffsetDateTime::now_utc();
        let s = tls.certs.status(now);
        assert_eq!(s.state, "ok");
        assert_eq!(s.server_cert_sha256, hex(&tls.certs.current_sha256()));
        assert_eq!(s.not_after, tls.certs.not_after());
        assert_eq!(s.renew_at, tls.certs.renew_at());
        assert_eq!(s.last_rotation_attempt_at, None);
        assert_eq!(s.consecutive_rotation_failures, 0);

        let served = tls.certs.current_sha256();
        for _ in 0..2 {
            let r = tls
                .certs
                .rotate_with(|| Err(CaError::Tls("CA key unavailable".into())));
            assert!(r.is_err());
        }
        let s = tls.certs.status(OffsetDateTime::now_utc());
        assert_eq!(s.state, "rotation_failing");
        assert_eq!(s.consecutive_rotation_failures, 2);
        assert!(s.rotation_failing_since.is_some());
        assert!(s.last_rotation_attempt_at >= s.rotation_failing_since);
        assert_eq!(s.last_rotation_success_at, None);
        assert_eq!(
            tls.certs.current_sha256(),
            served,
            "the old certificate is still served"
        );
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["state"], "rotation_failing");
        assert_eq!(json["consecutive_rotation_failures"], 2);

        // Past expiry the state says so, failing or not.
        assert_eq!(tls.certs.status(s.not_after).state, "expired");

        tls.certs.rotate().unwrap();
        let s = tls.certs.status(OffsetDateTime::now_utc());
        assert_eq!(s.state, "ok");
        assert_eq!(s.consecutive_rotation_failures, 0);
        assert_eq!(s.rotation_failing_since, None);
        assert!(s.last_rotation_success_at.is_some());
        assert_ne!(s.server_cert_sha256, hex(&served));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renewal_must_fall_within_the_lifetime() {
        let dir = tmpdir("lifetime");
        let ca = Arc::new(StationCa::init(&dir).unwrap());
        let names = ["server.test".to_string()];
        for (valid, renew) in [(10, 10), (10, 20), (10, 0), (10, -1)] {
            let lifetime = ServerCertLifetime {
                valid_for: time::Duration::seconds(valid),
                renew_before: time::Duration::seconds(renew),
            };
            assert!(
                server_tls(ca.clone(), &names, lifetime).is_err(),
                "{valid}/{renew} must be refused"
            );
        }
        assert!(server_tls(ca.clone(), &[], ServerCertLifetime::default()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
