//! The Server's Station CA: issues Station client certificates and the
//! Server's own certificate for the Station listener. Stations pin its
//! SHA-256 fingerprint.
//!
//! Only `ca.key` and `ca.pem` are kept on disk, in an owner-only directory.
//! Where this key lives in production (HSM, Infrastructure custody) is open:
//! oceanmail-server #5.

use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
    SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

pub const CA_COMMON_NAME: &str = "OceanMail Server Station CA";
/// Station client certificate lifetime.
pub const STATION_CERT_DAYS: i64 = 365;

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
    key: KeyPair,
    issuer: Certificate,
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

fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}

#[cfg(unix)]
fn check_owner_only(path: &Path, what: &str) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{what} {} must not be accessible to group or others",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner_only(_path: &Path, _what: &str) -> io::Result<()> {
    Ok(())
}

impl StationCa {
    /// Create a new CA in `dir` (created 0700 if missing). Refuses to
    /// overwrite an existing CA.
    pub fn init(dir: &Path) -> Result<Self, CaError> {
        if !dir.exists() {
            let mut b = fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir)?;
        }
        check_owner_only(dir, "Station CA directory")?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = ca_params().self_signed(&key)?;
        write_private(&dir.join("ca.key"), &key.serialize_pem())?;
        write_private(&dir.join("ca.pem"), &cert.pem())?;
        Self::load(dir)
    }

    /// Load the CA from `dir`. Fails closed on missing files or loose
    /// permissions.
    pub fn load(dir: &Path) -> Result<Self, CaError> {
        let key_path = dir.join("ca.key");
        if !key_path.exists() {
            return Err(CaError::Missing(dir.display().to_string()));
        }
        check_owner_only(dir, "Station CA directory")?;
        check_owner_only(&key_path, "Station CA key")?;
        let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?)?;
        let ca_pem = fs::read_to_string(dir.join("ca.pem"))?;
        let ca_der = pem::parse(&ca_pem)
            .map_err(|e| CaError::Tls(e.to_string()))?
            .into_contents();
        let params = CertificateParams::from_ca_cert_pem(&ca_pem)?;
        // Re-create an issuer object with the stored subject and key; only the
        // subject name and key are used when signing.
        let issuer = params.self_signed(&key)?;
        if issuer.params().distinguished_name != ca_params().distinguished_name {
            return Err(CaError::Tls(
                "ca.pem is not an OceanMail Server Station CA".into(),
            ));
        }
        Ok(Self {
            key,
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

        let cert = params.signed_by(&csr.public_key, &self.issuer, &self.key)?;
        let der = cert.der().to_vec();
        Ok(IssuedCert {
            sha256: Sha256::digest(&der).into(),
            pem: cert.pem(),
            der,
            serial_hex,
            // Certificates carry whole seconds.
            not_before: not_before.replace_nanosecond(0).unwrap_or(not_before),
            not_after: not_after.replace_nanosecond(0).unwrap_or(not_after),
        })
    }

    /// TLS 1.3 server config for the Station listener. The server
    /// certificate is issued in memory for `names` at each start. Client
    /// certificates are optional at the TLS layer (a new Station has none
    /// while it registers); handlers that need a Station require one and
    /// check it against the registry.
    pub fn server_config(&self, names: &[String]) -> Result<Arc<rustls::ServerConfig>, CaError> {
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

        let server_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "OceanMail Server");
        params.distinguished_name = dn;
        params.subject_alt_names = sans;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(90);
        params.use_authority_key_identifier_extension = true;
        let server_cert = params.signed_by(&server_key, &self.issuer, &self.key)?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca_der.clone()))
            .map_err(|e| CaError::Tls(e.to_string()))?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .allow_unauthenticated()
                .build()
                .map_err(|e| CaError::Tls(e.to_string()))?;
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| CaError::Tls(e.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![
                    CertificateDer::from(server_cert.der().to_vec()),
                    CertificateDer::from(self.ca_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )
            .map_err(|e| CaError::Tls(e.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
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
            again
                .server_config(&["127.0.0.1".into(), "server.test".into()])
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
}
