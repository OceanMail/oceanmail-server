//! Station client-certificate renewal without operator action
//! (oceanmail-server #24, ADR-023 point 1).
//!
//! A Station that holds a current certificate (registered, unrevoked,
//! unexpired, Station enabled) sends a new CSR over that certificate within
//! [`RENEWAL_WINDOW_DAYS`] of its expiry. The Server issues a new certificate
//! for the same Station and call sign. The old certificate stays usable until
//! the Station first connects with the new one, when it is revoked, or until it
//! expires; so a lost response does not lock the Station out. Renewing again
//! from the old certificate revokes any earlier renewal that was never used.
//!
//! An expired or revoked certificate cannot renew: that Station registers
//! again and an operator approves it.
//!
//! A renewal needs a new key pair (oceanmail-server #59): a CSR for the same
//! key as the current certificate is refused and the refusal is audited.
//! Certificates issued before migration `0018` have no key hash recorded, so
//! the first renewal from one of them is not checked.

use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::ca::{self, CaError, StationCa};
use super::store::MAX_CSR_PEM;
use crate::audit;

/// A certificate may be renewed once it is this close to expiry.
pub const RENEWAL_WINDOW_DAYS: i64 = 90;
/// Most renewal attempts from one certificate in 24 hours that end in a
/// new certificate or in an audited refusal (a reused key). Counting the
/// refusals too keeps a Station that repeats a bad CSR from writing an
/// audit row on every request.
pub const MAX_RENEWALS_PER_DAY: i64 = 5;
/// The window those attempts are counted in, as the query below has it.
pub const LIMIT_WINDOW: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

#[derive(Debug, thiserror::Error)]
pub enum RenewError {
    /// The certificate is unknown, revoked, expired, already replaced, or
    /// its Station is disabled.
    #[error("certificate not registered or revoked")]
    NotCurrent,
    #[error("certificate is not due for renewal before {renewable_from}")]
    NotDue { renewable_from: OffsetDateTime },
    #[error("too many renewals from this certificate; try again later")]
    TooMany,
    #[error("CSR is invalid")]
    BadCsr,
    /// The CSR is for the current certificate's key.
    #[error("the CSR reuses the current certificate's key; generate a new key pair")]
    KeyReused,
    #[error(transparent)]
    Ca(CaError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Serialize)]
pub struct Renewed {
    pub certificate_pem: String,
    pub certificate_serial: String,
    #[serde(with = "time::serde::rfc3339")]
    pub certificate_not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub certificate_not_after: OffsetDateTime,
    pub previous_certificate_serial: String,
    /// The old certificate works until the new one is first used, and never
    /// after this time.
    #[serde(with = "time::serde::rfc3339")]
    pub previous_certificate_not_after: OffsetDateTime,
}

/// When a certificate expiring at `not_after` may first be renewed.
pub fn renewable_from(not_after: OffsetDateTime) -> OffsetDateTime {
    not_after - time::Duration::days(RENEWAL_WINDOW_DAYS)
}

type CurrentRow = (Uuid, String, Uuid, String, OffsetDateTime, Option<Vec<u8>>);

/// Issue a new certificate to the Station that holds the certificate with
/// SHA-256 `current`, for the public key in `csr_pem`.
pub async fn renew(
    db: &PgPool,
    ca: &StationCa,
    current: &[u8; 32],
    csr_pem: &str,
) -> Result<Renewed, RenewError> {
    let mut tx = db.begin().await?;
    // Lock the Station row first, in the same order as `store::revoke` and
    // registration approval (Station, then its certificates), so renewals of
    // one Station run one at a time and a concurrent revoke either sees the
    // new certificate or makes this renewal find the old one revoked.
    let station_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT s.id FROM station_certificates c JOIN stations s ON s.id = c.station_id \
         WHERE c.sha256 = $1 FOR UPDATE OF s",
    )
    .bind(&current[..])
    .fetch_optional(&mut *tx)
    .await?;
    if station_id.is_none() {
        return Err(RenewError::NotCurrent);
    }
    // Then re-check the certificate inside the transaction.
    let row: Option<CurrentRow> = sqlx::query_as(
        "SELECT s.id, s.call_sign, c.registration_id, c.serial_hex, c.not_after, \
                c.public_key_sha256 \
         FROM station_certificates c JOIN stations s ON s.id = c.station_id \
         WHERE c.sha256 = $1 AND c.revoked_at IS NULL \
           AND c.not_before <= now() AND c.not_after > now() AND s.disabled_at IS NULL \
         FOR UPDATE OF s, c",
    )
    .bind(&current[..])
    .fetch_optional(&mut *tx)
    .await?;
    let (station_id, call_sign, registration_id, previous_serial, previous_not_after, previous_key) =
        row.ok_or(RenewError::NotCurrent)?;

    let renewable_from = renewable_from(previous_not_after);
    if OffsetDateTime::now_utc() < renewable_from {
        return Err(RenewError::NotDue { renewable_from });
    }
    let recent: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM station_certificates \
                 WHERE renewed_from = $1 AND issued_at > now() - interval '24 hours') \
              + (SELECT count(*) FROM audit_events \
                 WHERE domain = 'stations' AND action = 'certificate.renewal_refused' \
                   AND subject = $2 AND detail->>'serial' = $3 \
                   AND occurred_at > now() - interval '24 hours')",
    )
    .bind(&current[..])
    .bind(station_id.to_string())
    .bind(&previous_serial)
    .fetch_one(&mut *tx)
    .await?;
    if recent >= MAX_RENEWALS_PER_DAY {
        return Err(RenewError::TooMany);
    }
    if csr_pem.len() > MAX_CSR_PEM {
        return Err(RenewError::BadCsr);
    }
    let new_key = ca::csr_public_key_sha256(csr_pem).map_err(|_| RenewError::BadCsr)?;
    if previous_key.as_deref() == Some(&new_key[..]) {
        // Audited, then refused: commit only the audit row.
        audit::record(
            &mut *tx,
            "stations",
            "certificate.renewal_refused",
            Some(&station_id.to_string()),
            serde_json::json!({
                "call_sign": call_sign,
                "serial": previous_serial,
                "reason": "key_reused",
            }),
        )
        .await?;
        tx.commit().await?;
        return Err(RenewError::KeyReused);
    }
    let issued = ca
        .issue_station_cert(csr_pem, &call_sign)
        .map_err(|e| match e {
            CaError::BadCsr => RenewError::BadCsr,
            e => RenewError::Ca(e),
        })?;

    // A renewal the Station never used (for example, the response was lost)
    // is replaced by this one.
    let replaced_unused = sqlx::query(
        "UPDATE station_certificates SET revoked_at = now() \
         WHERE renewed_from = $1 AND revoked_at IS NULL",
    )
    .bind(&current[..])
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query(
        "INSERT INTO station_certificates \
           (sha256, station_id, registration_id, serial_hex, not_before, not_after, renewed_from, \
            public_key_sha256) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&issued.sha256[..])
    .bind(station_id)
    .bind(registration_id)
    .bind(&issued.serial_hex)
    .bind(issued.not_before)
    .bind(issued.not_after)
    .bind(&current[..])
    .bind(&issued.public_key_sha256[..])
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "stations",
        "certificate.renewed",
        Some(&station_id.to_string()),
        serde_json::json!({
            "call_sign": call_sign,
            "previous_serial": previous_serial,
            "serial": issued.serial_hex,
            "not_after": issued.not_after.unix_timestamp(),
            "replaced_unused": replaced_unused,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Renewed {
        certificate_pem: issued.pem,
        certificate_serial: issued.serial_hex,
        certificate_not_before: issued.not_before,
        certificate_not_after: issued.not_after,
        previous_certificate_serial: previous_serial,
        previous_certificate_not_after: previous_not_after,
    })
}

/// Called for a request authenticated with the certificate `used` when
/// [`super::store::identify`] reports a live predecessor: if `used` is an
/// unrevoked renewal and the certificate it replaces is still live, revoke
/// that one now. Returns true if a certificate was revoked.
pub async fn complete_on_first_use(db: &PgPool, used: &[u8; 32]) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        "UPDATE station_certificates p SET revoked_at = now() \
         FROM station_certificates c \
         WHERE c.sha256 = $1 AND c.revoked_at IS NULL \
           AND p.sha256 = c.renewed_from AND p.revoked_at IS NULL \
         RETURNING c.station_id, p.serial_hex, c.serial_hex",
    )
    .bind(&used[..])
    .fetch_optional(&mut *tx)
    .await?;
    let Some((station_id, previous_serial, serial)) = row else {
        return Ok(false);
    };
    audit::record(
        &mut *tx,
        "stations",
        "certificate.renewal_completed",
        Some(&station_id.to_string()),
        serde_json::json!({
            "previous_serial": previous_serial,
            "serial": serial,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}
