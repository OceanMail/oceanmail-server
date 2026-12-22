//! Station registry persistence.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::ca::{CaError, StationCa};
use crate::accounts::names::{AccountName, NameError};
use crate::accounts::token;
use crate::audit;

/// Refuse new registration requests while this many are pending, so an
/// unauthenticated caller cannot fill the database. Pending requests also
/// expire (see `crate::retention`) and each source address is limited (see
/// `super::limit`), so the queue cannot be held full.
pub const MAX_PENDING: i64 = 1000;
/// Largest CSR accepted, in bytes of PEM.
pub const MAX_CSR_PEM: usize = 8 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StationsError {
    #[error("call sign is not a valid Station name: {0}")]
    CallSign(#[from] NameError),
    #[error("CSR is invalid")]
    BadCsr,
    #[error("too many pending registrations")]
    Busy,
    #[error("no such registration")]
    NotFound,
    #[error("registration is not pending")]
    NotPending,
    #[error("no such station")]
    NoStation,
    #[error(transparent)]
    Ca(#[from] CaError),
    #[error("random number generator failed")]
    Rng,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

pub struct NewRegistration {
    pub id: Uuid,
    pub poll_token: String,
    pub csr_sha256: String,
}

/// Validate a Station name: a call sign or the ADR-011 interim Grid name.
pub fn station_name(raw: &str) -> Result<String, NameError> {
    AccountName::vessel(raw).map(|n| n.as_str().to_owned())
}

/// Record a registration request. The CSR's signature is verified now so
/// operators never see junk; it is not trusted for anything but its key.
pub async fn request(
    db: &PgPool,
    call_sign: &str,
    csr_pem: &str,
) -> Result<NewRegistration, StationsError> {
    let call_sign = station_name(call_sign)?;
    if csr_pem.len() > MAX_CSR_PEM
        || rcgen::CertificateSigningRequestParams::from_pem(csr_pem).is_err()
    {
        return Err(StationsError::BadCsr);
    }

    let pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM station_registrations WHERE status = 'pending'")
            .fetch_one(db)
            .await?;
    if pending >= MAX_PENDING {
        return Err(StationsError::Busy);
    }

    let poll_token = token::generate().map_err(|_| StationsError::Rng)?;
    let poll_digest = token::digest(&poll_token).ok_or(StationsError::Rng)?;
    let csr_digest: [u8; 32] = Sha256::digest(csr_pem.trim().as_bytes()).into();
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO station_registrations (id, call_sign, csr_pem, csr_sha256, poll_token_sha256) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(&call_sign)
    .bind(csr_pem.trim())
    .bind(&csr_digest[..])
    .bind(&poll_digest[..])
    .execute(db)
    .await?;
    audit::record(
        db,
        "stations",
        "registration.requested",
        Some(&id.to_string()),
        serde_json::json!({ "call_sign": call_sign }),
    )
    .await?;
    Ok(NewRegistration {
        id,
        poll_token,
        csr_sha256: super::ca::hex(&csr_digest),
    })
}

#[derive(Debug, Serialize)]
pub struct RegistrationStatus {
    pub id: Uuid,
    pub call_sign: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

/// Look up a registration by its id and poll token. `None` unless both match.
pub async fn poll(
    db: &PgPool,
    id: Uuid,
    poll_token: &str,
) -> Result<Option<RegistrationStatus>, sqlx::Error> {
    let Some(digest) = token::digest(poll_token) else {
        return Ok(None);
    };
    let row: Option<(Uuid, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, call_sign, status, certificate_pem FROM station_registrations \
         WHERE id = $1 AND poll_token_sha256 = $2",
    )
    .bind(id)
    .bind(&digest[..])
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(id, call_sign, status, certificate_pem)| RegistrationStatus {
            id,
            call_sign,
            status,
            certificate_pem,
        },
    ))
}

#[derive(Debug, Serialize)]
pub struct PendingRegistration {
    pub id: Uuid,
    pub call_sign: String,
    pub csr_sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// True if the call sign already has a registered Station (this would
    /// replace its hardware and revoke its current certificates).
    pub replaces_existing: bool,
}

pub async fn pending(db: &PgPool) -> Result<Vec<PendingRegistration>, sqlx::Error> {
    let rows: Vec<(Uuid, String, Vec<u8>, OffsetDateTime, bool)> = sqlx::query_as(
        "SELECT r.id, r.call_sign, r.csr_sha256, r.created_at, \
                EXISTS (SELECT 1 FROM stations s WHERE s.call_sign = r.call_sign) \
         FROM station_registrations r WHERE r.status = 'pending' ORDER BY r.created_at",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, call_sign, csr, created_at, replaces_existing)| PendingRegistration {
                id,
                call_sign,
                csr_sha256: super::ca::hex(&csr),
                created_at,
                replaces_existing,
            },
        )
        .collect())
}

pub struct Approved {
    pub station_id: Uuid,
    pub call_sign: String,
    pub serial_hex: String,
    pub revoked_previous: u64,
}

/// Operator approval: issue a certificate. If the call sign already has a
/// Station (hardware replaced), its existing certificates are revoked.
pub async fn approve(db: &PgPool, ca: &StationCa, id: Uuid) -> Result<Approved, StationsError> {
    let mut tx = db.begin().await?;
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT call_sign, csr_pem, status FROM station_registrations WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let (call_sign, csr_pem, status) = row.ok_or(StationsError::NotFound)?;
    if status != "pending" {
        return Err(StationsError::NotPending);
    }

    let station_id: Uuid = sqlx::query_scalar(
        "INSERT INTO stations (id, call_sign) VALUES ($1, $2) \
         ON CONFLICT (call_sign) DO UPDATE SET call_sign = EXCLUDED.call_sign RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(&call_sign)
    .fetch_one(&mut *tx)
    .await?;

    let revoked_previous = sqlx::query(
        "UPDATE station_certificates SET revoked_at = now() \
         WHERE station_id = $1 AND revoked_at IS NULL",
    )
    .bind(station_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let issued = ca.issue_station_cert(&csr_pem, &call_sign)?;
    sqlx::query(
        "INSERT INTO station_certificates \
           (sha256, station_id, registration_id, serial_hex, not_before, not_after, \
            public_key_sha256) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&issued.sha256[..])
    .bind(station_id)
    .bind(id)
    .bind(&issued.serial_hex)
    .bind(issued.not_before)
    .bind(issued.not_after)
    .bind(&issued.public_key_sha256[..])
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE station_registrations SET status = 'approved', decided_at = now(), \
           station_id = $2, certificate_pem = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(station_id)
    .bind(&issued.pem)
    .execute(&mut *tx)
    .await?;
    // New hardware for a known Station starts empty: queue each active
    // account's recent mail for it (none for a new Station).
    let queued = crate::mail::queue::fill_station(&mut tx, station_id).await?;
    audit::record(
        &mut *tx,
        "stations",
        "registration.approved",
        Some(&id.to_string()),
        serde_json::json!({
            "call_sign": call_sign,
            "station_id": station_id,
            "serial": issued.serial_hex,
            "revoked_previous": revoked_previous,
            "queued": queued,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Approved {
        station_id,
        call_sign,
        serial_hex: issued.serial_hex,
        revoked_previous,
    })
}

pub async fn reject(db: &PgPool, id: Uuid) -> Result<(), StationsError> {
    let mut tx = db.begin().await?;
    let n = sqlx::query(
        "UPDATE station_registrations SET status = 'rejected', decided_at = now() \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StationsError::NotPending);
    }
    audit::record(
        &mut *tx,
        "stations",
        "registration.rejected",
        Some(&id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Operator bulk decision: reject every pending registration. Returns how
/// many were rejected; records one audit event when any were.
pub async fn reject_all_pending(db: &PgPool) -> Result<u64, StationsError> {
    let mut tx = db.begin().await?;
    let n = sqlx::query(
        "UPDATE station_registrations SET status = 'rejected', decided_at = now() \
         WHERE status = 'pending'",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n > 0 {
        audit::record(
            &mut *tx,
            "stations",
            "registration.rejected_all_pending",
            None,
            serde_json::json!({ "registrations": n }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(n)
}

/// Revoke every certificate of a Station (lost or retired hardware).
pub async fn revoke(db: &PgPool, call_sign: &str) -> Result<u64, StationsError> {
    let call_sign = station_name(call_sign)?;
    let mut tx = db.begin().await?;
    // Lock the Station row before revoking, as `renew::renew` does before
    // issuing. A renewal in progress then commits first and its new
    // certificate is revoked here too, or it starts after this and finds the
    // old certificate revoked.
    let station_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1 FOR UPDATE")
            .bind(&call_sign)
            .fetch_optional(&mut *tx)
            .await?;
    let station_id = station_id.ok_or(StationsError::NoStation)?;
    let n = sqlx::query(
        "UPDATE station_certificates SET revoked_at = now() \
         WHERE station_id = $1 AND revoked_at IS NULL",
    )
    .bind(station_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Without a certificate the Station cannot collect its mail: cancel
    // what is queued for it (ADR-015). Approving it again refills the
    // window (`approve`).
    let cancelled = crate::mail::queue::cancel(
        &mut tx,
        station_id,
        None,
        crate::mail::queue::CancelReason::Revoked,
    )
    .await?;
    audit::record(
        &mut *tx,
        "stations",
        "station.revoked",
        Some(&station_id.to_string()),
        serde_json::json!({ "call_sign": call_sign, "certificates": n, "cancelled": cancelled }),
    )
    .await?;
    tx.commit().await?;
    Ok(n)
}

/// Disable or re-enable a Station. A disabled Station cannot identify on
/// the mutual-TLS listener and is skipped by delivery; its certificates and
/// grants are kept. Re-enabling queues each active account's mail from the
/// Station's fill window, so mail received while it was disabled reaches it
/// (server #130). Returns `false` if it was already in that state.
pub async fn set_disabled(
    db: &PgPool,
    call_sign: &str,
    disabled: bool,
) -> Result<bool, StationsError> {
    let call_sign = station_name(call_sign)?;
    let mut tx = db.begin().await?;
    let station_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1 FOR UPDATE")
            .bind(&call_sign)
            .fetch_optional(&mut *tx)
            .await?;
    let station_id = station_id.ok_or(StationsError::NoStation)?;
    let changed = sqlx::query(if disabled {
        "UPDATE stations SET disabled_at = now() WHERE id = $1 AND disabled_at IS NULL"
    } else {
        "UPDATE stations SET disabled_at = NULL WHERE id = $1 AND disabled_at IS NOT NULL"
    })
    .bind(station_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if changed && disabled {
        audit::record(
            &mut *tx,
            "stations",
            "station.disabled",
            Some(&station_id.to_string()),
            serde_json::json!({ "call_sign": call_sign }),
        )
        .await?;
    } else if changed {
        // Wait for deliveries and grant confirmations in flight for the
        // accounts on this Station, and hold new ones until this commits,
        // as `home::store::confirm` does for one account (server #98).
        // Otherwise a delivery or confirmation that still saw the Station
        // disabled, and that the fill below cannot see yet, would reach no
        // Station queue. `deliver_inbound` takes the account row `FOR
        // SHARE` and `confirm` takes it `FOR NO KEY UPDATE`, each before
        // the grant row; this takes the account rows before the fill reads
        // the grants, in id order so two enables cannot deadlock. A new
        // pending grant needs a Station notice, which waits for the Station
        // row this transaction holds.
        sqlx::query(
            "SELECT 1 FROM accounts WHERE id IN ( \
               SELECT account_id FROM account_station_grants \
               WHERE station_id = $1 AND status IN ('active', 'pending')) \
             ORDER BY id FOR NO KEY UPDATE",
        )
        .bind(station_id)
        .execute(&mut *tx)
        .await?;
        let queued = crate::mail::queue::fill_station(&mut tx, station_id).await?;
        audit::record(
            &mut *tx,
            "stations",
            "station.enabled",
            Some(&station_id.to_string()),
            serde_json::json!({ "call_sign": call_sign, "queued": queued }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

#[derive(Debug, Clone, Serialize)]
pub struct StationIdentity {
    pub station_id: Uuid,
    pub call_sign: String,
    pub certificate_serial: String,
    #[serde(with = "time::serde::rfc3339")]
    pub certificate_not_after: OffsetDateTime,
    /// This certificate is a renewal and the certificate it replaced is still
    /// live: the caller retires that one (`renew::complete_on_first_use`).
    #[serde(skip)]
    pub predecessor_live: bool,
}

/// Resolve a verified client certificate to a Station. `None` if the
/// certificate is unknown, revoked, expired or the Station is disabled.
pub async fn identify(
    db: &PgPool,
    cert_sha256: &[u8; 32],
) -> Result<Option<StationIdentity>, sqlx::Error> {
    let row: Option<(Uuid, String, String, OffsetDateTime, bool)> = sqlx::query_as(
        "SELECT s.id, s.call_sign, c.serial_hex, c.not_after, \
                EXISTS (SELECT 1 FROM station_certificates p \
                        WHERE p.sha256 = c.renewed_from AND p.revoked_at IS NULL) \
         FROM station_certificates c JOIN stations s ON s.id = c.station_id \
         WHERE c.sha256 = $1 AND c.revoked_at IS NULL \
           AND c.not_before <= now() AND c.not_after > now() AND s.disabled_at IS NULL",
    )
    .bind(&cert_sha256[..])
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(station_id, call_sign, certificate_serial, certificate_not_after, predecessor_live)| {
            StationIdentity {
                station_id,
                call_sign,
                certificate_serial,
                certificate_not_after,
                predecessor_live,
            }
        },
    ))
}

/// Record the time of a Station's latest authenticated request, at most once
/// a minute per Station.
pub async fn touch_last_seen(db: &PgPool, station_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE stations SET last_seen_at = now() WHERE id = $1 \
         AND (last_seen_at IS NULL OR last_seen_at < now() - interval '1 minute')",
    )
    .bind(station_id)
    .execute(db)
    .await
    .map(|_| ())
}

#[derive(Debug, Serialize)]
pub struct StationStatus {
    pub call_sign: String,
    pub station_id: Uuid,
    pub disabled: bool,
    pub live_certificates: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    pub telemetry_acked_through: i64,
    pub active_accounts: i64,
}

type StatusRow = (String, Uuid, bool, i64, Option<OffsetDateTime>, i64, i64);

/// Operator overview of every registered Station.
pub async fn status(db: &PgPool) -> Result<Vec<StationStatus>, sqlx::Error> {
    let rows: Vec<StatusRow> = sqlx::query_as(
        "SELECT s.call_sign, s.id, s.disabled_at IS NOT NULL, \
           (SELECT count(*) FROM station_certificates c \
              WHERE c.station_id = s.id AND c.revoked_at IS NULL AND c.not_after > now()), \
           s.last_seen_at, \
           COALESCE((SELECT acked_through FROM station_telemetry_cursor t WHERE t.station_id = s.id), 0), \
           (SELECT count(*) FROM account_station_grants g \
              WHERE g.station_id = s.id AND g.status = 'active') \
         FROM stations s ORDER BY s.call_sign",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                call_sign,
                station_id,
                disabled,
                live_certificates,
                last_seen_at,
                telemetry_acked_through,
                active_accounts,
            )| {
                StationStatus {
                    call_sign,
                    station_id,
                    disabled,
                    live_certificates,
                    last_seen_at,
                    telemetry_acked_through,
                    active_accounts,
                }
            },
        )
        .collect())
}
