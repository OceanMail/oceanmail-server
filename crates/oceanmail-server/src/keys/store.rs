//! Key directory persistence: Station submissions, operator signing and
//! revocation, and the directory as served.

use serde::Serialize;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::record::{
    self, KEY_RECORD_DAYS, KeyRecord, RECORD_FORMAT, RECORD_VERSION, RECORD_VERSION_2, RecordKind,
    SEALING_ALG, SIGNING_ALG, SealingKey, SignedRecord, SigningFields, SigningKey, sealing_key_id,
    signing_key_id,
};
use super::signer::DirectorySigner;
use crate::accounts::names::NameError;
use crate::audit;
use crate::stations::ca::hex;
use crate::stations::store::station_name;

#[derive(Debug, thiserror::Error)]
pub enum KeysError {
    #[error("call sign is not a valid Station name: {0}")]
    CallSign(#[from] NameError),
    #[error("no such station")]
    NoStation,
    #[error("station is disabled")]
    StationDisabled,
    #[error("sealing key is invalid: {0}")]
    BadKey(&'static str),
    #[error("signing key is invalid: {0}")]
    BadSigningKey(&'static str),
    #[error("nothing to sign: no submitted sealing key and no current key record")]
    NothingToSign,
    #[error("station has no valid client certificate")]
    NoCertificate,
    #[error("station has no key record to revoke")]
    NothingToRevoke,
    #[error("--min-serial must be above the newest stored serial, {stored}")]
    MinSerialTooLow { stored: i64 },
    #[error("--min-serial is at most {MAX_MIN_SERIAL}")]
    MinSerialTooHigh,
    #[error("the station's key serials are used up ({MAX_SERIAL})")]
    SerialsExhausted,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// Outcome of a Station submitting its sealing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Submitted {
    /// Waiting for an operator to sign it.
    Pending,
    /// Already in this Station's current key record; nothing to do.
    Current,
}

/// A raw 32-byte public key from base64url, not all zero.
fn public_key(b64: &str, what: &str) -> Result<Vec<u8>, &'static str> {
    let pk = record::unb64(b64).ok_or("public_key is not base64url without padding")?;
    if pk.len() != 32 {
        return Err(if what == SEALING_ALG {
            "an x25519 public key is 32 bytes"
        } else {
            "an ed25519 public key is 32 bytes"
        });
    }
    if pk.iter().all(|b| *b == 0) {
        return Err("all-zero public key");
    }
    Ok(pk)
}

/// Store a Station's sealing public key, and with it its Ed25519 signing
/// key if given (`signing` is the algorithm and the base64url key), for
/// signing. Replaces any earlier pending submission of the same Station.
pub async fn submit(
    db: &PgPool,
    station_id: Uuid,
    alg: &str,
    public_key_b64: &str,
    signing: Option<(&str, &str)>,
) -> Result<Submitted, KeysError> {
    if alg != SEALING_ALG {
        return Err(KeysError::BadKey("unsupported algorithm; expected x25519"));
    }
    let pk = public_key(public_key_b64, SEALING_ALG).map_err(KeysError::BadKey)?;
    let sk = match signing {
        None => None,
        Some((alg, _)) if alg != SIGNING_ALG => {
            return Err(KeysError::BadSigningKey(
                "unsupported algorithm; expected ed25519",
            ));
        }
        Some((_, b64)) => Some(public_key(b64, SIGNING_ALG).map_err(KeysError::BadSigningKey)?),
    };
    if sk.as_ref() == Some(&pk) {
        return Err(KeysError::BadSigningKey("same bytes as the sealing key"));
    }

    let mut tx = db.begin().await?;
    // The same Station row lock as `sign` and `revoke` (Forgejo server #27):
    // without it a sign or revoke could commit between the read below and
    // this commit, and a key the directory no longer treats as current would
    // be answered `Current` and its submission dropped.
    let station: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM stations WHERE id = $1 FOR UPDATE")
            .bind(station_id)
            .fetch_optional(&mut *tx)
            .await?;
    if station.is_none() {
        return Err(KeysError::NoStation);
    }
    /// Kind, sealing key and signing key of the newest record.
    type Published = (String, Option<Vec<u8>>, Option<Vec<u8>>);
    let latest: Option<Published> = sqlx::query_as(
        "SELECT kind, sealing_key, signing_key FROM station_key_records \
         WHERE station_id = $1 ORDER BY serial DESC LIMIT 1",
    )
    .bind(station_id)
    .fetch_optional(&mut *tx)
    .await?;
    // Current only if both keys are the ones published: a new signing key, or
    // none where the record has one, is a new submission.
    if matches!(&latest, Some((kind, Some(current), signing))
        if kind == "key" && *current == pk && *signing == sk)
    {
        sqlx::query("DELETE FROM station_key_submissions WHERE station_id = $1")
            .bind(station_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Submitted::Current);
    }
    sqlx::query(
        "INSERT INTO station_key_submissions \
           (station_id, alg, public_key, signing_alg, signing_key) VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (station_id) DO UPDATE \
         SET alg = EXCLUDED.alg, public_key = EXCLUDED.public_key, \
             signing_alg = EXCLUDED.signing_alg, signing_key = EXCLUDED.signing_key, \
             submitted_at = now()",
    )
    .bind(station_id)
    .bind(alg)
    .bind(&pk)
    .bind(sk.as_ref().map(|_| SIGNING_ALG))
    .bind(sk.as_deref())
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "keys",
        "keys.submitted",
        Some(&station_id.to_string()),
        serde_json::json!({
            "alg": alg,
            "key_id": sealing_key_id(&pk),
            "signing_key_id": sk.as_deref().map(signing_key_id),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Submitted::Pending)
}

#[derive(Debug, Serialize)]
pub struct PendingKey {
    pub call_sign: String,
    pub alg: String,
    pub key_id: String,
    /// The submitted signing key's id; with it, `keys sign` signs a v2 record.
    pub signing_key_id: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub submitted_at: OffsetDateTime,
}

/// Operator view of submissions waiting to be signed.
pub async fn pending(db: &PgPool) -> Result<Vec<PendingKey>, sqlx::Error> {
    /// Call sign, sealing alg and key, signing key, and when.
    type Row = (String, String, Vec<u8>, Option<Vec<u8>>, OffsetDateTime);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.call_sign, k.alg, k.public_key, k.signing_key, k.submitted_at \
         FROM station_key_submissions k JOIN stations s ON s.id = k.station_id \
         ORDER BY k.submitted_at",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(call_sign, alg, pk, sk, submitted_at)| PendingKey {
            call_sign,
            alg,
            key_id: sealing_key_id(&pk),
            signing_key_id: sk.as_deref().map(signing_key_id),
            submitted_at,
        })
        .collect())
}

#[derive(Debug, Serialize)]
pub struct Signed {
    pub call_sign: String,
    pub serial: i64,
    pub kind: RecordKind,
    /// Record version: 2 when it carries a signing key, otherwise 1.
    pub v: u32,
    pub key_id: Option<String>,
    pub signing_key_id: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub not_after: Option<OffsetDateTime>,
    /// Whether a new submission was signed (rotation) rather than the current
    /// key re-signed (renewal). Always false for a revocation.
    pub rotated: bool,
}

/// The highest serial the Server signs: 2^53 - 1, the largest integer every
/// JSON reader holds exactly, IEEE doubles included.
pub const MAX_SERIAL: i64 = (1 << 53) - 1;

/// The highest `--min-serial`: 2^52. A floor leaves at least 2^52 - 1 serials
/// above it, so even a mistyped one cannot use up a Station's serials and
/// leave its key impossible to replace or revoke (server #149).
pub const MAX_MIN_SERIAL: i64 = 1 << 52;

/// The serial of the next record after `stored` (0 if none). `min_serial` is
/// the operator's floor after a restore (#149, BACKUP_RESTORE.md section 4): a
/// record signed after the dump is gone from the database, but Stations may
/// hold it, so its serial must not be issued again. The floor must be above
/// `stored`, so a mistyped one is refused, not ignored. Returns the serial and,
/// when the floor raised it, the serial it would otherwise have had.
fn next_serial(stored: i64, min_serial: Option<i64>) -> Result<(i64, Option<i64>), KeysError> {
    let next = stored
        .checked_add(1)
        .filter(|n| *n <= MAX_SERIAL)
        .ok_or(KeysError::SerialsExhausted)?;
    match min_serial {
        None => Ok((next, None)),
        Some(n) if n > MAX_MIN_SERIAL => Err(KeysError::MinSerialTooHigh),
        Some(n) if n <= stored => Err(KeysError::MinSerialTooLow { stored }),
        Some(n) if n == next => Ok((n, None)),
        Some(n) => Ok((n, Some(next))),
    }
}

/// The audit details of a signed record, with the floor's effect if it had one.
fn serial_details(mut details: serde_json::Value, raised_from: Option<i64>) -> serde_json::Value {
    if let Some(from) = raised_from {
        details["serial_raised_from"] = from.into();
    }
    details
}

/// The newest stored record of a Station: serial, kind, sealing key and
/// signing key.
type Latest = (i64, String, Option<Vec<u8>>, Option<Vec<u8>>);

/// Lock the Station row and return its id and the latest record.
async fn lock_station(
    tx: &mut sqlx::PgConnection,
    call_sign: &str,
) -> Result<(Uuid, Option<Latest>), KeysError> {
    let row: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT id, disabled_at IS NOT NULL FROM stations WHERE call_sign = $1 FOR UPDATE",
    )
    .bind(call_sign)
    .fetch_optional(&mut *tx)
    .await?;
    let (station_id, disabled) = row.ok_or(KeysError::NoStation)?;
    if disabled {
        return Err(KeysError::StationDisabled);
    }
    let latest = sqlx::query_as(
        "SELECT serial, kind, sealing_key, signing_key FROM station_key_records \
         WHERE station_id = $1 ORDER BY serial DESC LIMIT 1",
    )
    .bind(station_id)
    .fetch_optional(&mut *tx)
    .await?;
    Ok((station_id, latest))
}

async fn insert_record(
    tx: &mut sqlx::PgConnection,
    station_id: Uuid,
    record: &KeyRecord,
    sealing_key: Option<&[u8]>,
    signing_key: Option<&[u8]>,
    signer: &DirectorySigner,
) -> Result<(), KeysError> {
    let bytes = serde_json::to_vec(record).expect("key record serializes");
    let signature = signer.sign(&bytes);
    sqlx::query(
        "INSERT INTO station_key_records \
           (station_id, serial, kind, sealing_alg, sealing_key, key_id, not_after, \
            record, signature, directory_key_id, v, signing_key, signing_key_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(station_id)
    .bind(record.serial)
    .bind(record.kind.as_str())
    .bind(record.sealing_key.as_ref().map(|k| k.alg.as_str()))
    .bind(sealing_key)
    .bind(record.key_id.as_deref())
    .bind(record.not_after)
    .bind(&bytes)
    .bind(&signature)
    .bind(&record.directory_key_id)
    .bind(record.v as i32)
    .bind(signing_key)
    .bind(signing_key.map(signing_key_id))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Sign a key record for `call_sign`: the pending submission if there is one
/// (rotation), otherwise the current keys again with a fresh validity
/// (renewal). With a signing key the record is v2, without one v1, so a v1
/// record stays v1 until the Station submits a signing key. The record names the Station's newest valid client certificate
/// and never outlives it.
pub async fn sign(
    db: &PgPool,
    signer: &DirectorySigner,
    call_sign: &str,
    now: OffsetDateTime,
) -> Result<Signed, KeysError> {
    sign_at_least(db, signer, call_sign, now, None).await
}

/// [`sign`], with the serial at least `min_serial` (server #149). The floor
/// must be above the newest stored serial, or nothing is signed.
pub async fn sign_at_least(
    db: &PgPool,
    signer: &DirectorySigner,
    call_sign: &str,
    now: OffsetDateTime,
    min_serial: Option<i64>,
) -> Result<Signed, KeysError> {
    let call_sign = station_name(call_sign)?;
    let now = now.replace_nanosecond(0).expect("0 is a valid nanosecond");
    let mut tx = db.begin().await?;
    let (station_id, latest) = lock_station(&mut tx, &call_sign).await?;
    let (serial, raised_from) = next_serial(latest.as_ref().map_or(0, |l| l.0), min_serial)?;

    let submitted: Option<(String, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
        "DELETE FROM station_key_submissions WHERE station_id = $1 \
         RETURNING alg, public_key, signing_key",
    )
    .bind(station_id)
    .fetch_optional(&mut *tx)
    .await?;
    let rotated = submitted.is_some();
    let (alg, pk, sk) = match (submitted, &latest) {
        (Some(s), _) => s,
        (None, Some((_, kind, Some(pk), sk))) if kind == "key" => {
            (SEALING_ALG.to_owned(), pk.clone(), sk.clone())
        }
        _ => return Err(KeysError::NothingToSign),
    };

    let cert: Option<(Vec<u8>, OffsetDateTime)> = sqlx::query_as(
        "SELECT sha256, not_after FROM station_certificates \
         WHERE station_id = $1 AND revoked_at IS NULL AND not_before <= $2 AND not_after > $2 \
         ORDER BY not_after DESC LIMIT 1",
    )
    .bind(station_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let (cert_sha256, cert_not_after) = cert.ok_or(KeysError::NoCertificate)?;
    let not_after = (now + Duration::days(KEY_RECORD_DAYS))
        .min(cert_not_after.replace_nanosecond(0).expect("valid"));

    let key_id = sealing_key_id(&pk);
    let sk_id = sk.as_deref().map(signing_key_id);
    let (v, signing) = match &sk {
        None => (RECORD_VERSION, None),
        Some(sk) => (
            RECORD_VERSION_2,
            Some(SigningFields {
                signing_key_id: sk_id.clone(),
                signing_key: Some(SigningKey {
                    alg: SIGNING_ALG.into(),
                    public_key: record::b64(sk),
                }),
            }),
        ),
    };
    let record = KeyRecord {
        format: RECORD_FORMAT.into(),
        v,
        kind: RecordKind::Key,
        call_sign: call_sign.clone(),
        serial,
        key_id: Some(key_id.clone()),
        sealing_key: Some(SealingKey {
            alg,
            public_key: record::b64(&pk),
        }),
        signing,
        tls_cert_sha256: Some(hex(&cert_sha256)),
        ocp_link_key: None,
        issued_at: now,
        not_before: now,
        not_after: Some(not_after),
        directory_key_id: signer.key_id(),
    };
    insert_record(
        &mut tx,
        station_id,
        &record,
        Some(&pk),
        sk.as_deref(),
        signer,
    )
    .await?;
    audit::record(
        &mut *tx,
        "keys",
        "keys.record_signed",
        Some(&station_id.to_string()),
        serial_details(
            serde_json::json!({
                "call_sign": call_sign, "serial": serial, "v": v, "key_id": key_id,
                "signing_key_id": sk_id, "rotated": rotated,
            }),
            raised_from,
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(Signed {
        call_sign,
        serial,
        kind: RecordKind::Key,
        v,
        key_id: Some(key_id),
        signing_key_id: sk_id,
        not_after: Some(not_after),
        rotated,
    })
}

/// Sign a revocation record for `call_sign` (replaced, lost or compromised
/// Station, ADR-016 §7) and drop any pending submission. A new key record
/// needs a new submission after this. A revocation is always v1, whatever the
/// version of the record it withdraws, so every reader honours it.
pub async fn revoke(
    db: &PgPool,
    signer: &DirectorySigner,
    call_sign: &str,
    now: OffsetDateTime,
) -> Result<Signed, KeysError> {
    revoke_at_least(db, signer, call_sign, now, None).await
}

/// [`revoke`], with the serial at least `min_serial` (server #149). The floor
/// must be above the newest stored serial, or nothing is signed. With a floor,
/// the newest stored record may also be a revocation, or missing.
pub async fn revoke_at_least(
    db: &PgPool,
    signer: &DirectorySigner,
    call_sign: &str,
    now: OffsetDateTime,
    min_serial: Option<i64>,
) -> Result<Signed, KeysError> {
    let call_sign = station_name(call_sign)?;
    let now = now.replace_nanosecond(0).expect("0 is a valid nanosecond");
    let mut tx = db.begin().await?;
    // A disabled Station may still need its key withdrawn.
    let station_id: Uuid =
        sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1 FOR UPDATE")
            .bind(&call_sign)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(KeysError::NoStation)?;
    let latest: Option<(i64, String)> = sqlx::query_as(
        "SELECT serial, kind FROM station_key_records \
         WHERE station_id = $1 ORDER BY serial DESC LIMIT 1",
    )
    .bind(station_id)
    .fetch_optional(&mut *tx)
    .await?;
    // Without a floor only a current key can be revoked. With one (after a
    // restore) the database may have lost the key that Stations hold, above
    // a restored revocation or with no record at all, so revoke anyway.
    let (serial, raised_from) = match (latest, min_serial) {
        (Some((stored, kind)), None) if kind == "key" => next_serial(stored, None)?,
        (_, None) => return Err(KeysError::NothingToRevoke),
        (latest, floor) => next_serial(latest.map_or(0, |l| l.0), floor)?,
    };
    sqlx::query("DELETE FROM station_key_submissions WHERE station_id = $1")
        .bind(station_id)
        .execute(&mut *tx)
        .await?;
    let record = KeyRecord {
        format: RECORD_FORMAT.into(),
        v: RECORD_VERSION,
        kind: RecordKind::Revocation,
        call_sign: call_sign.clone(),
        serial,
        key_id: None,
        sealing_key: None,
        signing: None,
        tls_cert_sha256: None,
        ocp_link_key: None,
        issued_at: now,
        not_before: now,
        not_after: None,
        directory_key_id: signer.key_id(),
    };
    insert_record(&mut tx, station_id, &record, None, None, signer).await?;
    audit::record(
        &mut *tx,
        "keys",
        "keys.record_revoked",
        Some(&station_id.to_string()),
        serial_details(
            serde_json::json!({ "call_sign": call_sign, "serial": serial }),
            raised_from,
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(Signed {
        call_sign,
        serial,
        kind: RecordKind::Revocation,
        v: RECORD_VERSION,
        key_id: None,
        signing_key_id: None,
        not_after: None,
        rotated: false,
    })
}

/// The directory as served: the newest record of every Station that has one,
/// revocations and expired records included, ordered by call sign.
pub async fn directory(db: &PgPool) -> Result<Vec<SignedRecord>, sqlx::Error> {
    let rows: Vec<(Vec<u8>, Vec<u8>, String)> = sqlx::query_as(
        "SELECT r.record, r.signature, r.directory_key_id FROM ( \
           SELECT DISTINCT ON (station_id) station_id, record, signature, directory_key_id \
           FROM station_key_records ORDER BY station_id, serial DESC \
         ) r JOIN stations s ON s.id = r.station_id ORDER BY s.call_sign",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(record, signature, key_id)| SignedRecord::from_parts(&record, &signature, &key_id))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_serial_counts_up_and_honours_the_floor() {
        assert_eq!(next_serial(0, None).unwrap(), (1, None));
        assert_eq!(next_serial(4, None).unwrap(), (5, None));
        assert_eq!(next_serial(4, Some(5)).unwrap(), (5, None));
        assert_eq!(next_serial(4, Some(9)).unwrap(), (9, Some(5)));
        assert!(matches!(
            next_serial(4, Some(4)),
            Err(KeysError::MinSerialTooLow { stored: 4 })
        ));
        assert_eq!(
            next_serial(4, Some(MAX_MIN_SERIAL)).unwrap(),
            (MAX_MIN_SERIAL, Some(5))
        );
        assert!(matches!(
            next_serial(4, Some(MAX_MIN_SERIAL + 1)),
            Err(KeysError::MinSerialTooHigh)
        ));
    }

    #[test]
    fn the_last_serial_is_an_error_not_an_overflow() {
        assert_eq!(next_serial(MAX_SERIAL - 1, None).unwrap().0, MAX_SERIAL);
        for stored in [MAX_SERIAL, i64::MAX] {
            assert!(matches!(
                next_serial(stored, None),
                Err(KeysError::SerialsExhausted)
            ));
        }
    }
}
