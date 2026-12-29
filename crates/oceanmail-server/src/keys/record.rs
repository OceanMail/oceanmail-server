//! Station key records: what is signed, and how a reader checks it.
//!
//! The signed bytes are the UTF-8 JSON of [`KeyRecord`], exactly as produced
//! at signing time. Readers verify the signature over those bytes first and
//! only then parse them, so no JSON canonicalization is needed. See
//! `docs/KEY_DIRECTORY.md`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::signer;

pub const RECORD_FORMAT: &str = "oceanmail-station-key-record";
/// v1: the sealing key only. Revocations are always signed as v1, so every
/// reader, one that knows only v1 included, honours them.
pub const RECORD_VERSION: u32 = 1;
/// v2 (server #163, ADR-022 decision 4): v1 plus the Station's Ed25519
/// signing key.
pub const RECORD_VERSION_2: u32 = 2;
/// Sealing key algorithm accepted from Stations. Provisional: ADR-016 selects
/// no library or format; X25519 is the working choice until it does.
pub const SEALING_ALG: &str = "x25519";
/// Signing key algorithm in a v2 record (ADR-022 decision 4).
pub const SIGNING_ALG: &str = "ed25519";
/// Longest validity of a key record. The record never outlives the client
/// certificate it names.
pub const KEY_RECORD_DAYS: i64 = 365;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordKind {
    /// Publishes a Station's current keys.
    Key,
    /// Withdraws every lower-serial record of the Station (ADR-016 §7).
    Revocation,
}

impl RecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Revocation => "revocation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealingKey {
    pub alg: String,
    /// Raw public key, base64url without padding.
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKey {
    pub alg: String,
    /// Raw Ed25519 public key, base64url without padding.
    pub public_key: String,
}

/// The fields v2 adds. Both are in every v2 record, `null` on a revocation,
/// and neither is in a v1 record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningFields {
    /// Id of the signing key, derived as [`sealing_key_id`] is.
    pub signing_key_id: Option<String>,
    pub signing_key: Option<SigningKey>,
}

/// The signed content of one record. Field order is fixed by this struct; it
/// does not matter to readers, who verify the bytes as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    pub format: String,
    pub v: u32,
    pub kind: RecordKind,
    pub call_sign: String,
    /// Per-Station, strictly increasing. The highest serial a reader holds wins.
    pub serial: i64,
    /// Id of the sealing key (first 16 bytes of SHA-256 of the raw key, hex);
    /// `null` on a revocation.
    pub key_id: Option<String>,
    pub sealing_key: Option<SealingKey>,
    /// `None` in a v1 record, which has neither field; `Some` in a v2 record.
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningFields>,
    /// SHA-256 (hex) of the Station's client certificate when signed; `null`
    /// on a revocation.
    pub tls_cert_sha256: Option<String>,
    /// Reserved for the OCP link key (ADR-026, PROPOSED). Always `null` in v1.
    pub ocp_link_key: Option<serde_json::Value>,
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// `null` on a revocation, which stands until a higher serial replaces it.
    #[serde(with = "time::serde::rfc3339::option")]
    pub not_after: Option<OffsetDateTime>,
    pub directory_key_id: String,
}

/// A record as served: the signed bytes and the signature, both base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRecord {
    pub record: String,
    pub signature: String,
    pub directory_key_id: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("record was signed by another directory key")]
    WrongDirectoryKey,
    #[error("record or signature is not valid base64url")]
    Encoding,
    #[error("signature does not verify")]
    BadSignature,
    #[error("record is not a v1 or v2 Station key record")]
    Format,
    /// Signed by the directory key, of this format, with a call sign and a
    /// serial, but of a version this reader does not know. It still counts
    /// in the serial order ([`select_current_among`]): a reader that knows
    /// only v1 must not keep using an older key the Station has replaced.
    #[error("Station key record version {0:?} is not supported here")]
    UnsupportedVersion(Unsupported),
}

/// What a reader keeps of a record of a version it does not know: enough to
/// know that the Station's older records are replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported {
    pub v: u64,
    pub call_sign: String,
    pub serial: i64,
}

impl VerifyError {
    /// The code a fixture expects (`refused:<code>`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongDirectoryKey => "wrong_directory_key",
            Self::Encoding => "encoding",
            Self::BadSignature => "bad_signature",
            Self::Format => "format",
            Self::UnsupportedVersion(_) => "unsupported_version",
        }
    }
}

/// Id of a sealing key: the first 16 bytes of the SHA-256 of the raw key, hex.
pub fn sealing_key_id(public_key: &[u8]) -> String {
    crate::stations::ca::hex(&Sha256::digest(public_key)[..16])
}

/// Id of a signing key, derived the same way as [`sealing_key_id`].
pub fn signing_key_id(public_key: &[u8]) -> String {
    sealing_key_id(public_key)
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

impl KeyRecord {
    /// Whether this record gives a usable sealing key at `now`. A revocation
    /// never does; a key record only inside its validity period.
    pub fn is_valid_at(&self, now: OffsetDateTime) -> bool {
        match (self.kind, self.not_after) {
            (RecordKind::Key, Some(not_after)) => self.not_before <= now && now < not_after,
            _ => false,
        }
    }

    /// The raw sealing public key, if this is a key record.
    pub fn sealing_public_key(&self) -> Option<Vec<u8>> {
        self.sealing_key.as_ref().and_then(|k| unb64(&k.public_key))
    }

    /// The raw signing public key, if this is a v2 key record.
    pub fn signing_public_key(&self) -> Option<Vec<u8>> {
        self.signing
            .as_ref()
            .and_then(|s| s.signing_key.as_ref())
            .and_then(|k| unb64(&k.public_key))
    }
}

impl SignedRecord {
    /// Encode and sign `record`.
    pub fn sign(record: &KeyRecord, signer: &signer::DirectorySigner) -> Self {
        let bytes = serde_json::to_vec(record).expect("key record serializes");
        Self::from_parts(&bytes, &signer.sign(&bytes), &signer.key_id())
    }

    pub fn from_parts(record: &[u8], signature: &[u8], directory_key_id: &str) -> Self {
        Self {
            record: b64(record),
            signature: b64(signature),
            directory_key_id: directory_key_id.to_owned(),
        }
    }

    /// What a Station does with a record from any source: check it against
    /// the directory public key it was provisioned with, then parse it.
    /// Validity in time and serial order are the caller's next checks
    /// ([`KeyRecord::is_valid_at`], [`select_current`]).
    pub fn verify(&self, directory_public_key: &[u8]) -> Result<KeyRecord, VerifyError> {
        if self.directory_key_id != signer::key_id(directory_public_key) {
            return Err(VerifyError::WrongDirectoryKey);
        }
        let bytes = unb64(&self.record).ok_or(VerifyError::Encoding)?;
        let sig = unb64(&self.signature).ok_or(VerifyError::Encoding)?;
        if !signer::verify(directory_public_key, &bytes, &sig) {
            return Err(VerifyError::BadSignature);
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| VerifyError::Format)?;
        if let Some(unsupported) = unsupported_version(&value) {
            return Err(VerifyError::UnsupportedVersion(unsupported));
        }
        let has = |field: &str| value.as_object().is_some_and(|o| o.contains_key(field));
        // v1 has neither v2 field and v2 has both, `null` or not: no field of
        // v1 changes meaning, and a v2 record cannot drop one unnoticed.
        let v2_fields = match (has("signing_key_id"), has("signing_key")) {
            (false, false) => false,
            (true, true) => true,
            _ => return Err(VerifyError::Format),
        };
        // The v2 fields are parsed on their own: `#[serde(flatten)]` on an
        // `Option` turns a pair that does not parse (`"signing_key": {}`) into
        // `None` instead of an error, and that must not pass as two `null`s.
        let signing: Option<SigningFields> = if v2_fields {
            let pair = serde_json::json!({
                "signing_key_id": value["signing_key_id"],
                "signing_key": value["signing_key"],
            });
            Some(serde_json::from_value(pair).map_err(|_| VerifyError::Format)?)
        } else {
            None
        };
        let mut record: KeyRecord =
            serde_json::from_value(value).map_err(|_| VerifyError::Format)?;
        record.signing = signing;
        let version_ok = match record.v {
            RECORD_VERSION => !v2_fields,
            RECORD_VERSION_2 => v2_fields,
            _ => false,
        };
        let signing = record.signing.clone().unwrap_or_default();
        let shape_ok = version_ok
            && record.format == RECORD_FORMAT
            && record.serial > 0
            && record.directory_key_id == self.directory_key_id
            && match record.kind {
                RecordKind::Key => {
                    record.not_after.is_some()
                        && record.tls_cert_sha256.is_some()
                        && record.sealing_key.as_ref().is_some_and(|k| {
                            k.alg == SEALING_ALG
                                && unb64(&k.public_key).is_some_and(|pk| {
                                    pk.len() == 32
                                        && record.key_id.as_deref()
                                            == Some(sealing_key_id(&pk).as_str())
                                })
                        })
                        && (record.v == RECORD_VERSION || signing_ok(&signing))
                }
                // Strict both ways: a revocation carries no key material and
                // no expiry, so nothing in it can be mistaken for a key.
                RecordKind::Revocation => {
                    record.sealing_key.is_none()
                        && record.key_id.is_none()
                        && record.tls_cert_sha256.is_none()
                        && record.not_after.is_none()
                        && signing == SigningFields::default()
                }
            };
        if !shape_ok {
            return Err(VerifyError::Format);
        }
        Ok(record)
    }
}

/// A record of this format with a call sign and a positive serial, but a
/// version other than 1 and 2.
fn unsupported_version(value: &serde_json::Value) -> Option<Unsupported> {
    let v = value.get("v")?.as_u64()?;
    if v == u64::from(RECORD_VERSION) || v == u64::from(RECORD_VERSION_2) {
        return None;
    }
    if value.get("format")?.as_str()? != RECORD_FORMAT {
        return None;
    }
    Some(Unsupported {
        v,
        call_sign: value.get("call_sign")?.as_str()?.to_owned(),
        serial: value.get("serial")?.as_i64().filter(|s| *s > 0)?,
    })
}

/// A v2 key record's signing key: Ed25519, 32 bytes, not all zero, and the id
/// derived from it.
fn signing_ok(signing: &SigningFields) -> bool {
    signing.signing_key.as_ref().is_some_and(|k| {
        k.alg == SIGNING_ALG
            && unb64(&k.public_key).is_some_and(|pk| {
                pk.len() == 32
                    && pk.iter().any(|b| *b != 0)
                    && signing.signing_key_id.as_deref() == Some(signing_key_id(&pk).as_str())
            })
    })
}

/// The reader's rule: of the verified records for one call sign, the highest
/// serial wins, and it gives a sealing key only if it is a key record valid at
/// `now`. `None` means: seal to the Server only (ADR-016 §3). The version
/// plays no part: a v1 record with a higher serial replaces a v2 record.
pub fn select_current<'a>(
    records: impl IntoIterator<Item = &'a KeyRecord>,
    call_sign: &str,
    now: OffsetDateTime,
) -> Option<&'a KeyRecord> {
    select_current_among(records, &[], call_sign, now)
}

/// [`select_current`], counting the records of versions this reader does not
/// know (KEY_DIRECTORY.md rule 1): if one of them has the highest serial,
/// the call sign has no key this reader can use, and it seals to the Server.
pub fn select_current_among<'a>(
    records: impl IntoIterator<Item = &'a KeyRecord>,
    unsupported: &[Unsupported],
    call_sign: &str,
    now: OffsetDateTime,
) -> Option<&'a KeyRecord> {
    let newest_unknown = unsupported
        .iter()
        .filter(|u| u.call_sign == call_sign)
        .map(|u| u.serial)
        .max();
    records
        .into_iter()
        .filter(|r| r.call_sign == call_sign)
        .max_by_key(|r| r.serial)
        .filter(|r| newest_unknown.is_none_or(|u| r.serial > u))
        .filter(|r| r.is_valid_at(now))
}

#[cfg(test)]
mod fixtures;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DirectorySigner;
    use time::Duration;

    fn signer() -> (DirectorySigner, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("om-keyrec-{}", uuid::Uuid::new_v4()));
        (DirectorySigner::init(&dir).unwrap(), dir)
    }

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn key_record(s: &DirectorySigner, serial: i64, pk: [u8; 32]) -> KeyRecord {
        KeyRecord {
            format: RECORD_FORMAT.into(),
            v: RECORD_VERSION,
            kind: RecordKind::Key,
            call_sign: "wdx1234".into(),
            serial,
            key_id: Some(sealing_key_id(&pk)),
            sealing_key: Some(SealingKey {
                alg: SEALING_ALG.into(),
                public_key: b64(&pk),
            }),
            signing: None,
            tls_cert_sha256: Some("ab".repeat(32)),
            ocp_link_key: None,
            issued_at: t0(),
            not_before: t0(),
            not_after: Some(t0() + Duration::days(KEY_RECORD_DAYS)),
            directory_key_id: s.key_id(),
        }
    }

    fn v2_key_record(s: &DirectorySigner, serial: i64, pk: [u8; 32], sk: [u8; 32]) -> KeyRecord {
        KeyRecord {
            v: RECORD_VERSION_2,
            signing: Some(SigningFields {
                signing_key_id: Some(signing_key_id(&sk)),
                signing_key: Some(SigningKey {
                    alg: SIGNING_ALG.into(),
                    public_key: b64(&sk),
                }),
            }),
            ..key_record(s, serial, pk)
        }
    }

    fn revocation(s: &DirectorySigner, serial: i64) -> KeyRecord {
        KeyRecord {
            kind: RecordKind::Revocation,
            key_id: None,
            sealing_key: None,
            tls_cert_sha256: None,
            not_after: None,
            ..key_record(s, serial, [0; 32])
        }
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let (s, dir) = signer();
        let r = key_record(&s, 1, [7; 32]);
        let signed = SignedRecord::sign(&r, &s);
        assert_eq!(signed.verify(s.public_key()).unwrap(), r);
        assert_eq!(r.sealing_public_key().unwrap(), vec![7; 32]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn v1_bytes_have_no_v2_fields_and_v2_bytes_have_both() {
        let (s, dir) = signer();
        let v1 = serde_json::to_string(&key_record(&s, 1, [7; 32])).unwrap();
        assert!(!v1.contains("signing_key"), "{v1}");
        let v2 = v2_key_record(&s, 1, [7; 32], [8; 32]);
        let signed = SignedRecord::sign(&v2, &s);
        assert_eq!(signed.verify(s.public_key()).unwrap(), v2);
        assert_eq!(v2.signing_public_key().unwrap(), vec![8; 32]);

        let rev = KeyRecord {
            v: RECORD_VERSION_2,
            signing: Some(SigningFields::default()),
            ..revocation(&s, 2)
        };
        let text = serde_json::to_string(&rev).unwrap();
        assert!(
            text.contains(r#""signing_key_id":null,"signing_key":null"#),
            "{text}"
        );
        assert_eq!(SignedRecord::sign(&rev, &s).verify(s.public_key()), Ok(rev));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_serial_decides_not_the_version() {
        let (s, dir) = signer();
        let now = t0() + Duration::days(1);
        let v1 = key_record(&s, 1, [1; 32]);
        let v2 = v2_key_record(&s, 2, [2; 32], [3; 32]);
        assert_eq!(
            select_current(&[v1.clone(), v2.clone()], "wdx1234", now),
            Some(&v2)
        );
        let v1_later = key_record(&s, 3, [4; 32]);
        assert_eq!(
            select_current(&[v2, v1_later.clone(), v1], "wdx1234", now),
            Some(&v1_later)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tampered_or_foreign_records_are_refused() {
        let (s, dir) = signer();
        let (other, other_dir) = signer();
        let signed = SignedRecord::sign(&key_record(&s, 1, [7; 32]), &s);

        // Another directory key, honestly labelled.
        assert_eq!(
            signed.verify(other.public_key()),
            Err(VerifyError::WrongDirectoryKey)
        );
        // Another directory key, relabelled with ours.
        let mut forged = SignedRecord::sign(&key_record(&s, 1, [9; 32]), &other);
        forged.directory_key_id = s.key_id();
        assert_eq!(
            forged.verify(s.public_key()),
            Err(VerifyError::BadSignature)
        );

        // One changed byte in the record.
        let mut bytes = unb64(&signed.record).unwrap();
        let at = bytes.iter().position(|b| *b == b'1').unwrap();
        bytes[at] = b'2';
        let tampered = SignedRecord {
            record: b64(&bytes),
            ..signed.clone()
        };
        assert_eq!(
            tampered.verify(s.public_key()),
            Err(VerifyError::BadSignature)
        );

        // Not base64url.
        let garbled = SignedRecord {
            signature: "!!".into(),
            ..signed.clone()
        };
        assert_eq!(garbled.verify(s.public_key()), Err(VerifyError::Encoding));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(other_dir);
    }

    #[test]
    fn signed_but_malformed_records_are_refused() {
        let (s, dir) = signer();
        let mut wrong_id = key_record(&s, 1, [7; 32]);
        wrong_id.key_id = Some(sealing_key_id(&[8; 32]));
        let mut wrong_alg = key_record(&s, 1, [7; 32]);
        wrong_alg.sealing_key.as_mut().unwrap().alg = "rsa".into();
        let mut no_expiry = key_record(&s, 1, [7; 32]);
        no_expiry.not_after = None;
        let mut zero_serial = key_record(&s, 1, [7; 32]);
        zero_serial.serial = 0;
        let mut future_version = key_record(&s, 1, [7; 32]);
        future_version.v = 3;
        assert_eq!(
            SignedRecord::sign(&future_version, &s).verify(s.public_key()),
            Err(VerifyError::UnsupportedVersion(Unsupported {
                v: 3,
                call_sign: "wdx1234".into(),
                serial: 1,
            }))
        );
        // v2 without the signing fields.
        let mut v2_bare = key_record(&s, 1, [7; 32]);
        v2_bare.v = RECORD_VERSION_2;
        // v1 with them.
        let mut v1_signing = v2_key_record(&s, 1, [7; 32], [8; 32]);
        v1_signing.v = RECORD_VERSION;
        for r in [
            wrong_id,
            wrong_alg,
            no_expiry,
            zero_serial,
            v2_bare,
            v1_signing,
        ] {
            assert_eq!(
                SignedRecord::sign(&r, &s).verify(s.public_key()),
                Err(VerifyError::Format),
                "{r:?}"
            );
        }
        // Signed bytes that are not a record at all.
        let junk = SignedRecord::from_parts(b"[]", &s.sign(b"[]"), &s.key_id());
        assert_eq!(junk.verify(s.public_key()), Err(VerifyError::Format));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revocation_shape_is_strict() {
        let (s, dir) = signer();
        let mut with_key_id = revocation(&s, 2);
        with_key_id.key_id = Some(sealing_key_id(&[7; 32]));
        let mut with_sealing_key = revocation(&s, 2);
        with_sealing_key.sealing_key = Some(SealingKey {
            alg: SEALING_ALG.into(),
            public_key: b64(&[7; 32]),
        });
        let mut with_cert = revocation(&s, 2);
        with_cert.tls_cert_sha256 = Some("ab".repeat(32));
        let mut with_expiry = revocation(&s, 2);
        with_expiry.not_after = Some(t0() + Duration::days(1));
        for r in [with_key_id, with_sealing_key, with_cert, with_expiry] {
            assert_eq!(
                SignedRecord::sign(&r, &s).verify(s.public_key()),
                Err(VerifyError::Format),
                "{r:?}"
            );
        }
        // The bare revocation still verifies.
        let bare = revocation(&s, 2);
        assert_eq!(
            SignedRecord::sign(&bare, &s).verify(s.public_key()),
            Ok(bare)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn expiry_bounds_the_record() {
        let (s, dir) = signer();
        let r = key_record(&s, 1, [7; 32]);
        assert!(!r.is_valid_at(t0() - Duration::seconds(1)));
        assert!(r.is_valid_at(t0()));
        assert!(r.is_valid_at(t0() + Duration::days(KEY_RECORD_DAYS) - Duration::seconds(1)));
        assert!(!r.is_valid_at(t0() + Duration::days(KEY_RECORD_DAYS)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn highest_serial_wins_and_revocation_withdraws() {
        let (s, dir) = signer();
        let old = key_record(&s, 1, [1; 32]);
        let new = key_record(&s, 2, [2; 32]);
        let mut other_station = key_record(&s, 9, [3; 32]);
        other_station.call_sign = "kx9zz".into();
        let now = t0() + Duration::days(1);

        // Rotation: the newer key is used, whatever order records arrive in.
        let set = [new.clone(), other_station.clone(), old.clone()];
        assert_eq!(select_current(&set, "wdx1234", now), Some(&new));
        assert_eq!(select_current(&set, "kx9zz", now), Some(&other_station));
        assert_eq!(select_current(&set, "nobody", now), None);

        // An expired newest record does not fall back to an older one.
        let mut expired = key_record(&s, 3, [4; 32]);
        expired.not_after = Some(t0() + Duration::hours(1));
        let set = [old.clone(), new.clone(), expired];
        assert_eq!(select_current(&set, "wdx1234", now), None);

        // A revocation withdraws everything below it ...
        let rev = revocation(&s, 3);
        assert_eq!(
            SignedRecord::sign(&rev, &s).verify(s.public_key()).unwrap(),
            rev
        );
        let set = [old.clone(), new.clone(), rev.clone()];
        assert_eq!(select_current(&set, "wdx1234", now), None);
        // ... until a higher serial publishes a new key.
        let replaced = key_record(&s, 4, [5; 32]);
        let set = [old, new, rev, replaced.clone()];
        assert_eq!(select_current(&set, "wdx1234", now), Some(&replaced));
        let _ = std::fs::remove_dir_all(dir);
    }
}
