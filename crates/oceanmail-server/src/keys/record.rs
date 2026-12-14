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
pub const RECORD_VERSION: u32 = 1;
/// Sealing key algorithm accepted from Stations. Provisional: ADR-016 selects
/// no library or format; X25519 is the working choice until it does.
pub const SEALING_ALG: &str = "x25519";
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
    #[error("record is not a v1 Station key record")]
    Format,
}

/// Id of a sealing key: the first 16 bytes of the SHA-256 of the raw key, hex.
pub fn sealing_key_id(public_key: &[u8]) -> String {
    crate::stations::ca::hex(&Sha256::digest(public_key)[..16])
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
        let record: KeyRecord = serde_json::from_slice(&bytes).map_err(|_| VerifyError::Format)?;
        let shape_ok = record.format == RECORD_FORMAT
            && record.v == RECORD_VERSION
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
                }
                // Strict both ways: a revocation carries no key material and
                // no expiry, so nothing in it can be mistaken for a key.
                RecordKind::Revocation => {
                    record.sealing_key.is_none()
                        && record.key_id.is_none()
                        && record.tls_cert_sha256.is_none()
                        && record.not_after.is_none()
                }
            };
        if !shape_ok {
            return Err(VerifyError::Format);
        }
        Ok(record)
    }
}

/// The reader's rule: of the verified records for one call sign, the highest
/// serial wins, and it gives a sealing key only if it is a key record valid at
/// `now`. `None` means: seal to the Server only (ADR-016 §3).
pub fn select_current<'a>(
    records: impl IntoIterator<Item = &'a KeyRecord>,
    call_sign: &str,
    now: OffsetDateTime,
) -> Option<&'a KeyRecord> {
    records
        .into_iter()
        .filter(|r| r.call_sign == call_sign)
        .max_by_key(|r| r.serial)
        .filter(|r| r.is_valid_at(now))
}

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
            tls_cert_sha256: Some("ab".repeat(32)),
            ocp_link_key: None,
            issued_at: t0(),
            not_before: t0(),
            not_after: Some(t0() + Duration::days(KEY_RECORD_DAYS)),
            directory_key_id: s.key_id(),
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
        future_version.v = 2;
        for r in [wrong_id, wrong_alg, no_expiry, zero_serial, future_version] {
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
