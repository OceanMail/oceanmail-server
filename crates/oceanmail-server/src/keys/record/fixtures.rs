//! The contract fixtures in `docs/fixtures/key-record/`: built here from fixed
//! keys (Ed25519 signatures are deterministic), checked against the files, and
//! run as a Station would run them (KEY_DIRECTORY.md, "How a Station uses
//! records").
//!
//! To rewrite the files after a deliberate change:
//! `OCEANMAIL_WRITE_FIXTURES=1 cargo test -p oceanmail-server key_record`.

use std::path::PathBuf;

use serde_json::{Value, json};
use time::Duration;
use time::format_description::well_known::Rfc3339;

use super::*;
use crate::keys::DirectorySigner;

const STATION: &str = "wkrp";

fn dir_key() -> DirectorySigner {
    DirectorySigner::from_test_seed(&[7; 32])
}

fn t0() -> OffsetDateTime {
    OffsetDateTime::parse("2027-01-15T12:00:00Z", &Rfc3339).unwrap()
}

fn v1_key(serial: i64) -> KeyRecord {
    let pk = [serial as u8 + 0x10; 32];
    KeyRecord {
        format: RECORD_FORMAT.into(),
        v: RECORD_VERSION,
        kind: RecordKind::Key,
        call_sign: STATION.into(),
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
        directory_key_id: dir_key().key_id(),
    }
}

fn v2_key(serial: i64) -> KeyRecord {
    let sk = [serial as u8 + 0x20; 32];
    KeyRecord {
        v: RECORD_VERSION_2,
        signing: Some(SigningFields {
            signing_key_id: Some(signing_key_id(&sk)),
            signing_key: Some(SigningKey {
                alg: SIGNING_ALG.into(),
                public_key: b64(&sk),
            }),
        }),
        ..v1_key(serial)
    }
}

fn revocation(v: u32, serial: i64) -> KeyRecord {
    KeyRecord {
        v,
        kind: RecordKind::Revocation,
        key_id: None,
        sealing_key: None,
        signing: (v == RECORD_VERSION_2).then(SigningFields::default),
        tls_cert_sha256: None,
        not_after: None,
        ..v1_key(serial)
    }
}

/// A record as JSON, to change one field before signing.
fn value(r: &KeyRecord) -> Value {
    serde_json::to_value(r).unwrap()
}

fn signed(r: &KeyRecord) -> Value {
    serde_json::to_value(SignedRecord::sign(r, &dir_key())).unwrap()
}

/// Sign changed JSON as it is: the signature is good, the shape may not be.
fn signed_raw(v: &Value) -> Value {
    let bytes = serde_json::to_vec(v).unwrap();
    let k = dir_key();
    serde_json::to_value(SignedRecord::from_parts(
        &bytes,
        &k.sign(&bytes),
        &k.key_id(),
    ))
    .unwrap()
}

fn fixture(description: &str, records: Vec<(Value, &str)>, current: Option<i64>) -> Value {
    json!({
        "description": description,
        "directory_public_key": b64(dir_key().public_key()),
        "call_sign": STATION,
        "now": (t0() + Duration::days(1)).format(&Rfc3339).unwrap(),
        "records": records
            .into_iter()
            .map(|(signed, expect)| json!({"signed": signed, "expect": expect}))
            .collect::<Vec<_>>(),
        "current": current,
    })
}

/// A v2 key record with one change, which must be refused.
fn bad_v2(description: &str, change: impl FnOnce(&mut Value)) -> Value {
    let mut v = value(&v2_key(1));
    change(&mut v);
    fixture(description, vec![(signed_raw(&v), "refused:format")], None)
}

fn all() -> Vec<(String, Value)> {
    let some_key = b64(&[0x55; 32]);
    let files = vec![
        (
            "v1-key",
            fixture(
                "A v1 key record: the sealing key only, with no signing_key fields.",
                vec![(signed(&v1_key(1)), "v1:key")],
                Some(1),
            ),
        ),
        (
            "v1-revocation",
            fixture(
                "A v1 revocation withdraws the v1 key below it.",
                vec![
                    (signed(&v1_key(1)), "v1:key"),
                    (signed(&revocation(RECORD_VERSION, 2)), "v1:revocation"),
                ],
                None,
            ),
        ),
        (
            "v2-key",
            fixture(
                "A v2 key record: v1 plus signing_key_id and signing_key (Ed25519).",
                vec![(signed(&v2_key(1)), "v2:key")],
                Some(1),
            ),
        ),
        (
            "v2-revocation",
            fixture(
                "A v2 revocation, with signing_key_id and signing_key null, withdraws the key below it. The Server signs revocations as v1; readers accept both.",
                vec![
                    (signed(&v2_key(1)), "v2:key"),
                    (signed(&revocation(RECORD_VERSION_2, 2)), "v2:revocation"),
                ],
                None,
            ),
        ),
        (
            "v1-revokes-v2",
            fixture(
                "A v1 revocation withdraws a v2 key: the serial decides, not the version.",
                vec![
                    (signed(&v2_key(1)), "v2:key"),
                    (signed(&revocation(RECORD_VERSION, 2)), "v1:revocation"),
                ],
                None,
            ),
        ),
        (
            "v1-then-v2",
            fixture(
                "A v2 record with a higher serial replaces a v1 record.",
                vec![
                    (signed(&v2_key(2)), "v2:key"),
                    (signed(&v1_key(1)), "v1:key"),
                ],
                Some(2),
            ),
        ),
        (
            "v2-then-v1",
            fixture(
                "A v1 record with a higher serial replaces a v2 record: the version does not decide.",
                vec![
                    (signed(&v2_key(1)), "v2:key"),
                    (signed(&v1_key(2)), "v1:key"),
                ],
                Some(2),
            ),
        ),
        (
            "v2-signing-alg",
            bad_v2("A v2 signing key must be ed25519.", |v| {
                v["signing_key"]["alg"] = "x25519".into();
            }),
        ),
        (
            "v2-signing-key-short",
            bad_v2("A v2 signing key is 32 bytes.", |v| {
                v["signing_key"]["public_key"] = b64(&[0x21; 31]).into();
                v["signing_key_id"] = signing_key_id(&[0x21; 31]).into();
            }),
        ),
        (
            "v2-signing-key-zero",
            bad_v2("An all-zero v2 signing key is refused.", |v| {
                v["signing_key"]["public_key"] = b64(&[0; 32]).into();
                v["signing_key_id"] = signing_key_id(&[0; 32]).into();
            }),
        ),
        (
            "v2-signing-key-encoding",
            bad_v2("A v2 signing key is base64url without padding.", |v| {
                v["signing_key"]["public_key"] = "not base64url!".into();
            }),
        ),
        (
            "v2-signing-key-id",
            bad_v2("signing_key_id must be the id of signing_key.", |v| {
                v["signing_key_id"] = signing_key_id(&[0x55; 32]).into()
            }),
        ),
        (
            "v2-signing-key-null",
            bad_v2("A v2 key record must carry a signing key.", |v| {
                v["signing_key"] = Value::Null;
                v["signing_key_id"] = Value::Null;
            }),
        ),
        (
            "v2-signing-key-id-missing",
            bad_v2(
                "A v2 record has both fields; signing_key_id is missing here.",
                |v| {
                    v.as_object_mut().unwrap().remove("signing_key_id");
                },
            ),
        ),
        (
            "v2-without-signing-fields",
            bad_v2("A v2 record without either signing field.", |v| {
                let o = v.as_object_mut().unwrap();
                o.remove("signing_key_id");
                o.remove("signing_key");
            }),
        ),
        ("v2-revocation-with-signing-key", {
            let mut v = value(&revocation(RECORD_VERSION_2, 1));
            v["signing_key"] = json!({"alg": SIGNING_ALG, "public_key": some_key});
            v["signing_key_id"] = signing_key_id(&[0x55; 32]).into();
            fixture(
                "A v2 revocation carries no signing key.",
                vec![(signed_raw(&v), "refused:format")],
                None,
            )
        }),
        ("v2-revocation-signing-key-empty", {
            let mut v = value(&revocation(RECORD_VERSION_2, 1));
            v["signing_key"] = json!({});
            fixture(
                "A v2 revocation whose signing_key is not null but does not parse either (an empty object) is refused, not read as null.",
                vec![(signed_raw(&v), "refused:format")],
                None,
            )
        }),
        (
            "v2-signing-key-extra-type",
            bad_v2("signing_key_id must be text or null.", |v| {
                v["signing_key_id"] = json!(7);
            }),
        ),
        ("v1-with-signing-key", {
            let mut v = value(&v2_key(1));
            v["v"] = RECORD_VERSION.into();
            fixture(
                "A v1 record has no signing_key fields: v1 does not change meaning.",
                vec![(signed_raw(&v), "refused:format")],
                None,
            )
        }),
        ("v3", {
            let mut v = value(&v2_key(2));
            v["v"] = 3.into();
            fixture(
                "A version this reader does not know is refused, but its serial still counts: it replaces the lower-serial v1 key, so the reader has no key for the Station and seals to the Server (rule 1).",
                vec![
                    (signed(&v1_key(1)), "v1:key"),
                    (signed_raw(&v), "refused:unsupported_version"),
                ],
                None,
            )
        }),
        ("v3-then-v1", {
            let mut v = value(&v2_key(1));
            v["v"] = 3.into();
            fixture(
                "A known version with a higher serial replaces a record of an unknown version.",
                vec![
                    (signed_raw(&v), "refused:unsupported_version"),
                    (signed(&v1_key(2)), "v1:key"),
                ],
                Some(2),
            )
        }),
    ];
    files
        .into_iter()
        .map(|(n, v)| (format!("{n}.json"), v))
        .collect()
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/fixtures/key-record")
}

#[test]
fn key_record_fixture_files_are_current() {
    let write = std::env::var_os("OCEANMAIL_WRITE_FIXTURES").is_some();
    for (name, value) in all() {
        let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
        let path = dir().join(&name);
        if write {
            std::fs::write(&path, &text).unwrap();
        } else {
            let on_disk = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{name}: {e}; rewrite with OCEANMAIL_WRITE_FIXTURES=1"));
            assert_eq!(on_disk, text, "{name} is out of date");
        }
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    on_disk.sort();
    let mut built: Vec<String> = all().into_iter().map(|(n, _)| n).collect();
    built.sort();
    assert_eq!(on_disk, built, "fixture files and builders differ");
}

/// Run every fixture file as a Station would, from the files alone.
#[test]
fn key_record_fixtures_run_as_a_station_would() {
    let mut files: Vec<_> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(!files.is_empty());
    for path in files {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let key = unb64(v["directory_public_key"].as_str().unwrap()).unwrap();
        let now = OffsetDateTime::parse(v["now"].as_str().unwrap(), &Rfc3339).unwrap();
        let mut accepted = Vec::new();
        let mut unsupported = Vec::new();
        for (i, r) in v["records"].as_array().unwrap().iter().enumerate() {
            let signed: SignedRecord = serde_json::from_value(r["signed"].clone()).unwrap();
            let got = match signed.verify(&key) {
                Ok(record) => {
                    let got = format!("v{}:{}", record.v, record.kind.as_str());
                    accepted.push(record);
                    got
                }
                Err(e) => {
                    let got = format!("refused:{}", e.code());
                    if let VerifyError::UnsupportedVersion(u) = e {
                        unsupported.push(u);
                    }
                    got
                }
            };
            assert_eq!(
                got,
                r["expect"].as_str().unwrap(),
                "{} record {i}",
                path.display()
            );
        }
        let call_sign = v["call_sign"].as_str().unwrap();
        let current =
            select_current_among(&accepted, &unsupported, call_sign, now).map(|r| r.serial);
        assert_eq!(current, v["current"].as_i64(), "{}", path.display());
    }
}
