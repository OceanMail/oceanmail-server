//! The contract fixtures in `docs/fixtures/promotion/`: built here from fixed
//! keys (Ed25519 signatures are deterministic), checked against the files, and
//! run through [`ReplayGuard`] as a Station would.
//!
//! To rewrite the files after a deliberate change:
//! `OCEANMAIL_WRITE_FIXTURES=1 cargo test -p oceanmail-server promotion`.

use std::path::PathBuf;

use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

use super::*;
use crate::keys::DirectorySigner;
use crate::keys::record::b64;

const STATION: &str = "wkrp";
const ITEM: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const ID_A: &str = "6c1f4e2a-8d3b-4f5a-9e7c-1b2d3f4a5c6e";
const ID_B: &str = "a2b3c4d5-e6f7-4a8b-9c0d-1e2f3a4b5c6d";

fn dir_key() -> DirectorySigner {
    DirectorySigner::from_test_seed(&[7; 32])
}

fn other_key() -> DirectorySigner {
    DirectorySigner::from_test_seed(&[9; 32])
}

fn t0() -> OffsetDateTime {
    OffsetDateTime::parse("2027-01-15T12:00:00Z", &Rfc3339).unwrap()
}

fn ts(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap()
}

fn promotion(kind: PromotionKind, id: &str, scope: Scope, hours: i64) -> Promotion {
    Promotion {
        format: PROMOTION_FORMAT.into(),
        v: PROMOTION_VERSION,
        kind,
        promotion_id: Uuid::parse_str(id).unwrap(),
        item_id: ITEM.into(),
        item_size: 18_432,
        scope,
        issued_at: t0(),
        expires_at: t0() + Duration::hours(hours),
        directory_key_id: dir_key().key_id(),
    }
}

fn grid() -> Scope {
    Scope {
        grid: true,
        call_signs: vec![],
    }
}

fn listed(calls: &[&str]) -> Scope {
    Scope {
        grid: false,
        call_signs: calls.iter().map(|c| c.to_string()).collect(),
    }
}

fn promo(id: &str) -> Promotion {
    promotion(PromotionKind::Promotion, id, grid(), 6)
}

fn signed(p: &Promotion) -> SignedPromotion {
    SignedPromotion::sign(p, &dir_key())
}

/// Sign arbitrary bytes under `context` with `key`, claiming `key_id`.
fn raw(bytes: &[u8], key: &DirectorySigner, context: &[u8], key_id: &str) -> SignedPromotion {
    SignedPromotion {
        record: b64(bytes),
        signature: b64(&key.sign_in(context, bytes)),
        directory_key_id: key_id.into(),
    }
}

fn step(now: OffsetDateTime, s: &SignedPromotion, expect: &str) -> Value {
    json!({"now": ts(now), "signed": s, "expect": expect})
}

fn fixture(name: &str, description: &str, steps: Vec<Value>) -> (String, Value) {
    let v = json!({
        "description": description,
        "directory_public_key": b64(dir_key().public_key()),
        "station": STATION,
        "steps": steps,
    });
    (format!("{name}.json"), v)
}

fn all() -> Vec<(String, Value)> {
    let now = t0() + Duration::minutes(10);
    let p = signed(&promo(ID_A));
    let bytes = serde_json::to_vec(&promo(ID_A)).unwrap();
    let dk = dir_key().key_id();

    let mut flipped = p.clone();
    let mut sig = crate::keys::record::unb64(&flipped.signature).unwrap();
    sig[0] ^= 1;
    flipped.signature = b64(&sig);

    let mut tampered = p.clone();
    let mut changed = promo(ID_A);
    changed.item_size += 1;
    tampered.record = b64(&serde_json::to_vec(&changed).unwrap());

    let mut with_band = serde_json::to_value(promo(ID_A)).unwrap();
    with_band["band"] = json!(0);
    let with_band = serde_json::to_vec(&with_band).unwrap();

    let withdrawal = signed(&promotion(PromotionKind::Withdrawal, ID_A, grid(), 6));
    let other = other_key();

    vec![
        fixture(
            "grid",
            "A promotion for the whole Grid: carry the item in Band 1 until expires_at.",
            vec![step(now, &p, "band1")],
        ),
        fixture(
            "scoped",
            "A promotion listing this Station.",
            vec![step(
                now,
                &signed(&promotion(
                    PromotionKind::Promotion,
                    ID_A,
                    listed(&["wdx1234", STATION]),
                    6,
                )),
                "band1",
            )],
        ),
        fixture(
            "wrong-scope",
            "A promotion for other Stations only.",
            vec![step(
                now,
                &signed(&promotion(
                    PromotionKind::Promotion,
                    ID_A,
                    listed(&["wdx1234"]),
                    6,
                )),
                "refused:wrong_scope",
            )],
        ),
        fixture(
            "expired",
            "At expires_at the record is expired.",
            vec![step(t0() + Duration::hours(6), &p, "refused:expired")],
        ),
        fixture(
            "not-yet-valid",
            "Issued more than the allowed clock skew (5 minutes) ahead of the Station's clock.",
            vec![step(
                t0() - Duration::minutes(6),
                &p,
                "refused:not_yet_valid",
            )],
        ),
        fixture(
            "clock-skew",
            "Issued less than 5 minutes ahead of the Station's clock: accepted.",
            vec![step(t0() - Duration::minutes(4), &p, "band1")],
        ),
        fixture(
            "replayed",
            "The same record twice: acted on once.",
            vec![step(now, &p, "band1"), step(now, &p, "refused:replayed")],
        ),
        fixture(
            "replayed-other-bytes",
            "A second record with the same promotion_id and other content.",
            vec![
                step(now, &p, "band1"),
                step(
                    now,
                    &signed(&promotion(
                        PromotionKind::Promotion,
                        ID_A,
                        listed(&[STATION]),
                        6,
                    )),
                    "refused:replayed",
                ),
            ],
        ),
        fixture(
            "withdrawn",
            "A promotion, its withdrawal, then the promotion again.",
            vec![
                step(now, &p, "band1"),
                step(now, &withdrawal, "withdrawn"),
                step(now, &p, "refused:withdrawn"),
            ],
        ),
        fixture(
            "withdrawn-first",
            "The withdrawal arrives before the promotion.",
            vec![
                step(now, &withdrawal, "withdrawn"),
                step(now, &p, "refused:withdrawn"),
            ],
        ),
        fixture(
            "withdrawn-first-short",
            "A withdrawal valid for 1 hour arrives first; a copy of the 6-hour promotion arrives 2 hours later and is still refused.",
            vec![
                step(
                    t0(),
                    &signed(&promotion(PromotionKind::Withdrawal, ID_A, grid(), 1)),
                    "withdrawn",
                ),
                step(t0() + Duration::hours(2), &p, "refused:withdrawn"),
            ],
        ),
        fixture(
            "independent",
            "Two promotions with different ids are both acted on.",
            vec![
                step(now, &p, "band1"),
                step(now, &signed(&promo(ID_B)), "band1"),
            ],
        ),
        fixture(
            "bad-signature",
            "One bit of the signature changed.",
            vec![step(now, &flipped, "refused:bad_signature")],
        ),
        fixture(
            "unsigned",
            "No signature.",
            vec![step(
                now,
                &SignedPromotion {
                    signature: String::new(),
                    ..p.clone()
                },
                "refused:bad_signature",
            )],
        ),
        fixture(
            "tampered",
            "The record bytes changed after signing.",
            vec![step(now, &tampered, "refused:bad_signature")],
        ),
        fixture(
            "wrong-key",
            "Signed by a key that is not the provisioned directory key.",
            vec![step(
                now,
                &raw(&bytes, &other, signer::PROMOTION_CONTEXT, &other.key_id()),
                "refused:wrong_directory_key",
            )],
        ),
        fixture(
            "key-id-spoof",
            "Signed by another key that claims the directory key's id.",
            vec![step(
                now,
                &raw(&bytes, &other, signer::PROMOTION_CONTEXT, &dk),
                "refused:bad_signature",
            )],
        ),
        fixture(
            "key-record-context",
            "The directory key's signature over the same bytes as a Station key record does not verify as a promotion.",
            vec![step(
                now,
                &raw(&bytes, &dir_key(), signer::SIGNING_CONTEXT, &dk),
                "refused:bad_signature",
            )],
        ),
        fixture(
            "lifetime",
            "Valid for 25 hours, longer than the 24-hour maximum.",
            vec![step(
                now,
                &signed(&promotion(PromotionKind::Promotion, ID_A, grid(), 25)),
                "refused:lifetime",
            )],
        ),
        fixture(
            "band-field",
            "A record that tries to name a band (here Band 0, Emergency): unknown fields are refused.",
            vec![step(
                now,
                &raw(&with_band, &dir_key(), signer::PROMOTION_CONTEXT, &dk),
                "refused:format",
            )],
        ),
    ]
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/fixtures/promotion")
}

#[test]
fn fixture_files_are_current() {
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
fn fixtures_run_as_a_station_would() {
    let mut files: Vec<_> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(!files.is_empty());
    for path in files {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let key = crate::keys::record::unb64(v["directory_public_key"].as_str().unwrap()).unwrap();
        let station = v["station"].as_str().unwrap();
        let mut guard = ReplayGuard::default();
        for (i, s) in v["steps"].as_array().unwrap().iter().enumerate() {
            let now = OffsetDateTime::parse(s["now"].as_str().unwrap(), &Rfc3339).unwrap();
            let signed: SignedPromotion = serde_json::from_value(s["signed"].clone()).unwrap();
            let got = match guard.admit(&signed, &key, station, now) {
                Ok(Admitted::Band1 { .. }) => "band1".to_string(),
                Ok(Admitted::Withdrawn { .. }) => "withdrawn".to_string(),
                Err(r) => format!("refused:{}", r.code()),
            };
            assert_eq!(
                got,
                s["expect"].as_str().unwrap(),
                "{} step {i}",
                path.display()
            );
        }
    }
}

#[test]
fn band1_carries_the_item_and_the_expiry() {
    let p = promo(ID_A);
    let got = ReplayGuard::default()
        .admit(&signed(&p), dir_key().public_key(), STATION, t0())
        .unwrap();
    assert_eq!(
        got,
        Admitted::Band1 {
            item_id: ITEM.into(),
            until: p.expires_at
        }
    );
}

#[test]
fn a_short_withdrawal_still_blocks_its_promotion_until_the_promotion_expires() {
    let mut g = ReplayGuard::default();
    let k = dir_key();
    let p = signed(&promotion(PromotionKind::Promotion, ID_A, grid(), 6));
    let w = signed(&promotion(PromotionKind::Withdrawal, ID_A, grid(), 1));
    assert!(g.admit(&p, k.public_key(), STATION, t0()).is_ok());
    assert!(g.admit(&w, k.public_key(), STATION, t0()).is_ok());
    let later = t0() + Duration::hours(2);
    assert_eq!(
        g.admit(&p, k.public_key(), STATION, later),
        Err(Refusal::Withdrawn)
    );
}

#[test]
fn ids_are_kept_until_expiry_then_forgotten() {
    let mut g = ReplayGuard::default();
    let k = dir_key();
    g.admit(&signed(&promo(ID_A)), k.public_key(), STATION, t0())
        .unwrap();
    // A refused record is not remembered.
    let mut late = promo(ID_B);
    late.expires_at = t0() + Duration::hours(1);
    let at = t0() + Duration::hours(2);
    assert_eq!(
        g.admit(&signed(&late), k.public_key(), STATION, at),
        Err(Refusal::Expired)
    );
    assert_eq!(g.seen.len(), 1);
    // Once A has expired, the next accepted record lets it go.
    let mut next = promo(ID_B);
    next.issued_at = t0() + Duration::hours(7);
    next.expires_at = next.issued_at + Duration::hours(6);
    let at = t0() + Duration::hours(7);
    g.admit(&signed(&next), k.public_key(), STATION, at)
        .unwrap();
    assert_eq!(g.seen.len(), 1);
    assert!(g.seen.contains_key(&next.promotion_id));
}

#[test]
fn malformed_shapes_are_refused() {
    let k = dir_key();
    let bad = |p: Promotion| signed(&p).verify(k.public_key()).unwrap_err();
    let mut p = promo(ID_A);
    p.item_id = ITEM.to_uppercase();
    assert_eq!(bad(p), Refusal::Format);
    let mut p = promo(ID_A);
    p.item_size = 0;
    assert_eq!(bad(p), Refusal::Format);
    let mut p = promo(ID_A);
    p.scope = Scope {
        grid: true,
        call_signs: vec![STATION.into()],
    };
    assert_eq!(bad(p), Refusal::Format);
    assert_eq!(
        bad(promotion(PromotionKind::Promotion, ID_A, listed(&[]), 6)),
        Refusal::Format
    );
    let mut p = promo(ID_A);
    p.v = 2;
    assert_eq!(bad(p), Refusal::Format);
    let mut p = promo(ID_A);
    p.expires_at = p.issued_at;
    assert_eq!(bad(p), Refusal::Lifetime);
    let mut p = promo(ID_A);
    p.directory_key_id = other_key().key_id();
    assert_eq!(bad(p), Refusal::Format);
}
