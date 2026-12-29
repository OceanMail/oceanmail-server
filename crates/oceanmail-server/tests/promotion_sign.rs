//! `oceanmail-server promotion sign` (server #153): the Wharf's stand-in for
//! Harbormaster signs a Band 1 promotion record that a Station accepts, and
//! the audit trail names the Operator.

use oceanmail_server::keys::DirectorySigner;
use oceanmail_server::keys::promotion::issue::{self, IssueError, Request};
use oceanmail_server::keys::promotion::{
    Admitted, MAX_PROMOTION_LIFETIME, PromotionKind, Refusal, ReplayGuard,
};
use oceanmail_server::stations::store as stations;
use serde_json::Value;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

mod support;

/// Whether an error is the one a case expects.
type Expected = fn(&IssueError) -> bool;

const ITEM: &str = "0F1E2D3C4B5A69788796A5B4C3D2E1F0";

struct Key {
    signer: DirectorySigner,
    dir: std::path::PathBuf,
}

impl Drop for Key {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn key() -> Key {
    let dir = std::env::temp_dir().join(format!("om-promo-dir-{}", Uuid::new_v4()));
    Key {
        signer: DirectorySigner::init(&dir).unwrap(),
        dir,
    }
}

fn request(call_signs: &[&str]) -> Request {
    Request {
        item_id: ITEM.into(),
        item_size: 18_432,
        operator: "Ana Operator".into(),
        grid: call_signs.is_empty(),
        call_signs: call_signs.iter().map(|c| c.to_string()).collect(),
        lifetime: None,
    }
}

async fn audit_rows(pool: &PgPool) -> Vec<(Option<String>, Value)> {
    sqlx::query_as(
        "SELECT subject, detail FROM audit_events WHERE action = 'promotion.signed' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_signed_record_verifies_and_is_admitted_by_a_covered_station(pool: PgPool) {
    let wharf = support::station::wharf(&pool).await;
    wharf.station(&pool, "wkrp").await;
    let key = key();
    let now = OffsetDateTime::now_utc();

    let signed = issue::sign(&pool, &key.signer, &request(&["KD7ABC", "kd7abc"]), now)
        .await
        .unwrap();
    let p = signed.verify(key.signer.public_key()).unwrap();
    assert_eq!(p.kind, PromotionKind::Promotion);
    assert_eq!(p.item_id, ITEM.to_ascii_lowercase());
    assert_eq!(p.item_size, 18_432);
    assert!(!p.scope.grid);
    assert_eq!(p.scope.call_signs, ["kd7abc"], "normalized, once");
    let whole = now.replace_nanosecond(0).unwrap();
    assert_eq!(p.issued_at, whole, "whole seconds");
    assert_eq!(p.expires_at, whole + MAX_PROMOTION_LIFETIME);
    assert_eq!(p.check("kd7abc", now), Ok(()));
    assert_eq!(p.check("wkrp", now), Err(Refusal::WrongScope));

    // The whole Station-side check, as a Station would run it.
    let mut guard = ReplayGuard::default();
    assert_eq!(
        guard.admit(&signed, key.signer.public_key(), "kd7abc", now),
        Ok(Admitted::Band1 {
            item_id: p.item_id.clone(),
            until: p.expires_at,
        })
    );
    assert_eq!(
        guard.admit(&signed, key.signer.public_key(), "kd7abc", now),
        Err(Refusal::Replayed)
    );

    // A grid record with a shorter lifetime, and a new id each time.
    let mut grid = request(&[]);
    grid.lifetime = Some(Duration::minutes(90));
    let g = issue::sign(&pool, &key.signer, &grid, now).await.unwrap();
    let gp = g.verify(key.signer.public_key()).unwrap();
    assert!(gp.scope.grid && gp.scope.call_signs.is_empty());
    assert_eq!(gp.expires_at, whole + Duration::minutes(90));
    assert_eq!(gp.check("wkrp", now), Ok(()));
    assert_ne!(gp.promotion_id, p.promotion_id);

    // The audit rows name the Operator and carry no record bytes.
    let rows = audit_rows(&pool).await;
    assert_eq!(rows.len(), 2);
    let (subject, detail) = &rows[0];
    assert_eq!(
        subject.as_deref(),
        Some(p.promotion_id.to_string().as_str())
    );
    assert_eq!(detail["operator"], "Ana Operator");
    assert_eq!(detail["promotion_id"], p.promotion_id.to_string());
    assert_eq!(detail["item_id"], p.item_id);
    assert_eq!(detail["scope"], "call_signs");
    assert_eq!(detail["call_signs"], 1);
    assert_eq!(detail["expires_at"], p.expires_at.unix_timestamp());
    let text = detail.to_string();
    assert!(!text.contains(&signed.record) && !text.contains(&signed.signature));
    assert_eq!(rows[1].1["scope"], "grid");
    assert_eq!(rows[1].1["call_signs"], 0);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn refusals_sign_nothing_and_audit_nothing(pool: PgPool) {
    let wharf = support::station::wharf(&pool).await;
    wharf.station(&pool, "wkrp").await;
    stations::set_disabled(&pool, "wkrp", true).await.unwrap();
    let key = key();
    let now = OffsetDateTime::now_utc();

    let mut both = request(&["kd7abc"]);
    both.grid = true;
    let mut neither = request(&[]);
    neither.grid = false;
    let mut too_long = request(&[]);
    too_long.lifetime = Some(MAX_PROMOTION_LIFETIME + Duration::minutes(1));
    let mut huge = request(&[]);
    huge.lifetime = Some(Duration::minutes(i64::MAX / 60));
    let mut negative = request(&[]);
    negative.lifetime = Some(Duration::minutes(-30));
    let mut zero = request(&[]);
    zero.lifetime = Some(Duration::ZERO);
    let mut bad_item = request(&[]);
    bad_item.item_id = "0f1e2d3c".into();
    let mut no_size = request(&[]);
    no_size.item_size = 0;
    let mut no_operator = request(&[]);
    no_operator.operator = "  ".into();
    let mut control = request(&[]);
    control.operator = "ana\nforged line".into();

    let cases: Vec<(&str, Request, Expected)> = vec![
        ("both scopes", both, |e| matches!(e, IssueError::Scope)),
        ("no scope", neither, |e| matches!(e, IssueError::Scope)),
        (
            "unknown station",
            request(&["kd7abc", "n0call"]),
            |e| matches!(e, IssueError::NoStation(c) if c == "n0call"),
        ),
        (
            "disabled station",
            request(&["kd7abc", "wkrp"]),
            |e| matches!(e, IssueError::StationDisabled(c) if c == "wkrp"),
        ),
        ("not a call sign", request(&["no such name"]), |e| {
            matches!(e, IssueError::CallSign { .. })
        }),
        ("over the maximum", too_long, |e| {
            matches!(e, IssueError::Lifetime)
        }),
        ("largest lifetime", huge, |e| {
            matches!(e, IssueError::Lifetime)
        }),
        ("negative lifetime", negative, |e| {
            matches!(e, IssueError::Lifetime)
        }),
        ("zero lifetime", zero, |e| matches!(e, IssueError::Lifetime)),
        ("short item id", bad_item, |e| {
            matches!(e, IssueError::ItemId)
        }),
        ("zero size", no_size, |e| matches!(e, IssueError::ItemSize)),
        ("blank operator", no_operator, |e| {
            matches!(e, IssueError::Operator)
        }),
        ("control character", control, |e| {
            matches!(e, IssueError::Operator)
        }),
    ];
    for (name, req, expected) in cases {
        let err = issue::sign(&pool, &key.signer, &req, now)
            .await
            .expect_err(name);
        assert!(expected(&err), "{name}: {err:?}");
    }
    assert!(audit_rows(&pool).await.is_empty());
}

/// `promotion withdraw` (server #171): a withdrawal of a promotion this
/// Wharf signed, with its item, scope and expiry, that Stations act on in
/// either arrival order.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_withdrawal_cancels_the_promotion_in_either_order(pool: PgPool) {
    let wharf = support::station::wharf(&pool).await;
    wharf.station(&pool, "wkrp").await;
    let key = key();
    let pk = key.signer.public_key();
    let t0 = OffsetDateTime::now_utc();
    let mut req = request(&["kd7abc", "wkrp"]);
    req.lifetime = Some(Duration::hours(6));
    let promo = issue::sign(&pool, &key.signer, &req, t0).await.unwrap();
    let p = promo.verify(pk).unwrap();

    let t1 = t0 + Duration::minutes(10);
    let w = issue::withdraw(&pool, &key.signer, p.promotion_id, " Ben Operator ", t1)
        .await
        .unwrap();
    let wp = w.verify(pk).unwrap();
    assert_eq!(wp.kind, PromotionKind::Withdrawal);
    assert_eq!(wp.promotion_id, p.promotion_id);
    assert_eq!(wp.item_id, p.item_id);
    assert_eq!(wp.item_size, p.item_size);
    assert_eq!(wp.scope, p.scope);
    assert_eq!(wp.issued_at, t1.replace_nanosecond(0).unwrap());
    assert_eq!(wp.expires_at, p.expires_at, "the Wharf's duty");

    // Promotion first, then the withdrawal.
    let mut guard = ReplayGuard::default();
    assert!(matches!(
        guard.admit(&promo, pk, "wkrp", t1),
        Ok(Admitted::Band1 { .. })
    ));
    assert_eq!(
        guard.admit(&w, pk, "wkrp", t1),
        Ok(Admitted::Withdrawn {
            promotion_id: p.promotion_id
        })
    );
    assert_eq!(guard.admit(&promo, pk, "wkrp", t1), Err(Refusal::Withdrawn));
    // The withdrawal first: the late promotion is refused.
    let mut guard = ReplayGuard::default();
    assert!(matches!(
        guard.admit(&w, pk, "kd7abc", t1),
        Ok(Admitted::Withdrawn { .. })
    ));
    assert_eq!(
        guard.admit(&promo, pk, "kd7abc", t1),
        Err(Refusal::Withdrawn)
    );

    // A second withdrawal is refused, and so is an unknown id.
    assert!(matches!(
        issue::withdraw(&pool, &key.signer, p.promotion_id, "ben", t1).await,
        Err(IssueError::AlreadyWithdrawn)
    ));
    assert!(matches!(
        issue::withdraw(&pool, &key.signer, Uuid::new_v4(), "ben", t1).await,
        Err(IssueError::NoPromotion)
    ));

    // An expired promotion has nothing left to withdraw.
    let mut short = request(&[]);
    short.lifetime = Some(Duration::minutes(30));
    let old = issue::sign(&pool, &key.signer, &short, t0 - Duration::hours(1))
        .await
        .unwrap()
        .verify(pk)
        .unwrap();
    assert!(matches!(
        issue::withdraw(&pool, &key.signer, old.promotion_id, "ben", t0).await,
        Err(IssueError::Expired)
    ));
    // So is a withdrawal with no Operator, and it changes nothing.
    let mut live = request(&[]);
    live.lifetime = Some(Duration::minutes(30));
    let live = issue::sign(&pool, &key.signer, &live, t0)
        .await
        .unwrap()
        .verify(pk)
        .unwrap();
    assert!(matches!(
        issue::withdraw(&pool, &key.signer, live.promotion_id, " ", t0).await,
        Err(IssueError::Operator)
    ));

    // A clock that went back never makes the withdrawal outlive the promotion.
    let back = issue::withdraw(
        &pool,
        &key.signer,
        live.promotion_id,
        "ben",
        t0 - Duration::minutes(5),
    )
    .await
    .unwrap()
    .verify(pk)
    .unwrap();
    assert_eq!(back.issued_at, live.issued_at);
    assert_eq!(back.expires_at, live.expires_at);

    // One audit row per withdrawal, with the Operator and no record bytes.
    let rows: Vec<(Option<String>, Value)> = sqlx::query_as(
        "SELECT subject, detail FROM audit_events \
         WHERE action = 'promotion.withdrawn' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, Some(p.promotion_id.to_string()));
    assert_eq!(rows[0].1["operator"], "Ben Operator");
    assert_eq!(rows[0].1["item_id"], p.item_id);
    assert_eq!(rows[0].1["expires_at"], p.expires_at.unix_timestamp());
    assert!(!rows[0].1.to_string().contains(&w.record));
}
