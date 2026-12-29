//! The Wharf's stand-in for Harbormaster (BAND1_PROMOTION.md, Open 1): an
//! operator command signs one Band 1 promotion record and names the Operator
//! in the audit trail.
//!
//! `oceanmail-server promotion sign` loads the directory key itself, like
//! `keys sign`; the serving process never does. The record is printed for an
//! operator to hand on until carriage to Stations exists (Open 2). What was
//! signed, but not the record bytes, is kept in `band1_promotions`, so that
//! `promotion withdraw` (server #171) can sign a withdrawal with the same
//! item, scope and `expires_at`.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{
    MAX_PROMOTION_LIFETIME, PROMOTION_FORMAT, PROMOTION_VERSION, Promotion, PromotionKind, Scope,
    SignedPromotion, is_item_id,
};
use crate::accounts::names::NameError;
use crate::audit;
use crate::keys::signer::DirectorySigner;
use crate::stations::store::station_name;

/// Longest Operator name the command takes, in characters.
pub const MAX_OPERATOR_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    #[error("--item-id is the item's OCP fingerprint: 32 hex digits")]
    ItemId,
    #[error("--item-size is the item's size in bytes, more than 0")]
    ItemSize,
    #[error(
        "--operator names the Operator: 1 to {MAX_OPERATOR_LEN} characters, no control characters"
    )]
    Operator,
    #[error("give either --grid or at least one --call-sign, not both")]
    Scope,
    #[error("call sign {call_sign} is not a valid Station name: {source}")]
    CallSign {
        call_sign: String,
        source: NameError,
    },
    #[error("no such station: {0}")]
    NoStation(String),
    #[error("station is disabled: {0}")]
    StationDisabled(String),
    #[error("--lifetime is 1 to {} minutes", MAX_PROMOTION_LIFETIME.whole_minutes())]
    Lifetime,
    #[error("no promotion with that id was signed here")]
    NoPromotion,
    #[error("that promotion is already withdrawn")]
    AlreadyWithdrawn,
    #[error("that promotion has expired: there is nothing left to withdraw")]
    Expired,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// The Operator's name, trimmed: 1 to [`MAX_OPERATOR_LEN`] characters, no
/// control characters.
fn operator_name(raw: &str) -> Result<&str, IssueError> {
    let operator = raw.trim();
    if operator.is_empty()
        || operator.chars().count() > MAX_OPERATOR_LEN
        || operator.chars().any(char::is_control)
    {
        return Err(IssueError::Operator);
    }
    Ok(operator)
}

/// What the Operator asked for, as given on the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub item_id: String,
    pub item_size: u64,
    pub operator: String,
    pub grid: bool,
    pub call_signs: Vec<String>,
    /// `None` is the longest lifetime, [`MAX_PROMOTION_LIFETIME`].
    pub lifetime: Option<Duration>,
}

impl Request {
    /// Parse the arguments after `promotion sign`. Flags may come in any
    /// order; `--call-sign` may be repeated.
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        let mut item_id = None;
        let mut item_size = None;
        let mut operator = None;
        let mut grid = false;
        let mut call_signs = Vec::new();
        let mut lifetime = None;
        let mut rest = args;
        while let Some((flag, tail)) = rest.split_first() {
            if *flag == "--grid" {
                grid = true;
                rest = tail;
                continue;
            }
            let (value, tail) = tail
                .split_first()
                .ok_or_else(|| format!("{flag} needs a value"))?;
            match *flag {
                "--item-id" if item_id.is_none() => item_id = Some(value.to_string()),
                "--item-size" if item_size.is_none() => {
                    item_size = Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| "--item-size takes a whole number of bytes")?,
                    )
                }
                "--operator" if operator.is_none() => operator = Some(value.to_string()),
                "--call-sign" => call_signs.push(value.to_string()),
                "--lifetime" if lifetime.is_none() => {
                    let minutes = value
                        .parse::<i64>()
                        .map_err(|_| "--lifetime takes a whole number of minutes")?;
                    // `Duration::minutes` panics when the seconds overflow.
                    let seconds = minutes
                        .checked_mul(60)
                        .ok_or_else(|| IssueError::Lifetime.to_string())?;
                    lifetime = Some(Duration::seconds(seconds));
                }
                _ => return Err(format!("unexpected or repeated argument {flag}")),
            }
            rest = tail;
        }
        Ok(Self {
            item_id: item_id.ok_or("--item-id is required")?,
            item_size: item_size.ok_or("--item-size is required")?,
            operator: operator.ok_or("--operator is required")?,
            grid,
            call_signs,
            lifetime,
        })
    }
}

/// Check `request`, sign a new promotion record valid from `now`, and audit
/// it with the Operator's name. The record is returned only once the audit
/// event is committed.
pub async fn sign(
    db: &PgPool,
    signer: &DirectorySigner,
    request: &Request,
    now: OffsetDateTime,
) -> Result<SignedPromotion, IssueError> {
    // Whole seconds: the database keeps microseconds, and a withdrawal must
    // carry exactly the `expires_at` signed here.
    let now = now.replace_nanosecond(0).expect("0 is a valid nanosecond");
    let item_id = request.item_id.trim().to_ascii_lowercase();
    if !is_item_id(&item_id) {
        return Err(IssueError::ItemId);
    }
    if request.item_size == 0 {
        return Err(IssueError::ItemSize);
    }
    let operator = operator_name(&request.operator)?;
    let lifetime = request.lifetime.unwrap_or(MAX_PROMOTION_LIFETIME);
    if lifetime <= Duration::ZERO || lifetime > MAX_PROMOTION_LIFETIME {
        return Err(IssueError::Lifetime);
    }
    if request.grid == !request.call_signs.is_empty() {
        return Err(IssueError::Scope);
    }
    let mut call_signs: Vec<String> = Vec::new();
    for raw in &request.call_signs {
        let name = station_name(raw).map_err(|source| IssueError::CallSign {
            call_sign: raw.clone(),
            source,
        })?;
        if !call_signs.contains(&name) {
            call_signs.push(name);
        }
    }

    let mut tx = db.begin().await?;
    // Share-lock the named Stations, so none is disabled between this check
    // and the audit event.
    for call_sign in &call_signs {
        let disabled: Option<bool> = sqlx::query_scalar(
            "SELECT disabled_at IS NOT NULL FROM stations WHERE call_sign = $1 FOR SHARE",
        )
        .bind(call_sign)
        .fetch_optional(&mut *tx)
        .await?;
        match disabled {
            None => return Err(IssueError::NoStation(call_sign.clone())),
            Some(true) => return Err(IssueError::StationDisabled(call_sign.clone())),
            Some(false) => {}
        }
    }

    let promotion = Promotion {
        format: PROMOTION_FORMAT.into(),
        v: PROMOTION_VERSION,
        kind: PromotionKind::Promotion,
        promotion_id: Uuid::new_v4(),
        item_id,
        item_size: request.item_size,
        scope: Scope {
            grid: request.grid,
            call_signs,
        },
        issued_at: now,
        expires_at: now + lifetime,
        directory_key_id: signer.key_id(),
    };
    let signed = SignedPromotion::sign(&promotion, signer);
    sqlx::query(
        "INSERT INTO band1_promotions \
           (promotion_id, item_id, item_size, grid, call_signs, issued_at, expires_at, operator) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(promotion.promotion_id)
    .bind(&promotion.item_id)
    .bind(i64::try_from(promotion.item_size).map_err(|_| IssueError::ItemSize)?)
    .bind(promotion.scope.grid)
    .bind(&promotion.scope.call_signs)
    .bind(promotion.issued_at)
    .bind(promotion.expires_at)
    .bind(operator)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "keys",
        "promotion.signed",
        Some(&promotion.promotion_id.to_string()),
        serde_json::json!({
            "operator": operator,
            "promotion_id": promotion.promotion_id,
            "item_id": promotion.item_id,
            "scope": if promotion.scope.grid { "grid" } else { "call_signs" },
            "call_signs": promotion.scope.call_signs.len(),
            "expires_at": promotion.expires_at.unix_timestamp(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(signed)
}

type StoredPromotion = (
    String,
    i64,
    bool,
    Vec<String>,
    OffsetDateTime,
    OffsetDateTime,
    Option<OffsetDateTime>,
);

/// Sign a withdrawal of the promotion `promotion_id` that this Wharf signed,
/// valid from `now`, and audit it with the Operator's name. It carries the
/// promotion's item, scope and `expires_at` (the Wharf's duty in
/// BAND1_PROMOTION.md), so Stations keep the withdrawn id as long as the
/// promotion could still be accepted. Refused for an unknown id, a promotion
/// already withdrawn, and one that has expired. The record is returned only
/// once the audit event is committed.
pub async fn withdraw(
    db: &PgPool,
    signer: &DirectorySigner,
    promotion_id: Uuid,
    operator: &str,
    now: OffsetDateTime,
) -> Result<SignedPromotion, IssueError> {
    let operator = operator_name(operator)?;
    let now = now.replace_nanosecond(0).expect("0 is a valid nanosecond");
    let mut tx = db.begin().await?;
    let row: Option<StoredPromotion> = sqlx::query_as(
        "SELECT item_id, item_size, grid, call_signs, issued_at, expires_at, withdrawn_at \
         FROM band1_promotions WHERE promotion_id = $1 FOR UPDATE",
    )
    .bind(promotion_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (item_id, item_size, grid, call_signs, issued_at, expires_at, withdrawn_at) =
        row.ok_or(IssueError::NoPromotion)?;
    if withdrawn_at.is_some() {
        return Err(IssueError::AlreadyWithdrawn);
    }
    if now >= expires_at {
        return Err(IssueError::Expired);
    }
    let withdrawal = Promotion {
        format: PROMOTION_FORMAT.into(),
        v: PROMOTION_VERSION,
        kind: PromotionKind::Withdrawal,
        promotion_id,
        item_id,
        item_size: u64::try_from(item_size).map_err(|_| IssueError::ItemSize)?,
        scope: Scope { grid, call_signs },
        // Never before the promotion: a clock that went back must not make
        // the validity longer than the promotion's own.
        issued_at: now.max(issued_at),
        expires_at,
        directory_key_id: signer.key_id(),
    };
    let signed = SignedPromotion::sign(&withdrawal, signer);
    sqlx::query(
        "UPDATE band1_promotions SET withdrawn_at = $2, withdrawn_by = $3 \
         WHERE promotion_id = $1",
    )
    .bind(promotion_id)
    .bind(withdrawal.issued_at)
    .bind(operator)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "keys",
        "promotion.withdrawn",
        Some(&promotion_id.to_string()),
        serde_json::json!({
            "operator": operator,
            "promotion_id": promotion_id,
            "item_id": withdrawal.item_id,
            "expires_at": withdrawal.expires_at.unix_timestamp(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<&str> {
        s.split_whitespace().collect()
    }

    #[test]
    fn parses_flags_in_any_order() {
        let r = Request::parse(&args(
            "--operator ana --call-sign kd7abc --item-size 10 --call-sign wkrp --item-id ab --lifetime 30",
        ))
        .unwrap();
        assert_eq!(r.item_id, "ab");
        assert_eq!(r.item_size, 10);
        assert_eq!(r.operator, "ana");
        assert!(!r.grid);
        assert_eq!(r.call_signs, ["kd7abc", "wkrp"]);
        assert_eq!(r.lifetime, Some(Duration::minutes(30)));

        let r = Request::parse(&args("--grid --item-id ab --item-size 1 --operator ana")).unwrap();
        assert!(r.grid);
        assert_eq!(r.lifetime, None);

        // Out of range but not overflowing: parsed, and refused by `sign`.
        let r = Request::parse(&args(
            "--grid --item-id ab --item-size 1 --operator ana --lifetime 153722867280912930",
        ))
        .unwrap();
        assert_eq!(r.lifetime, Some(Duration::minutes(153_722_867_280_912_930)));
    }

    #[test]
    fn refuses_missing_repeated_and_unknown_arguments() {
        for bad in [
            "--item-size 1 --operator ana --grid",
            "--item-id ab --operator ana --grid",
            "--item-id ab --item-size 1 --grid",
            "--item-id ab --item-id cd --item-size 1 --operator ana --grid",
            "--item-id ab --item-size 1 --operator ana --grid --band 0",
            "--item-id ab --item-size -1 --operator ana --grid",
            "--item-id ab --item-size 1 --operator ana --grid --lifetime soon",
            "--item-id ab --item-size 1 --operator ana --grid --lifetime 9223372036854775807",
            "--item-id ab --item-size 1 --operator ana --grid --lifetime -9223372036854775808",
            "--item-id ab --item-size 1 --operator",
        ] {
            assert!(Request::parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
