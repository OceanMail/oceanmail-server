//! Accounts persistence.

use serde::Serialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::names::{AccountName, NameError};
use super::password::{self, PasswordError};
use super::token;
use crate::audit;

/// Session lifetime. One hour, matching Station access tokens (ADR-013).
pub const SESSION_TTL: time::Duration = time::Duration::hours(1);
/// Failed logins allowed per account within `THROTTLE_WINDOW`.
pub const MAX_FAILURES: i64 = 10;
pub const THROTTLE_WINDOW: time::Duration = time::Duration::minutes(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountKind {
    Person,
    Vessel,
}

impl AccountKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Vessel => "vessel",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "person" => Some(Self::Person),
            "vessel" => Some(Self::Vessel),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Account {
    pub id: Uuid,
    pub name: String,
    pub kind: AccountKind,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub disabled: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum AccountsError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error("account name is taken")]
    Taken,
    #[error("no such account")]
    NotFound,
    #[error("login refused")]
    LoginRefused,
    #[error("random number generator failed")]
    Rng,
    #[error("internal task failed")]
    Join,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

type Row = (Uuid, String, String, OffsetDateTime, Option<OffsetDateTime>);

fn from_row((id, name, kind, created_at, disabled_at): Row) -> Account {
    Account {
        id,
        name,
        // The CHECK constraint guarantees one of the two values.
        kind: AccountKind::parse(&kind).unwrap_or(AccountKind::Person),
        created_at,
        disabled: disabled_at.is_some(),
    }
}

/// Create an account with a password. Operator action; there is no public
/// sign-up endpoint.
pub async fn create(
    db: &PgPool,
    name: &str,
    kind: AccountKind,
    pw: &str,
) -> Result<Account, AccountsError> {
    let name = match kind {
        AccountKind::Person => AccountName::person(name)?,
        AccountKind::Vessel => AccountName::vessel(name)?,
    };
    password::check_policy(pw)?;
    let pw = pw.to_owned();
    let phc = tokio::task::spawn_blocking(move || password::hash(&pw))
        .await
        .map_err(|_| AccountsError::Join)??;

    let mut tx = db.begin().await?;
    let id = Uuid::new_v4();
    let row: Result<Row, sqlx::Error> = sqlx::query_as(
        "INSERT INTO accounts (id, name, kind) VALUES ($1, $2, $3) \
         RETURNING id, name, kind, created_at, disabled_at",
    )
    .bind(id)
    .bind(name.as_str())
    .bind(kind.as_str())
    .fetch_one(&mut *tx)
    .await;
    let row = match row {
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(AccountsError::Taken);
        }
        r => r?,
    };
    sqlx::query("INSERT INTO account_passwords (account_id, phc) VALUES ($1, $2)")
        .bind(id)
        .bind(&phc)
        .execute(&mut *tx)
        .await?;
    audit::record(
        &mut *tx,
        "accounts",
        "account.created",
        Some(&id.to_string()),
        serde_json::json!({ "kind": kind.as_str() }),
    )
    .await?;
    tx.commit().await?;
    Ok(from_row(row))
}

pub async fn get(db: &PgPool, id: Uuid) -> Result<Account, AccountsError> {
    sqlx::query_as::<_, Row>(
        "SELECT id, name, kind, created_at, disabled_at FROM accounts WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .map(from_row)
    .ok_or(AccountsError::NotFound)
}

/// Disable an account and revoke all its sessions.
pub async fn disable(db: &PgPool, name: &str) -> Result<(), AccountsError> {
    let name = AccountName::for_lookup(name)?;
    let mut tx = db.begin().await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE accounts SET disabled_at = coalesce(disabled_at, now()) \
         WHERE name = $1 RETURNING id",
    )
    .bind(name.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    let id = id.ok_or(AccountsError::NotFound)?;
    sqlx::query(
        "UPDATE account_sessions SET revoked_at = now() \
         WHERE account_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "accounts",
        "account.disabled",
        Some(&id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub struct NewSession {
    pub token: String,
    pub expires_at: OffsetDateTime,
}

/// Password login. Every failure is the same `LoginRefused`, whether the
/// name is unknown, malformed, disabled, throttled or the password is wrong.
pub async fn login(db: &PgPool, name: &str, pw: &str) -> Result<NewSession, AccountsError> {
    let found: Option<(Uuid, String, Option<OffsetDateTime>)> = match AccountName::for_lookup(name)
    {
        Ok(n) => {
            sqlx::query_as(
                "SELECT a.id, p.phc, a.disabled_at FROM accounts a \
                     JOIN account_passwords p ON p.account_id = a.id WHERE a.name = $1",
            )
            .bind(n.as_str())
            .fetch_optional(db)
            .await?
        }
        Err(_) => None,
    };

    let pw_owned = pw.to_owned();
    let Some((id, phc, disabled_at)) = found else {
        tokio::task::spawn_blocking(move || password::verify_dummy(&pw_owned))
            .await
            .map_err(|_| AccountsError::Join)?;
        return Err(AccountsError::LoginRefused);
    };

    let since = OffsetDateTime::now_utc() - THROTTLE_WINDOW;
    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM account_login_failures WHERE account_id = $1 AND failed_at > $2",
    )
    .bind(id)
    .bind(since)
    .fetch_one(db)
    .await?;

    let ok = tokio::task::spawn_blocking(move || password::verify(&pw_owned, &phc))
        .await
        .map_err(|_| AccountsError::Join)?;

    if !ok {
        sqlx::query("INSERT INTO account_login_failures (account_id) VALUES ($1)")
            .bind(id)
            .execute(db)
            .await?;
        sqlx::query("DELETE FROM account_login_failures WHERE account_id = $1 AND failed_at <= $2")
            .bind(id)
            .bind(since)
            .execute(db)
            .await?;
    }
    if !ok || failures >= MAX_FAILURES || disabled_at.is_some() {
        let reason = if !ok {
            "password"
        } else if disabled_at.is_some() {
            "disabled"
        } else {
            "throttled"
        };
        audit::record(
            db,
            "accounts",
            "login.refused",
            Some(&id.to_string()),
            serde_json::json!({ "reason": reason }),
        )
        .await?;
        return Err(AccountsError::LoginRefused);
    }

    let token = token::generate().map_err(|_| AccountsError::Rng)?;
    let digest = token::digest(&token).ok_or(AccountsError::Rng)?;
    let expires_at = OffsetDateTime::now_utc() + SESSION_TTL;
    sqlx::query(
        "INSERT INTO account_sessions (token_sha256, account_id, expires_at) VALUES ($1, $2, $3)",
    )
    .bind(&digest[..])
    .bind(id)
    .bind(expires_at)
    .execute(db)
    .await?;
    audit::record(
        db,
        "accounts",
        "session.created",
        Some(&id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    Ok(NewSession { token, expires_at })
}

/// Resolve a bearer token to an enabled account. `None` for anything that is
/// not a live session of an enabled account.
pub async fn authenticate(db: &PgPool, token: &str) -> Result<Option<Uuid>, sqlx::Error> {
    let Some(digest) = token::digest(token) else {
        return Ok(None);
    };
    sqlx::query_scalar(
        "SELECT s.account_id FROM account_sessions s JOIN accounts a ON a.id = s.account_id \
         WHERE s.token_sha256 = $1 AND s.revoked_at IS NULL AND s.expires_at > now() \
           AND a.disabled_at IS NULL",
    )
    .bind(&digest[..])
    .fetch_optional(db)
    .await
}

/// Revoke one session by its token. Idempotent.
pub async fn logout(db: &PgPool, token: &str) -> Result<(), sqlx::Error> {
    if let Some(digest) = token::digest(token) {
        sqlx::query(
            "UPDATE account_sessions SET revoked_at = coalesce(revoked_at, now()) \
             WHERE token_sha256 = $1",
        )
        .bind(&digest[..])
        .execute(db)
        .await?;
    }
    Ok(())
}
