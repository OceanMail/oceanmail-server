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
/// Failed logins allowed per account within `THROTTLE_WINDOW`. Wrong codes or
/// current passwords on signed-in account routes count toward the same limit.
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
    /// Password was right but the account requires a TOTP code.
    #[error("second factor required")]
    MfaRequired,
    #[error("TOTP is already enabled")]
    TotpAlreadyEnabled,
    #[error("TOTP is not enabled")]
    TotpNotEnabled,
    #[error("code is wrong or already used")]
    BadCode,
    /// Too many failed attempts on this account within `THROTTLE_WINDOW`.
    #[error("too many failed attempts")]
    Throttled,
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
pub async fn login(
    db: &PgPool,
    name: &str,
    pw: &str,
    totp_code: Option<&str>,
) -> Result<NewSession, AccountsError> {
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

    // Record this attempt as a failure before verifying (see
    // `record_attempt`). A successful attempt removes its row below; an
    // interrupted one stays counted (fail closed).
    let (attempt_at, failures) = record_attempt(db, id).await?;

    let ok = tokio::task::spawn_blocking(move || password::verify(&pw_owned, &phc))
        .await
        .map_err(|_| AccountsError::Join)?;

    if ok {
        sqlx::query(
            "DELETE FROM account_login_failures WHERE ctid = (SELECT ctid FROM \
             account_login_failures WHERE account_id = $1 AND failed_at = $2 LIMIT 1)",
        )
        .bind(id)
        .bind(attempt_at)
        .execute(db)
        .await?;
    } else {
        // Failures older than the window no longer count; drop them.
        let since = OffsetDateTime::now_utc() - THROTTLE_WINDOW;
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

    // Second factor, when enabled. A wrong code counts as a failed login.
    match check_totp_for_login(db, id, totp_code).await? {
        TotpCheck::NotEnabled | TotpCheck::Ok => {}
        TotpCheck::Missing => {
            audit::record(
                db,
                "accounts",
                "login.mfa_required",
                Some(&id.to_string()),
                serde_json::json!({}),
            )
            .await?;
            return Err(AccountsError::MfaRequired);
        }
        TotpCheck::Wrong => {
            sqlx::query("INSERT INTO account_login_failures (account_id) VALUES ($1)")
                .bind(id)
                .execute(db)
                .await?;
            audit::record(
                db,
                "accounts",
                "login.refused",
                Some(&id.to_string()),
                serde_json::json!({ "reason": "totp" }),
            )
            .await?;
            return Err(AccountsError::LoginRefused);
        }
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

/// Record one attempt on `account_id` as a failure and return its timestamp
/// with the number of failures recorded before it in `THROTTLE_WINDOW`.
///
/// The count and the insert run in one transaction under a per-account
/// advisory lock, so concurrent attempts on one account are numbered one
/// after another: in a burst, exactly the first `MAX_FAILURES` see fewer
/// than `MAX_FAILURES` failures before them. Without the lock, every insert
/// of a burst could land before any count, and every attempt would be
/// throttled (Forgejo server #30). Attempts on other accounts are not held up.
async fn record_attempt(
    db: &PgPool,
    account_id: Uuid,
) -> Result<(OffsetDateTime, i64), sqlx::Error> {
    let since = OffsetDateTime::now_utc() - THROTTLE_WINDOW;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(ATTEMPT_LOCK_CLASS)
        .bind(account_id.to_string())
        .execute(&mut *tx)
        .await?;
    let failures: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM account_login_failures WHERE account_id = $1 AND failed_at > $2",
    )
    .bind(account_id)
    .bind(since)
    .fetch_one(&mut *tx)
    .await?;
    // `clock_timestamp()`, not the transaction's start time: an attempt that
    // waited for the lock is dated after the ones it waited for.
    let attempt_at: OffsetDateTime = sqlx::query_scalar(
        "INSERT INTO account_login_failures (account_id, failed_at) \
         VALUES ($1, clock_timestamp()) RETURNING failed_at",
    )
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((attempt_at, failures))
}

/// First key of the advisory lock `record_attempt` takes; the second is
/// `hashtext` of the account id as text. A hash collision only makes two
/// accounts wait for each other. Public for tests.
pub const ATTEMPT_LOCK_CLASS: i32 = 0x4f4d_4131; // "OMA1"

/// Start a re-check on a signed-in route (`action`): record the attempt as a
/// failure before anything is checked, as `login` does (`record_attempt`),
/// so exactly `MAX_FAILURES` wrong answers are checked per window however
/// many arrive at once.
/// While the account is throttled the attempt is removed again and refused
/// before any code is spent or password hashed. Returns the attempt's
/// timestamp for `reauth_release`; an attempt that is neither released nor
/// refused (an error part-way) stays counted, failing closed.
async fn reauth_begin(
    db: &PgPool,
    account_id: Uuid,
    action: &str,
) -> Result<OffsetDateTime, AccountsError> {
    let (attempt_at, failures) = record_attempt(db, account_id).await?;
    if failures < MAX_FAILURES {
        return Ok(attempt_at);
    }
    reauth_release(db, account_id, attempt_at).await?;
    reauth_refused(db, account_id, action, "throttled").await?;
    Err(AccountsError::Throttled)
}

/// Remove an attempt recorded by `reauth_begin` that did not fail: the code
/// or password was right, or nothing was checked.
async fn reauth_release(
    db: &PgPool,
    account_id: Uuid,
    attempt_at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM account_login_failures WHERE ctid = (SELECT ctid FROM \
         account_login_failures WHERE account_id = $1 AND failed_at = $2 LIMIT 1)",
    )
    .bind(account_id)
    .bind(attempt_at)
    .execute(db)
    .await?;
    Ok(())
}

async fn reauth_refused(
    db: &PgPool,
    account_id: Uuid,
    action: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    audit::record(
        db,
        "accounts",
        "reauth.refused",
        Some(&account_id.to_string()),
        serde_json::json!({ "action": action, "reason": reason }),
    )
    .await?;
    Ok(())
}

enum TotpCheck {
    NotEnabled,
    Missing,
    Wrong,
    Ok,
}

async fn check_totp_for_login(
    db: &PgPool,
    account_id: Uuid,
    code: Option<&str>,
) -> Result<TotpCheck, sqlx::Error> {
    let row: Option<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT secret, last_used_step FROM account_totp \
         WHERE account_id = $1 AND confirmed_at IS NOT NULL",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    let Some((secret, last)) = row else {
        return Ok(TotpCheck::NotEnabled);
    };
    let Some(code) = code else {
        return Ok(TotpCheck::Missing);
    };
    if let Some(normalized) = super::recovery::normalize(code) {
        return use_recovery_code(db, account_id, &normalized).await;
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let Some(step) = super::totp::verify(&secret, code, now, last) else {
        return Ok(TotpCheck::Wrong);
    };
    // Compare-and-set so two concurrent logins cannot both use one code.
    let n = sqlx::query(
        "UPDATE account_totp SET last_used_step = $2 \
         WHERE account_id = $1 AND last_used_step < $2",
    )
    .bind(account_id)
    .bind(step)
    .execute(db)
    .await?
    .rows_affected();
    Ok(if n == 1 {
        TotpCheck::Ok
    } else {
        TotpCheck::Wrong
    })
}

/// Spend one recovery code. The `used_at IS NULL` guard makes each code
/// single-use even under concurrent logins.
async fn use_recovery_code(
    db: &PgPool,
    account_id: Uuid,
    normalized: &str,
) -> Result<TotpCheck, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE account_recovery_codes SET used_at = now() \
         WHERE account_id = $1 AND code_sha256 = $2 AND used_at IS NULL",
    )
    .bind(account_id)
    .bind(&super::recovery::digest(normalized)[..])
    .execute(db)
    .await?
    .rows_affected();
    if n != 1 {
        return Ok(TotpCheck::Wrong);
    }
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM account_recovery_codes \
         WHERE account_id = $1 AND used_at IS NULL",
    )
    .bind(account_id)
    .fetch_one(db)
    .await?;
    audit::record(
        db,
        "accounts",
        "totp.recovery_code_used",
        Some(&account_id.to_string()),
        serde_json::json!({ "remaining": remaining }),
    )
    .await?;
    Ok(TotpCheck::Ok)
}

/// Replace all recovery codes of an account with fresh ones.
async fn store_new_recovery_codes(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<String>, AccountsError> {
    let mut tx = db.begin().await?;
    let codes = replace_recovery_codes(&mut tx, account_id).await?;
    tx.commit().await?;
    Ok(codes)
}

/// Replace an account's recovery codes inside the caller's transaction.
async fn replace_recovery_codes(
    tx: &mut sqlx::PgConnection,
    account_id: Uuid,
) -> Result<Vec<String>, AccountsError> {
    let codes = super::recovery::generate().map_err(|_| AccountsError::Rng)?;
    sqlx::query("DELETE FROM account_recovery_codes WHERE account_id = $1")
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    for code in &codes {
        let normalized = super::recovery::normalize(code).ok_or(AccountsError::Rng)?;
        sqlx::query("INSERT INTO account_recovery_codes (account_id, code_sha256) VALUES ($1, $2)")
            .bind(account_id)
            .bind(&super::recovery::digest(&normalized)[..])
            .execute(&mut *tx)
            .await?;
    }
    Ok(codes)
}

/// New recovery codes (the old ones stop working); needs a current TOTP
/// code or an unused recovery code.
pub async fn regenerate_recovery_codes(
    db: &PgPool,
    account_id: Uuid,
    code: &str,
) -> Result<Vec<String>, AccountsError> {
    const ACTION: &str = "recovery_codes_regenerate";
    let attempt_at = reauth_begin(db, account_id, ACTION).await?;
    match check_totp_for_login(db, account_id, Some(code)).await? {
        TotpCheck::NotEnabled => {
            reauth_release(db, account_id, attempt_at).await?;
            return Err(AccountsError::TotpNotEnabled);
        }
        TotpCheck::Ok => reauth_release(db, account_id, attempt_at).await?,
        TotpCheck::Missing | TotpCheck::Wrong => {
            reauth_refused(db, account_id, ACTION, "code").await?;
            return Err(AccountsError::BadCode);
        }
    }
    let codes = store_new_recovery_codes(db, account_id).await?;
    audit::record(
        db,
        "accounts",
        "totp.recovery_codes_regenerated",
        Some(&account_id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    Ok(codes)
}

pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

/// Start (or restart) TOTP enrollment. Refused if TOTP is already active.
pub async fn totp_enroll(db: &PgPool, account_id: Uuid) -> Result<TotpEnrollment, AccountsError> {
    let account = get(db, account_id).await?;
    let secret = super::totp::generate_secret().map_err(|_| AccountsError::Rng)?;
    let n = sqlx::query(
        "INSERT INTO account_totp (account_id, secret) VALUES ($1, $2) \
         ON CONFLICT (account_id) DO UPDATE SET secret = EXCLUDED.secret, \
           last_used_step = 0, created_at = now() \
         WHERE account_totp.confirmed_at IS NULL",
    )
    .bind(account_id)
    .bind(&secret[..])
    .execute(db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(AccountsError::TotpAlreadyEnabled);
    }
    Ok(TotpEnrollment {
        secret_base32: super::totp::base32(&secret),
        otpauth_uri: super::totp::otpauth_uri("OceanMail", &account.name, &secret),
    })
}

/// Finish enrollment by proving the authenticator works. Returns the
/// account's recovery codes, shown to the person once.
pub async fn totp_confirm(
    db: &PgPool,
    account_id: Uuid,
    code: &str,
) -> Result<Vec<String>, AccountsError> {
    let row: Option<(Vec<u8>, i64, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT secret, last_used_step, confirmed_at FROM account_totp WHERE account_id = $1",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    let (secret, last, confirmed) = row.ok_or(AccountsError::TotpNotEnabled)?;
    if confirmed.is_some() {
        return Err(AccountsError::TotpAlreadyEnabled);
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let step = super::totp::verify(&secret, code, now, last).ok_or(AccountsError::BadCode)?;
    // Compare-and-set: only one confirmation can switch TOTP on and use this
    // step, and only for the secret the code was checked against (a restarted
    // enrollment replaces it). The codes and the switch commit together or
    // not at all.
    let mut tx = db.begin().await?;
    let n = sqlx::query(
        "UPDATE account_totp SET confirmed_at = now(), last_used_step = $2 \
         WHERE account_id = $1 AND confirmed_at IS NULL AND last_used_step = $3 AND secret = $4",
    )
    .bind(account_id)
    .bind(step)
    .bind(last)
    .bind(&secret)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        // Lost the race: another confirmation won, or enrollment restarted
        // with a new secret that this code was not made for.
        let confirmed: Option<Option<OffsetDateTime>> =
            sqlx::query_scalar("SELECT confirmed_at FROM account_totp WHERE account_id = $1")
                .bind(account_id)
                .fetch_optional(&mut *tx)
                .await?;
        return Err(match confirmed {
            Some(Some(_)) => AccountsError::TotpAlreadyEnabled,
            _ => AccountsError::BadCode,
        });
    }
    let codes = replace_recovery_codes(&mut tx, account_id).await?;
    audit::record(
        &mut *tx,
        "accounts",
        "totp.enabled",
        Some(&account_id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(codes)
}

/// Turn TOTP off; needs a current code or a recovery code. Recovery codes
/// go with it (foreign-key cascade).
pub async fn totp_disable(db: &PgPool, account_id: Uuid, code: &str) -> Result<(), AccountsError> {
    const ACTION: &str = "totp_disable";
    let attempt_at = reauth_begin(db, account_id, ACTION).await?;
    match check_totp_for_login(db, account_id, Some(code)).await? {
        TotpCheck::NotEnabled => {
            reauth_release(db, account_id, attempt_at).await?;
            return Err(AccountsError::TotpNotEnabled);
        }
        TotpCheck::Ok => reauth_release(db, account_id, attempt_at).await?,
        TotpCheck::Missing | TotpCheck::Wrong => {
            reauth_refused(db, account_id, ACTION, "code").await?;
            return Err(AccountsError::BadCode);
        }
    }
    sqlx::query("DELETE FROM account_totp WHERE account_id = $1")
        .bind(account_id)
        .execute(db)
        .await?;
    audit::record(
        db,
        "accounts",
        "totp.disabled",
        Some(&account_id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    Ok(())
}

/// Change the password after checking the current one. Revokes every other
/// session of the account; `keep_token` (the caller's session) survives.
pub async fn change_password(
    db: &PgPool,
    account_id: Uuid,
    current: &str,
    new: &str,
    keep_token: &str,
) -> Result<(), AccountsError> {
    const ACTION: &str = "password_change";
    password::check_policy(new)?;
    let attempt_at = reauth_begin(db, account_id, ACTION).await?;
    let phc: Option<String> =
        sqlx::query_scalar("SELECT phc FROM account_passwords WHERE account_id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?;
    let Some(phc) = phc else {
        reauth_release(db, account_id, attempt_at).await?;
        return Err(AccountsError::NotFound);
    };
    let (cur, new_owned) = (current.to_owned(), new.to_owned());
    let (ok, new_phc) = tokio::task::spawn_blocking(move || {
        let ok = password::verify(&cur, &phc);
        (ok, ok.then(|| password::hash(&new_owned)))
    })
    .await
    .map_err(|_| AccountsError::Join)?;
    if !ok {
        reauth_refused(db, account_id, ACTION, "password").await?;
        return Err(AccountsError::LoginRefused);
    }
    reauth_release(db, account_id, attempt_at).await?;
    let new_phc = new_phc.ok_or(AccountsError::Join)??;
    let keep = token::digest(keep_token)
        .map(|d| d.to_vec())
        .unwrap_or_default();
    let mut tx = db.begin().await?;
    sqlx::query("UPDATE account_passwords SET phc = $2, updated_at = now() WHERE account_id = $1")
        .bind(account_id)
        .bind(&new_phc)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE account_sessions SET revoked_at = now() \
         WHERE account_id = $1 AND revoked_at IS NULL AND token_sha256 <> $2",
    )
    .bind(account_id)
    .bind(&keep)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "accounts",
        "password.changed",
        Some(&account_id.to_string()),
        serde_json::json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
