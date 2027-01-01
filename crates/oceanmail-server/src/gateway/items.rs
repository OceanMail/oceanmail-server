//! Mail that Stations push to the Wharf (gateway API 0.1, section 5.2):
//! `PUT` and `HEAD /v0/station/items/{item_id}`, and the Wharf's public keys
//! that Stations need for it, `GET /v0/station/wharf-keys`.
//!
//! An item is a sealed OMail object. Any Station may carry it here; what
//! counts is who signed it. That is the **origin Station**, by the signing
//! key in its current key record, and the sender must have an active grant
//! there. The message is then queued for mailcow ([`outbound`]) under the
//! sender's public address, in one transaction with the row that remembers
//! the item and its receipt. So `wharf_stored` says what it means: the Wharf
//! holds the message, and nothing of its delivery.
//!
//! The origin Station is told why an item is refused. Any other Station is
//! told only that it is, because the sender is sealed from it.
//!
//! Not here: budgets and blocks (Harbormaster), a copy in the sender's Sent
//! folder, and full copies of mail that goes from ship to ship by radio.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::headers::to_public;
use super::log::{self, Notice, Status};
use super::request::{Blob, Fingerprint, Relay, RelayState};
use crate::accounts::names::AccountName;
use crate::audit;
use crate::keys::WharfKeys;
use crate::mail::address::recipient_account;
use crate::mail::crypto::MailKey;
use crate::mail::outbound::{self, Message, OutboundError};
use crate::omail::seal::{SIGNING_KEY_ID_LABEL, SealError, Sealed, seal};
use crate::omail::{
    Address, BodyError, FormatError, Kind, MAX_MESSAGE_BYTES, MAX_RECEIPT_BYTES, Mail, Receipt,
};
use crate::stations::answer::{
    Code, RawBody, error, limit_body, rate_limited, refused, unavailable,
};
use crate::stations::api::{AuthenticatedStation, StationState};
use crate::stations::version::versioned;

/// Largest item (`item_max_bytes`).
pub const MAX_ITEM_BYTES: usize = 25 * 1024 * 1024;
/// Items opened at one time: each can take its size, its message's size and
/// the decoder's memory.
const OPEN_AT_ONCE: usize = 4;

/// What the Wharf needs to take mail from Stations.
#[derive(Debug)]
pub struct Items {
    keys: WharfKeys,
    mail_key: MailKey,
    /// An account's public address is `name@` this.
    mail_domain: String,
    opening: Semaphore,
}

impl Items {
    pub fn new(keys: WharfKeys, mail_key: MailKey, mail_domain: String) -> Self {
        Self {
            keys,
            mail_key,
            mail_domain,
            opening: Semaphore::new(OPEN_AT_ONCE),
        }
    }
}

/// Why an item is not taken. Only its origin Station hears this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The pushing Station has no signing key in the directory, so nothing
    /// it signs can be checked. The item is not at fault: an operator signs
    /// the key, and then it is taken.
    NoSigningKey,
    /// The sender has no active grant on the origin Station, or does not
    /// exist.
    NoGrant,
    /// The sender's account is disabled.
    AccountState,
    /// The message is not from who the item says.
    BadSender,
    /// A recipient on the grid that no Station has, or not an address.
    UnknownRecipient,
    /// Not addressed to this Wharf.
    NotForWharf,
    /// The item or its message cannot be read.
    BadMessage,
}

impl Reason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSigningKey => "no_signing_key",
            Self::NoGrant => "no_grant",
            Self::AccountState => "account_state",
            Self::BadSender => "bad_sender",
            Self::UnknownRecipient => "unknown_recipient",
            Self::NotForWharf => "not_for_wharf",
            Self::BadMessage => "bad_message",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("the item does not have this ID")]
    FingerprintMismatch,
    /// To the origin Station.
    #[error("{text}")]
    Refused { reason: Reason, text: String },
    /// To every other Station, whatever the reason.
    #[error("the Wharf does not accept this item")]
    NotAccepted,
    #[error("another Station's items are being opened")]
    Busy,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Outbound(OutboundError),
    #[error("the receipt could not be made: {0}")]
    Receipt(SealError),
    #[error("the item could not be opened now: {0}")]
    Open(String),
}

fn refuse(reason: Reason, text: impl Into<String>) -> PushError {
    PushError::Refused {
        reason,
        text: text.into(),
    }
}

/// What the Wharf says it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Stored {
    pub item_id: Fingerprint,
    pub status: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Sealed to the origin Station, so a relay cannot read it.
    pub receipt: Blob,
    /// Whether this push stored it.
    #[serde(skip)]
    pub first: bool,
}

/// A Station whose signing key has the ID an item names.
#[derive(Clone, sqlx::FromRow)]
struct Origin {
    id: Uuid,
    call_sign: String,
    signing_key: Vec<u8>,
    sealing_key: Vec<u8>,
}

/// The Stations whose current key record has that signing key. More than one
/// only if a Station published another's key as its own. It cannot sign with
/// it, so the sender's address then says which one is meant.
async fn origins(db: &PgPool, signer: [u8; 8]) -> Result<Vec<Origin>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.call_sign, r.signing_key, r.sealing_key \
         FROM stations s CROSS JOIN LATERAL ( \
             SELECT signing_key, sealing_key, not_after FROM station_key_records \
             WHERE station_id = s.id ORDER BY serial DESC LIMIT 1) r \
         WHERE substring(sha256($1 || r.signing_key) FROM 1 FOR 8) = $2 \
           AND r.not_after > now() AND s.disabled_at IS NULL \
           AND EXISTS (SELECT 1 FROM station_certificates c \
                       WHERE c.station_id = s.id AND c.revoked_at IS NULL \
                         AND c.not_after > now())",
    )
    .bind(SIGNING_KEY_ID_LABEL)
    .bind(&signer[..])
    .fetch_all(db)
    .await
}

/// Whether the Station's current key record has a signing key.
async fn has_signing_key(db: &PgPool, station_id: Uuid) -> Result<bool, sqlx::Error> {
    let found: Option<bool> = sqlx::query_scalar(
        "SELECT signing_key IS NOT NULL AND not_after > now() FROM station_key_records \
         WHERE station_id = $1 ORDER BY serial DESC LIMIT 1",
    )
    .bind(station_id)
    .fetch_optional(db)
    .await?;
    Ok(found.unwrap_or(false))
}

/// Takes one item that the Station `pusher` sent.
pub async fn store(
    db: &PgPool,
    items: &Arc<Items>,
    pusher: Uuid,
    item_id: Fingerprint,
    object: &[u8],
) -> Result<Stored, PushError> {
    if Sha256::digest(object)[..16] != item_id.0 {
        return Err(PushError::FingerprintMismatch);
    }
    if let Some(stored) = find(&mut *db.acquire().await?, item_id).await? {
        return Ok(stored);
    }
    let sealed = Sealed::read(Kind::Mail, object);
    let origins = match &sealed {
        Ok(sealed) => origins(db, sealed.signer()).await?,
        Err(_) => Vec::new(),
    };
    let (Ok(sealed), Some(key)) = (sealed, origins.first().map(|o| &o.signing_key)) else {
        // Nobody vouches for the item. What the pusher may hear is only
        // about itself.
        return Err(if has_signing_key(db, pusher).await? {
            PushError::NotAccepted
        } else {
            refuse(
                Reason::NoSigningKey,
                "this Station has no signing key in the key directory",
            )
        });
    };
    let key: [u8; 32] = key[..].try_into().map_err(|_| PushError::NotAccepted)?;
    let origin = |mail: &Mail| {
        let from = on_grid(mail.from.as_str(), items.keys.grid());
        from.and_then(|(_, call_sign)| origins.iter().find(|o| o.call_sign == call_sign))
    };

    let permit = items.opening.try_acquire().map_err(|_| PushError::Busy)?;
    let with = items.clone();
    let opened = tokio::task::spawn_blocking(move || open(&with, sealed, &key)).await;
    let opened = opened.map_err(|e| PushError::Open(e.to_string()))?;
    drop(permit);
    let (mail, message) = match opened {
        Ok(opened) => opened,
        Err(OpenError::NoMemory) => return Err(PushError::Open("no memory".into())),
        // The signature is good, but what it says of the sender is not
        // known, so only a pusher that holds the key is told why.
        Err(OpenError::Refused(reason, text)) => {
            return Err(if origins.iter().any(|o| o.id == pusher) {
                refuse(reason, text)
            } else {
                PushError::NotAccepted
            });
        }
        Err(OpenError::BadSignature) => return Err(PushError::NotAccepted),
    };
    let Some(origin) = origin(&mail) else {
        return Err(if origins.iter().any(|o| o.id == pusher) {
            refuse(
                Reason::BadSender,
                "the sender is not on the Station that signed this",
            )
        } else {
            PushError::NotAccepted
        });
    };
    match queue(db, items, origin, item_id, &mail, &message).await {
        Err(e @ PushError::Refused { .. }) => {
            tracing::info!(station = %origin.call_sign, error = %e, "item refused");
            Err(if origin.id == pusher {
                e
            } else {
                PushError::NotAccepted
            })
        }
        other => other,
    }
}

enum OpenError {
    BadSignature,
    Refused(Reason, String),
    NoMemory,
}

impl From<FormatError> for OpenError {
    fn from(e: FormatError) -> Self {
        Self::Refused(Reason::BadMessage, e.to_string())
    }
}

/// Slow, for a large item.
fn open(items: &Items, sealed: Sealed, key: &[u8; 32]) -> Result<(Mail, Vec<u8>), OpenError> {
    let verified = sealed.verify(key).map_err(|_| OpenError::BadSignature)?;
    if !verified.dest().eq_ignore_ascii_case(items.keys.name()) {
        let text = format!("this Wharf is {}", items.keys.name());
        return Err(OpenError::Refused(Reason::NotForWharf, text));
    }
    let plain = verified
        .open(&items.keys.sealing)
        .map_err(|e| OpenError::Refused(Reason::NotForWharf, e.to_string()))?;
    let mail = Mail::read(&plain)?;
    match mail.message(MAX_MESSAGE_BYTES) {
        Ok(message) => Ok((mail, message)),
        Err(BodyError::NoMemory) => Err(OpenError::NoMemory),
        Err(e) => Err(OpenError::Refused(Reason::BadMessage, e.to_string())),
    }
}

/// An address on the grid as its local part and call sign, both lowercase.
fn on_grid(address: &str, grid: &str) -> Option<(String, String)> {
    let address = address.to_ascii_lowercase();
    let (local, host) = address.rsplit_once('@')?;
    let call_sign = host
        .strip_suffix(&grid.to_ascii_lowercase())?
        .strip_suffix('.')?;
    (!call_sign.contains('.')).then(|| (local.to_owned(), call_sign.to_owned()))
}

/// The account name in a local part, without its `+tag`.
fn account_name(local: &str) -> Option<AccountName> {
    let base = local.split_once('+').map_or(local, |(base, _)| base);
    AccountName::for_lookup(base).ok()
}

/// Queues the message and remembers the item, or finds that it did so before.
async fn queue(
    db: &PgPool,
    items: &Items,
    origin: &Origin,
    item_id: Fingerprint,
    mail: &Mail,
    message: &[u8],
) -> Result<Stored, PushError> {
    let grid = items.keys.grid();
    let bad_sender = || refuse(Reason::BadSender, "the sender is not an account address");
    let (local, _) = on_grid(mail.from.as_str(), grid).ok_or_else(bad_sender)?;
    let name = account_name(&local).ok_or_else(bad_sender)?;
    let host = format!("{}.{grid}", origin.call_sign);
    if !mail.msg_id.station.eq_ignore_ascii_case(&host) {
        return Err(refuse(
            Reason::BadMessage,
            "the message ID names another Station",
        ));
    }

    let mut tx = db.begin().await?;
    // One at a time for one message, so the same one sent twice at once is
    // queued once.
    let msg_id = mail.msg_id.to_string();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&msg_id)
        .execute(&mut *tx)
        .await?;
    if let Some(stored) = find(&mut tx, item_id).await? {
        return Ok(stored);
    }

    // The Station before its grants, as in `gateway::exchange`.
    sqlx::query("SELECT 1 FROM stations WHERE id = $1 FOR KEY SHARE")
        .bind(origin.id)
        .execute(&mut *tx)
        .await?;
    let account_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT g.account_id FROM account_station_grants g JOIN accounts a ON a.id = g.account_id \
         WHERE g.station_id = $1 AND g.status = 'active' AND a.name = $2 FOR SHARE OF g",
    )
    .bind(origin.id)
    .bind(name.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(account_id) = account_id else {
        return Err(refuse(
            Reason::NoGrant,
            format!("{name} has no active grant on this Station"),
        ));
    };

    // Where each recipient's mail goes, and the grid addresses among them.
    let (mut to, mut known) = (Vec::new(), Vec::new());
    for address in std::iter::once(&mail.to).chain(&mail.cc) {
        let public = recipient(&mut tx, items, address).await?;
        if public != address.as_str() {
            known.push((address.as_str().to_owned(), public.clone()));
        }
        to.push(public);
    }
    let domain = &items.mail_domain;
    let own = |address: &str| {
        let account = match on_grid(address, grid) {
            Some((local, call_sign)) if call_sign == origin.call_sign => account_name(&local),
            Some(_) => None,
            None => recipient_account(address, domain),
        };
        let local = address.rsplit_once('@')?.0.to_ascii_lowercase();
        (account? == name).then(|| format!("{local}@{domain}"))
    };
    let raw = to_public(message, own, &known).map_err(|e| {
        let reason = match e {
            super::headers::HeaderError::From => Reason::BadSender,
            super::headers::HeaderError::Malformed => Reason::BadMessage,
        };
        refuse(reason, e.to_string())
    })?;

    // The same message in a new seal: a new item, and a receipt for it, but
    // the message is on its way already.
    let message_sha256 = {
        let mut h = Sha256::new();
        for address in &to {
            h.update(address.to_ascii_lowercase());
            h.update([0]);
        }
        h.update([0]);
        h.update(&raw);
        h.finalize()
    };
    let before: Option<Option<Uuid>> = sqlx::query_scalar(
        "SELECT outbound_id FROM gateway_items \
         WHERE account_id = $1 AND msg_id = $2 AND message_sha256 = $3 LIMIT 1",
    )
    .bind(account_id)
    .bind(&msg_id)
    .bind(&message_sha256[..])
    .fetch_optional(&mut *tx)
    .await?;
    let again = before.is_some();
    let outbound_id = match before {
        Some(outbound_id) => outbound_id,
        None => {
            let from = format!("{local}@{domain}");
            let message = Message {
                from: &from,
                to: &to,
                raw: &raw,
            };
            // The header can have grown by the longer addresses.
            let max = MAX_MESSAGE_BYTES + 1024 * 1024;
            let queued =
                outbound::enqueue_in(&mut tx, &items.mail_key, domain, max, account_id, message);
            Some(queued.await.map_err(|e| match e {
                OutboundError::AccountDisabled => refuse(Reason::AccountState, e.to_string()),
                OutboundError::Invalid { .. } => refuse(Reason::BadMessage, e.to_string()),
                OutboundError::Db(e) => PushError::Db(e),
                e => PushError::Outbound(e),
            })?)
        }
    };

    let at = OffsetDateTime::now_utc();
    let at = at.replace_nanosecond(0).expect("0 is a nanosecond");
    let receipt = receipt(items, origin, &host, mail, item_id, at).map_err(PushError::Receipt)?;
    sqlx::query(
        "INSERT INTO gateway_items (item_id, station_id, account_id, msg_id, message_sha256, \
             outbound_id, receipt, stored_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&item_id.0[..])
    .bind(origin.id)
    .bind(account_id)
    .bind(&msg_id)
    .bind(&message_sha256[..])
    .bind(outbound_id)
    .bind(&receipt)
    .bind(at)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut *tx,
        "gateway",
        "item.stored",
        Some(&crate::stations::ca::hex(&item_id.0)),
        serde_json::json!({
            "station": origin.call_sign,
            "outbound": outbound_id,
            "again": again,
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(Stored {
        item_id,
        status: WHARF_STORED,
        at,
        receipt: Blob(receipt),
        first: true,
    })
}

const WHARF_STORED: &str = "wharf_stored";

/// The public address of a recipient. Someone on the grid has one if their
/// account has an active grant on the Station the address names.
async fn recipient(
    conn: &mut PgConnection,
    items: &Items,
    address: &Address,
) -> Result<String, PushError> {
    let grid = items.keys.grid();
    let address = match (address, on_grid(address.as_str(), grid)) {
        (Address::Internet(address), None) => return Ok(address.clone()),
        (address, None) => address.as_str(),
        (address, Some((local, call_sign))) => {
            let name = account_name(&local);
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM account_station_grants g \
                 JOIN accounts a ON a.id = g.account_id JOIN stations s ON s.id = g.station_id \
                 WHERE a.name = $1 AND s.call_sign = $2 AND g.status = 'active' \
                   AND a.disabled_at IS NULL)",
            )
            .bind(name.as_ref().map(AccountName::as_str))
            .bind(&call_sign)
            .fetch_one(conn)
            .await?;
            if known {
                return Ok(format!("{local}@{}", items.mail_domain));
            }
            address.as_str()
        }
    };
    Err(refuse(
        Reason::UnknownRecipient,
        format!("nobody on the grid has the address {address}"),
    ))
}

fn receipt(
    items: &Items,
    origin: &Origin,
    host: &str,
    mail: &Mail,
    item_id: Fingerprint,
    at: OffsetDateTime,
) -> Result<Vec<u8>, SealError> {
    let plain = Receipt {
        msg_id: &mail.msg_id,
        item_id: item_id.0,
        issuer: items.keys.name(),
        at: at.unix_timestamp().unsigned_abs(),
    }
    .encode();
    let to = origin.sealing_key[..]
        .try_into()
        .map_err(|_| SealError::BadRecipient)?;
    let sealed = seal(Kind::Receipt, host, &plain, &items.keys.signing, &[to])?;
    if sealed.len() > MAX_RECEIPT_BYTES {
        return Err(FormatError::BadValue("receipt").into());
    }
    Ok(sealed)
}

/// What was said of the item when it was stored.
async fn find(
    conn: &mut PgConnection,
    item_id: Fingerprint,
) -> Result<Option<Stored>, sqlx::Error> {
    let row: Option<(Vec<u8>, OffsetDateTime)> =
        sqlx::query_as("SELECT receipt, stored_at FROM gateway_items WHERE item_id = $1")
            .bind(&item_id.0[..])
            .fetch_optional(conn)
            .await?;
    Ok(row.map(|(receipt, at)| Stored {
        item_id,
        status: WHARF_STORED,
        at,
        receipt: Blob(receipt),
        first: false,
    }))
}

/// Which of the items that a Station carries toward the Wharf are here.
pub(super) async fn held(
    conn: &mut PgConnection,
    relay: &[Relay],
) -> Result<Vec<Fingerprint>, sqlx::Error> {
    let ids: Vec<&[u8]> = relay
        .iter()
        .filter(|r| matches!(r.state, RelayState::Held))
        .map(|r| &r.item_id.0[..])
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let found: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT item_id FROM gateway_items WHERE item_id = ANY($1) ORDER BY item_id",
    )
    .bind(&ids)
    .fetch_all(conn)
    .await?;
    Ok(found
        .iter()
        .filter_map(|id| id[..].try_into().ok().map(Fingerprint))
        .collect())
}

/// mailcow will not take a queued message for `recipient`. If it came from a
/// Station, the sender's Stations are told.
pub(crate) async fn failed(
    conn: &mut PgConnection,
    outbound_id: Uuid,
    recipient: &str,
    reason: &str,
    code: Option<i16>,
) -> Result<(), sqlx::Error> {
    let from: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT account_id, msg_id FROM gateway_items WHERE outbound_id = $1 LIMIT 1",
    )
    .bind(outbound_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((account_id, msg_id)) = from else {
        return Ok(());
    };
    let notice = Notice {
        msg_id,
        status: Status::Amended {
            recipient: recipient.to_owned(),
            reason: reason.to_owned(),
            code: code.map(|c| c.to_string()),
            until: None,
        },
        at: OffsetDateTime::now_utc(),
    };
    log::notify(conn, account_id, &notice).await?;
    Ok(())
}

pub fn router() -> Router<StationState> {
    let router = Router::new().route("/v0/station/items/{item_id}", put(push).head(check));
    limit_body(versioned(router), MAX_ITEM_BYTES)
}

/// A control route: it needs no gateway version.
pub fn keys_router() -> Router<StationState> {
    Router::new().route("/v0/station/wharf-keys", get(wharf_keys))
}

fn item_id(text: &str) -> Option<Fingerprint> {
    serde_json::from_value(text.into()).ok()
}

fn no_item_id() -> Response {
    error(Code::Malformed, "an item ID is 32 lowercase hex digits")
}

async fn push(
    State(s): State<StationState>,
    AuthenticatedStation(station): AuthenticatedStation,
    Path(id): Path<String>,
    RawBody(object): RawBody,
) -> Response {
    let Some(items) = &s.items else {
        return unavailable();
    };
    let Some(id) = item_id(&id) else {
        return no_item_id();
    };
    match store(&s.db, items, station.station_id, id, &object).await {
        Ok(stored) => {
            let status = match stored.first {
                true => StatusCode::CREATED,
                false => StatusCode::OK,
            };
            (status, [(header::CACHE_CONTROL, "no-store")], Json(stored)).into_response()
        }
        Err(e @ PushError::FingerprintMismatch) => refused("fingerprint_mismatch", e.to_string()),
        Err(PushError::Refused { reason, text }) => refused(reason.as_str(), text),
        Err(e @ PushError::NotAccepted) => refused("not_accepted", e.to_string()),
        Err(PushError::Busy) => rate_limited("try again", std::time::Duration::from_secs(5)),
        Err(e) => {
            tracing::error!(error = %e, "item push failed");
            unavailable()
        }
    }
}

/// So that a Station can skip a push.
async fn check(
    State(s): State<StationState>,
    AuthenticatedStation(_): AuthenticatedStation,
    Path(id): Path<String>,
) -> Response {
    let Some(id) = item_id(&id) else {
        return no_item_id();
    };
    let found = async { find(&mut *s.db.acquire().await?, id).await }.await;
    match found {
        Ok(Some(_)) => {
            let mut res = StatusCode::OK.into_response();
            let stored = HeaderValue::from_static(WHARF_STORED);
            res.headers_mut().insert("oceanmail-status", stored);
            res
        }
        Ok(None) => error(Code::NotFound, "no such item here"),
        Err(e) => {
            tracing::error!(error = %e, "item look-up failed");
            unavailable()
        }
    }
}

/// The signed record of the Wharf's own keys.
async fn wharf_keys(State(s): State<StationState>, _station: AuthenticatedStation) -> Response {
    match &s.items {
        Some(items) => (
            [(header::CACHE_CONTROL, "no-cache")],
            Json(&items.keys.signed),
        )
            .into_response(),
        None => error(Code::NotFound, "this Wharf takes no mail from Stations"),
    }
}
