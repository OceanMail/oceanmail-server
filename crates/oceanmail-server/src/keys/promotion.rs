//! Band 1 promotion records (ADR-008, ADR-009; owner decision on server #3,
//! 2026-12-21).
//!
//! A Harbormaster Operator asks for an urgent public update to be carried in
//! Band 1. The Wharf signs a **promotion record** with its directory key, the
//! key Stations already trust for the key directory, under its own signing
//! context ([`signer::PROMOTION_CONTEXT`]). A Station verifies it offline and
//! refuses expired, replayed, unsigned or wrong-scope records. A promotion only
//! ever moves an item to Band 1 under the normal Band 1 cap: never to Band 0
//! Emergency, never to the route-establishment exception. The record has no
//! band field, and an unknown field makes it invalid.
//!
//! This module is the reference for the Station's checks. Contract:
//! `docs/BAND1_PROMOTION.md`; fixtures: `docs/fixtures/promotion/`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::record::{b64, unb64};
use super::signer;

pub const PROMOTION_FORMAT: &str = "oceanmail-band1-promotion";
pub const PROMOTION_VERSION: u32 = 1;
/// Longest a record may be valid, from `issued_at` to `expires_at`. Named
/// default, a lab placeholder until the owner sets it.
pub const MAX_PROMOTION_LIFETIME: Duration = Duration::hours(24);
/// Clock difference a Station allows before `issued_at`. Named default.
pub const CLOCK_SKEW: Duration = Duration::minutes(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionKind {
    /// Carry the item in Band 1 until `expires_at`.
    Promotion,
    /// Cancel the promotion with the same `promotion_id`.
    Withdrawal,
}

/// Which Stations a record is for: the whole Grid, or the call signs listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub grid: bool,
    pub call_signs: Vec<String>,
}

impl Scope {
    pub fn covers(&self, call_sign: &str) -> bool {
        self.grid || self.call_signs.iter().any(|c| c == call_sign)
    }

    /// Exactly one of the two forms: `grid` with no list, or a non-empty list.
    fn well_formed(&self) -> bool {
        if self.grid {
            self.call_signs.is_empty()
        } else {
            !self.call_signs.is_empty() && self.call_signs.iter().all(|c| !c.is_empty())
        }
    }
}

/// The signed content. Readers verify the bytes as received and never
/// re-serialize them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Promotion {
    pub format: String,
    pub v: u32,
    pub kind: PromotionKind,
    /// Unique per promotion; a withdrawal carries the id it cancels.
    pub promotion_id: Uuid,
    /// OCP fingerprint of the public update (first 16 bytes of SHA-256 of the
    /// item as sent), lowercase hex. Public items are not sealed, so it is
    /// stable.
    pub item_id: String,
    pub item_size: u64,
    pub scope: Scope,
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub directory_key_id: String,
}

/// A record as carried: signed bytes and signature, both base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPromotion {
    pub record: String,
    pub signature: String,
    pub directory_key_id: String,
}

/// Why a Station refuses a record. Every refusal leaves the item where it was
/// (Band 3 for ordinary shared data).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("signed by another directory key")]
    WrongDirectoryKey,
    #[error("record or signature is not valid base64url")]
    Encoding,
    #[error("signature does not verify")]
    BadSignature,
    #[error("not a v1 Band 1 promotion record")]
    Format,
    #[error("validity is empty or longer than the maximum")]
    Lifetime,
    #[error("issued in the future")]
    NotYetValid,
    #[error("expired")]
    Expired,
    #[error("this Station is not in its scope")]
    WrongScope,
    #[error("already seen")]
    Replayed,
    #[error("withdrawn")]
    Withdrawn,
}

impl Refusal {
    /// The name used in the fixtures and in Station logs.
    pub fn code(self) -> &'static str {
        match self {
            Self::WrongDirectoryKey => "wrong_directory_key",
            Self::Encoding => "encoding",
            Self::BadSignature => "bad_signature",
            Self::Format => "format",
            Self::Lifetime => "lifetime",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::WrongScope => "wrong_scope",
            Self::Replayed => "replayed",
            Self::Withdrawn => "withdrawn",
        }
    }
}

pub(crate) fn is_item_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl SignedPromotion {
    /// Encode and sign `p` with the directory key.
    pub fn sign(p: &Promotion, signer: &signer::DirectorySigner) -> Self {
        let bytes = serde_json::to_vec(p).expect("promotion serializes");
        Self {
            record: b64(&bytes),
            signature: b64(&signer.sign_in(signer::PROMOTION_CONTEXT, &bytes)),
            directory_key_id: signer.key_id(),
        }
    }

    /// Key, signature and shape checks; no clock, scope or replay check.
    pub fn verify(&self, directory_public_key: &[u8]) -> Result<Promotion, Refusal> {
        if self.directory_key_id != signer::key_id(directory_public_key) {
            return Err(Refusal::WrongDirectoryKey);
        }
        let bytes = unb64(&self.record).ok_or(Refusal::Encoding)?;
        let sig = unb64(&self.signature).ok_or(Refusal::Encoding)?;
        if !signer::verify_in(
            signer::PROMOTION_CONTEXT,
            directory_public_key,
            &bytes,
            &sig,
        ) {
            return Err(Refusal::BadSignature);
        }
        let p: Promotion = serde_json::from_slice(&bytes).map_err(|_| Refusal::Format)?;
        if p.format != PROMOTION_FORMAT
            || p.v != PROMOTION_VERSION
            || p.directory_key_id != self.directory_key_id
            || !is_item_id(&p.item_id)
            || p.item_size == 0
            || !p.scope.well_formed()
        {
            return Err(Refusal::Format);
        }
        let life = p.expires_at - p.issued_at;
        if life <= Duration::ZERO || life > MAX_PROMOTION_LIFETIME {
            return Err(Refusal::Lifetime);
        }
        Ok(p)
    }
}

impl Promotion {
    /// Clock and scope checks for the Station `call_sign` at `now`.
    pub fn check(&self, call_sign: &str, now: OffsetDateTime) -> Result<(), Refusal> {
        if now + CLOCK_SKEW < self.issued_at {
            return Err(Refusal::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(Refusal::Expired);
        }
        if !self.scope.covers(call_sign) {
            return Err(Refusal::WrongScope);
        }
        Ok(())
    }
}

/// What a Station does with an accepted record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// Carry `item_id` in Band 1, under the normal Band 1 cap, until
    /// `until`. There is no other band a promotion can give.
    Band1 {
        item_id: String,
        until: OffsetDateTime,
    },
    /// Stop carrying `promotion_id`'s item in Band 1; it goes back to Band 3.
    Withdrawn { promotion_id: Uuid },
}

/// The ids a Station has acted on, kept until their records expire, so the
/// same record (or another with the same id) is never acted on twice.
///
/// This reference keeps them in memory. A Station must keep them **durably**
/// and write an entry before it acts on the record, so a restart never lets a
/// withdrawn promotion back in (`docs/BAND1_PROMOTION.md`, step 7).
#[derive(Debug, Default)]
pub struct ReplayGuard {
    seen: HashMap<Uuid, (PromotionKind, OffsetDateTime)>,
}

impl ReplayGuard {
    /// The whole Station-side check for one record: verify, check the clock and
    /// scope, then refuse an id already acted on.
    pub fn admit(
        &mut self,
        signed: &SignedPromotion,
        directory_public_key: &[u8],
        call_sign: &str,
        now: OffsetDateTime,
    ) -> Result<Admitted, Refusal> {
        let p = signed.verify(directory_public_key)?;
        p.check(call_sign, now)?;
        // An id can be forgotten once its record could no longer pass `check`.
        self.seen.retain(|_, (_, expires)| *expires > now);
        // Keep an id as long as any record for it could still pass `check`.
        // A promotion it cancels was issued no later than the withdrawal, so
        // it expires by the withdrawal's `issued_at` plus the longest
        // lifetime: keeping a withdrawn id that long blocks the promotion even
        // when it arrives after the withdrawal and the withdrawal's own expiry
        // is shorter.
        let mut keep = p.expires_at;
        if p.kind == PromotionKind::Withdrawal {
            keep = keep.max(p.issued_at + MAX_PROMOTION_LIFETIME);
        }
        if let Some((_, e)) = self.seen.get(&p.promotion_id) {
            keep = keep.max(*e);
        }
        match (p.kind, self.seen.get(&p.promotion_id).map(|(k, _)| *k)) {
            (PromotionKind::Promotion, None) => {
                self.seen
                    .insert(p.promotion_id, (PromotionKind::Promotion, keep));
                Ok(Admitted::Band1 {
                    item_id: p.item_id,
                    until: p.expires_at,
                })
            }
            (PromotionKind::Promotion, Some(PromotionKind::Withdrawal)) => Err(Refusal::Withdrawn),
            (PromotionKind::Promotion, Some(PromotionKind::Promotion)) => Err(Refusal::Replayed),
            (PromotionKind::Withdrawal, Some(PromotionKind::Withdrawal)) => Err(Refusal::Replayed),
            // A withdrawal is acted on whether or not the promotion was seen,
            // so a promotion arriving after it is refused.
            (PromotionKind::Withdrawal, _) => {
                self.seen
                    .insert(p.promotion_id, (PromotionKind::Withdrawal, keep));
                Ok(Admitted::Withdrawn {
                    promotion_id: p.promotion_id,
                })
            }
        }
    }
}

pub mod issue;

#[cfg(test)]
mod fixtures;
