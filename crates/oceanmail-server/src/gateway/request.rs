//! The request of an exchange (gateway API 0.1, section 4.1).

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use time::{Date, Duration, Month, OffsetDateTime};
use uuid::Uuid;

use crate::keys::record::{b64, unb64};
use crate::stations::ca::hex;

/// Most entries in one request, and in one answer (`exchange_max_entries`).
pub const MAX_ENTRIES: usize = 500;
/// Longest message ID.
const MAX_MSG_ID: usize = 256;

/// The first 16 bytes of a SHA-256: an item ID or a content ID. 32 lowercase
/// hex digits in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 16]);

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let digits = text.as_bytes();
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let mut bytes = [0; 16];
        let ok = digits.len() == 32
            && bytes.iter_mut().zip(digits.chunks(2)).all(|(byte, two)| {
                match (digit(two[0]), digit(two[1])) {
                    (Some(high), Some(low)) => {
                        *byte = high << 4 | low;
                        true
                    }
                    _ => false,
                }
            });
        ok.then_some(Self(bytes))
            .ok_or_else(|| de::Error::custom("not 32 lowercase hex digits"))
    }
}

/// Bytes, base64url in JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob(pub Vec<u8>);

impl Serialize for Blob {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(&self.0))
    }
}

impl<'de> Deserialize<'de> for Blob {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        unb64(&String::deserialize(d)?)
            .map(Self)
            .ok_or_else(|| de::Error::custom("not base64url"))
    }
}

/// A byte count or sequence number: what the database can hold.
fn count<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let n = i64::deserialize(d)?;
    (n >= 0)
        .then_some(n)
        .ok_or_else(|| de::Error::custom("negative"))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Exchange {
    /// New for each exchange, the same when it is sent again.
    pub exchange_id: Uuid,
    /// The last answer this Station stored, by its `next_cursor`.
    pub ack_cursor: Option<String>,
    #[serde(deserialize_with = "count")]
    pub directory_version: i64,
    /// The accounts the Station has grants for, as it knows. The Wharf goes
    /// by its own grants, so this only has to have the right shape.
    pub accounts: Vec<Uuid>,
    pub confirmations: Vec<Confirmation>,
    pub deletes: Vec<Delete>,
    pub flags: Vec<Flag>,
    pub usage: Vec<Usage>,
    pub relay: Vec<Relay>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confirmed {
    DestinationStationStored,
}

/// The Station holds a message for an account, complete.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Confirmation {
    pub content_id: Fingerprint,
    pub item_id: Fingerprint,
    pub msg_id: String,
    pub status: Confirmed,
    pub account: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub receipt: Blob,
}

/// A user deleted a message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Delete {
    pub delete_id: Uuid,
    pub account: Uuid,
    pub msg_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// A user read or starred a message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Flag {
    pub flag_id: Uuid,
    pub account: Uuid,
    pub msg_id: String,
    pub seen: bool,
    pub flagged: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// Radio bytes of an account in a period so far. The highest `seq` holds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub account: Uuid,
    /// A month, `2026-12`.
    pub period: String,
    #[serde(deserialize_with = "count")]
    pub seq: i64,
    #[serde(deserialize_with = "count")]
    pub radio_send_bytes: i64,
    #[serde(deserialize_with = "count")]
    pub radio_receive_bytes: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayState {
    Held,
    DeletedUnconfirmed,
}

/// An item the Station carries toward the Wharf.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Relay {
    pub item_id: Fingerprint,
    pub state: RelayState,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

fn is_period(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 7
        && b.starts_with(b"20")
        && b[4] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || c.is_ascii_digit())
        && ("01"..="12").contains(&&text[5..])
}

impl Usage {
    /// The first day of the period and of the one after it. `None` only for
    /// a period [`Exchange::check`] refuses.
    pub fn days(&self) -> Option<(Date, Date)> {
        let (year, month) = self.period.split_once('-')?;
        let year: i32 = year.parse().ok()?;
        let month = Month::try_from(month.parse::<u8>().ok()?).ok()?;
        let start = Date::from_calendar_date(year, month, 1).ok()?;
        let next = start.checked_add(Duration::days(month.length(year).into()))?;
        Some((start, next))
    }
}

impl Exchange {
    /// What the JSON's shape does not say. The answer is for people.
    pub fn check(&self) -> Result<(), String> {
        let entries = self.confirmations.len()
            + self.deletes.len()
            + self.flags.len()
            + self.usage.len()
            + self.relay.len();
        if entries > MAX_ENTRIES || self.accounts.len() > MAX_ENTRIES {
            return Err(format!("send at most {MAX_ENTRIES} entries"));
        }
        let mut msg_ids = (self.confirmations.iter().map(|e| &e.msg_id))
            .chain(self.deletes.iter().map(|e| &e.msg_id))
            .chain(self.flags.iter().map(|e| &e.msg_id));
        if !msg_ids
            .all(|id| (1..=MAX_MSG_ID).contains(&id.len()) && !id.chars().any(char::is_control))
        {
            return Err("bad msg_id".into());
        }
        if !self.usage.iter().all(|e| is_period(&e.period)) {
            return Err("a period is a month, like 2026-12".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_is_32_lowercase_hex_digits() {
        let text = "\"00ff10abcdef0123456789abcdef0123\"";
        let id: Fingerprint = serde_json::from_str(text).unwrap();
        assert_eq!(id.0[..4], [0, 0xff, 0x10, 0xab]);
        assert_eq!(serde_json::to_string(&id).unwrap(), text);
        for bad in [
            "",
            "00",
            "00FF10abcdef0123456789abcdef0123",
            "00ff10abcdef0123456789abcdef012g",
            "00ff10abcdef0123456789abcdef01234",
            "é0ff10abcdef0123456789abcdef0123",
        ] {
            let json = serde_json::to_string(bad).unwrap();
            assert!(serde_json::from_str::<Fingerprint>(&json).is_err(), "{bad}");
        }
    }

    #[test]
    fn periods() {
        for ok in ["2026-01", "2026-12"] {
            assert!(is_period(ok), "{ok}");
        }
        for bad in [
            "", "2026", "2026-00", "2026-13", "2026-1", "2026-012", "26-12-1", "2026-é", "1026-01",
        ] {
            assert!(!is_period(bad), "{bad}");
        }
    }
}
