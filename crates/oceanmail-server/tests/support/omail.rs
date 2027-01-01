//! A Station's side of OMail objects: its keys in the key directory, mail it
//! seals for the Wharf, and the receipt it gets back.

use std::sync::Arc;

use oceanmail_server::gateway::items::Items;
use oceanmail_server::keys::{DirectorySigner, WharfKeys, record, store as keys};
use oceanmail_server::mail::crypto::MailKey;
use oceanmail_server::omail::Kind;
use oceanmail_server::omail::cbor::{self, item};
use oceanmail_server::omail::seal::{OpenKey, Sealed, SignKey, seal};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

pub const GRID: &str = "grid.test";
pub const WHARF: &str = "wharf.grid.test";
pub const DOMAIN: &str = "mail.test";

/// The Wharf's keys, and the directory that signs the Stations' keys.
pub struct Keys {
    pub directory: DirectorySigner,
    pub items: Arc<Items>,
    /// The Wharf's public keys.
    pub sealing: [u8; 32],
    pub signing: [u8; 32],
    dir: std::path::PathBuf,
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn mail_key() -> MailKey {
    MailKey::from_bytes([7; 32])
}

pub fn keys() -> Keys {
    let dir = std::env::temp_dir().join(format!("om-items-{}", Uuid::new_v4()));
    let directory = DirectorySigner::init(&dir.join("directory")).unwrap();
    let now = OffsetDateTime::now_utc();
    let wharf = WharfKeys::init(&dir.join("wharf"), WHARF, &directory, now).unwrap();
    Keys {
        directory,
        sealing: *wharf.sealing.public(),
        signing: *wharf.signing.public(),
        items: Arc::new(Items::new(wharf, mail_key(), DOMAIN.into())),
        dir,
    }
}

/// A Station's keys, made from its call sign.
pub struct Station {
    pub call_sign: String,
    pub sealing: OpenKey,
    pub signing: SignKey,
}

impl Station {
    pub fn new(call_sign: &str) -> Self {
        let secret = |what: &str| Sha256::digest(format!("{call_sign} {what}")).into();
        Self {
            call_sign: call_sign.into(),
            sealing: OpenKey::from_secret(&secret("sealing")).unwrap(),
            signing: SignKey::from_secret(&secret("signing")).unwrap(),
        }
    }

    /// Submits `signing`, and the operator signs the record.
    pub async fn publish(&self, pool: &PgPool, keys: &Keys, signing: &[u8; 32]) {
        let id: Uuid = sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1")
            .bind(&self.call_sign)
            .fetch_one(pool)
            .await
            .unwrap();
        let sealing = record::b64(self.sealing.public());
        let signing = record::b64(signing);
        let signing = Some((record::SIGNING_ALG, signing.as_str()));
        keys::submit(pool, id, record::SEALING_ALG, &sealing, signing)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        keys::sign(pool, &keys.directory, &self.call_sign, now)
            .await
            .unwrap();
    }

    pub fn address(&self, name: &str) -> String {
        format!("{name}@{}.{GRID}", self.call_sign)
    }

    /// What the receipt says, if the Wharf signed it for this Station.
    pub fn open_receipt(&self, keys: &Keys, receipt: &str) -> Vec<u8> {
        let receipt = record::unb64(receipt).unwrap();
        let sealed = Sealed::read(Kind::Receipt, &receipt).unwrap();
        let verified = sealed.verify(&keys.signing).unwrap();
        assert_eq!(verified.dest(), format!("{}.{GRID}", self.call_sign));
        verified.open(&self.sealing).unwrap().to_vec()
    }
}

/// One message, and everything in its envelope that a test may change.
#[derive(Clone)]
pub struct Letter {
    pub dest: String,
    pub msg_station: String,
    pub random: [u8; 16],
    pub from: String,
    /// The first is `to`, the others `cc`.
    pub to: Vec<String>,
    pub message: String,
}

impl Letter {
    pub fn new(from: &Station, name: &str, to: &[&str]) -> Self {
        let address = from.address(name);
        Self {
            dest: WHARF.into(),
            msg_station: format!("{}.{GRID}", from.call_sign),
            random: *b"0123456789abcdef",
            message: format!(
                "From: {address}\nTo: {}\nSubject: hi\n\nhello\n",
                to.join(", ")
            ),
            from: address,
            to: to.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    pub fn msg_id(&self) -> String {
        let random: String = self.random.iter().map(|b| format!("{b:02x}")).collect();
        format!("{random}@{}", self.msg_station)
    }

    fn encode(&self) -> Vec<u8> {
        use liblzma::stream::{Action, Check, Stream};
        let mut xz = Stream::new_easy_encoder(6, Check::Crc64).unwrap();
        let mut body = Vec::with_capacity(self.message.len() + 1024);
        xz.process_vec(self.message.as_bytes(), &mut body, Action::Finish)
            .unwrap();
        let address = |a: &str| {
            item(|o| {
                cbor::array(o, 2);
                cbor::uint(o, u64::from(!a.ends_with(GRID)));
                cbor::text(o, a);
            })
        };
        let text = |t: &str| item(|o| cbor::text(o, t));
        let msg_id = item(|o| {
            cbor::array(o, 2);
            cbor::text(o, &self.msg_station);
            cbor::bytes(o, &self.random);
        });
        let cc = item(|o| {
            cbor::array(o, self.to.len() - 1);
            o.extend(self.to[1..].iter().flat_map(|a| address(a)));
        });
        item(|o| {
            cbor::map(
                o,
                vec![
                    ("msg_id", msg_id),
                    ("created", item(|o| cbor::uint(o, 1_798_000_000))),
                    ("from", address(&self.from)),
                    ("to", address(&self.to[0])),
                    ("cc", cc),
                    ("components", item(|o| cbor::array(o, 0))),
                    ("body", item(|o| cbor::bytes(o, &body))),
                    ("compression", text("xz")),
                ],
            );
        })
    }

    /// The item, in a new seal each time, and its ID.
    pub fn seal(&self, signer: &Station, to: &[u8; 32]) -> (String, Vec<u8>) {
        let object = seal(
            Kind::Mail,
            &self.dest,
            &self.encode(),
            &signer.signing,
            &[*to],
        )
        .unwrap();
        (item_id(&object), object)
    }
}

pub fn item_id(object: &[u8]) -> String {
    let sha = Sha256::digest(object);
    sha[..16].iter().map(|b| format!("{b:02x}")).collect()
}
