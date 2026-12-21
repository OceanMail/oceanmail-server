//! At-rest encryption of the Wharf's stored mail (oceanmail-server #22,
//! ADR-019, ADR-009).
//!
//! Each account has a random 256-bit content key. It is stored only wrapped
//! (AES-256-GCM) by the Wharf mail key, which is read from an owner-only file
//! at start (`OCEANMAIL_MAIL_KEY_FILE`). The message body and the envelope
//! sender and recipient are sealed with the account's content key. Every
//! sealed value is `nonce (12 bytes) || ciphertext || tag`, and its
//! associated data binds it to its row and field, so values cannot be moved
//! between messages, accounts or columns.
//!
//! Each wrapped account key is stored with the [`MailKey::key_id`] of the
//! mail key that wrapped it (server #51), so a later rotation or a move to
//! other custody knows which key opens which row, and a row wrapped under
//! another key is refused by name instead of failing as a generic open error.
//!
//! Key custody: lab only. The Wharf mail key is a Server key on disk under
//! owner question Q25 (ADR-027 decision 3) until the HSM custody decision.
//! The never-deleted copy itself lives in mailcow (ADR-027 decision 5) and is
//! protected there by mailcow's own Dovecot `mail_crypt`.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hmac;
use uuid::Uuid;

/// Bytes in a key (AES-256).
pub const KEY_LEN: usize = 32;

/// Bytes in a mail key id (see [`MailKey::key_id`]).
pub const KEY_ID_LEN: usize = 8;

/// The fixed label the mail key id is the HMAC of (see [`MailKey::key_id`]).
/// HMAC keeps the AES-GCM key to its one role, sealing with random nonces
/// (server #114).
const KEY_ID_LABEL: &[u8] = b"oceanmail mail key id v2";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("random number generator failed")]
    Rng,
    #[error("sealed value failed authentication")]
    Open,
    #[error("wrapped under mail key {stored}, not the loaded mail key {loaded}")]
    WrongKey { stored: String, loaded: String },
}

#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error("OCEANMAIL_MAIL_KEY_FILE is not set; create one with `oceanmail-server mail-key init`")]
    NotSet,
    #[error("mail key file {path}: {source}")]
    Io { path: String, source: io::Error },
    #[error("mail key file {0} must hold exactly 64 hex digits (a 256-bit key)")]
    Format(String),
    #[error("mail key file {0} already exists; refusing to overwrite it")]
    Exists(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// The Wharf mail key that wraps every account content key. Cheap to clone.
#[derive(Clone)]
pub struct MailKey(Arc<MailKeyInner>);

struct MailKeyInner {
    key: LessSafeKey,
    id: [u8; KEY_ID_LEN],
}

impl fmt::Debug for MailKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The id is public (it is stored next to every wrapped key); the key is not.
        write!(f, "MailKey(id {})", self.key_id_hex())
    }
}

/// An account's content key, unwrapped for one operation.
pub struct ContentKey(LessSafeKey);

fn aead_key(bytes: &[u8; KEY_LEN]) -> LessSafeKey {
    // A 32-byte slice is always a valid AES-256 key.
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bytes).expect("AES-256 key length"))
}

fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| CryptoError::Rng)?;
    Ok(b)
}

fn seal(key: &LessSafeKey, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let nonce: [u8; NONCE_LEN] = random()?;
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut buf,
    )
    .map_err(|_| CryptoError::Rng)?;
    let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

fn open(key: &LessSafeKey, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
        return Err(CryptoError::Open);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::Open)?;
    let mut buf = ct.to_vec();
    let len = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| CryptoError::Open)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn aad(label: &str, ids: &[Uuid]) -> Vec<u8> {
    let mut a = Vec::with_capacity(label.len() + 16 * ids.len());
    a.extend_from_slice(label.as_bytes());
    for id in ids {
        a.extend_from_slice(id.as_bytes());
    }
    a
}

fn part_aad(label: &str, account_id: Uuid, message_id: Uuid, part: u16) -> Vec<u8> {
    let mut a = aad(label, &[account_id, message_id]);
    a.extend_from_slice(&part.to_be_bytes());
    a
}

/// Which sealed field of a stored message.
#[derive(Clone, Copy)]
pub enum Field {
    Raw,
    EnvelopeFrom,
    EnvelopeRcpt,
    /// Outbound mail (`super::outbound`): the body, the sender, one
    /// recipient (sealed with its index, see [`ContentKey::seal_part`]) and
    /// one recipient's last failure text.
    OutboundRaw,
    OutboundFrom,
    OutboundRcpt,
    OutboundDetail,
}

impl Field {
    fn label(self) -> &'static str {
        match self {
            Self::Raw => "oceanmail mail raw v1",
            Self::EnvelopeFrom => "oceanmail mail envelope_from v1",
            Self::EnvelopeRcpt => "oceanmail mail envelope_rcpt v1",
            Self::OutboundRaw => "oceanmail outbound raw v1",
            Self::OutboundFrom => "oceanmail outbound envelope_from v1",
            Self::OutboundRcpt => "oceanmail outbound rcpt v1",
            Self::OutboundDetail => "oceanmail outbound detail v1",
        }
    }
}

impl MailKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let key = aead_key(&bytes);
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &bytes), KEY_ID_LABEL);
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(&tag.as_ref()[..KEY_ID_LEN]);
        Self(Arc::new(MailKeyInner { key, id }))
    }

    /// Names this key without revealing it: the first [`KEY_ID_LEN`] bytes of
    /// HMAC-SHA256 keyed with it over a fixed label (server #114; before
    /// migration 0021 the id came from a fixed-nonce AES-GCM seal). Stored
    /// with every account key it wraps.
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.0.id
    }

    /// [`Self::key_id`] in hex, for logs and errors.
    pub fn key_id_hex(&self) -> String {
        crate::stations::ca::hex(&self.0.id)
    }

    /// Refuse a wrapped account key that a stored id says another mail key
    /// wrapped. Checked before unwrapping, so the error names both keys.
    pub fn check_key_id(&self, stored: &[u8]) -> Result<(), CryptoError> {
        if stored == self.0.id {
            Ok(())
        } else {
            Err(CryptoError::WrongKey {
                stored: crate::stations::ca::hex(stored),
                loaded: self.key_id_hex(),
            })
        }
    }

    /// Load the key from an owner-only file of 64 hex digits.
    pub fn load(path: &Path) -> Result<Self, KeyFileError> {
        let p = path.display().to_string();
        let text = crate::keyfile::read_owner_only(path, "mail key file").map_err(|source| {
            KeyFileError::Io {
                path: p.clone(),
                source,
            }
        })?;
        let hex = text.trim();
        if hex.len() != 2 * KEY_LEN || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KeyFileError::Format(p));
        }
        let mut bytes = [0u8; KEY_LEN];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
                .map_err(|_| KeyFileError::Format(p.clone()))?;
        }
        Ok(Self::from_bytes(bytes))
    }

    /// Load the key named by the configuration. Serving without one is
    /// refused (fail closed): mail is never stored unsealed.
    pub fn from_config(config: &crate::config::Config) -> Result<Self, KeyFileError> {
        match &config.mail_key_file {
            None => Err(KeyFileError::NotSet),
            Some(p) => Self::load(p),
        }
    }

    /// Write a new random key to `path` (mode 0600). Refuses to overwrite.
    pub fn init(path: &Path) -> Result<(), KeyFileError> {
        let p = path.display().to_string();
        let bytes: [u8; KEY_LEN] = random()?;
        let hex = crate::stations::ca::hex(&bytes);
        crate::keyfile::write_new(path, format!("{hex}\n").as_bytes()).map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                KeyFileError::Exists(p.clone())
            } else {
                KeyFileError::Io { path: p, source }
            }
        })
    }

    /// A new random content key for `account_id`, returned wrapped.
    pub fn new_wrapped_content_key(&self, account_id: Uuid) -> Result<Vec<u8>, CryptoError> {
        let k: [u8; KEY_LEN] = random()?;
        seal(
            &self.0.key,
            &aad("oceanmail account content key v1", &[account_id]),
            &k,
        )
    }

    /// Unwrap `account_id`'s content key.
    pub fn content_key(&self, account_id: Uuid, wrapped: &[u8]) -> Result<ContentKey, CryptoError> {
        let k = open(
            &self.0.key,
            &aad("oceanmail account content key v1", &[account_id]),
            wrapped,
        )?;
        let bytes: [u8; KEY_LEN] = k.as_slice().try_into().map_err(|_| CryptoError::Open)?;
        Ok(ContentKey(aead_key(&bytes)))
    }
}

impl ContentKey {
    pub fn seal(
        &self,
        field: Field,
        account_id: Uuid,
        message_id: Uuid,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        seal(
            &self.0,
            &aad(field.label(), &[account_id, message_id]),
            plaintext,
        )
    }

    pub fn open(
        &self,
        field: Field,
        account_id: Uuid,
        message_id: Uuid,
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        open(
            &self.0,
            &aad(field.label(), &[account_id, message_id]),
            sealed,
        )
    }

    /// [`Self::seal`] for one of several values of the same field in a
    /// message, such as one recipient: `part` is bound too, so values cannot
    /// be swapped between parts.
    pub fn seal_part(
        &self,
        field: Field,
        account_id: Uuid,
        message_id: Uuid,
        part: u16,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        seal(
            &self.0,
            &part_aad(field.label(), account_id, message_id, part),
            plaintext,
        )
    }

    pub fn open_part(
        &self,
        field: Field,
        account_id: Uuid,
        message_id: Uuid,
        part: u16,
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        open(
            &self.0,
            &part_aad(field.label(), account_id, message_id, part),
            sealed,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn round_trip_and_binding() {
        let wharf = MailKey::from_bytes([7; KEY_LEN]);
        let (a, b, m, n) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let wrapped = wharf.new_wrapped_content_key(a).unwrap();
        let ck = wharf.content_key(a, &wrapped).unwrap();
        let sealed = ck
            .seal(Field::Raw, a, m, b"Subject: hi\r\n\r\nbody")
            .unwrap();
        assert!(!sealed.windows(4).any(|w| w == b"body"));
        assert_eq!(
            ck.open(Field::Raw, a, m, &sealed).unwrap(),
            b"Subject: hi\r\n\r\nbody"
        );
        // Bound to account, message and field.
        assert!(ck.open(Field::Raw, a, n, &sealed).is_err());
        assert!(ck.open(Field::Raw, b, m, &sealed).is_err());
        assert!(ck.open(Field::EnvelopeFrom, a, m, &sealed).is_err());
        // The wrapped key is bound to its account and to the Wharf key.
        assert!(wharf.content_key(b, &wrapped).is_err());
        let other = MailKey::from_bytes([8; KEY_LEN]);
        assert!(other.content_key(a, &wrapped).is_err());
        // Tampering is detected; short input is refused.
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(ck.open(Field::Raw, a, m, &bad).is_err());
        assert!(ck.open(Field::Raw, a, m, &sealed[..10]).is_err());
        // Two seals of the same plaintext differ (random nonce).
        assert_ne!(
            sealed,
            ck.seal(Field::Raw, a, m, b"Subject: hi\r\n\r\nbody")
                .unwrap()
        );
    }

    #[test]
    fn key_id_names_the_key_and_is_checked() {
        let k = MailKey::from_bytes([7; KEY_LEN]);
        let same = MailKey::from_bytes([7; KEY_LEN]);
        let other = MailKey::from_bytes([8; KEY_LEN]);
        assert_eq!(k.key_id(), same.key_id(), "stable for one key");
        assert_ne!(k.key_id(), other.key_id());
        assert_eq!(k.key_id_hex().len(), 2 * KEY_ID_LEN);
        // The id is not a prefix of the key bytes.
        assert_ne!(&k.key_id()[..], &[7u8; KEY_ID_LEN][..]);
        assert!(k.check_key_id(&same.key_id()).is_ok());
        match k.check_key_id(&other.key_id()) {
            Err(CryptoError::WrongKey { stored, loaded }) => {
                assert_eq!(stored, other.key_id_hex());
                assert_eq!(loaded, k.key_id_hex());
            }
            r => panic!("expected WrongKey, got {r:?}"),
        }
        assert!(k.check_key_id(&[]).is_err());
        // Debug shows the id, never the key.
        assert_eq!(format!("{k:?}"), format!("MailKey(id {})", k.key_id_hex()));
    }

    /// Server #114: the id is HMAC-SHA256 keyed with the mail key over the
    /// fixed label, cut to 8 bytes. Checked against the `hmac` crate, a
    /// second implementation, so the derivation cannot drift unnoticed.
    #[test]
    fn key_id_is_hmac_sha256_over_the_label() {
        use ::hmac::{Hmac, KeyInit, Mac};
        for bytes in [
            [7u8; KEY_LEN],
            [0u8; KEY_LEN],
            *b"0123456789abcdef0123456789abcdef",
        ] {
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&bytes).unwrap();
            mac.update(b"oceanmail mail key id v2");
            let want = mac.finalize().into_bytes();
            assert_eq!(MailKey::from_bytes(bytes).key_id()[..], want[..KEY_ID_LEN]);
        }
    }

    #[test]
    fn parts_are_bound() {
        let wharf = MailKey::from_bytes([9; KEY_LEN]);
        let (a, m) = (Uuid::new_v4(), Uuid::new_v4());
        let ck = wharf
            .content_key(a, &wharf.new_wrapped_content_key(a).unwrap())
            .unwrap();
        let s0 = ck
            .seal_part(Field::OutboundRcpt, a, m, 0, b"bob@example.org")
            .unwrap();
        assert_eq!(
            ck.open_part(Field::OutboundRcpt, a, m, 0, &s0).unwrap(),
            b"bob@example.org"
        );
        // Another part, another field or the unindexed form does not open it.
        assert!(ck.open_part(Field::OutboundRcpt, a, m, 1, &s0).is_err());
        assert!(ck.open_part(Field::OutboundDetail, a, m, 0, &s0).is_err());
        assert!(ck.open(Field::OutboundRcpt, a, m, &s0).is_err());
        // Inbound and outbound labels differ.
        let raw = ck.seal(Field::OutboundRaw, a, m, b"x").unwrap();
        assert!(ck.open(Field::Raw, a, m, &raw).is_err());
    }

    #[test]
    fn serving_without_a_mail_key_is_refused() {
        let c = crate::config::Config::from_lookup(|k| {
            (k == "OCEANMAIL_DATABASE_URL").then(|| "postgres://x/y".to_owned())
        })
        .unwrap();
        assert!(matches!(
            MailKey::from_config(&c),
            Err(KeyFileError::NotSet)
        ));
    }

    #[test]
    fn key_file_init_load_and_refusals() {
        let dir = std::env::temp_dir().join(format!("om-mail-key-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mail.key");
        MailKey::init(&path).unwrap();
        assert!(matches!(MailKey::init(&path), Err(KeyFileError::Exists(_))));
        let k = MailKey::load(&path).unwrap();
        let a = Uuid::new_v4();
        let w = k.new_wrapped_content_key(a).unwrap();
        assert!(MailKey::load(&path).unwrap().content_key(a, &w).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(MailKey::load(&path).is_err(), "group/other readable");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&path, "abcd").unwrap();
        assert!(matches!(MailKey::load(&path), Err(KeyFileError::Format(_))));
        assert!(MailKey::load(&dir.join("missing")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
