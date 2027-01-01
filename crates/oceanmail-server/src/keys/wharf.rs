//! The Wharf's own keys: an X25519 key that Stations seal mail to, and an
//! Ed25519 key that the Wharf signs receipts with.
//!
//! Lab and development only (Q25): both are owner-only files, until the HSM
//! custody decision. Stations learn the public halves from one record that
//! the **directory key** signs, so they trust nothing more than they do for
//! the Station records. The record also gives the Wharf its Grid name.
//!
//! `wharf-keys init` makes the keys and the record, and `wharf-keys sign`
//! signs a new record for the same keys. The serving process only reads
//! them, and never loads the directory key.

use std::io;
use std::path::Path;

use base64::Engine;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use super::record::{
    KEY_RECORD_DAYS, SEALING_ALG, SIGNING_ALG, SealingKey, SignedRecord, SigningKey, VerifyError,
    b64, sealing_key_id, signing_key_id, unb64,
};
use super::signer::{self, DirectorySigner, WHARF_CONTEXT};
use crate::keyfile;
use crate::omail::is_grid_name;
use crate::omail::seal::{OpenKey, SignKey};

pub const RECORD_FORMAT: &str = "oceanmail-wharf-key-record";
pub const RECORD_VERSION: u32 = 1;

const SEALING_FILE: &str = "sealing.key";
const SIGNING_FILE: &str = "signing.key";
const RECORD_FILE: &str = "record.json";
const DIR: &str = "Wharf key directory";

#[derive(Debug, thiserror::Error)]
pub enum WharfKeysError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0} already has Wharf keys; `wharf-keys sign` renews their record")]
    Exists(String),
    #[error("no Wharf keys in {0}; create them with `oceanmail-server wharf-keys init NAME`")]
    Missing(String),
    #[error("{0} is not a 32-byte key in base64url")]
    BadKey(&'static str),
    #[error("the Wharf key record does not fit its keys: {0}")]
    BadRecord(&'static str),
    #[error("the Wharf key record: {0}")]
    Verify(#[from] VerifyError),
    #[error("the Wharf's name is a Grid name under the grid's domain, such as wharf.example.net")]
    BadName,
    #[error("random number generator failed")]
    Rng,
}

/// The signed content of the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WharfKeyRecord {
    pub format: String,
    pub v: u32,
    /// The Wharf's Grid name. What follows its first dot is the domain of
    /// the whole grid: a Station is `<call sign>.<domain>`.
    pub name: String,
    /// Strictly increasing. The highest one a reader holds wins.
    pub serial: i64,
    pub sealing_key_id: String,
    pub sealing_key: SealingKey,
    pub signing_key_id: String,
    pub signing_key: SigningKey,
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    pub directory_key_id: String,
}

/// What a Station does with the record: checks the signature of the
/// directory key it was set up with, then the form. Time and serial are its
/// next checks.
pub fn verify(
    signed: &SignedRecord,
    directory_public_key: &[u8],
) -> Result<WharfKeyRecord, VerifyError> {
    if signed.directory_key_id != signer::key_id(directory_public_key) {
        return Err(VerifyError::WrongDirectoryKey);
    }
    let bytes = unb64(&signed.record).ok_or(VerifyError::Encoding)?;
    let signature = unb64(&signed.signature).ok_or(VerifyError::Encoding)?;
    if !signer::verify_in(WHARF_CONTEXT, directory_public_key, &bytes, &signature) {
        return Err(VerifyError::BadSignature);
    }
    let record: WharfKeyRecord = serde_json::from_slice(&bytes).map_err(|_| VerifyError::Format)?;
    let id = |key: &str| Some(unb64(key)?).filter(|k| k.len() == 32);
    let ok = record.format == RECORD_FORMAT
        && record.v == RECORD_VERSION
        && record.serial > 0
        && grid_of(&record.name).is_some()
        && record.directory_key_id == signed.directory_key_id
        && record.sealing_key.alg == SEALING_ALG
        && record.signing_key.alg == SIGNING_ALG
        && id(&record.sealing_key.public_key)
            .is_some_and(|k| record.sealing_key_id == sealing_key_id(&k))
        && id(&record.signing_key.public_key)
            .is_some_and(|k| record.signing_key_id == signing_key_id(&k));
    ok.then_some(record).ok_or(VerifyError::Format)
}

/// The grid's domain: what follows the first dot.
fn grid_of(name: &str) -> Option<&str> {
    let (label, grid) = name.split_once('.')?;
    (is_grid_name(name) && is_grid_name(label) && is_grid_name(grid)).then_some(grid)
}

/// The keys and their record, as the Wharf uses them.
pub struct WharfKeys {
    pub sealing: OpenKey,
    pub signing: SignKey,
    /// The record as Stations get it.
    pub signed: SignedRecord,
    pub record: WharfKeyRecord,
}

impl std::fmt::Debug for WharfKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WharfKeys({})", self.record.name)
    }
}

fn write_key(dir: &Path, file: &str) -> Result<(), WharfKeysError> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).map_err(|_| WharfKeysError::Rng)?;
    let text = Zeroizing::new(b64(&key[..]));
    Ok(keyfile::write_new(&dir.join(file), text.as_bytes())?)
}

fn read_key(dir: &Path, file: &'static str) -> Result<Zeroizing<[u8; 32]>, WharfKeysError> {
    let text = Zeroizing::new(keyfile::read_owner_only(&dir.join(file), file)?);
    let mut key = Zeroizing::new([0; 32]);
    let len = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode_slice(text.trim(), &mut key[..])
        .map_err(|_| WharfKeysError::BadKey(file))?;
    if len != 32 {
        return Err(WharfKeysError::BadKey(file));
    }
    Ok(key)
}

fn read_keys(dir: &Path) -> Result<(OpenKey, SignKey), WharfKeysError> {
    if !dir.join(SEALING_FILE).exists() {
        return Err(WharfKeysError::Missing(dir.display().to_string()));
    }
    keyfile::check_owner_only(dir, DIR)?;
    let sealing = OpenKey::from_secret(&*read_key(dir, SEALING_FILE)?)
        .ok_or(WharfKeysError::BadKey(SEALING_FILE))?;
    let signing = SignKey::from_secret(&*read_key(dir, SIGNING_FILE)?)
        .ok_or(WharfKeysError::BadKey(SIGNING_FILE))?;
    Ok((sealing, signing))
}

fn read_record(dir: &Path) -> Result<(SignedRecord, WharfKeyRecord), WharfKeysError> {
    let text = std::fs::read(dir.join(RECORD_FILE))?;
    let bad = WharfKeysError::BadRecord("it is not a signed record");
    let Ok(signed) = serde_json::from_slice::<SignedRecord>(&text) else {
        return Err(bad);
    };
    // The serving process does not know the directory key, so it cannot
    // check the signature: that is for the Stations. `check` can.
    let record = unb64(&signed.record).and_then(|b| serde_json::from_slice(&b).ok());
    record.map(|record| (signed, record)).ok_or(bad)
}

impl WharfKeys {
    /// New keys in `dir` for the Wharf `name`, and their first record.
    pub fn init(
        dir: &Path,
        name: &str,
        directory: &DirectorySigner,
        now: OffsetDateTime,
    ) -> Result<Self, WharfKeysError> {
        if grid_of(name).is_none() || name.contains(|c: char| c.is_ascii_uppercase()) {
            return Err(WharfKeysError::BadName);
        }
        keyfile::create_owner_only_dir(dir, DIR)?;
        if [SEALING_FILE, SIGNING_FILE, RECORD_FILE]
            .iter()
            .any(|f| dir.join(f).exists())
        {
            return Err(WharfKeysError::Exists(dir.display().to_string()));
        }
        write_key(dir, SEALING_FILE)?;
        write_key(dir, SIGNING_FILE)?;
        write_record(dir, name, 1, directory, now)?;
        Self::load(dir)
    }

    /// A new record for the keys in `dir`, valid from `now`.
    pub fn sign(
        dir: &Path,
        directory: &DirectorySigner,
        now: OffsetDateTime,
    ) -> Result<Self, WharfKeysError> {
        let old = Self::load(dir)?.record;
        write_record(dir, &old.name, old.serial + 1, directory, now)?;
        Self::load(dir)
    }

    pub fn load(dir: &Path) -> Result<Self, WharfKeysError> {
        let (sealing, signing) = read_keys(dir)?;
        let (signed, record) = read_record(dir)?;
        if grid_of(&record.name).is_none() {
            return Err(WharfKeysError::BadName);
        }
        if record.sealing_key.public_key != b64(sealing.public())
            || record.signing_key.public_key != b64(signing.public())
        {
            return Err(WharfKeysError::BadRecord("it names other keys"));
        }
        Ok(Self {
            sealing,
            signing,
            signed,
            record,
        })
    }

    /// The Wharf's Grid name.
    pub fn name(&self) -> &str {
        &self.record.name
    }

    /// The domain every Station's Grid name ends with.
    pub fn grid(&self) -> &str {
        grid_of(&self.record.name).expect("checked when it was loaded")
    }
}

/// Written beside the old record and renamed over it, so there is always a
/// whole one.
fn write_record(
    dir: &Path,
    name: &str,
    serial: i64,
    directory: &DirectorySigner,
    now: OffsetDateTime,
) -> Result<(), WharfKeysError> {
    let (sealing, signing) = read_keys(dir)?;
    let now = now.replace_nanosecond(0).expect("0 is a nanosecond");
    let record = WharfKeyRecord {
        format: RECORD_FORMAT.into(),
        v: RECORD_VERSION,
        name: name.into(),
        serial,
        sealing_key_id: sealing_key_id(sealing.public()),
        sealing_key: SealingKey {
            alg: SEALING_ALG.into(),
            public_key: b64(sealing.public()),
        },
        signing_key_id: signing_key_id(signing.public()),
        signing_key: SigningKey {
            alg: SIGNING_ALG.into(),
            public_key: b64(signing.public()),
        },
        issued_at: now,
        not_before: now,
        not_after: now + Duration::days(KEY_RECORD_DAYS),
        directory_key_id: directory.key_id(),
    };
    let bytes = serde_json::to_vec(&record).expect("a record is plain JSON");
    let signature = directory.sign_in(WHARF_CONTEXT, &bytes);
    let signed = SignedRecord::from_parts(&bytes, &signature, &directory.key_id());
    let new = dir.join("record.json.new");
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let text = serde_json::to_vec(&signed).expect("a record is plain JSON");
    keyfile::write_new(&new, &text)?;
    std::fs::rename(&new, dir.join(RECORD_FILE))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dirs(std::path::PathBuf);

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dirs() -> (Dirs, DirectorySigner, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!("om-wharf-{}", uuid::Uuid::new_v4()));
        let directory = DirectorySigner::init(&base.join("directory")).unwrap();
        let keys = base.join("wharf");
        (Dirs(base), directory, keys)
    }

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn a_station_can_check_the_record() {
        let (_base, directory, dir) = dirs();
        let keys = WharfKeys::init(&dir, "wharf.grid.test", &directory, t0()).unwrap();
        assert_eq!((keys.name(), keys.grid()), ("wharf.grid.test", "grid.test"));
        let record = verify(&keys.signed, directory.public_key()).unwrap();
        assert_eq!(record, keys.record);
        assert_eq!(record.serial, 1);
        assert_eq!(record.not_after, t0() + Duration::days(KEY_RECORD_DAYS));

        // Renewed: the same keys, a higher serial.
        let next = WharfKeys::sign(&dir, &directory, t0() + Duration::days(300)).unwrap();
        assert_eq!(next.record.serial, 2);
        assert_eq!(next.record.sealing_key, record.sealing_key);
        assert_eq!(next.record.signing_key, record.signing_key);
        verify(&next.signed, directory.public_key()).unwrap();
        assert!(matches!(
            WharfKeys::init(&dir, "wharf.grid.test", &directory, t0()),
            Err(WharfKeysError::Exists(_))
        ));
    }

    #[test]
    fn a_changed_record_or_another_kind_is_refused() {
        let (_base, directory, dir) = dirs();
        let keys = WharfKeys::init(&dir, "wharf.grid.test", &directory, t0()).unwrap();
        let public = directory.public_key();
        let mut changed = unb64(&keys.signed.record).unwrap();
        let at = changed.len() - 3;
        changed[at] ^= 1;
        let changed = SignedRecord {
            record: b64(&changed),
            ..keys.signed.clone()
        };
        assert_eq!(verify(&changed, public), Err(VerifyError::BadSignature));
        // Neither record verifies as the other kind.
        assert_eq!(keys.signed.verify(public), Err(VerifyError::BadSignature));
        let bytes = unb64(&keys.signed.record).unwrap();
        let as_station =
            SignedRecord::from_parts(&bytes, &directory.sign(&bytes), &directory.key_id());
        assert_eq!(verify(&as_station, public), Err(VerifyError::BadSignature));
    }

    #[test]
    fn names_and_files_fail_closed() {
        let (_base, directory, dir) = dirs();
        for name in [
            "wharf",
            "",
            "wharf.",
            ".grid.test",
            "Wharf.grid.test",
            "a b.test",
        ] {
            assert!(matches!(
                WharfKeys::init(&dir, name, &directory, t0()),
                Err(WharfKeysError::BadName)
            ));
        }
        assert!(matches!(
            WharfKeys::load(&dir),
            Err(WharfKeysError::Missing(_))
        ));
        WharfKeys::init(&dir, "wharf.grid.test", &directory, t0()).unwrap();
        // Another signing key than the record says.
        std::fs::remove_file(dir.join(SIGNING_FILE)).unwrap();
        write_key(&dir, SIGNING_FILE).unwrap();
        assert!(matches!(
            WharfKeys::load(&dir),
            Err(WharfKeysError::BadRecord(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn keys_others_can_read_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (_base, directory, dir) = dirs();
        WharfKeys::init(&dir, "wharf.grid.test", &directory, t0()).unwrap();
        let open = std::fs::Permissions::from_mode(0o640);
        std::fs::set_permissions(dir.join(SEALING_FILE), open).unwrap();
        assert!(matches!(WharfKeys::load(&dir), Err(WharfKeysError::Io(_))));
    }
}
