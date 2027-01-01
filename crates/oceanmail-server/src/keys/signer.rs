//! The directory signing key: Ed25519, kept as one owner-only PKCS#8 PEM file
//! (`directory.key`) in an owner-only directory.
//!
//! Lab and development only (ADR-027 decision 3, Q25): no production Server
//! until the HSM custody decision. The shared file rules in [`crate::keyfile`]
//! apply: created `0600` in a `0700` directory, refused at load if group or
//! others can access it.

use std::io;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};

use crate::keyfile;

pub const KEY_FILE: &str = "directory.key";
const PEM_TAG: &str = "PRIVATE KEY";
/// Signature algorithm of the directory key, as named in the contract.
pub const DIRECTORY_ALG: &str = "ed25519";
/// Prefix of every signed message, so the directory key can never be made to
/// sign something that verifies as anything other than a key record.
pub const SIGNING_CONTEXT: &[u8] = b"OceanMail station key record v1\0";
/// Prefix of a Band 1 promotion record (`docs/BAND1_PROMOTION.md`). It differs
/// from [`SIGNING_CONTEXT`] at its eleventh byte (index 10), so a signature over one can
/// never verify as the other.
pub const PROMOTION_CONTEXT: &[u8] = b"OceanMail band 1 promotion v1\0";
/// Prefix of the Wharf key record ([`super::wharf`]). It differs from both
/// at its eleventh byte too.
pub const WHARF_CONTEXT: &[u8] = b"OceanMail wharf key record v1\0";

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error(
        "no directory signing key in {0}; create one with `oceanmail-server key-directory init`"
    )]
    Missing(String),
    #[error("a directory signing key already exists in {0}")]
    Exists(String),
    #[error("directory signing key file is not a valid Ed25519 PKCS#8 key")]
    BadKey,
    #[error("key generation failed")]
    Rng,
}

pub struct DirectorySigner {
    key: Ed25519KeyPair,
}

/// Short id of a directory public key: the first 16 bytes of its SHA-256, hex.
pub fn key_id(public_key: &[u8]) -> String {
    crate::stations::ca::hex(&Sha256::digest(public_key)[..16])
}

/// Check an Ed25519 signature made by [`DirectorySigner::sign`].
pub fn verify(directory_public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_in(SIGNING_CONTEXT, directory_public_key, message, signature)
}

/// Check an Ed25519 signature made by [`DirectorySigner::sign_in`] under
/// `context`.
pub fn verify_in(
    context: &[u8],
    directory_public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let mut signed = Vec::with_capacity(context.len() + message.len());
    signed.extend_from_slice(context);
    signed.extend_from_slice(message);
    UnparsedPublicKey::new(&ED25519, directory_public_key)
        .verify(&signed, signature)
        .is_ok()
}

impl DirectorySigner {
    /// Create a new signing key in `dir` (created `0700` if missing). Refuses
    /// to overwrite an existing key.
    pub fn init(dir: &Path) -> Result<Self, SignerError> {
        keyfile::create_owner_only_dir(dir, "key directory signing key directory")?;
        let path = dir.join(KEY_FILE);
        if path.exists() {
            return Err(SignerError::Exists(dir.display().to_string()));
        }
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| SignerError::Rng)?;
        let pem = pem::encode(&pem::Pem::new(PEM_TAG, pkcs8.as_ref().to_vec()));
        keyfile::write_new(&path, pem.as_bytes())?;
        Self::load(dir)
    }

    /// Load the signing key from `dir`. Fails closed on a missing file, a
    /// malformed key or loose permissions.
    pub fn load(dir: &Path) -> Result<Self, SignerError> {
        let path = dir.join(KEY_FILE);
        if !path.exists() {
            return Err(SignerError::Missing(dir.display().to_string()));
        }
        keyfile::check_owner_only(dir, "key directory signing key directory")?;
        let text = keyfile::read_owner_only(&path, "key directory signing key")?;
        let parsed = pem::parse(text).map_err(|_| SignerError::BadKey)?;
        if parsed.tag() != PEM_TAG {
            return Err(SignerError::BadKey);
        }
        let key = Ed25519KeyPair::from_pkcs8(parsed.contents()).map_err(|_| SignerError::BadKey)?;
        Ok(Self { key })
    }

    /// The raw 32-byte Ed25519 public key that Stations are provisioned with.
    pub fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    pub fn key_id(&self) -> String {
        key_id(self.public_key())
    }

    /// Sign `message` under [`SIGNING_CONTEXT`]. Returns the 64-byte signature.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_in(SIGNING_CONTEXT, message)
    }

    /// Sign `message` under `context`, one of this module's `*_CONTEXT`
    /// prefixes. Returns the 64-byte signature.
    pub fn sign_in(&self, context: &[u8], message: &[u8]) -> Vec<u8> {
        let mut signed = Vec::with_capacity(context.len() + message.len());
        signed.extend_from_slice(context);
        signed.extend_from_slice(message);
        self.key.sign(&signed).as_ref().to_vec()
    }

    /// A key from a fixed seed, for reproducible test fixtures only.
    #[cfg(test)]
    pub(crate) fn from_test_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: Ed25519KeyPair::from_seed_unchecked(seed).expect("32-byte seed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("om-keydir-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn init_load_sign_verify() {
        let dir = tmp();
        let a = DirectorySigner::init(&dir).unwrap();
        let b = DirectorySigner::load(&dir).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.public_key().len(), 32);
        assert_eq!(a.key_id().len(), 32);

        let sig = a.sign(b"hello");
        assert_eq!(sig.len(), 64);
        assert!(verify(b.public_key(), b"hello", &sig));
        assert!(!verify(b.public_key(), b"hellO", &sig));
        // The context prefix is part of what is signed: a raw Ed25519
        // signature over the message alone does not verify as a record.
        assert!(!verify(
            b.public_key(),
            b"hello",
            a.key.sign(b"hello").as_ref()
        ));

        let other_dir = tmp();
        let other = DirectorySigner::init(&other_dir).unwrap();
        assert!(!verify(other.public_key(), b"hello", &sig));
        let _ = fs::remove_dir_all(&other_dir);

        assert!(matches!(
            DirectorySigner::init(&dir),
            Err(SignerError::Exists(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_key_fails_closed() {
        let dir = tmp();
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(
            DirectorySigner::load(&dir),
            Err(SignerError::Missing(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn loose_permissions_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp();
        DirectorySigner::init(&dir).unwrap();
        let file = dir.join(KEY_FILE);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            DirectorySigner::load(&dir),
            Err(SignerError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied
        ));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(DirectorySigner::load(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_key_fails_closed() {
        let dir = tmp();
        DirectorySigner::init(&dir).unwrap();
        let file = dir.join(KEY_FILE);
        fs::remove_file(&file).unwrap();
        keyfile::write_new(
            &file,
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(matches!(
            DirectorySigner::load(&dir),
            Err(SignerError::BadKey)
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
