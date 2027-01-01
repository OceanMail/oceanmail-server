//! Sealing, signing and opening OMail objects (ADR-022, format 0.1).
//!
//! ```text
//! sealed = { "ct":     ChaCha20-Poly1305(inner map) || tag,
//!            "kc":     32 bytes, SHA-256 over a label and the content key,
//!            "nonce":  12 bytes,
//!            "sig":    64 bytes, Ed25519,
//!            "signer": 8 bytes, id of the signing key,
//!            "wraps":  [ [key id, HPKE enc, HPKE ciphertext of the content key] ] }
//! ```
//!
//! The header (version, kind and outer map) is the associated data of the
//! payload and of every wrap, and the signature covers it and all of the
//! sealed map. A wrap is RFC 9180 HPKE in base mode, DHKEM(X25519,
//! HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305, written out here over
//! aws-lc-rs because that crate has no HPKE of its own.
//!
//! Opening goes in the order of the types: [`Sealed::read`] checks the form,
//! [`Sealed::verify`] the signature, and only a [`Verified`] object opens.

use aws_lc_rs::aead::{self, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey as Verifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cbor::{self, Reader, item};
use super::{FormatError, Kind, encode_header, read_header};

pub type KeyId = [u8; 8];
/// A content key, or an X25519 or Ed25519 key.
type Key = [u8; 32];

const TAG_LEN: usize = 16;
const WRAP_CT_LEN: usize = 32 + TAG_LEN;
/// A wrap in CBOR.
const WRAP_LEN: usize = 94;
/// Most keys one object is sealed to.
const MAX_WRAPS: usize = 64;

const WRAP_INFO: &[u8] = b"OceanMail omail-object 0.1 content key";
const SIG_CONTEXT: &[u8] = b"OceanMail omail-object 0.1 signature\0";
const COMMIT_LABEL: &[u8] = b"OceanMail omail-object 0.1 key commitment\0";
const SEALING_KEY_ID_LABEL: &[u8] = b"OceanMail omail encryption key id\0";
/// What the id of a signing key is the hash of, before the key.
pub const SIGNING_KEY_ID_LABEL: &[u8] = b"OceanMail omail signing key id\0";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    #[error(transparent)]
    Format(#[from] FormatError),
    #[error("the signature does not verify")]
    BadSignature,
    #[error("not sealed to this key")]
    NotSealedToUs,
    /// The wrap, the key commitment or the payload.
    #[error("the object does not open")]
    DidNotOpen,
    #[error("a recipient's key cannot be sealed to")]
    BadRecipient,
    #[error("random number generator failed")]
    Rng,
}

fn sha256(parts: &[&[u8]]) -> Key {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn key_id(label: &[u8], public: &Key) -> KeyId {
    *sha256(&[label, public]).first_chunk().expect("8 of 32")
}

pub fn sealing_key_id(public: &Key) -> KeyId {
    key_id(SEALING_KEY_ID_LABEL, public)
}

pub fn signing_key_id(public: &Key) -> KeyId {
    key_id(SIGNING_KEY_ID_LABEL, public)
}

/// An X25519 key that objects are sealed to.
pub struct OpenKey {
    secret: PrivateKey,
    public: Key,
}

impl OpenKey {
    /// `None` if the bytes are not a key.
    pub fn from_secret(secret: &Key) -> Option<Self> {
        let secret = PrivateKey::from_private_key(&X25519, secret).ok()?;
        let public = secret.compute_public_key().ok()?.as_ref().try_into().ok()?;
        Some(Self { secret, public })
    }

    pub fn public(&self) -> &Key {
        &self.public
    }
}

/// An Ed25519 key that objects are signed with.
pub struct SignKey {
    pair: Ed25519KeyPair,
    public: Key,
}

impl SignKey {
    /// `None` if the bytes are not a key.
    pub fn from_secret(secret: &Key) -> Option<Self> {
        let pair = Ed25519KeyPair::from_seed_unchecked(secret).ok()?;
        let public = pair.public_key().as_ref().try_into().ok()?;
        Some(Self { pair, public })
    }

    pub fn public(&self) -> &Key {
        &self.public
    }
}

struct Wrap {
    key_id: KeyId,
    enc: Key,
    ct: [u8; WRAP_CT_LEN],
}

/// The sealed map without its signature.
struct Body {
    ct: Vec<u8>,
    commitment: Key,
    nonce: [u8; 12],
    signer: KeyId,
    wraps: Vec<Wrap>,
}

impl Body {
    /// The map, with `sig` if given: what is signed has none.
    fn encode(&self, sig: Option<&[u8]>) -> Vec<u8> {
        let wraps = item(|o| {
            cbor::array(o, self.wraps.len());
            for w in &self.wraps {
                cbor::array(o, 3);
                cbor::bytes(o, &w.key_id);
                cbor::bytes(o, &w.enc);
                cbor::bytes(o, &w.ct);
            }
        });
        let bytes = |b: &[u8]| item(|o| cbor::bytes(o, b));
        let mut entries = vec![
            ("ct", bytes(&self.ct)),
            ("kc", bytes(&self.commitment)),
            ("nonce", bytes(&self.nonce)),
            ("signer", bytes(&self.signer)),
            ("wraps", wraps),
        ];
        entries.extend(sig.map(|sig| ("sig", bytes(sig))));
        item(|o| cbor::map(o, entries))
    }

    fn signed_message(&self, header: &[u8]) -> Vec<u8> {
        [SIG_CONTEXT, header, &self.encode(None)].concat()
    }

    fn read(r: &mut Reader<'_>) -> Result<(Self, [u8; 64]), FormatError> {
        let (mut ct, mut commitment, mut nonce) = (None, None, None);
        let (mut sig, mut signer, mut wraps) = (None, None, None);
        r.map("sealed", |key, r| {
            match key {
                "ct" => ct = Some(r.bytes("ct")?.to_vec()),
                "kc" => commitment = Some(r.fixed("kc")?),
                "nonce" => nonce = Some(r.fixed("nonce")?),
                "sig" => sig = Some(r.fixed("sig")?),
                "signer" => signer = Some(r.fixed("signer")?),
                "wraps" => wraps = Some(read_wraps(r)?),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        let body = Self {
            ct: ct.ok_or(FormatError::Missing("ct"))?,
            commitment: commitment.ok_or(FormatError::Missing("kc"))?,
            nonce: nonce.ok_or(FormatError::Missing("nonce"))?,
            signer: signer.ok_or(FormatError::Missing("signer"))?,
            wraps: wraps.ok_or(FormatError::Missing("wraps"))?,
        };
        Ok((body, sig.ok_or(FormatError::Missing("sig"))?))
    }
}

fn read_wraps(r: &mut Reader<'_>) -> Result<Vec<Wrap>, FormatError> {
    const AT: &str = "wraps";
    let n = r.array(AT, WRAP_LEN)?;
    if n == 0 || n > MAX_WRAPS {
        return Err(FormatError::BadValue(AT));
    }
    let mut wraps: Vec<Wrap> = Vec::new();
    for _ in 0..n {
        r.array_of(AT, 3)?;
        let wrap = Wrap {
            key_id: r.fixed(AT)?,
            enc: r.fixed(AT)?,
            ct: r.fixed(AT)?,
        };
        // Sorted, and so no key twice.
        if wraps.last().is_some_and(|last| last.key_id >= wrap.key_id) {
            return Err(FormatError::NotDeterministic(AT));
        }
        wraps.push(wrap);
    }
    Ok(wraps)
}

/// Seals the encoded inner map `plain` to the X25519 keys `to` and signs it.
pub fn seal(
    kind: Kind,
    dest: &str,
    plain: &[u8],
    signer: &SignKey,
    to: &[Key],
) -> Result<Vec<u8>, SealError> {
    seal_with(kind, dest, plain, signer, to, &mut |b| {
        getrandom::fill(b).map_err(|_| SealError::Rng)
    })
}

/// [`seal`], with the random bytes from `fill`: the content key, the nonce,
/// and a key for each wrap in the order of the key ids.
fn seal_with(
    kind: Kind,
    dest: &str,
    plain: &[u8],
    signer: &SignKey,
    to: &[Key],
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), SealError>,
) -> Result<Vec<u8>, SealError> {
    if !super::is_grid_name(dest) {
        return Err(FormatError::BadValue("dest").into());
    }
    let mut to: Vec<(KeyId, &Key)> = to.iter().map(|k| (sealing_key_id(k), k)).collect();
    to.sort();
    to.dedup();
    if to.is_empty() || to.len() > MAX_WRAPS {
        return Err(SealError::BadRecipient);
    }
    let header = encode_header(kind, dest);
    let mut content_key = Zeroizing::new([0; 32]);
    fill(&mut content_key[..])?;
    let mut nonce = [0; 12];
    fill(&mut nonce)?;
    let ct = aead_seal(&content_key, nonce, &header, plain)?;
    let mut wraps = Vec::with_capacity(to.len());
    for (key_id, public) in to {
        let mut ephemeral = Zeroizing::new([0; 32]);
        fill(&mut ephemeral[..])?;
        let (enc, ct) = hpke_seal(public, &ephemeral, WRAP_INFO, &header, &content_key[..])?;
        let ct = ct.try_into().map_err(|_| SealError::DidNotOpen)?;
        wraps.push(Wrap { key_id, enc, ct });
    }
    let body = Body {
        ct,
        commitment: sha256(&[COMMIT_LABEL, &content_key[..]]),
        nonce,
        signer: signing_key_id(&signer.public),
        wraps,
    };
    let sig = signer.pair.sign(&body.signed_message(&header));
    let mut out = Vec::new();
    cbor::array(&mut out, 4);
    out.extend(&header);
    out.extend(body.encode(Some(sig.as_ref())));
    Ok(out)
}

/// An object of the right form. Nothing in it is believed yet.
pub struct Sealed {
    header: Vec<u8>,
    dest: String,
    body: Body,
    sig: [u8; 64],
}

impl Sealed {
    pub fn read(kind: Kind, object: &[u8]) -> Result<Self, FormatError> {
        let mut r = Reader::new(object);
        let dest = read_header(&mut r, kind)?;
        let header = object[1..r.pos()].to_vec();
        let (body, sig) = Body::read(&mut r)?;
        r.end()?;
        Ok(Self {
            header,
            dest,
            body,
            sig,
        })
    }

    /// The id of the key that is said to have signed it.
    pub fn signer(&self) -> KeyId {
        self.body.signer
    }

    /// Checks the signature with the Ed25519 key the caller knows for
    /// [`Self::signer`].
    pub fn verify(self, public: &Key) -> Result<Verified, SealError> {
        if signing_key_id(public) != self.body.signer {
            return Err(SealError::BadSignature);
        }
        Verifier::new(&ED25519, public)
            .verify(&self.body.signed_message(&self.header), &self.sig)
            .map_err(|_| SealError::BadSignature)?;
        Ok(Verified(self))
    }
}

/// An object its signer vouches for.
pub struct Verified(Sealed);

impl Verified {
    /// The Grid name it goes to.
    pub fn dest(&self) -> &str {
        &self.0.dest
    }

    /// The encoded inner map.
    pub fn open(&self, key: &OpenKey) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let Sealed { header, body, .. } = &self.0;
        let me = sealing_key_id(&key.public);
        let wrap = body
            .wraps
            .iter()
            .find(|w| w.key_id == me)
            .ok_or(SealError::NotSealedToUs)?;
        let content_key = hpke_open(key, &wrap.enc, WRAP_INFO, header, &wrap.ct)?;
        let content_key: Zeroizing<Key> = Zeroizing::new(
            content_key[..]
                .try_into()
                .map_err(|_| SealError::DidNotOpen)?,
        );
        // A sender could give each recipient another key, and so another
        // message; the commitment names the one key that counts.
        let commitment = sha256(&[COMMIT_LABEL, &content_key[..]]);
        aws_lc_rs::constant_time::verify_slices_are_equal(&commitment, &body.commitment)
            .map_err(|_| SealError::DidNotOpen)?;
        aead_open(&content_key, body.nonce, header, &body.ct)
    }
}

fn aead_key(key: &Key) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("a 32-byte key"))
}

fn aead_seal(key: &Key, nonce: [u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, SealError> {
    let mut buf = Vec::with_capacity(plain.len() + TAG_LEN);
    buf.extend(plain);
    aead_key(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_: aws_lc_rs::error::Unspecified| SealError::DidNotOpen)?;
    Ok(buf)
}

fn aead_open(
    key: &Key,
    nonce: [u8; aead::NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let mut buf = Zeroizing::new(ct.to_vec());
    let len = aead_key(key)
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| SealError::DidNotOpen)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

// RFC 9180, base mode, one message: DHKEM(X25519, HKDF-SHA256) 0x0020,
// HKDF-SHA256 0x0001, ChaCha20-Poly1305 0x0003.

const KEM_SUITE: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
/// HMAC pads its key with zeros, so this is the empty salt.
const NO_SALT: Key = [0; 32];

fn hmac_sha256(key: &Key, parts: &[&[u8]]) -> Zeroizing<Key> {
    let mut h = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(h.sign().as_ref().try_into().expect("32 bytes"))
}

fn labeled_extract(suite: &[u8], salt: &Key, label: &[u8], ikm: &[u8]) -> Zeroizing<Key> {
    hmac_sha256(salt, &[b"HPKE-v1", suite, label, ikm])
}

/// For at most 32 bytes, which is one block of HKDF-Expand.
fn labeled_expand<const N: usize>(
    suite: &[u8],
    prk: &Key,
    label: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; N]> {
    const { assert!(N <= 32) };
    let len = (N as u16).to_be_bytes();
    let block = hmac_sha256(prk, &[&len, b"HPKE-v1", suite, label, info, &[1]]);
    Zeroizing::new(*block.first_chunk().expect("at most 32"))
}

/// The AEAD key and nonce from `secret` and the peer's public key. `enc` and
/// `recipient` are the two public keys.
fn key_schedule(
    secret: &PrivateKey,
    peer: &Key,
    enc: &Key,
    recipient: &Key,
    info: &[u8],
) -> Result<(Zeroizing<Key>, [u8; 12]), SealError> {
    // Refuses a result of all zeros (RFC 9180 section 7.1.4).
    let prk = agreement::agree(
        secret,
        UnparsedPublicKey::new(&X25519, peer),
        SealError::DidNotOpen,
        |dh| Ok(labeled_extract(KEM_SUITE, &NO_SALT, b"eae_prk", dh)),
    )?;
    let context = [&enc[..], recipient].concat();
    let shared = labeled_expand::<32>(KEM_SUITE, &prk, b"shared_secret", &context);
    let psk_id_hash = labeled_extract(HPKE_SUITE, &NO_SALT, b"psk_id_hash", b"");
    let info_hash = labeled_extract(HPKE_SUITE, &NO_SALT, b"info_hash", info);
    let context = [&[0][..], &psk_id_hash[..], &info_hash[..]].concat();
    let secret = labeled_extract(HPKE_SUITE, &shared, b"secret", b"");
    let key = labeled_expand::<32>(HPKE_SUITE, &secret, b"key", &context);
    let nonce = labeled_expand::<12>(HPKE_SUITE, &secret, b"base_nonce", &context);
    Ok((key, *nonce))
}

fn hpke_seal(
    to: &Key,
    ephemeral: &Key,
    info: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<(Key, Vec<u8>), SealError> {
    let ephemeral = OpenKey::from_secret(ephemeral).ok_or(SealError::Rng)?;
    let enc = ephemeral.public;
    let (key, nonce) =
        key_schedule(&ephemeral.secret, to, &enc, to, info).map_err(|_| SealError::BadRecipient)?;
    Ok((enc, aead_seal(&key, nonce, aad, plain)?))
}

fn hpke_open(
    key: &OpenKey,
    enc: &Key,
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let (key, nonce) = key_schedule(&key.secret, enc, enc, &key.public, info)?;
    aead_open(&key, nonce, aad, ct)
}

#[cfg(test)]
mod tests;
