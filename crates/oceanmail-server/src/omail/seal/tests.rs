//! The Station's vectors (`testdata/omail`, made by its `ocp/src/seal/tests.rs`
//! and `ocp/src/receipt/tests.rs`), RFC 9180 A.2.1, and what is refused.

use super::*;
use crate::omail::{Address, Mail, MsgId, Receipt};
use crate::stations::ca::hex;

const SEALED: &str = include_str!("../../../testdata/omail/omail-0.1-sealed.hex");
const RECEIPT: &str = include_str!("../../../testdata/omail/omail-0.1-receipt.hex");

const MESSAGE: &[u8] = b"From: joe@bddy.oceanmail.fyi\r\nTo: clark@kslw.oceanmail.fyi\r\n\
Message-ID: <abc@bddy>\r\nSubject: hi\r\n\r\nHello.\r\n";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn key(s: &str) -> Key {
    unhex(s).try_into().unwrap()
}

/// The value of `name` under the heading `section` of a vector file.
fn vector(file: &str, section: &str, name: &str) -> Vec<u8> {
    let mut lines = file.lines().skip_while(|l| *l != section).skip(1);
    lines
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .map(unhex)
        .unwrap()
}

fn open_key(label: &str) -> OpenKey {
    OpenKey::from_secret(&sha256(&[label.as_bytes()])).unwrap()
}

fn sign_key(label: &str) -> SignKey {
    SignKey::from_secret(&sha256(&[label.as_bytes()])).unwrap()
}

/// SHA-256 over a label and a counter, as the vector files say.
fn stream(label: &str) -> impl FnMut(&mut [u8]) -> Result<(), SealError> {
    let mut n = 0u32;
    move |out| {
        out.copy_from_slice(&sha256(&[label.as_bytes(), &n.to_be_bytes()])[..out.len()]);
        n += 1;
        Ok(())
    }
}

fn msg_id() -> MsgId {
    MsgId {
        station: "bddy.oceanmail.fyi".into(),
        random: *b"0123456789abcdef",
    }
}

#[test]
fn opens_what_a_station_sealed() {
    let wharf = open_key("omail lab wharf encryption");
    assert_eq!(
        wharf.public()[..],
        vector(SEALED, "keys", "wharf_enc_public")
    );
    assert_eq!(
        sealing_key_id(wharf.public())[..],
        vector(SEALED, "keys", "wharf_enc_id")
    );
    let bddy: Key = vector(SEALED, "keys", "bddy_sign_public")
        .try_into()
        .unwrap();
    let object = vector(SEALED, "vector S1", "object");
    let sealed = Sealed::read(Kind::Mail, &object).unwrap();
    assert_eq!(sealed.signer()[..], vector(SEALED, "keys", "bddy_sign_id"));
    let mail = sealed.verify(&bddy).unwrap();
    assert_eq!(mail.dest(), "wharf.oceanmail.fyi");
    let plain = mail.open(&wharf).unwrap();
    assert_eq!(plain[..], vector(SEALED, "vector S1", "plain_inner"));
    let mail = Mail::read(&plain).unwrap();
    assert_eq!(mail.msg_id, msg_id());
    assert_eq!(
        mail.msg_id.to_string(),
        "30313233343536373839616263646566@bddy.oceanmail.fyi"
    );
    assert_eq!(mail.from, Address::Grid("joe@bddy.oceanmail.fyi".into()));
    assert_eq!(mail.to, Address::Grid("clark@kslw.oceanmail.fyi".into()));
    assert_eq!(mail.cc, [Address::Internet("herman@example.com".into())]);
    assert_eq!(mail.message(1000).unwrap(), MESSAGE);
    assert_eq!(mail.message(MESSAGE.len()).unwrap(), MESSAGE);
    assert_eq!(
        mail.message(MESSAGE.len() - 1),
        Err(crate::omail::BodyError::TooLarge)
    );
    // Changed on the way.
    for name in ["vector S2", "vector S3"] {
        let object = vector(SEALED, name, "object");
        let sealed = Sealed::read(Kind::Mail, &object).unwrap();
        assert_eq!(sealed.verify(&bddy).err(), Some(SealError::BadSignature));
    }
}

#[test]
fn a_receipt_is_the_bytes_a_station_expects() {
    let msg_id = msg_id();
    let wharf = sign_key("omail lab wharf receipt signing");
    assert_eq!(
        wharf.public()[..],
        vector(RECEIPT, "keys", "wharf_sign_public")
    );
    let plain = Receipt {
        msg_id: &msg_id,
        item_id: *b"fingerprint-0123",
        issuer: "wharf.oceanmail.fyi",
        at: 1_798_000_600,
    }
    .encode();
    let want = vector(RECEIPT, "vector R1", "plain_inner");
    assert_eq!(hex(&plain), hex(&want));
    let object = seal_with(
        Kind::Receipt,
        "bddy.oceanmail.fyi",
        &plain,
        &wharf,
        &[*open_key("omail lab bddy encryption").public()],
        &mut stream("omail 0.1 receipt random"),
    )
    .unwrap();
    assert_eq!(hex(&object), hex(&vector(RECEIPT, "vector R1", "object")));
}

#[test]
fn hpke_matches_rfc_9180_a_2_1() {
    let info = unhex("4f6465206f6e2061204772656369616e2055726e");
    let ephemeral = key("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
    let recipient = OpenKey::from_secret(&key(
        "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
    ))
    .unwrap();
    let aad = b"Count-0";
    let plain = b"Beauty is truth, truth beauty";
    let want = unhex(
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
    );
    let (enc, ct) = hpke_seal(recipient.public(), &ephemeral, &info, aad, plain).unwrap();
    assert_eq!(
        enc,
        key("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
    );
    assert_eq!(ct, want);
    assert_eq!(
        hpke_open(&recipient, &enc, &info, aad, &ct).unwrap()[..],
        plain[..]
    );
    assert!(hpke_open(&recipient, &enc, &info, b"Count-1", &ct).is_err());
    assert!(hpke_open(&recipient, &enc, b"other", aad, &ct).is_err());
}

#[test]
fn opens_only_with_a_key_it_is_sealed_to_and_from_the_right_signer() {
    let (me, other) = (open_key("me"), open_key("other"));
    let signer = sign_key("signer");
    let object = seal(Kind::Mail, "w.test", b"plain", &signer, &[*me.public()]).unwrap();
    let read = || Sealed::read(Kind::Mail, &object).unwrap();
    let verified = read().verify(signer.public()).unwrap();
    assert_eq!(verified.open(&me).unwrap()[..], *b"plain");
    assert_eq!(verified.open(&other).err(), Some(SealError::NotSealedToUs));
    assert_eq!(
        read().verify(sign_key("another").public()).err(),
        Some(SealError::BadSignature)
    );
    assert_eq!(
        Sealed::read(Kind::Receipt, &object).err(),
        Some(FormatError::Kind)
    );
    let mut longer = object.clone();
    longer.push(0);
    assert_eq!(
        Sealed::read(Kind::Mail, &longer).err(),
        Some(FormatError::TrailingBytes)
    );
    for cut in 0..object.len() {
        assert!(Sealed::read(Kind::Mail, &object[..cut]).is_err(), "{cut}");
    }
}

/// The sender signs a wrap of another key than the one it commits to.
#[test]
fn a_key_that_is_not_the_committed_one_does_not_open() {
    let me = open_key("me");
    let signer = sign_key("signer");
    let object = seal(Kind::Mail, "w.test", b"plain", &signer, &[*me.public()]).unwrap();
    let mut sealed = Sealed::read(Kind::Mail, &object).unwrap();
    let (enc, ct) = hpke_seal(me.public(), &[9; 32], WRAP_INFO, &sealed.header, &[7; 32]).unwrap();
    sealed.body.ct = aead_seal(&[7; 32], sealed.body.nonce, &sealed.header, b"another").unwrap();
    sealed.body.wraps[0].enc = enc;
    sealed.body.wraps[0].ct = ct.try_into().unwrap();
    let message = sealed.body.signed_message(&sealed.header);
    sealed.sig = signer.pair.sign(&message).as_ref().try_into().unwrap();
    let verified = sealed.verify(signer.public()).unwrap();
    assert_eq!(verified.open(&me).err(), Some(SealError::DidNotOpen));
}

#[test]
fn a_key_nobody_can_own_is_not_sealed_to() {
    let signer = sign_key("signer");
    for to in [&[][..], &[[0; 32]]] {
        assert_eq!(
            seal(Kind::Receipt, "a.test", b"", &signer, to),
            Err(SealError::BadRecipient)
        );
    }
}
