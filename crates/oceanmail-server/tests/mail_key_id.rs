//! Server #51: each stored account key records which mail key wrapped it,
//! and one message that does not open does not hide the rest of the mailbox.

use oceanmail_server::accounts::{AccountKind, store as accounts};
use oceanmail_server::mail::crypto::{CryptoError, Field, MailKey};
use oceanmail_server::mail::store::{self as mail, MailError};
use sqlx::PgPool;
use uuid::Uuid;

const PW: &str = "correct horse battery staple";

fn key_a() -> MailKey {
    MailKey::from_bytes([7; 32])
}

fn key_b() -> MailKey {
    MailKey::from_bytes([8; 32])
}

async fn deliver(pool: &PgPool, key: &MailKey, account_id: Uuid, body: &str) -> Uuid {
    mail::deliver_inbound(
        pool,
        key,
        account_id,
        "alice@example.org",
        "bob@oceanmail.test",
        body.as_bytes(),
    )
    .await
    .unwrap()
}

async fn stored_key_id(pool: &PgPool, account_id: Uuid) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT mail_key_id FROM account_mail_keys WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// File a message for `account_id` sealed under a content key that `other`
/// wrapped, so the account's own content key cannot open it.
async fn insert_foreign_message(pool: &PgPool, other: &MailKey, account_id: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    let wrapped = other.new_wrapped_content_key(account_id).unwrap();
    let ck = other.content_key(account_id, &wrapped).unwrap();
    let seal = |f, v: &[u8]| ck.seal(f, account_id, id, v).unwrap();
    sqlx::query(
        "INSERT INTO mailbox_messages \
           (id, account_id, source, envelope_from_sealed, envelope_rcpt_sealed, size_bytes, \
            sha256, raw_sealed) \
         VALUES ($1, $2, 'internet', $3, $4, 4, $5, $6)",
    )
    .bind(id)
    .bind(account_id)
    .bind(seal(Field::EnvelopeFrom, b"eve@example.org"))
    .bind(seal(Field::EnvelopeRcpt, b"bob@oceanmail.test"))
    .bind(&[0u8; 32][..])
    .bind(seal(Field::Raw, b"lost"))
    .execute(pool)
    .await
    .unwrap();
    id
}

/// File a message for `account_id` as `deliver_inbound` does (the account's
/// content key wrapped by `key`), with SQL that still works on the schema
/// before migration 0021. `deliver_inbound` itself writes the queue columns
/// of migration 0022 (#106), which that schema does not have.
async fn deliver_before_0021(pool: &PgPool, key: &MailKey, account_id: Uuid) -> Uuid {
    let wrapped = key.new_wrapped_content_key(account_id).unwrap();
    sqlx::query("INSERT INTO account_mail_keys (account_id, wrapped_key) VALUES ($1, $2)")
        .bind(account_id)
        .bind(&wrapped)
        .execute(pool)
        .await
        .unwrap();
    let id = Uuid::new_v4();
    let ck = key.content_key(account_id, &wrapped).unwrap();
    let seal = |f, v: &[u8]| ck.seal(f, account_id, id, v).unwrap();
    sqlx::query(
        "INSERT INTO mailbox_messages \
           (id, account_id, source, envelope_from_sealed, envelope_rcpt_sealed, size_bytes, \
            sha256, raw_sealed) \
         VALUES ($1, $2, 'internet', $3, $4, 1, $5, $6)",
    )
    .bind(id)
    .bind(account_id)
    .bind(seal(Field::EnvelopeFrom, b"alice@example.org"))
    .bind(seal(Field::EnvelopeRcpt, b"bob@oceanmail.test"))
    .bind(&[0u8; 32][..])
    .bind(seal(Field::Raw, b"x"))
    .execute(pool)
    .await
    .unwrap();
    id
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn key_id_is_stored_and_checked_on_load(pool: PgPool) {
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (a, b) = (key_a(), key_b());
    let m = deliver(&pool, &a, bob.id, "Subject: one\r\n\r\nx\r\n").await;

    // The first delivery stores the id of the key that wrapped the account key.
    assert_eq!(
        stored_key_id(&pool, bob.id).await.as_deref(),
        Some(&a.key_id()[..])
    );

    // Another mail key is refused by name, before any unwrap, on every path.
    let wrong = |r: Result<_, MailError>| match r {
        Err(MailError::Crypto(CryptoError::WrongKey { stored, loaded })) => {
            assert_eq!(stored, a.key_id_hex());
            assert_eq!(loaded, b.key_id_hex());
        }
        Err(e) => panic!("expected WrongKey, got {e}"),
        Ok(_) => panic!("expected WrongKey, got Ok"),
    };
    wrong(mail::list(&pool, &b, bob.id, 50).await.map(drop));
    wrong(mail::raw(&pool, &b, bob.id, m).await.map(drop));
    wrong(
        mail::deliver_inbound(&pool, &b, bob.id, "a@x", "bob@oceanmail.test", b"y")
            .await
            .map(drop),
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mailbox_messages")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1, "nothing stored under the wrong key");
    // The right key still reads it.
    assert_eq!(mail::list(&pool, &a, bob.id, 50).await.unwrap().len(), 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn rows_from_before_the_id_are_filled_on_first_good_unwrap(pool: PgPool) {
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (a, b) = (key_a(), key_b());
    let m = deliver(&pool, &a, bob.id, "Subject: one\r\n\r\nx\r\n").await;
    // As a row written before migration 0017.
    sqlx::query("UPDATE account_mail_keys SET mail_key_id = NULL")
        .execute(&pool)
        .await
        .unwrap();

    // The wrong key fails to unwrap and does not claim the row.
    assert!(matches!(
        mail::raw(&pool, &b, bob.id, m).await,
        Err(MailError::Crypto(CryptoError::Open))
    ));
    assert_eq!(stored_key_id(&pool, bob.id).await, None);

    // The right key opens it and records its id.
    assert_eq!(mail::list(&pool, &a, bob.id, 50).await.unwrap().len(), 1);
    assert_eq!(
        stored_key_id(&pool, bob.id).await.as_deref(),
        Some(&a.key_id()[..])
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn one_unreadable_message_does_not_hide_the_rest(pool: PgPool) {
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let (a, b) = (key_a(), key_b());
    let first = deliver(&pool, &a, bob.id, "Subject: one\r\n\r\nx\r\n").await;
    let foreign = insert_foreign_message(&pool, &b, bob.id).await;
    let last = deliver(&pool, &a, bob.id, "Subject: two\r\n\r\ny\r\n").await;

    // The list skips the message that does not open and keeps the others.
    let listed = mail::list(&pool, &a, bob.id, 50).await.unwrap();
    let ids: Vec<Uuid> = listed.iter().map(|s| s.id).collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&first) && ids.contains(&last));
    assert!(!ids.contains(&foreign));
    assert!(
        listed
            .iter()
            .all(|s| s.envelope_from == "alice@example.org")
    );

    // Reading the damaged one keeps failing; the others still read.
    assert!(matches!(
        mail::raw(&pool, &a, bob.id, foreign).await,
        Err(MailError::Crypto(CryptoError::Open))
    ));
    assert_eq!(
        mail::raw(&pool, &a, bob.id, last).await.unwrap().unwrap(),
        b"Subject: two\r\n\r\ny\r\n"
    );
    // The row itself is kept (ADR-015: nothing is removed unflagged).
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM mailbox_messages WHERE id = $1")
        .bind(foreign)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

/// Server #114: migration 0021 clears ids stored in the earlier form (#51:
/// SHA-256 of a fixed-nonce key-check seal), which no longer match the
/// HMAC id. Without it the right key would refuse its own rows as
/// `WrongKey`; with it the next good unwrap stores the new id.
#[sqlx::test(migrations = false)]
async fn migration_0021_clears_ids_of_the_earlier_form(pool: PgPool) {
    let migrations = || oceanmail_server::db::MIGRATOR.iter();
    for m in migrations().filter(|m| m.version < 21) {
        sqlx::raw_sql(m.sql.clone()).execute(&pool).await.unwrap();
    }
    let bob = accounts::create(&pool, "bob", AccountKind::Person, PW)
        .await
        .unwrap();
    let a = key_a();
    let m = deliver_before_0021(&pool, &a, bob.id).await;
    // As stored before #114: an 8-byte id the HMAC derivation never gives.
    let old_id = [0x5a_u8; 8];
    assert_ne!(old_id, a.key_id());
    sqlx::query("UPDATE account_mail_keys SET mail_key_id = $1")
        .bind(&old_id[..])
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        mail::raw(&pool, &a, bob.id, m).await,
        Err(MailError::Crypto(CryptoError::WrongKey { .. }))
    ));

    let m21 = migrations()
        .find(|m| m.version == 21)
        .expect("migration 0021");
    sqlx::raw_sql(m21.sql.clone()).execute(&pool).await.unwrap();
    assert_eq!(stored_key_id(&pool, bob.id).await, None);
    assert!(mail::raw(&pool, &a, bob.id, m).await.unwrap().is_some());
    assert_eq!(
        stored_key_id(&pool, bob.id).await.as_deref(),
        Some(&a.key_id()[..])
    );
}
