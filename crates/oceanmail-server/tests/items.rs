//! Mail that Stations push (gateway API 0.1, section 5.2), from the sealed
//! item to mailcow's SMTP.

mod support;

use std::time::Duration;

use axum::http::{Method, StatusCode};
use oceanmail_server::accounts::store::{self as accounts, AccountKind};
use oceanmail_server::config::{MailcowSmtpConfig, MailcowSmtpTls};
use oceanmail_server::home::store::{EventKind, confirm, holder_depart, station_event};
use oceanmail_server::keys::wharf::verify;
use oceanmail_server::mail::outbound::Worker;
use oceanmail_server::mail::submit::Submitter;
use serde_json::{Value, json};
use sqlx::PgPool;
use support::omail::{DOMAIN, Keys, Letter, Station, WHARF, keys, mail_key};
use support::smtp::FakeSmtp;
use support::station::{Wharf, wharf_with};
use time::OffsetDateTime;
use uuid::Uuid;

/// The Station `kd7abc` with `joe` aboard, and `wdx1234` with `bob`.
struct Grid {
    keys: Keys,
    wharf: Wharf,
    boat: Station,
    other: Station,
    other_cert: [u8; 32],
    joe: Uuid,
}

async fn aboard(pool: &PgPool, station: &Station, name: &str) -> Uuid {
    let account = accounts::create(pool, name, AccountKind::Person, "correct horse battery")
        .await
        .unwrap();
    let id: Uuid = sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1")
        .bind(&station.call_sign)
        .fetch_one(pool)
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    station_event(pool, id, Uuid::new_v4(), name, EventKind::Joined, now)
        .await
        .unwrap();
    confirm(pool, account.id, &station.call_sign).await.unwrap();
    account.id
}

async fn grid(pool: &PgPool) -> Grid {
    let keys = keys();
    let wharf = wharf_with(pool, Some(keys.items.clone())).await;
    let other_cert = wharf.station(pool, "wdx1234").await;
    let (boat, other) = (Station::new("kd7abc"), Station::new("wdx1234"));
    boat.publish(pool, &keys, boat.signing.public()).await;
    other.publish(pool, &keys, other.signing.public()).await;
    let joe = aboard(pool, &boat, "joe").await;
    aboard(pool, &other, "bob").await;
    Grid {
        keys,
        wharf,
        boat,
        other,
        other_cert,
        joe,
    }
}

impl Grid {
    async fn put(&self, cert: [u8; 32], id: &str, object: Vec<u8>) -> (StatusCode, Value) {
        let path = format!("/v0/station/items/{id}");
        let (status, headers, body) = self
            .wharf
            .raw(
                Some(cert),
                Method::PUT,
                &path,
                "application/octet-stream",
                object,
            )
            .await;
        assert_eq!(headers["oceanmail-gateway-version"], "0.1");
        (status, body)
    }

    /// Joe's Station seals `letter` and pushes it itself.
    async fn send(&self, letter: &Letter) -> (StatusCode, Value) {
        let (id, object) = letter.seal(&self.boat, &self.keys.sealing);
        self.put(self.wharf.cert, &id, object).await
    }

    /// The reason the origin Station hears. The other Station hears nothing
    /// but `not_accepted` about the same item.
    async fn refusal(&self, letter: &Letter) -> String {
        let (id, object) = letter.seal(&self.boat, &self.keys.sealing);
        let (status, body) = self.put(self.other_cert, &id, object.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["reason"], "not_accepted", "{body}");
        let (status, body) = self.put(self.wharf.cert, &id, object).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        body["reason"].as_str().unwrap().to_owned()
    }

    async fn exchange(&self, relay: Value) -> Value {
        let request = json!({"exchange_id": Uuid::new_v4(), "ack_cursor": null,
            "directory_version": 0, "accounts": [], "confirmations": [], "deletes": [],
            "flags": [], "usage": [], "relay": relay});
        let (status, _, body) = self
            .wharf
            .ask(Method::POST, "/v0/station/exchange", &request)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

async fn queued(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbound_messages")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn worker(pool: &PgPool, smtp: &FakeSmtp) -> Worker {
    let file = std::env::temp_dir().join(format!("om-items-smtp-{}", Uuid::new_v4()));
    oceanmail_server::keyfile::write_new(&file, b"secret\n").unwrap();
    let submitter = Submitter::from_config(&MailcowSmtpConfig {
        host: smtp.addr.ip().to_string(),
        port: smtp.addr.port(),
        tls: MailcowSmtpTls::Off,
        user: "relay".into(),
        password_file: file.clone(),
        timeout: Duration::from_secs(5),
        helo: "wharf.test".into(),
    })
    .unwrap();
    std::fs::remove_file(file).unwrap();
    Worker::new(pool.clone(), mail_key(), submitter)
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn mail_from_a_station_reaches_mailcow_once(pool: PgPool) {
    let g = grid(&pool).await;
    let bob = g.other.address("bob");
    let letter = Letter::new(&g.boat, "joe", &["ann@example.org", &bob]);
    let (id, object) = letter.seal(&g.boat, &g.keys.sealing);
    let path = format!("/v0/station/items/{id}");
    let head = || {
        g.wharf.raw(
            Some(g.wharf.cert),
            Method::HEAD,
            &path,
            "text/plain",
            vec![],
        )
    };
    assert_eq!(head().await.0, StatusCode::NOT_FOUND);

    let (status, first) = g.put(g.wharf.cert, &id, object.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["item_id"], id);
    assert_eq!(first["status"], "wharf_stored");
    let receipt = first["receipt"].as_str().unwrap();
    let said = g.boat.open_receipt(&g.keys, receipt);
    for part in [&letter.random[..], WHARF.as_bytes(), b"wharf_stored"] {
        assert!(said.windows(part.len()).any(|w| w == part));
    }

    // Again, by either Station: the same answer, and nothing new.
    for cert in [g.wharf.cert, g.other_cert] {
        let (status, again) = g.put(cert, &id, object.clone()).await;
        assert_eq!((status, &again), (StatusCode::OK, &first));
    }
    let (status, headers, _) = head().await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["oceanmail-status"], "wharf_stored");
    // The same message in another seal is another item, but one message.
    let (status, resealed) = g.send(&letter).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(resealed["item_id"], id);
    assert_eq!(queued(&pool).await, 1);
    let at = first["at"].clone();
    let missing = "00".repeat(16);
    let relay = json!([{"item_id": id, "state": "held", "at": at},
                       {"item_id": missing, "state": "held", "at": at}]);
    assert_eq!(g.exchange(relay).await["wharf_holds"], json!([id]));

    // Remembered for a year.
    let retention = oceanmail_server::retention::RetentionConfig::default();
    for (days, items) in [(364, 0), (366, 2)] {
        let then = OffsetDateTime::now_utc() + time::Duration::days(days);
        let report = oceanmail_server::retention::run_once(&pool, &retention, then)
            .await
            .unwrap();
        assert_eq!(report.items, items);
    }

    let smtp = FakeSmtp::start("relay", "secret").await;
    worker(&pool, &smtp).drain().await.unwrap();
    let sent = smtp.messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].mail_from, format!("joe@{DOMAIN}"));
    assert_eq!(sent[0].rcpt_to, ["ann@example.org", "bob@mail.test"]);
    assert_eq!(
        String::from_utf8_lossy(&sent[0].data),
        "From: joe@mail.test\r\nTo: ann@example.org, bob@mail.test\r\n\
         Subject: hi\r\n\r\nhello\r\n"
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_same_item_twice_at_once_is_queued_once(pool: PgPool) {
    let g = grid(&pool).await;
    let letter = Letter::new(&g.boat, "joe", &["ann@example.org"]);
    let (id, object) = letter.seal(&g.boat, &g.keys.sealing);
    let (a, b, c) = tokio::join!(
        g.put(g.wharf.cert, &id, object.clone()),
        g.put(g.other_cert, &id, object),
        g.send(&letter),
    );
    assert_eq!(a.1, b.1);
    assert_ne!(a.0, b.0);
    assert_eq!(c.0, StatusCode::CREATED);
    assert_eq!(queued(&pool).await, 1);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn only_the_origin_station_hears_why(pool: PgPool) {
    let g = grid(&pool).await;
    let letter = Letter::new(&g.boat, "joe", &["ann@example.org"]);
    let with = |change: &dyn Fn(&mut Letter)| {
        let mut l = letter.clone();
        change(&mut l);
        l
    };
    let cases: [(&str, Letter); 9] = [
        (
            "no_grant",
            Letter::new(&g.boat, "bob", &["ann@example.org"]),
        ),
        (
            "no_grant",
            Letter::new(&g.boat, "nobody", &["a@example.org"]),
        ),
        // Signed by a Station the sender is not on.
        ("bad_sender", with(&|l| l.from = g.other.address("bob"))),
        ("bad_sender", with(&|l| l.from = "joe@mail.test".into())),
        (
            "bad_sender",
            with(&|l| l.message = l.message.replace("From: joe", "From: eve")),
        ),
        (
            "unknown_recipient",
            with(&|l| l.to.push(g.other.address("joe"))),
        ),
        (
            "not_for_wharf",
            with(&|l| l.dest = "kd7abc.grid.test".into()),
        ),
        ("bad_message", with(&|l| l.message = "no header".into())),
        (
            "bad_message",
            with(&|l| l.msg_station = "wdx1234.grid.test".into()),
        ),
    ];
    for (reason, letter) in cases {
        assert_eq!(g.refusal(&letter).await, reason);
    }

    // Addressed to this Wharf, but sealed to another key.
    let (id, object) = letter.seal(&g.boat, g.other.sealing.public());
    let (_, body) = g.put(g.wharf.cert, &id, object).await;
    assert_eq!(body["reason"], "not_for_wharf");

    sqlx::query("UPDATE accounts SET disabled_at = now() WHERE id = $1")
        .bind(g.joe)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(g.refusal(&letter).await, "account_state");
    sqlx::query("UPDATE accounts SET disabled_at = NULL")
        .execute(&pool)
        .await
        .unwrap();
    holder_depart(&pool, g.joe, "kd7abc").await.unwrap();
    assert_eq!(g.refusal(&letter).await, "no_grant");
    assert_eq!(queued(&pool).await, 0);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_signature_counts_only_from_a_station_in_good_standing(pool: PgPool) {
    let g = grid(&pool).await;
    let letter = Letter::new(&g.boat, "joe", &["ann@example.org"]);
    let (id, object) = letter.seal(&g.boat, &g.keys.sealing);

    // `w7new` has no signing key in the directory yet. About its own items
    // it hears that; what it carries for others is taken.
    let new_cert = g.wharf.station(&pool, "w7new").await;
    let new = Station::new("w7new");
    aboard(&pool, &new, "ned").await;
    let own = Letter::new(&new, "ned", &["ann@example.org"]);
    let (own_id, own_object) = own.seal(&new, &g.keys.sealing);
    let (_, body) = g.put(new_cert, &own_id, own_object.clone()).await;
    assert_eq!(body["reason"], "no_signing_key");
    let (status, _) = g.put(new_cert, &id, object.clone()).await;
    assert_eq!(status, StatusCode::CREATED);

    // It publishes Joe's Station's key as its own. That gives it nothing.
    new.publish(&pool, &g.keys, g.boat.signing.public()).await;
    let (_, body) = g.put(new_cert, &own_id, own_object.clone()).await;
    assert_eq!(body["reason"], "not_accepted");
    assert_eq!(g.send(&letter).await.0, StatusCode::CREATED);
    // With its own key its item is taken.
    new.publish(&pool, &g.keys, new.signing.public()).await;
    let (status, _) = g.put(new_cert, &own_id, own_object).await;
    assert_eq!(status, StatusCode::CREATED);

    // One byte of the sealed part changed.
    let mut changed = letter.seal(&g.boat, &g.keys.sealing).1;
    let at = changed.len() - 1;
    changed[at] ^= 1;
    let changed_id = support::omail::item_id(&changed);
    let (_, body) = g.put(g.wharf.cert, &changed_id, changed).await;
    assert_eq!(body["reason"], "not_accepted");

    // A disabled Station's signature does not count, whoever carries it.
    sqlx::query("UPDATE stations SET disabled_at = now() WHERE call_sign = 'kd7abc'")
        .execute(&pool)
        .await
        .unwrap();
    let (id, object) = letter.seal(&g.boat, &g.keys.sealing);
    let (_, body) = g.put(g.other_cert, &id, object).await;
    assert_eq!(body["reason"], "not_accepted");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_sender_hears_that_mailcow_refused(pool: PgPool) {
    let g = grid(&pool).await;
    let letter = Letter::new(&g.boat, "joe", &["ann@example.org", "gone@example.org"]);
    assert_eq!(g.send(&letter).await.0, StatusCode::CREATED);
    let smtp = FakeSmtp::start("relay", "secret").await;
    smtp.reject_rcpt("gone@example.org", "550 no such user");
    worker(&pool, &smtp).drain().await.unwrap();

    let answer = g.exchange(json!([])).await;
    let statuses = answer["statuses"].as_array().unwrap();
    assert_eq!(statuses.len(), 1, "{statuses:?}");
    assert_eq!(statuses[0]["account"], g.joe.to_string());
    assert_eq!(statuses[0]["msg_id"], letter.msg_id());
    assert_eq!(statuses[0]["status"], "amended");
    assert_eq!(statuses[0]["recipient"], "gone@example.org");
    assert_eq!(statuses[0]["reason"], "rejected");
    assert_eq!(statuses[0]["code"], "550");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn what_is_not_an_item_is_refused(pool: PgPool) {
    let g = grid(&pool).await;
    let cert = g.wharf.cert;
    let (status, body) = g.put(cert, &"00".repeat(16), b"x".to_vec()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["reason"], "fingerprint_mismatch");
    let (status, body) = g.put(cert, "ABC", b"x".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "malformed");
    let (_, body) = g
        .put(cert, &support::omail::item_id(b"x"), b"x".to_vec())
        .await;
    assert_eq!(body["reason"], "not_accepted");
    let max = oceanmail_server::gateway::items::MAX_ITEM_BYTES;
    let (status, body) = g.put(cert, &"00".repeat(16), vec![0; max + 1]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["limit_bytes"], max);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn stations_get_the_wharfs_signed_keys(pool: PgPool) {
    let g = grid(&pool).await;
    let path = "/v0/station/wharf-keys";
    let (status, _, body) = g.wharf.ask(Method::GET, path, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let signed = serde_json::from_value(body).unwrap();
    let record = verify(&signed, g.keys.directory.public_key()).unwrap();
    assert_eq!(record.name, WHARF);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_wharf_without_keys_takes_no_items(pool: PgPool) {
    let bare = wharf_with(&pool, None).await;
    let path = "/v0/station/wharf-keys";
    let (status, _, _) = bare.ask(Method::GET, path, &Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let item = format!("/v0/station/items/{}", "00".repeat(16));
    let (status, _, _) = bare.ask(Method::PUT, &item, &Value::Null).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}
