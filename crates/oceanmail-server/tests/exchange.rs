//! The manifest exchange with a Station (gateway API 0.1, sections 4 and 8).

mod support;

use axum::http::{Method, StatusCode};
use oceanmail_server::accounts::store::{AccountKind, create};
use oceanmail_server::gateway::log::{Notice, Status, notify};
use oceanmail_server::home::store::{EventKind, confirm, holder_depart, station_event};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::station::{Wharf, wharf};
use time::OffsetDateTime;
use uuid::Uuid;

const PATH: &str = "/v0/station/exchange";
const AT: &str = "2026-12-28T09:00:00Z";
const CONTENT: &str = "00112233445566778899aabbccddeeff";
const ITEM: &str = "ffeeddccbbaa99887766554433221100";

async fn account(pool: &PgPool, name: &str) -> Uuid {
    create(pool, name, AccountKind::Person, "correct horse battery")
        .await
        .unwrap()
        .id
}

/// `name` joins the Station and confirms it.
async fn join(pool: &PgPool, call_sign: &str, account: Uuid, name: &str) {
    let station: Uuid = sqlx::query_scalar("SELECT id FROM stations WHERE call_sign = $1")
        .bind(call_sign)
        .fetch_one(pool)
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    station_event(pool, station, Uuid::new_v4(), name, EventKind::Joined, now)
        .await
        .unwrap();
    confirm(pool, account, call_sign).await.unwrap();
}

async fn tell(pool: &PgPool, account: Uuid, msg_id: &str) -> usize {
    let notice = Notice {
        msg_id: msg_id.into(),
        status: Status::LeftOutbox {
            recipient: "bob@example.com".into(),
        },
        at: OffsetDateTime::UNIX_EPOCH,
    };
    let mut conn = pool.acquire().await.unwrap();
    notify(&mut conn, account, &notice).await.unwrap()
}

/// An exchange without entries.
fn empty(ack: Value) -> Value {
    json!({"exchange_id": Uuid::new_v4(), "ack_cursor": ack, "directory_version": 0,
           "accounts": [], "confirmations": [], "deletes": [], "flags": [], "usage": [],
           "relay": []})
}

fn with(mut request: Value, field: &str, entries: Value) -> Value {
    request[field] = entries;
    request
}

async fn ok(w: &Wharf, request: &Value) -> Value {
    let (status, headers, body) = w.ask(Method::POST, PATH, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["oceanmail-gateway-version"], "0.1");
    body
}

/// Status, and the code or, for a refusal, its reason.
async fn refusal(w: &Wharf, request: &Value) -> (u16, String) {
    let (status, _, body) = w.ask(Method::POST, PATH, request).await;
    let why = body["reason"].as_str().or(body["code"].as_str());
    (status.as_u16(), why.unwrap_or_default().to_owned())
}

fn msg_ids(answer: &Value) -> Vec<&str> {
    let statuses = answer["statuses"].as_array().unwrap();
    statuses
        .iter()
        .map(|s| s["msg_id"].as_str().unwrap())
        .collect()
}

fn outcomes(answer: &Value) -> Vec<&str> {
    let results = answer["results"].as_array().unwrap();
    results
        .iter()
        .map(|r| r["result"].as_str().unwrap())
        .collect()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_new_station_gets_the_names_and_the_directory(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    let request = empty(Value::Null);
    let answer = ok(&w, &request).await;
    assert_eq!(
        answer,
        json!({"exchange_id": request["exchange_id"], "next_cursor": "c0", "more": false,
               "available": [], "statuses": [], "results": [], "limits": [],
               "directory": {"current": 0}, "wharf_holds": []})
    );

    join(&pool, "kd7abc", alice, "alice").await;
    let answer = ok(&w, &empty(Value::Null)).await;
    assert_eq!(
        answer["account_names"],
        json!([{"account": alice, "username": "alice"}])
    );
    let mut ahead = empty(json!("c0"));
    ahead["directory_version"] = json!(3);
    let answer = ok(&w, &ahead).await;
    assert_eq!(answer["directory"], json!({"full": true, "version": 0}));
    assert_eq!(answer.get("account_names"), None);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn entries_wait_until_the_station_acknowledges_them(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    assert_eq!(tell(&pool, alice, "m0").await, 0, "no Station serves alice");
    join(&pool, "kd7abc", alice, "alice").await;
    assert_eq!(tell(&pool, alice, "m1").await, 1);
    assert_eq!(tell(&pool, alice, "m2").await, 1);

    let first = ok(&w, &empty(Value::Null)).await;
    assert_eq!(
        first["statuses"][0],
        json!({"account": alice, "msg_id": "m1", "status": "left_outbox",
               "recipient": "bob@example.com", "at": "1970-01-01T00:00:00Z"})
    );
    assert_eq!(msg_ids(&first), ["m1", "m2"]);
    // The answer was lost, and so was the Station's memory of asking.
    assert_eq!(msg_ids(&ok(&w, &empty(Value::Null)).await), ["m1", "m2"]);

    tell(&pool, alice, "m3").await;
    let ack = first["next_cursor"].clone();
    let second = ok(&w, &empty(ack.clone())).await;
    assert_eq!(msg_ids(&second), ["m3"]);
    // Not acknowledged, so again.
    assert_eq!(msg_ids(&ok(&w, &empty(ack.clone())).await), ["m3"]);
    let third = ok(&w, &empty(second["next_cursor"].clone())).await;
    assert!(msg_ids(&third).is_empty());
    assert_eq!(third["next_cursor"], second["next_cursor"]);

    // What was acknowledged is forgotten, so an older cursor misses entries.
    for gone in [ack, json!("c9"), json!("c03"), json!("c-1"), json!("x")] {
        assert_eq!(
            refusal(&w, &empty(gone)).await,
            (422, "cursor_expired".into())
        );
    }
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_long_list_comes_in_pages(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    for n in 0..501 {
        tell(&pool, alice, &format!("m{n}")).await;
    }
    let first = ok(&w, &empty(Value::Null)).await;
    assert_eq!((&first["more"], msg_ids(&first).len()), (&json!(true), 500));
    assert_eq!(msg_ids(&first)[..2], ["m0", "m1"]);
    let rest = ok(&w, &empty(first["next_cursor"].clone())).await;
    assert_eq!(
        (&rest["more"], msg_ids(&rest)),
        (&json!(false), vec!["m500"])
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn entries_the_station_never_acknowledged_are_kept_30_days(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    tell(&pool, alice, "m1").await;
    let ack = ok(&w, &empty(Value::Null)).await["next_cursor"].clone();
    tell(&pool, alice, "m2").await;
    ok(&w, &empty(ack.clone())).await;
    let age = |days: i32| {
        sqlx::query("UPDATE gateway_log SET first_sent_at = now() - make_interval(days => $1)")
            .bind(days)
            .execute(&pool)
    };
    age(29).await.unwrap();
    assert_eq!(msg_ids(&ok(&w, &empty(ack.clone())).await), ["m2"]);
    age(31).await.unwrap();
    tell(&pool, alice, "m3").await;
    assert_eq!(
        refusal(&w, &empty(ack)).await,
        (422, "cursor_expired".into())
    );
    let again = ok(&w, &empty(Value::Null)).await;
    assert_eq!(msg_ids(&again), ["m3"]);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn the_same_exchange_gets_the_same_answer_and_happens_once(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    tell(&pool, alice, "m1").await;
    let delete = json!([{"delete_id": Uuid::new_v4(), "account": alice, "msg_id": "m", "at": AT}]);
    let request = with(empty(Value::Null), "deletes", delete.clone());
    let first = ok(&w, &request).await;
    assert_eq!(outcomes(&first), ["applied"]);
    tell(&pool, alice, "m2").await;
    assert_eq!(ok(&w, &request).await, first);

    let mut other = request.clone();
    other["directory_version"] = json!(1);
    assert_eq!(refusal(&w, &other).await, (409, "conflict".into()));

    // Another Station's IDs are its own.
    let cert = w.station(&pool, "w1aw").await;
    let (status, _, _) = w
        .raw(
            Some(cert),
            Method::POST,
            PATH,
            "application/json",
            other.to_string().into(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // After a day the ID is forgotten, the entry is not.
    sqlx::query("UPDATE gateway_exchanges SET answered_at = now() - interval '25 hours'")
        .execute(&pool)
        .await
        .unwrap();
    let late = ok(&w, &request).await;
    assert_eq!(outcomes(&late), ["duplicate"]);
    assert_eq!(msg_ids(&late), ["m1", "m2"]);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn each_entry_gets_its_own_result(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    let bob = account(&pool, "bob").await;
    join(&pool, "kd7abc", alice, "alice").await;
    let usage = |account: Uuid, seq: u32, sent: u32| {
        json!({"account": account, "period": "2026-12", "seq": seq, "radio_send_bytes": sent,
               "radio_receive_bytes": 1, "at": AT})
    };
    let relay = |state: &str| json!({"item_id": ITEM, "state": state, "at": AT});
    let request = |entries: Value| {
        let mut request = empty(Value::Null);
        for (field, list) in entries.as_object().unwrap() {
            request[field] = list.clone();
        }
        request
    };
    let confirmation = |account: Uuid| {
        json!({"content_id": CONTENT, "item_id": ITEM, "msg_id": "m1", "account": account,
               "status": "destination_station_stored", "at": AT, "receipt": "AAEC"})
    };
    let (d1, d2, f1) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let all = json!({
        "confirmations": [confirmation(alice), confirmation(bob)],
        "deletes": [
            {"delete_id": d1, "account": bob, "msg_id": "m2", "at": AT},
            {"delete_id": d2, "account": alice, "msg_id": "m2", "at": AT},
        ],
        "flags": [{"flag_id": f1, "account": alice, "msg_id": "m3", "seen": true,
                   "flagged": false, "at": AT}],
        "usage": [usage(alice, 5, 100), usage(alice, 4, 90), usage(bob, 1, 1),
                  usage(Uuid::new_v4(), 1, 1)],
        "relay": [relay("held")],
    });
    let answer = ok(&w, &request(all.clone())).await;
    assert_eq!(
        answer["results"],
        json!([
            {"content_id": CONTENT, "account": alice, "msg_id": "m1", "result": "applied"},
            {"content_id": CONTENT, "account": bob, "msg_id": "m1", "result": "no_grant"},
            {"delete_id": d1, "result": "no_grant"},
            {"delete_id": d2, "result": "applied"},
            {"flag_id": f1, "result": "applied"},
            {"account": alice, "period": "2026-12", "seq": 5, "result": "applied"},
            {"account": alice, "period": "2026-12", "seq": 4, "result": "duplicate"},
            {"account": bob, "period": "2026-12", "seq": 1, "result": "no_grant"},
            {"account": answer["results"][8]["account"], "period": "2026-12", "seq": 1,
             "result": "no_grant"},
            {"item_id": ITEM, "result": "applied"},
        ])
    );
    // The Wharf cannot hold items yet, and says so.
    assert_eq!(answer["wharf_holds"], json!([]));

    // All of it again, under another ID.
    let again = ok(&w, &request(all)).await;
    assert!(!outcomes(&again).contains(&"applied"), "{again}");

    let more = json!({"usage": [usage(alice, 6, 120)], "relay": [relay("deleted_unconfirmed")]});
    assert_eq!(
        outcomes(&ok(&w, &request(more)).await),
        ["applied", "applied"]
    );
    let sent: Vec<(i64, i64)> = sqlx::query_as("SELECT seq, radio_send_bytes FROM gateway_usage")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(sent, [(6, 120)]);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn after_a_departure_only_usage_from_before_is_taken(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    tell(&pool, alice, "m1").await;
    holder_depart(&pool, alice, "kd7abc").await.unwrap();

    let now = OffsetDateTime::now_utc();
    let month = |year: i32| format!("{year}-{:02}", u8::from(now.month()));
    let usage = |period: String| {
        json!({"account": alice, "period": period, "seq": 1, "radio_send_bytes": 1,
               "radio_receive_bytes": 1, "at": AT})
    };
    let mut request = empty(Value::Null);
    request["deletes"] =
        json!([{"delete_id": Uuid::new_v4(), "account": alice, "msg_id": "m", "at": AT}]);
    request["usage"] = json!([
        usage(month(now.year())),
        usage(month(now.year() - 1)),
        usage(month(now.year() + 1)),
    ]);
    let answer = ok(&w, &request).await;
    assert_eq!(
        outcomes(&answer),
        ["no_grant", "applied", "no_grant", "no_grant"]
    );
    // The notice is not for this Station any more. The cursor passes it.
    assert!(msg_ids(&answer).is_empty());
    assert_eq!(answer["next_cursor"], "c1");

    sqlx::query(
        "UPDATE account_station_past_grants SET confirmed_at = now() - interval '40 days', \
         departed_at = now() - interval '31 days'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut late = empty(Value::Null);
    let mut entry = usage(month(now.year()));
    entry["seq"] = json!(2);
    late["usage"] = json!([entry]);
    assert_eq!(outcomes(&ok(&w, &late).await), ["no_grant"]);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn a_malformed_request_changes_nothing(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    let delete = |msg_id: &str| json!({"delete_id": Uuid::new_v4(), "account": alice, "msg_id": msg_id, "at": AT});
    let usage = |period: &str, seq: i64| {
        json!({"account": alice, "period": period, "seq": seq, "radio_send_bytes": 1,
               "radio_receive_bytes": 1, "at": AT})
    };
    let start = || empty(Value::Null);
    let mut no_accounts = start();
    no_accounts.as_object_mut().unwrap().remove("accounts");
    for request in [
        no_accounts,
        with(start(), "deletes", json!([delete("ok"), delete("")])),
        with(start(), "deletes", json!([delete("ok"), delete("a\u{0}b")])),
        with(start(), "deletes", json!([delete(&"x".repeat(257))])),
        with(
            start(),
            "deletes",
            (0..501).map(|n| delete(&format!("m{n}"))).collect(),
        ),
        with(start(), "usage", json!([usage("2026-13", 1)])),
        with(start(), "usage", json!([usage("2026-12", -1)])),
        with(
            start(),
            "relay",
            json!([{"item_id": "zz", "state": "held", "at": AT}]),
        ),
        with(start(), "directory_version", json!(-1)),
    ] {
        assert_eq!(
            refusal(&w, &request).await,
            (400, "malformed".into()),
            "{request:.300}"
        );
    }
    let rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM gateway_deletes) + (SELECT count(*) FROM gateway_exchanges)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows, 0);
}

/// Joining again starts the grant row over. Usage from the time before is
/// still taken, while the new claim waits and after it is confirmed.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn joining_again_keeps_the_earlier_time(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    holder_depart(&pool, alice, "kd7abc").await.unwrap();
    let station: Uuid = sqlx::query_scalar("SELECT id FROM stations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let joined = EventKind::Joined;
    station_event(&pool, station, Uuid::new_v4(), "alice", joined, now)
        .await
        .unwrap();
    let usage = |seq: u32| {
        json!([{"account": alice, "seq": seq, "radio_send_bytes": 1, "radio_receive_bytes": 1,
                "period": format!("{}-{:02}", now.year(), u8::from(now.month())), "at": AT}])
    };
    let pending = ok(&w, &with(empty(Value::Null), "usage", usage(1))).await;
    assert_eq!(outcomes(&pending), ["applied"]);

    // Confirming twice does not move the start of the grant.
    confirm(&pool, alice, "kd7abc").await.unwrap();
    let start = "SELECT confirmed_at FROM account_station_grants";
    let first: OffsetDateTime = sqlx::query_scalar(start).fetch_one(&pool).await.unwrap();
    confirm(&pool, alice, "kd7abc").await.unwrap();
    let second: OffsetDateTime = sqlx::query_scalar(start).fetch_one(&pool).await.unwrap();
    assert_eq!(first, second);
    holder_depart(&pool, alice, "kd7abc").await.unwrap();
    let ended: i64 = sqlx::query_scalar("SELECT count(*) FROM account_station_past_grants")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ended, 2);
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn an_older_relay_report_does_not_undo_a_newer_one(pool: PgPool) {
    let w = wharf(&pool).await;
    let report = |state: &str, at: &str| {
        let entry = json!([{"item_id": ITEM, "state": state, "at": at}]);
        with(empty(Value::Null), "relay", entry)
    };
    let (gone, held) = ("deleted_unconfirmed", "held");
    for (state, at, outcome) in [
        (held, "2026-12-01T10:00:00Z", "applied"),
        (gone, "2026-12-01T12:00:00Z", "applied"),
        (held, "2026-12-01T10:00:00Z", "duplicate"),
        // The same state again moves its time on.
        (gone, "2026-12-01T14:00:00Z", "duplicate"),
        (held, "2026-12-01T13:00:00Z", "duplicate"),
        (held, "2026-12-01T14:00:00Z", "duplicate"),
        (held, "2026-12-01T15:00:00Z", "applied"),
        // A clock far ahead does not shut out what follows.
        (gone, "2099-01-01T00:00:00Z", "applied"),
        (held, "2099-01-01T00:00:00Z", "applied"),
    ] {
        let answer = ok(&w, &report(state, at)).await;
        assert_eq!(outcomes(&answer), [outcome], "{state} {at}");
    }
}

/// An exchange that finds the Station's row taken waits before it locks a
/// grant: whoever holds the row (`station_event`) wants the grant next.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn an_exchange_and_a_station_event_do_not_deadlock(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    // The rows of an earlier exchange exist: nothing of the log is new.
    ok(&w, &empty(Value::Null)).await;

    let mut event = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM stations FOR UPDATE")
        .execute(&mut *event)
        .await
        .unwrap();
    let entry = json!([{"delete_id": Uuid::new_v4(), "account": alice, "msg_id": "m", "at": AT}]);
    let request = with(empty(Value::Null), "deletes", entry);
    let grant = async {
        // Until the exchange waits for a lock.
        let waits = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE datname = current_database() AND wait_event_type = 'Lock')";
        while !sqlx::query_scalar::<_, bool>(waits)
            .fetch_one(&pool)
            .await
            .unwrap()
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        sqlx::query("SELECT 1 FROM account_station_grants FOR UPDATE NOWAIT")
            .execute(&mut *event)
            .await
            .expect("the exchange holds no grant while it waits");
        event.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(ok(&w, &request), grant);
    assert_eq!(outcomes(&answer), ["applied"]);
}

/// Writers and exchanges at once: a cursor never passes an entry that the
/// Station has not been given.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn no_entry_is_lost_between_writers(pool: PgPool) {
    let w = wharf(&pool).await;
    let alice = account(&pool, "alice").await;
    join(&pool, "kd7abc", alice, "alice").await;
    let writers: Vec<_> = (0..4)
        .map(|writer| {
            let pool = pool.clone();
            tokio::spawn(async move {
                for n in 0..25 {
                    tell(&pool, alice, &format!("w{writer}-{n}")).await;
                }
            })
        })
        .collect();
    let mut got = Vec::new();
    let mut ack = Value::Null;
    loop {
        let done = writers.iter().all(|w| w.is_finished());
        let answer = ok(&w, &empty(ack)).await;
        got.extend(msg_ids(&answer).into_iter().map(str::to_owned));
        ack = answer["next_cursor"].clone();
        if done {
            break;
        }
    }
    let count = got.len();
    got.sort();
    got.dedup();
    assert_eq!((count, got.len()), (100, 100));
}
