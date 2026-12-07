use oceanmail_server::retention::{self, RetentionConfig};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

async fn account(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO accounts (id, name, kind) VALUES ($1, $2, 'person')")
        .bind(id)
        .bind(format!("p{}", &id.simple().to_string()[..8]))
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn session(
    pool: &PgPool,
    acct: Uuid,
    expires: OffsetDateTime,
    revoked: Option<OffsetDateTime>,
) {
    sqlx::query(
        "INSERT INTO account_sessions (token_sha256, account_id, expires_at, revoked_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().as_bytes().repeat(2))
    .bind(acct)
    .bind(expires)
    .bind(revoked)
    .execute(pool)
    .await
    .unwrap();
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn deletes_only_old_ended_sessions_and_failures(pool: PgPool) {
    let now = OffsetDateTime::now_utc();
    let a = account(&pool).await;
    session(&pool, a, now + Duration::hours(1), None).await; // live
    session(&pool, a, now - Duration::days(2), None).await; // recently expired
    session(&pool, a, now - Duration::days(40), None).await; // old expired
    session(
        &pool,
        a,
        now + Duration::hours(1),
        Some(now - Duration::days(31)),
    )
    .await; // old revoked
    for age in [Duration::minutes(1), Duration::days(3)] {
        sqlx::query("INSERT INTO account_login_failures (account_id, failed_at) VALUES ($1, $2)")
            .bind(a)
            .bind(now - age)
            .execute(&pool)
            .await
            .unwrap();
    }

    let r = retention::run_once(&pool, &RetentionConfig::default(), now)
        .await
        .unwrap();
    assert_eq!((r.sessions, r.login_failures, r.telemetry), (2, 1, 0));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM account_sessions").await,
        2
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM account_login_failures").await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events WHERE action = 'retention.run'"
        )
        .await,
        1
    );

    // Nothing left to do: no second audit event.
    let r = retention::run_once(&pool, &RetentionConfig::default(), now)
        .await
        .unwrap();
    assert_eq!(r.total(), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events WHERE action = 'retention.run'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn telemetry_kept_by_default_and_unacked_never_deleted(pool: PgPool) {
    let now = OffsetDateTime::now_utc();
    let st = Uuid::new_v4();
    sqlx::query("INSERT INTO stations (id, call_sign) VALUES ($1, 'kl7test')")
        .bind(st)
        .execute(&pool)
        .await
        .unwrap();
    // seq 1, 2 acked and old; seq 4 old but not acked (gap at 3); seq 5 new.
    for (seq, age) in [(1i64, 100), (2, 100), (4, 100), (5, 0)] {
        let at = now - Duration::days(age);
        sqlx::query(
            "INSERT INTO station_telemetry (station_id, seq, occurred_at, received_at, kind, data) \
             VALUES ($1, $2, $3, $3, 'link.up', '{}')",
        )
        .bind(st)
        .bind(seq)
        .bind(at)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO station_telemetry_cursor (station_id, acked_through) VALUES ($1, 2)")
        .bind(st)
        .execute(&pool)
        .await
        .unwrap();

    let r = retention::run_once(&pool, &RetentionConfig::default(), now)
        .await
        .unwrap();
    assert_eq!(r.telemetry, 0, "off unless configured");

    let cfg = RetentionConfig {
        telemetry_after: Some(Duration::days(90)),
        ..RetentionConfig::default()
    };
    let r = retention::run_once(&pool, &cfg, now).await.unwrap();
    assert_eq!(r.telemetry, 2);
    let left: Vec<i64> = sqlx::query_scalar("SELECT seq FROM station_telemetry ORDER BY seq")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(left, vec![4, 5]);
}
