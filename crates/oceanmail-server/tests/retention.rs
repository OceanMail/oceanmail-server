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

/// A registration `age_days` old, pending.
async fn registration(pool: &PgPool, age_days: i32) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO station_registrations \
           (id, call_sign, csr_pem, csr_sha256, poll_token_sha256, created_at) \
         VALUES ($1, 'kd7abc', 'x', sha256(convert_to($1::text, 'UTF8')), \
           sha256(convert_to('poll' || $1::text, 'UTF8')), now() - make_interval(days => $2))",
    )
    .bind(id)
    .bind(age_days)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// Server #28: an approval that commits while cleanup waits on the row
/// keeps the registration; other old pending ones still go.
#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn registration_approved_during_cleanup_survives(pool: PgPool) {
    let cfg = RetentionConfig::default();
    let old = cfg.registrations_after.whole_days() as i32 + 1;
    let approving = registration(&pool, old).await;
    let stale = registration(&pool, old).await;
    let fresh = registration(&pool, 0).await;

    // An approval in progress: it holds the row lock (as `approve` does
    // with FOR UPDATE) and has set the status, not yet committed.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM station_registrations WHERE id = $1 FOR UPDATE")
        .bind(approving)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE station_registrations SET status = 'approved', decided_at = now() WHERE id = $1",
    )
    .bind(approving)
    .execute(&mut *tx)
    .await
    .unwrap();

    let p = pool.clone();
    let cleanup = tokio::spawn(async move {
        retention::run_once(&p, &RetentionConfig::default(), OffsetDateTime::now_utc()).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !cleanup.is_finished(),
        "cleanup waits for the approval's lock"
    );
    tx.commit().await.unwrap();
    let r = cleanup.await.unwrap().unwrap();
    assert_eq!(r.registrations, 1, "only the stale pending one");

    let status = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM station_registrations WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(status(approving).await.as_deref(), Some("approved"));
    assert_eq!(status(stale).await, None);
    assert_eq!(status(fresh).await.as_deref(), Some("pending"));
}
