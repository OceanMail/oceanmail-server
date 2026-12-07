use oceanmail_server::audit;
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn audit_events_are_append_only(pool: PgPool) {
    let id = audit::record(
        &pool,
        "accounts",
        "account.created",
        Some("acct-1"),
        json!({"n": 1}),
    )
    .await
    .unwrap();
    assert!(id > 0);

    let upd = sqlx::query("UPDATE audit_events SET action = 'x' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(upd.is_err(), "update must be refused");

    let del = sqlx::query("DELETE FROM audit_events WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(del.is_err(), "delete must be refused");
}

#[sqlx::test(migrator = "oceanmail_server::db::MIGRATOR")]
async fn audit_rejects_malformed_names(pool: PgPool) {
    for (domain, action) in [("Accounts", "ok"), ("accounts", "Bad Action"), ("", "x")] {
        assert!(
            audit::record(&pool, domain, action, None, json!({}))
                .await
                .is_err(),
            "{domain:?}/{action:?} should be rejected"
        );
    }
}
