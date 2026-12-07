use std::process::ExitCode;

use oceanmail_server::accounts::{self, AccountKind};
use oceanmail_server::{Config, db, http};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("OCEANMAIL_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "usage:
  oceanmail-server [serve]
  oceanmail-server account create (person|vessel) NAME   (password on stdin)
  oceanmail-server account disable NAME";

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let config = Config::from_env()?;
    let pool = db::connect(&config).await?;
    db::migrate(&pool).await?;

    match args.as_slice() {
        [] | ["serve"] => serve(config, pool).await,
        ["account", "create", kind, name] => {
            let kind = AccountKind::parse(kind).ok_or(USAGE)?;
            let mut pw = String::new();
            std::io::stdin().read_line(&mut pw)?;
            let pw = pw.trim_end_matches(['\r', '\n']);
            let a = accounts::store::create(&pool, name, kind, pw).await?;
            println!("{}", serde_json::to_string(&a)?);
            Ok(())
        }
        ["account", "disable", name] => {
            accounts::store::disable(&pool, name).await?;
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

async fn serve(config: Config, pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let app = http::router(http::AppState { db: pool });
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "oceanmail-server started");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("oceanmail-server stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { () = ctrl_c => {}, () = term => {} }
}
