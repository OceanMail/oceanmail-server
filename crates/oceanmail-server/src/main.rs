use std::process::ExitCode;

use oceanmail_server::accounts::{self, AccountKind};
use std::sync::Arc;

use oceanmail_server::keys::{self, DirectorySigner};
use oceanmail_server::stations::{
    self, StationCa, api::StationState, tls::StationPeer, tls::StationTlsListener,
};
use oceanmail_server::{Config, db, gateway, http, mail, mailcow};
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
  oceanmail-server check [--imap-mailbox ADDRESS]
  oceanmail-server retention run
  oceanmail-server account create (person|vessel) NAME   (password on stdin)
  oceanmail-server account disable NAME
  oceanmail-server mail-key init
  oceanmail-server station-ca init
  oceanmail-server station status
  oceanmail-server station pending
  oceanmail-server station approve REGISTRATION_ID
  oceanmail-server station reject REGISTRATION_ID
  oceanmail-server station reject-all-pending
  oceanmail-server station revoke CALL_SIGN
  oceanmail-server station disable CALL_SIGN
  oceanmail-server station enable CALL_SIGN
  oceanmail-server home depart ACCOUNT CALL_SIGN
  oceanmail-server key-directory init
  oceanmail-server key-directory show
  oceanmail-server wharf-keys init NAME
  oceanmail-server wharf-keys sign
  oceanmail-server wharf-keys show
  oceanmail-server keys pending
  oceanmail-server keys sign CALL_SIGN [--min-serial N]
  oceanmail-server keys revoke CALL_SIGN [--min-serial N]
  oceanmail-server promotion sign --item-id HEX --item-size BYTES --operator NAME
                   (--grid | --call-sign CALL_SIGN ...) [--lifetime MINUTES]
  oceanmail-server promotion withdraw PROMOTION_ID --operator NAME
  oceanmail-server outbound held [--show-addresses] [--waiting]
  oceanmail-server outbound release [--unknown] MESSAGE_ID
  oceanmail-server outbound give-up MESSAGE_ID [--recipient IDX ...]
  oceanmail-server outbound reconcile
  oceanmail-server fill held
  oceanmail-server fill retry (--all | ACCOUNT CALL_SIGN)";

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // `check` runs no migration and needs no working database to report.
    if let ["check", rest @ ..] = args.as_slice() {
        return check(rest).await;
    }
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
        ["retention", "run"] => {
            let r = oceanmail_server::retention::run_once(
                &pool,
                &config.retention,
                time::OffsetDateTime::now_utc(),
            )
            .await?;
            println!("{}", serde_json::to_string(&r)?);
            Ok(())
        }
        ["account", "disable", name] => {
            accounts::store::disable(&pool, name).await?;
            Ok(())
        }
        ["mail-key", "init"] => {
            let path = config
                .mail_key_file
                .as_deref()
                .ok_or("OCEANMAIL_MAIL_KEY_FILE is not set")?;
            mail::crypto::MailKey::init(path)?;
            println!("mail key written to {} (lab only, Q25)", path.display());
            Ok(())
        }
        ["station-ca", "init"] => {
            let ca = StationCa::init(ca_dir(&config)?)?;
            println!(
                "Station CA created. SHA-256 fingerprint: {}",
                ca.fingerprint()
            );
            Ok(())
        }
        ["station", "status"] => {
            for st in stations::store::status(&pool).await? {
                println!("{}", serde_json::to_string(&st)?);
            }
            Ok(())
        }
        ["station", "pending"] => {
            for r in stations::store::pending(&pool).await? {
                println!("{}", serde_json::to_string(&r)?);
            }
            Ok(())
        }
        ["station", "approve", id] => {
            let ca = StationCa::load(ca_dir(&config)?)?;
            let a = stations::store::approve(&pool, &ca, id.parse()?).await?;
            println!(
                "approved {} (station {}), certificate serial {}, {} previous certificate(s) revoked",
                a.call_sign, a.station_id, a.serial_hex, a.revoked_previous
            );
            Ok(())
        }
        ["station", "reject", id] => {
            stations::store::reject(&pool, id.parse()?).await?;
            Ok(())
        }
        ["station", "reject-all-pending"] => {
            let n = stations::store::reject_all_pending(&pool).await?;
            println!("{n} pending registration(s) rejected");
            Ok(())
        }
        ["station", "revoke", call_sign] => {
            let n = stations::store::revoke(&pool, call_sign).await?;
            println!("{n} certificate(s) revoked");
            Ok(())
        }
        ["station", action @ ("disable" | "enable"), call_sign] => {
            let disable = *action == "disable";
            let changed = stations::store::set_disabled(&pool, call_sign, disable).await?;
            let state = if disable { "disabled" } else { "enabled" };
            if changed {
                println!("{call_sign} {state}");
            } else {
                println!("{call_sign} was already {state}");
            }
            Ok(())
        }
        ["home", "depart", account, call_sign] => {
            oceanmail_server::home::store::operator_depart(&pool, account, call_sign).await?;
            println!("{account} departed from {call_sign}");
            Ok(())
        }
        ["key-directory", "init"] => {
            let signer = DirectorySigner::init(key_directory_dir(&config)?)?;
            print_directory_key(&signer);
            Ok(())
        }
        ["key-directory", "show"] => {
            print_directory_key(&DirectorySigner::load(key_directory_dir(&config)?)?);
            Ok(())
        }
        ["wharf-keys", "init", name] => {
            let directory = DirectorySigner::load(key_directory_dir(&config)?)?;
            let now = time::OffsetDateTime::now_utc();
            let dir = wharf_keys_dir(&config)?;
            print_wharf_keys(&keys::WharfKeys::init(dir, name, &directory, now)?);
            Ok(())
        }
        ["wharf-keys", "sign"] => {
            let directory = DirectorySigner::load(key_directory_dir(&config)?)?;
            let now = time::OffsetDateTime::now_utc();
            let dir = wharf_keys_dir(&config)?;
            print_wharf_keys(&keys::WharfKeys::sign(dir, &directory, now)?);
            println!("restart the Wharf to serve it");
            Ok(())
        }
        ["wharf-keys", "show"] => {
            print_wharf_keys(&keys::WharfKeys::load(wharf_keys_dir(&config)?)?);
            Ok(())
        }
        ["keys", "pending"] => {
            for k in keys::store::pending(&pool).await? {
                println!("{}", serde_json::to_string(&k)?);
            }
            Ok(())
        }
        ["keys", action @ ("sign" | "revoke"), call_sign, rest @ ..] => {
            let min_serial = match rest {
                [] => None,
                ["--min-serial", n] => Some(
                    n.parse::<i64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("--min-serial takes a positive whole number")?,
                ),
                _ => return Err(USAGE.into()),
            };
            let signer = DirectorySigner::load(key_directory_dir(&config)?)?;
            let now = time::OffsetDateTime::now_utc();
            let s = if *action == "sign" {
                keys::store::sign_at_least(&pool, &signer, call_sign, now, min_serial).await?
            } else {
                keys::store::revoke_at_least(&pool, &signer, call_sign, now, min_serial).await?
            };
            println!("{}", serde_json::to_string(&s)?);
            Ok(())
        }
        ["promotion", "withdraw", id, "--operator", operator] => {
            let id: uuid::Uuid = id.parse().map_err(|_| "PROMOTION_ID is a UUID")?;
            let signer = DirectorySigner::load(key_directory_dir(&config)?)?;
            let now = time::OffsetDateTime::now_utc();
            let signed =
                keys::promotion::issue::withdraw(&pool, &signer, id, operator, now).await?;
            println!("{}", serde_json::to_string(&signed)?);
            Ok(())
        }
        ["promotion", "sign", rest @ ..] => {
            let request = keys::promotion::issue::Request::parse(rest)
                .map_err(|e| format!("{e}\n{USAGE}"))?;
            let signer = DirectorySigner::load(key_directory_dir(&config)?)?;
            let now = time::OffsetDateTime::now_utc();
            let signed = keys::promotion::issue::sign(&pool, &signer, &request, now).await?;
            println!("{}", serde_json::to_string(&signed)?);
            Ok(())
        }
        ["outbound", "held", rest @ ..] => {
            let (mut show, mut waiting) = (false, false);
            for flag in rest {
                match *flag {
                    "--show-addresses" if !show => show = true,
                    "--waiting" if !waiting => waiting = true,
                    _ => return Err(USAGE.into()),
                }
            }
            let key = if show {
                Some(mail::crypto::MailKey::from_config(&config)?)
            } else {
                None
            };
            let held = mail::outbound::held_with(&pool, key.as_ref(), waiting).await?;
            for h in &held {
                println!("{}", serde_json::to_string(h)?);
            }
            if waiting {
                eprintln!("{} recipient(s) held or waiting", held.len());
            } else {
                eprintln!("{} recipient(s) held", held.len());
            }
            let unreadable = held.iter().filter(|h| h.unreadable).count();
            if unreadable > 0 {
                eprintln!(
                    "{unreadable} recipient(s) marked unreadable: their sealed data or account \
                     key could not be opened with this mail key"
                );
            }
            Ok(())
        }
        ["outbound", "release", id] => {
            let n =
                mail::outbound::release(&pool, id.parse()?, mail::outbound::Release::Setup).await?;
            println!("{n} recipient(s) released (setup)");
            Ok(())
        }
        ["outbound", "release", "--unknown", id] => {
            let id: uuid::Uuid = id.parse()?;
            eprintln!(
                "Recipients held as unknown were sent, but mailcow never answered the end of \
                 the data: mailcow may already have the message, and releasing them can \
                 deliver it twice. The queue id {id} is not sent to mailcow. Look for the \
                 message's Message-ID header and recipients, which `outbound held \
                 --show-addresses` prints, in mailcow's Postfix log first.\n\
                 Type `not in mailcow` to confirm that mailcow does not have it:"
            );
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if answer.trim() != "not in mailcow" {
                return Err("not confirmed; nothing released".into());
            }
            let n = mail::outbound::release(&pool, id, mail::outbound::Release::SetupAndUnknown)
                .await?;
            println!("{n} recipient(s) released (setup and unknown)");
            Ok(())
        }
        ["outbound", "give-up", id] => {
            let n = mail::outbound::give_up(&pool, id.parse()?).await?;
            println!("{n} recipient(s) marked expired");
            Ok(())
        }
        ["outbound", "give-up", id, rest @ ..] => {
            let mut idxs = Vec::new();
            for pair in rest.chunks(2) {
                match pair {
                    ["--recipient", idx] => idxs.push(
                        idx.parse::<i16>()
                            .map_err(|_| "--recipient takes the idx that `outbound held` shows")?,
                    ),
                    _ => return Err(USAGE.into()),
                }
            }
            let n = mail::outbound::give_up_recipients(&pool, id.parse()?, &idxs).await?;
            println!("{n} recipient(s) marked expired");
            Ok(())
        }
        ["outbound", "reconcile"] => {
            let n = mail::outbound::reconcile(&pool).await?;
            println!("{n} recipient(s) left `sending` recorded as unknown (see `outbound held`)");
            Ok(())
        }
        ["fill", "held"] => {
            let held = mail::fill::held(&pool).await?;
            for h in &held {
                println!("{}", serde_json::to_string(h)?);
            }
            eprintln!("{} fill request(s) held", held.len());
            Ok(())
        }
        ["fill", "retry", which @ ..] => {
            let only = match which {
                ["--all"] => None,
                [account, call_sign] => Some((*account, *call_sign)),
                _ => return Err(USAGE.into()),
            };
            let n = mail::fill::retry(&pool, only).await?;
            if n == 0 && only.is_some() {
                return Err("no held fill request for that account and Station".into());
            }
            println!("{n} fill request(s) will be tried again");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

/// `oceanmail-server check`: one line per check, exit code 1 on any `fail`.
async fn check(rest: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let opts = match rest {
        [] => oceanmail_server::check::Options::default(),
        ["--imap-mailbox", mailbox] => oceanmail_server::check::Options {
            imap_mailbox: Some((*mailbox).to_owned()),
        },
        _ => return Err(USAGE.into()),
    };
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            println!("fail  configuration: {e}");
            return Err("check failed".into());
        }
    };
    let report =
        oceanmail_server::check::run(&config, &opts, time::OffsetDateTime::now_utc()).await;
    print!("{report}");
    if report.failed() {
        return Err("check failed".into());
    }
    Ok(())
}

fn ca_dir(config: &Config) -> Result<&std::path::Path, &'static str> {
    config
        .station_ca_dir
        .as_deref()
        .ok_or("OCEANMAIL_STATION_CA_DIR is not set")
}

async fn serve(config: Config, pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    // Fail closed: no mail key, no start.
    let mail_key = mail::crypto::MailKey::from_config(&config)?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|v| *v).await;
    };

    // Fail closed: with a key directory named, no keys means no start.
    let items = match &config.wharf {
        None => None,
        Some(w) => {
            let keys = keys::WharfKeys::load(&w.keys_dir)?;
            if config.mailcow_smtp.is_none() {
                tracing::warn!(
                    "mail from Stations is taken and kept, but not sent: mailcow SMTP is not \
                     configured"
                );
            }
            tracing::info!(name = keys.name(), not_after = %keys.record.not_after, "Wharf keys loaded");
            Some(Arc::new(gateway::items::Items::new(
                keys,
                mail_key.clone(),
                w.mail_domain.clone(),
            )))
        }
    };

    let mut station_certs = None;
    let station_task = match &config.station {
        None => None,
        Some(sc) => {
            // Fail closed: no CA, no Station listener, no start.
            let ca = Arc::new(StationCa::load(&sc.ca_dir)?);
            let tls = stations::ca::server_tls(
                ca.clone(),
                &sc.tls_names,
                stations::ca::ServerCertLifetime::default(),
            )?;
            let listener = StationTlsListener::bind(sc.listen, tls.config).await?;
            tracing::info!(
                listen = %sc.listen,
                ca_sha256 = %ca.fingerprint(),
                server_cert_sha256 = %stations::ca::hex(&tls.certs.current_sha256()),
                server_cert_not_after = %tls.certs.not_after(),
                "Station mutual-TLS listener started"
            );
            // Reissue the in-memory Server certificate before it expires.
            station_certs = Some(tls.certs.clone());
            tokio::spawn(tls.certs.run(stop_rx.clone()));
            let app = stations::api::router(StationState {
                db: pool.clone(),
                ca,
                items,
            });
            let rx = stop_rx.clone();
            Some(tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<StationPeer>(),
                )
                .with_graceful_shutdown(stopped(rx))
                .await
            }))
        }
    };

    // Outbound queue worker, only with mailcow SMTP configured. Fail closed:
    // a bad relay password or CA file stops the start.
    let outbound_task = match &config.mailcow_smtp {
        None => None,
        Some(sc) => {
            let submitter = mail::submit::Submitter::from_config(sc)?;
            tracing::info!(host = %sc.host, port = sc.port, "outbound queue worker started");
            let worker = mail::outbound::Worker::new(pool.clone(), mail_key.clone(), submitter);
            Some(tokio::spawn(
                worker.run(std::time::Duration::from_secs(15), stop_rx.clone()),
            ))
        }
    };

    // Pickup of new mail, only with a poll interval configured. Fail closed:
    // a bad master password or CA file stops the start.
    let pickup_task = match (&config.mailcow_poll, &config.mailcow_imap) {
        (Some(poll), Some(imap)) => {
            let imap = mailcow::imap::MailcowImap::from_config(imap)?;
            tracing::info!(every = ?poll.interval, "mail pickup from mailcow started");
            Some(tokio::spawn(mail::pickup::run_periodically(
                pool.clone(),
                imap,
                poll.mail_domain.clone(),
                poll.interval,
                stop_rx.clone(),
            )))
        }
        _ => None,
    };

    let retention = tokio::spawn(oceanmail_server::retention::run_periodically(
        pool.clone(),
        config.retention.clone(),
        stop_rx.clone(),
    ));
    // The retention task returns only at shutdown; a join error means it
    // panicked. Log that when it happens instead of discarding it at exit.
    let retention_task = tokio::spawn(async move {
        if let Err(e) = retention.await {
            tracing::error!(error = %e, "retention task stopped: cleanup is no longer running");
        }
    });

    let app = http::router(http::AppState { db: pool, mail_key })
        .merge(http::status_router(station_certs));
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, "oceanmail-server started");
    let mut main_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(stopped(stop_rx))
            .await
    });
    let mut station_task = station_task;

    // Run until a signal, or until either listener stops on its own (error).
    let early: Option<std::io::Result<()>> = tokio::select! {
        () = shutdown_signal() => None,
        r = &mut main_task => Some(r?),
        Some(r) = async {
            match station_task.as_mut() {
                Some(t) => Some(t.await),
                None => std::future::pending().await,
            }
        } => { station_task = None; Some(r?) }
    };
    let _ = stop_tx.send(true);
    if let Some(r) = early {
        r?;
        return Err("a listener stopped unexpectedly".into());
    }
    main_task.await??;
    if let Some(t) = station_task {
        t.await??;
    }
    let _ = retention_task.await;
    if let Some(t) = pickup_task {
        let _ = t.await;
    }
    // Let a send in progress finish and store its result. If it is cut off,
    // its recipients are held as unknown for the operator (mail::outbound).
    if let Some(t) = outbound_task
        && tokio::time::timeout(OUTBOUND_STOP_GRACE, t).await.is_err()
    {
        tracing::warn!(
            "outbound queue worker still sending at shutdown; its recipients will be held as \
             unknown"
        );
    }
    tracing::info!("oceanmail-server stopped");
    Ok(())
}

/// How long shutdown waits for an outbound send in progress.
const OUTBOUND_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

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

fn key_directory_dir(config: &Config) -> Result<&std::path::Path, &'static str> {
    config
        .key_directory_dir
        .as_deref()
        .ok_or("OCEANMAIL_KEY_DIRECTORY_DIR is not set")
}

fn wharf_keys_dir(config: &Config) -> Result<&std::path::Path, &'static str> {
    config
        .wharf
        .as_ref()
        .map(|w| w.keys_dir.as_path())
        .ok_or("OCEANMAIL_WHARF_KEYS_DIR is not set")
}

fn print_wharf_keys(keys: &keys::WharfKeys) {
    let r = &keys.record;
    println!(
        "Wharf keys (lab only, Q25). name: {}, serial: {}, sealing_key_id: {}, \
         signing_key_id: {}, not_after: {}",
        r.name, r.serial, r.sealing_key_id, r.signing_key_id, r.not_after
    );
}

/// Print what Stations are provisioned with to verify key records.
fn print_directory_key(signer: &DirectorySigner) {
    println!(
        "Key directory signing key (lab only, Q25). key_id: {}, alg: {}, public_key: {}",
        signer.key_id(),
        keys::signer::DIRECTORY_ALG,
        keys::record::b64(signer.public_key())
    );
}
