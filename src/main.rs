//! `ferrixd-directory`: run the service, and look after its listings.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ferrixd_directory::config::Config;
use ferrixd_directory::store::Store;
use ferrixd_directory::verify::Verifier;
use ferrixd_directory::web::{App, router};
use ferrixd_directory::{HOUR, now};
use tracing::{error, info};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// The configuration file
    #[arg(short, long, default_value = "directory.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the service
    Run,
    /// Check the configuration
    Check,
    /// Show the listings, also those that are not public
    List {
        /// Only those that wait for a review
        #[arg(long)]
        pending: bool,
    },
    /// Show a listing publicly, as it is now
    Approve {
        /// The instance ID from `list`
        instance: String,
        /// The version from `list`: refuse if it changed since
        #[arg(long)]
        version: Option<String>,
    },
    /// Show the stored heartbeat of an instance, for those who ask
    Heartbeat { instance: String },
    /// Delete everything about an instance; it may report again
    Delete { instance: String },
    /// Refuse an instance or a host with its subdomains, and delete what they listed
    Block {
        /// An instance ID or a host name
        what: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Lift a block
    Unblock { what: String },
    /// Show what is blocked
    Blocks,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    if matches!(cli.command, Command::Check) {
        println!("{} is fine", cli.config.display());
        return Ok(());
    }
    let store = Store::open(&config.database)?;
    match cli.command {
        Command::Run => return run(config, store),
        Command::Check => {}
        Command::List { pending } => list(&store, pending)?,
        Command::Approve { instance, version } => {
            match store.approve(&instance, version.as_deref())? {
                None => bail!("there is no listing of {instance}"),
                Some(false) => bail!("the listing changed: look at it again with `list`"),
                Some(true) => println!("approved"),
            }
        }
        Command::Heartbeat { instance } => {
            let Some((body, first, last)) = store.stored_heartbeat(&instance)? else {
                bail!("there is no heartbeat of {instance}");
            };
            let hours = |at: i64| (now() - at) / HOUR;
            println!(
                "{body}\nfirst {} h ago, last {} h ago",
                hours(first),
                hours(last)
            );
        }
        Command::Delete { instance } => {
            if !store.forget(&instance)? {
                bail!("nothing is stored about {instance}");
            }
            println!("deleted");
        }
        Command::Block { what, reason } => {
            println!("blocked; {} deleted", store.block(&what, &reason, now())?)
        }
        Command::Unblock { what } => {
            if !store.unblock(&what)? {
                bail!("{what} is not blocked");
            }
            println!("no longer blocked");
        }
        Command::Blocks => {
            for (what, reason, at) in store.blocks()? {
                println!("{what}  since {} h  {reason:?}", (now() - at) / HOUR);
            }
        }
    }
    Ok(())
}

fn list(store: &Store, pending: bool) -> Result<()> {
    let ago = |at: i64| format!("{} h ago", (now() - at) / HOUR);
    for entry in store.all()?.iter().filter(|e| !(pending && e.approved)) {
        let listing = &entry.listing;
        println!("{}", entry.instance);
        println!(
            "  version      {}{}",
            &entry.fingerprint[..12],
            if entry.approved { " (approved)" } else { "" }
        );
        // With `{:?}`, control characters cannot do anything to the terminal.
        println!("  name         {:?}", listing.name);
        println!("  description  {:?}", listing.description);
        println!(
            "  address      {} ({})",
            listing.address,
            if listing.tls { "TLS" } else { "no TLS" }
        );
        println!(
            "  website      {:?}",
            listing.website.as_deref().unwrap_or("")
        );
        println!(
            "  contact      {:?}",
            listing.contact.as_deref().unwrap_or("")
        );
        println!("  tags         {}", listing.tags.join(", "));
        println!("  reported     {}", ago(entry.reported));
        println!(
            "  verified     {}",
            entry.proven.map_or_else(|| "never".to_owned(), ago)
        );
        if let Some(problem) = &entry.problem {
            println!("  problem      {problem} ({} times)", entry.failures);
        }
    }
    Ok(())
}

#[tokio::main]
async fn run(config: Config, store: Store) -> Result<()> {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let store = Arc::new(store);
    let verifier = Arc::new(Verifier::new(config.verify.clone())?);
    let bind = config.bind;
    let app = App::new(config, store.clone(), now)?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("listening on {bind}"))?;
    info!(address = %listener.local_addr()?, url = app.config.public_url, "ferrixd-directory is running");

    let checks = tokio::spawn(verifier.run(store, app.wake.clone()));
    let housekeeping = app.clone();
    tokio::spawn(async move {
        loop {
            match housekeeping.expire() {
                Ok((0, 0)) => {}
                Ok((listings, instances)) => info!(listings, instances, "deleted what was over"),
                Err(err) => error!(err = %format!("{err:#}"), "deleting what is over failed"),
            }
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
    });
    let service = router(app).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(stopped())
        .await?;
    checks.abort();
    info!("stopped");
    Ok(())
}

/// SIGINT or SIGTERM.
async fn stopped() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}
