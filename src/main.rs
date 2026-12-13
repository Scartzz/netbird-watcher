#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use netbird_watcher::{config::Config, netbird::NetBirdClient, operations, runtime};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the watcher and supervise the integrated NetBird agent.
    Run,
    /// Read Docker and NetBird and print a plan with conflicts.
    Check,
    /// Read the live watcher's local status.
    Status {
        /// Exit unsuccessfully until routing is ready.
        #[arg(long)]
        ready: bool,
    },
    /// Preview or remove owned NetBird objects after stopping the watcher.
    Cleanup {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        delete_empty_network: bool,
    },
    /// Inspect or clear an ambiguous create operation after resolving conflicts.
    Recover {
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        apply: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Run);
    if let Err(error) = init_logging() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    if let Command::Status { ready } = command {
        return finish(runtime::status(ready).await.map(|()| true));
    }
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "invalid watcher configuration");
            return ExitCode::from(2);
        }
    };
    finish(dispatch(command, &config).await)
}

async fn dispatch(command: Command, config: &Config) -> Result<bool> {
    let api = NetBirdClient::new(&config.management_url, config.token()?)?;
    match command {
        Command::Run => runtime::run(config, &api).await?,
        Command::Check => return operations::check(config, &api).await,
        Command::Cleanup {
            apply,
            delete_empty_network,
        } => operations::cleanup(config, &api, apply, delete_empty_network).await?,
        Command::Recover {
            operation_id,
            apply,
        } => operations::recover(config, &api, &operation_id, apply).await?,
        Command::Status { .. } => unreachable!("status uses the local socket"),
    }
    Ok(true)
}

fn finish(result: Result<bool>) -> ExitCode {
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(error) => {
            tracing::error!(%error, "watcher command failed");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() -> Result<()> {
    let level = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".into());
    let filter = EnvFilter::try_new(level).context("invalid LOG_LEVEL")?;
    let logger = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stdout);
    match std::env::var("LOG_FORMAT").as_deref().unwrap_or("text") {
        "text" => logger.with_ansi(false).init(),
        "json" => logger.json().init(),
        _ => bail!("invalid LOG_FORMAT"),
    }
    Ok(())
}
