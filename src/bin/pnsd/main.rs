//! `pnsd` -- the reference daemon. It proves device-key generation, key-import
//! parity with the Swift app, and the derived device id. Under the `pull-http`
//! feature it also serves its op-log and pulls from configured peers.

mod identity;
#[cfg(feature = "pull-http")]
mod serve;
#[cfg(feature = "pull-http")]
mod watch;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use proxy_node_server::ENVELOPE_VERSION;

pub(crate) const KEY_FILE: &str = "device.key";
#[cfg(feature = "pull-http")]
pub(crate) const OPLOG_FILE: &str = "oplog.bin";
#[cfg(not(feature = "node-host"))]
pub(crate) const DEFAULT_DATA_DIR: &str = "./pns-data";

#[derive(Parser)]
#[command(
    name = "pnsd",
    about = "Proxy node server reference daemon",
    disable_version_flag = true
)]
struct Cli {
    /// Print crate version and envelope version.
    #[arg(long)]
    version: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Device identity management.
    Identity {
        #[command(subcommand)]
        action: IdentityCmd,
    },
    /// Serve this node's op-log and pull from configured peers.
    #[cfg(feature = "pull-http")]
    Serve {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Address to bind the pull server on.
        #[arg(long, default_value = "127.0.0.1:51713")]
        listen: std::net::SocketAddr,
        /// Peer base URL to pull from (repeatable), e.g. http://127.0.0.1:51713.
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Use the legacy semantic-order v1 pull/watch protocol. This is never
        /// selected automatically when relay is unavailable.
        #[arg(long)]
        legacy_v1: bool,
        /// Fallback poll interval, in seconds, used when a watch errors.
        #[arg(long, default_value_t = 2)]
        pull_interval: u64,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Create the device identity. Fails if one already exists.
    Init {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Load a raw 32-byte P-256 scalar from this file instead of generating.
        #[arg(long)]
        import_raw: Option<PathBuf>,
    },
    /// Print the persisted DeviceId and compressed SEC1 public key.
    Show {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.version {
        println!(
            "pnsd {} (envelope v{})",
            env!("CARGO_PKG_VERSION"),
            ENVELOPE_VERSION
        );
        return ExitCode::SUCCESS;
    }

    let result = match cli.command {
        Some(Command::Identity { action }) => identity::run_identity(action),
        #[cfg(feature = "pull-http")]
        Some(Command::Serve {
            data_dir,
            listen,
            peers,
            legacy_v1,
            pull_interval,
        }) => serve::run(
            identity::resolve_data_dir(data_dir),
            listen,
            peers,
            legacy_v1,
            pull_interval,
        ),
        None => {
            eprintln!("no command given; try `pnsd --help`");
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
