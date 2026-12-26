//! The command line: `kilotun <command>`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// kilotun: WireGuard whose PSK a hybrid post-quantum key exchange replaces on a schedule.
#[derive(Parser, Debug)]
#[command(version, about)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The commands.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the daemon.
    Run {
        /// The config file.
        #[arg(short, long, default_value = crate::config::DEFAULT_PATH)]
        config: PathBuf,
        /// Keep running, with a warning, if memory can't be locked. Only for tests in
        /// unprivileged namespaces, whose memlock limit no process there can raise: without
        /// locked memory, secrets can reach swap.
        #[arg(long, hide = true)]
        allow_unlocked_memory: bool,
        /// Seconds between exchanges, in place of the spec's 120. Only for tests, which need
        /// many epochs in a short run.
        #[arg(long, hide = true, value_parser = clap::value_parser!(u64).range(5..))]
        epoch_interval: Option<u64>,
    },
    /// Generate this host's static key pairs into a new directory (`docs/spec/keys.md`).
    Keygen {
        /// The directory to create, mode 0700.
        dir: PathBuf,
    },
    /// Print the peer ID and the public key files' SHA-256 hashes of a key directory, for
    /// pinning in a peer's config.
    Pubkey {
        /// A directory `keygen` wrote, or a peer's public key directory.
        dir: PathBuf,
    },
    /// Load and check a config and every key it names, then exit.
    CheckConfig {
        /// The config file.
        #[arg(short, long, default_value = crate::config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Remove the WireGuard peer a daemon that crashed left behind, with its PSK and sessions.
    /// The systemd unit runs it whenever the daemon has ended (`docs/hardening.md`, Crashes).
    /// Refuses an interface whose key isn't this host's.
    Teardown {
        /// The config file.
        #[arg(short, long, default_value = crate::config::DEFAULT_PATH)]
        config: PathBuf,
        /// As for `run`: only for tests in unprivileged namespaces.
        #[arg(long, hide = true)]
        allow_unlocked_memory: bool,
    },
    /// Print the health document of a running daemon (`docs/spec/health.md`).
    Health {
        /// The health socket.
        #[arg(short, long, default_value = crate::health::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}
