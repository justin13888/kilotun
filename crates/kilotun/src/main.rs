//! The `kilotun` binary.

use std::io::{Read as _, Write as _};
use std::process::ExitCode;

use clap::Parser;
use kilotun::cli::{Cli, Command};
use kilotun::config::Config;
use kilotun::entropy::OsEntropy;
use kilotun::{daemon, hardening, keyfiles};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match command(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // The one place errors meet a terminal; errors never carry key bytes.
            let _ = writeln!(std::io::stderr().lock(), "kilotun: {e}");
            ExitCode::FAILURE
        }
    }
}

type Error = Box<dyn std::error::Error>;

fn print(text: &str) -> Result<(), Error> {
    Ok(writeln!(std::io::stdout().lock(), "{text}")?)
}

fn command(command: Command) -> Result<(), Error> {
    match command {
        Command::Run {
            config,
            allow_unlocked_memory,
            epoch_interval,
        } => {
            // Before any key is read, and before the runtime starts a thread.
            hardening::harden(allow_unlocked_memory)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let epoch_interval = epoch_interval.map(std::time::Duration::from_secs);
            Ok(runtime.block_on(daemon::run(&config, epoch_interval))?)
        }
        Command::Keygen { dir } => {
            hardening::disable_core_dumps()?;
            let peer = keyfiles::keygen(&dir, &mut OsEntropy)?;
            print(&format!("peer_id {}", keyfiles::hex(&peer.id.0)))
        }
        Command::Pubkey { dir } => {
            let peer = keyfiles::load_peer(&dir, None)?;
            let mceliece = std::fs::read(dir.join("mceliece.pub"))?;
            print(&format!(
                "peer_id {}\nmceliece_sha256 {}\nwireguard {}",
                keyfiles::hex(&peer.peer.id.0),
                keyfiles::sha256_hex(&mceliece),
                keyfiles::base64_encode(&peer.wireguard.0),
            ))
        }
        Command::CheckConfig { config } => {
            hardening::disable_core_dumps()?;
            let loaded = Config::load(&config, &mut OsEntropy)?;
            print(&format!(
                "ok peer_id {}",
                keyfiles::hex(&loaded.host.identity.public.id.0)
            ))
        }
        Command::Health { socket } => {
            let mut doc = String::new();
            std::os::unix::net::UnixStream::connect(&socket)
                .map_err(|e| format!("{}: {e}", socket.display()))?
                .read_to_string(&mut doc)?;
            Ok(write!(std::io::stdout().lock(), "{doc}")?)
        }
    }
}
