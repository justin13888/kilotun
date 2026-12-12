//! The config file (`docs/spec/config.md`).
//!
//! [`Config`] is the file as written. Unknown keys are refused, so a typo can't fall back to a
//! default. Loading also reads and checks every key file the config names; a config that loads
//! is one the daemon can run.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;

/// The default config path.
pub const DEFAULT_PATH: &str = "/etc/kilotun/kilotun.toml";

/// Which end of the exchange this host is.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Starts every exchange; the only side that sends on the recovery path first.
    Initiator,
    /// Answers; the only side that listens on the recovery path.
    Responder,
}

/// How much the daemon logs. Secrets never reach a log at any level.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Only failures that stop something working.
    Error,
    /// Also drops and degraded states.
    Warn,
    /// Also every install and recovery.
    #[default]
    Info,
    /// Also every datagram's fate.
    Debug,
}

/// The config file.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This host's role.
    pub role: Role,
    /// The WireGuard interface kilotun owns the peers of.
    pub interface: String,
    /// The directory `kilotun keygen` wrote.
    pub private_keys: PathBuf,
    /// WireGuard's UDP port; required for the responder.
    pub listen_port: Option<u16>,
    /// The responder's recovery listener; required for the responder, refused for the initiator.
    pub recovery_listen: Option<SocketAddr>,
    /// The in-tunnel exchange port on the responder's tunnel address.
    #[serde(default = "default_tunnel_port")]
    pub tunnel_port: u16,
    /// The health socket.
    #[serde(default = "default_health_socket")]
    pub health_socket: PathBuf,
    /// How much to log.
    #[serde(default)]
    pub log: LogLevel,
    /// The NTS servers.
    pub nts: NtsConfig,
    /// The peers; exactly one for now.
    #[serde(rename = "peer")]
    pub peers: Vec<PeerConfig>,
}

/// The `[nts]` table.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct NtsConfig {
    /// Hostnames, each with an optional `:port` (4460 if none).
    pub servers: Vec<String>,
    /// How many must agree for the daemon to have a view of time.
    #[serde(default = "default_quorum")]
    pub quorum: u32,
}

/// One `[[peer]]`.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Names it in logs and health.
    pub name: String,
    /// The directory holding its `mlkem.pub`, `mceliece.pub` and `wireguard.pub`.
    pub public_keys: PathBuf,
    /// The SHA-256 of its `mceliece.pub` in hex, if pinned.
    pub mceliece_sha256: Option<String>,
    /// R's WireGuard address; required for the initiator.
    pub endpoint: Option<SocketAddr>,
    /// R's recovery listener; required for the initiator.
    pub recovery: Option<SocketAddr>,
    /// The peer's address inside the tunnel.
    pub tunnel_address: IpAddr,
    /// WireGuard's allowed IPs for the peer, as `address/prefix`; must cover `tunnel_address`.
    pub allowed_ips: Vec<String>,
}

fn default_tunnel_port() -> u16 {
    kilotun_proto::machine::Timers::default().tunnel_port
}

fn default_health_socket() -> PathBuf {
    PathBuf::from(crate::health::DEFAULT_SOCKET)
}

fn default_quorum() -> u32 {
    2
}

/// Why a config was refused. Names the key or file at fault; never carries key bytes.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file couldn't be read.
    #[error("reading {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The TOML didn't parse, or a key is unknown or of the wrong type.
    #[error("parsing {path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// The parser's message, with line and column.
        message: String,
    },
    /// A key is missing, out of range, or not allowed for this role.
    #[error("`{key}`: {reason}")]
    Invalid {
        /// The key, as written in the file (`peer.endpoint`, `nts.quorum`).
        key: &'static str,
        /// What is wrong with it.
        reason: String,
    },
    /// A key file is missing, unreadable, too widely readable, or malformed.
    #[error("key file {path}: {reason}")]
    KeyFile {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// A public key file doesn't match its pinned hash.
    #[error("{path} doesn't match `peer.mceliece_sha256`")]
    PinMismatch {
        /// The file.
        path: PathBuf,
    },
}
