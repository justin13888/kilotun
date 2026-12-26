//! The config file; `dist/kilotun.toml` is an annotated example.
//!
//! [`Config`] is the file as written. Unknown keys are refused, so a typo can't fall back to a
//! default. Loading also reads and checks every key file the config names; a config that loads
//! is one the daemon can run.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;

use crate::keyfiles::{self, HostKeys, PeerKeys};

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

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Initiator => "initiator",
            Self::Responder => "responder",
        })
    }
}

/// How much the daemon logs. Secrets never reach a log at any level.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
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
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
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
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NtsConfig {
    /// Hostnames, each with an optional `:port` (4460 if none); no host twice.
    pub servers: Vec<String>,
    /// How many must agree for the daemon to have a view of time.
    #[serde(default = "default_quorum")]
    pub quorum: u32,
}

/// One `[[peer]]`.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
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

/// One `[[peer]]`, checked, with its keys loaded.
#[derive(Clone, Debug)]
pub struct LoadedPeer {
    /// Its name.
    pub name: String,
    /// Its keys.
    pub keys: PeerKeys,
    /// R's WireGuard address, on the initiator.
    pub endpoint: Option<SocketAddr>,
    /// R's recovery listener, on the initiator.
    pub recovery: Option<SocketAddr>,
    /// Its tunnel address.
    pub tunnel_address: IpAddr,
    /// Its allowed IPs.
    pub allowed_ips: Vec<(IpAddr, u8)>,
}

/// A config that loads: every value checked and every key file read.
#[derive(Debug)]
pub struct Loaded {
    /// The file as written.
    pub config: Config,
    /// This host's keys.
    pub host: HostKeys,
    /// The peers, in file order.
    pub peers: Vec<LoadedPeer>,
}

fn invalid(key: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        key,
        reason: reason.into(),
    }
}

fn parse_prefix(s: &str) -> Result<(IpAddr, u8), ConfigError> {
    let bad = || invalid("peer.allowed_ips", format!("`{s}` is not address/prefix"));
    let (addr, len) = s.split_once('/').ok_or_else(bad)?;
    let addr: IpAddr = addr.parse().map_err(|_| bad())?;
    let len: u8 = len.parse().map_err(|_| bad())?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(bad());
    }
    Ok((addr, len))
}

/// The host an `nts.servers` entry names, without its port and in one spelling, so that entries
/// for the same host compare equal.
fn nts_host(server: &str) -> String {
    let host = match server.rsplit_once(':') {
        Some((host, _)) if !host.contains(':') => host,
        _ => server,
    };
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Whether `(net, len)` contains `ip`.
fn covers((net, len): (IpAddr, u8), ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

impl Config {
    /// Parses and checks a config's text, without touching key files.
    pub fn parse(text: &str, path: &std::path::Path) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), ConfigError> {
        if self.interface.is_empty() || self.interface.len() > 15 || self.interface.contains('/') {
            return Err(invalid(
                "interface",
                "must be 1 to 15 characters, without `/`",
            ));
        }
        let responder = self.role == Role::Responder;
        match (responder, self.listen_port, self.recovery_listen) {
            (true, None, _) => return Err(invalid("listen_port", "required for the responder")),
            (true, _, None) => {
                return Err(invalid("recovery_listen", "required for the responder"));
            }
            (false, _, Some(_)) => {
                return Err(invalid(
                    "recovery_listen",
                    "only the responder listens for recovery",
                ));
            }
            _ => {}
        }
        if self.nts.quorum == 0 {
            return Err(invalid("nts.quorum", "must be at least 1"));
        }
        if self.nts.servers.len() < self.nts.quorum as usize {
            return Err(invalid("nts.servers", "fewer servers than `nts.quorum`"));
        }
        // One host listed twice would count twice towards the quorum.
        let mut hosts = HashSet::new();
        for server in &self.nts.servers {
            if !hosts.insert(nts_host(server)) {
                return Err(invalid(
                    "nts.servers",
                    format!("`{server}` names a host already listed"),
                ));
            }
        }
        if self.peers.len() != 1 {
            return Err(invalid("peer", "exactly one `[[peer]]` is supported"));
        }
        for p in &self.peers {
            match (responder, p.endpoint, p.recovery) {
                (false, None, _) => {
                    return Err(invalid("peer.endpoint", "required for the initiator"));
                }
                (false, _, None) => {
                    return Err(invalid("peer.recovery", "required for the initiator"));
                }
                (true, Some(_), _) => {
                    return Err(invalid(
                        "peer.endpoint",
                        "the responder learns it from handshakes",
                    ));
                }
                (true, _, Some(_)) => return Err(invalid("peer.recovery", "initiator only")),
                _ => {}
            }
            if let Some(pin) = &p.mceliece_sha256
                && (pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(invalid("peer.mceliece_sha256", "must be 64 hex digits"));
            }
            let ips = p
                .allowed_ips
                .iter()
                .map(|s| parse_prefix(s))
                .collect::<Result<Vec<_>, _>>()?;
            if !ips.iter().any(|&net| covers(net, p.tunnel_address)) {
                return Err(invalid(
                    "peer.allowed_ips",
                    "must cover `peer.tunnel_address`",
                ));
            }
        }
        Ok(())
    }

    /// Reads, parses and checks the config at `path`, and loads every key file it names.
    pub fn load(
        path: &std::path::Path,
        rng: &mut dyn kilotun_proto::Entropy,
    ) -> Result<Loaded, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let config = Self::parse(&text, path)?;
        let host = keyfiles::load_host(&config.private_keys, rng)?;
        let peers = config
            .peers
            .iter()
            .map(|p| {
                let keys = keyfiles::load_peer(&p.public_keys, p.mceliece_sha256.as_deref())?;
                if keys.peer.id == host.identity.public.id {
                    return Err(invalid("peer.public_keys", "names this host's own keys"));
                }
                Ok(LoadedPeer {
                    name: p.name.clone(),
                    keys,
                    endpoint: p.endpoint,
                    recovery: p.recovery,
                    tunnel_address: p.tunnel_address,
                    allowed_ips: p
                        .allowed_ips
                        .iter()
                        .map(|s| parse_prefix(s))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Loaded {
            config,
            host,
            peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIATOR: &str = r#"
role = "initiator"
interface = "wg0"
private_keys = "/etc/kilotun/private"
[nts]
servers = ["a.example", "b.example"]
[[peer]]
name = "r"
public_keys = "/etc/kilotun/peers/r"
endpoint = "203.0.113.10:51820"
recovery = "203.0.113.10:51822"
tunnel_address = "10.0.0.1"
allowed_ips = ["10.0.0.0/24"]
"#;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, std::path::Path::new("test.toml"))
    }

    fn key_of(e: ConfigError) -> &'static str {
        match e {
            ConfigError::Invalid { key, .. } => key,
            other => panic!("{other}"),
        }
    }

    #[test]
    fn a_valid_initiator_config_parses_with_defaults() {
        let c = parse(INITIATOR).unwrap();
        assert_eq!(c.role, Role::Initiator);
        assert_eq!(c.tunnel_port, 51821);
        assert_eq!(c.nts.quorum, 2);
        assert_eq!(c.log, LogLevel::Info);
    }

    #[test]
    fn unknown_keys_and_role_mismatches_are_refused() {
        let typo = INITIATOR.replace("interface", "interface_name");
        assert!(matches!(parse(&typo), Err(ConfigError::Parse { .. })));
        let listen = format!("recovery_listen = \"0.0.0.0:51822\"\n{INITIATOR}");
        assert_eq!(key_of(parse(&listen).unwrap_err()), "recovery_listen");
        let no_endpoint = INITIATOR.replace("endpoint = \"203.0.113.10:51820\"\n", "");
        assert_eq!(key_of(parse(&no_endpoint).unwrap_err()), "peer.endpoint");
        let responder = INITIATOR.replace("\"initiator\"", "\"responder\"");
        assert_eq!(key_of(parse(&responder).unwrap_err()), "listen_port");
    }

    #[test]
    fn allowed_ips_must_parse_and_cover_the_tunnel_address() {
        let outside = INITIATOR.replace("10.0.0.0/24", "10.0.1.0/24");
        assert_eq!(key_of(parse(&outside).unwrap_err()), "peer.allowed_ips");
        let bad = INITIATOR.replace("10.0.0.0/24", "10.0.0.0/33");
        assert_eq!(key_of(parse(&bad).unwrap_err()), "peer.allowed_ips");
        assert!(covers(
            (IpAddr::from([0, 0, 0, 0]), 0),
            IpAddr::from([1, 2, 3, 4])
        ));
        assert!(covers(
            ("fd00::".parse().unwrap(), 8),
            "fd12::1".parse().unwrap()
        ));
        assert!(!covers(
            ("fd00::".parse().unwrap(), 16),
            "fd12::1".parse().unwrap()
        ));
    }

    #[test]
    fn quorum_needs_enough_servers() {
        let q = INITIATOR.replace("[nts]\n", "[nts]\nquorum = 3\n");
        assert_eq!(key_of(parse(&q).unwrap_err()), "nts.servers");
    }

    #[test]
    fn one_nts_host_cannot_count_twice() {
        for again in ["a.example", "A.Example", "a.example.", "a.example:4461"] {
            let twice = INITIATOR.replace("b.example", again);
            assert_eq!(key_of(parse(&twice).unwrap_err()), "nts.servers", "{again}");
        }
        let ports = INITIATOR.replace("a.example", "a.example:4460");
        assert!(parse(&ports).is_ok());
    }

    #[test]
    fn the_example_config_parses_and_pins_no_real_key() {
        let example = concat!(env!("CARGO_MANIFEST_DIR"), "/../../dist/kilotun.toml");
        let c = parse(&std::fs::read_to_string(example).unwrap()).unwrap();
        assert_eq!(c.peers[0].mceliece_sha256, Some("0".repeat(64)));
    }
}
