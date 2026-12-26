//! The daemon: a [`Machine`] wired to WireGuard, two UDP sockets, the health socket and a clock.
//!
//! [`Core`] is everything but the I/O, generic over [`DataPlane`], so tests drive it against a
//! fake WireGuard. [`run`] is the I/O around it.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use kilotun_proto::machine::{
    Initiator, InitiatorConfig, Input, Machine, Note, Output, Path, Responder, ResponderConfig,
    Timers,
};
use kilotun_proto::open_port::DropReason;
use kilotun_proto::{Entropy, EpochId, PeerId, Psk};

use crate::config::{Loaded, Role};
use crate::dataplane::{DataPlane, HandshakeStamp, PeerSettings, WgPeer};
use crate::health::{Health, NtsHealth, PeerHealth};
use crate::keyfiles::hex;
use crate::log;

/// The initiator's persistent keepalive (`docs/spec/state-machine.md`, Desync and recovery).
pub const KEEPALIVE: Duration = Duration::from_secs(25);
/// How often WireGuard's handshake state is read.
pub const POLL: Duration = Duration::from_secs(1);
/// At most one log line per drop reason in this long (`docs/spec/open-port.md`, Logging).
pub const DROP_LOG_INTERVAL: Duration = Duration::from_secs(10);

enum Machines {
    Initiator(Box<Initiator>),
    Responder(Box<Responder>),
}

impl Machines {
    fn handle(
        &mut self,
        now: Instant,
        input: Input<'_>,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) {
        match self {
            Self::Initiator(m) => m.handle(now, input, rng, out),
            Self::Responder(m) => m.handle(now, input, rng, out),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Initiator(m) => m.deadline(),
            Self::Responder(m) => m.deadline(),
        }
    }
}

/// A datagram to send.
#[derive(Debug, PartialEq, Eq)]
pub struct Send {
    /// The socket to send it from.
    pub path: Path,
    /// The destination.
    pub to: SocketAddr,
    /// The bytes.
    pub datagram: Vec<u8>,
}

struct PeerState {
    name: String,
    id: PeerId,
    wg: WgPeer,
    settings: PeerSettings,
    added: bool,
    /// The last install failed, so WireGuard may hold the old peer, the new one or none.
    unsure: bool,
    dark: bool,
    epoch: u64,
    epoch_id: Option<EpochId>,
    installed_at: Option<Instant>,
    /// When the PSK in WireGuard last changed, real or random.
    psk_changed_at: Instant,
    stamp: Option<HandshakeStamp>,
    /// When `stamp` was first seen to change, on the monotonic clock.
    handshake_seen: Option<Instant>,
    exchanges: u64,
    exchanges_failed: u64,
    recoveries: u64,
    recovery_failing: bool,
}

impl PeerState {
    fn handshake_age(&self, now: Instant) -> Option<Duration> {
        self.handshake_seen
            .filter(|s| *s >= self.psk_changed_at)
            .map(|s| now - s)
    }
}

/// The daemon without its I/O.
pub struct Core<D: DataPlane> {
    dataplane: D,
    machine: Machines,
    role: Role,
    peers: Vec<PeerState>,
    started: Instant,
    drops: BTreeMap<DropReason, u64>,
    drops_logged: BTreeMap<DropReason, Instant>,
    /// The NTS view, kept by [`run`].
    pub nts: NtsHealth,
}

impl<D: DataPlane> std::fmt::Debug for Core<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl<D: DataPlane> Core<D> {
    /// Opens WireGuard, adds every peer dark, and starts the machine. `epoch_interval`
    /// replaces the spec's, for tests only.
    pub fn start(
        loaded: Loaded,
        mut dataplane: D,
        now: Instant,
        rng: &mut dyn Entropy,
        epoch_interval: Option<Duration>,
    ) -> Result<(Self, Vec<Send>), D::Error> {
        let Loaded {
            config,
            host,
            peers,
        } = loaded;
        dataplane.open(&host.wireguard, config.listen_port)?;
        let defaults = Timers::default();
        let timers = Timers {
            tunnel_port: config.tunnel_port,
            epoch_interval: epoch_interval.unwrap_or(defaults.epoch_interval),
            ..defaults
        };
        let role = config.role;
        let states = peers
            .iter()
            .map(|p| PeerState {
                name: p.name.clone(),
                id: p.keys.peer.id,
                wg: p.keys.wireguard,
                settings: PeerSettings {
                    endpoint: p.endpoint,
                    allowed_ips: p.allowed_ips.clone(),
                    keepalive: (role == Role::Initiator).then_some(KEEPALIVE),
                },
                added: false,
                unsure: false,
                dark: true,
                epoch: 0,
                epoch_id: None,
                installed_at: None,
                psk_changed_at: now,
                stamp: None,
                handshake_seen: None,
                exchanges: 0,
                exchanges_failed: 0,
                recoveries: 0,
                recovery_failing: false,
            })
            .collect();
        let mut out = Vec::new();
        let machine = match role {
            Role::Initiator => {
                let p = &peers[0];
                let tunnel = SocketAddr::new(p.tunnel_address, timers.tunnel_port);
                let config = InitiatorConfig {
                    identity: host.identity,
                    responder: p.keys.peer.clone(),
                    tunnel,
                    recovery: p.recovery.expect("checked when loading"),
                    timers,
                };
                Machines::Initiator(Box::new(Initiator::start(config, now, rng, &mut out)))
            }
            Role::Responder => {
                let config = ResponderConfig {
                    identity: host.identity,
                    peers: peers
                        .iter()
                        .map(|p| (p.keys.peer.clone(), p.tunnel_address))
                        .collect(),
                    timers,
                };
                Machines::Responder(Box::new(Responder::start(config, now, rng, &mut out)))
            }
        };
        let mut core = Self {
            dataplane,
            machine,
            role,
            peers: states,
            started: now,
            drops: BTreeMap::new(),
            drops_logged: BTreeMap::new(),
            nts: NtsHealth {
                quorum: false,
                agreeing: 0,
                os_clock_offset_ms: None,
                last_sample_age_s: None,
                rejected_replies: 0,
            },
        };
        let sends = core.apply(out, now, rng);
        Ok((core, sends))
    }

    /// When [`Core::tick`] must next run.
    pub fn deadline(&self) -> Option<Instant> {
        self.machine.deadline()
    }

    fn handle(&mut self, now: Instant, input: Input<'_>, rng: &mut dyn Entropy) -> Vec<Send> {
        let mut out = Vec::new();
        self.machine.handle(now, input, rng, &mut out);
        self.apply(out, now, rng)
    }

    /// A datagram arrived on `path` from `from`.
    pub fn datagram(
        &mut self,
        now: Instant,
        path: Path,
        from: SocketAddr,
        bytes: &[u8],
        rng: &mut dyn Entropy,
    ) -> Vec<Send> {
        self.handle(now, Input::Datagram { path, from, bytes }, rng)
    }

    /// The deadline passed.
    pub fn tick(&mut self, now: Instant, rng: &mut dyn Entropy) -> Vec<Send> {
        self.handle(now, Input::Tick, rng)
    }

    /// Reads WireGuard's handshake state, every [`POLL`], and tells the initiator.
    pub fn poll_wireguard(&mut self, now: Instant, rng: &mut dyn Entropy) -> Vec<Send> {
        let mut inputs = Vec::new();
        for p in &mut self.peers {
            if !p.added {
                continue;
            }
            match self.dataplane.status(p.wg) {
                Ok(status) => {
                    if status.last_handshake.is_some() && status.last_handshake != p.stamp {
                        p.handshake_seen = Some(now);
                    }
                    p.stamp = status.last_handshake;
                }
                Err(e) => log!(Error, "wireguard_status peer={} error=\"{e}\"", p.name),
            }
            inputs.push((p.id, p.handshake_age(now)));
        }
        let mut sends = Vec::new();
        if matches!(self.machine, Machines::Initiator(_)) {
            for (peer, age) in inputs {
                sends.extend(self.handle(now, Input::Handshake { peer, age }, rng));
            }
        }
        sends
    }

    fn install(&mut self, i: usize, psk: &Psk, reset: bool, now: Instant) -> Result<(), D::Error> {
        let p = &mut self.peers[i];
        // After a failure the whole peer is set again, which also adds one that went missing.
        let unsure = std::mem::replace(&mut p.unsure, true);
        if p.added && reset {
            self.dataplane.reset_peer(p.wg, &p.settings, psk)?;
            p.stamp = None;
            p.handshake_seen = None;
        } else if !p.added || unsure {
            self.dataplane.set_peer(p.wg, &p.settings, psk)?;
            p.added = true;
        } else {
            self.dataplane.set_psk(p.wg, psk)?;
        }
        p.unsure = false;
        p.psk_changed_at = now;
        Ok(())
    }

    /// Carries out a machine's outputs, and whatever it answers to the installs among them, and
    /// returns the datagrams to send.
    fn apply(&mut self, out: Vec<Output>, now: Instant, rng: &mut dyn Entropy) -> Vec<Send> {
        let mut sends = Vec::new();
        let mut queue = VecDeque::from(out);
        while let Some(o) = queue.pop_front() {
            match o {
                Output::Send { path, to, datagram } => sends.push(Send { path, to, datagram }),
                Output::Install {
                    peer,
                    psk,
                    epoch_id,
                    reset_peer,
                } => {
                    let Some(i) = self.peers.iter().position(|p| p.id == peer) else {
                        continue;
                    };
                    let result = self.install(i, &psk, reset_peer, now);
                    // The machine Acks, or adopts the epoch, only on hearing it's installed.
                    let input = Input::InstallResult {
                        peer,
                        epoch_id,
                        installed: result.is_ok(),
                    };
                    let mut answers = Vec::new();
                    self.machine.handle(now, input, rng, &mut answers);
                    queue.extend(answers);
                    let p = &mut self.peers[i];
                    if let Err(e) = result {
                        log!(Error, "install_failed peer={} error=\"{e}\"", p.name);
                        continue;
                    }
                    p.dark = false;
                    p.epoch += 1;
                    p.epoch_id = Some(epoch_id);
                    p.installed_at = Some(now);
                    p.recovery_failing = false;
                    log!(
                        Info,
                        "install peer={} epoch={} epoch_id={epoch_id} reset_peer={reset_peer}",
                        p.name,
                        p.epoch
                    );
                }
                Output::Dark { peer } => {
                    let Some(i) = self.peers.iter().position(|p| p.id == peer) else {
                        continue;
                    };
                    if let Err(e) = self.install(i, &Psk::random(rng), false, now) {
                        log!(
                            Error,
                            "dark_failed peer={} error=\"{e}\"",
                            self.peers[i].name
                        );
                        continue;
                    }
                    let p = &mut self.peers[i];
                    p.dark = true;
                    p.epoch_id = None;
                    p.installed_at = None;
                    log!(Info, "dark peer={}", p.name);
                }
                Output::Dropped(reason) => self.dropped(reason, now),
                Output::Note(note) => self.note(note),
            }
        }
        sends
    }

    fn dropped(&mut self, reason: DropReason, now: Instant) {
        let count = self.drops.entry(reason).or_default();
        *count += 1;
        let due = self
            .drops_logged
            .get(&reason)
            .is_none_or(|t| now - *t >= DROP_LOG_INTERVAL);
        if due {
            self.drops_logged.insert(reason, now);
            log!(Warn, "drop reason={reason} total={count}");
        }
    }

    fn note(&mut self, note: Note) {
        // One peer for now; notes name no peer.
        let Some(p) = self.peers.first_mut() else {
            return;
        };
        match note {
            Note::ExchangeStarted(path) => {
                p.exchanges += 1;
                log!(Debug, "exchange_started peer={} path={}", p.name, path);
            }
            Note::ExchangeFailed(path) => {
                p.exchanges_failed += 1;
                if path == Path::Recovery {
                    p.recovery_failing = true;
                }
                log!(Warn, "exchange_failed peer={} path={}", p.name, path);
            }
            Note::Recovery => {
                p.recoveries += 1;
                log!(Info, "recovery peer={}", p.name);
            }
            Note::Fallback => log!(Warn, "fallback peer={}", p.name),
        }
    }

    /// Every peer dark, before exiting (`docs/spec/state-machine.md`, Dark). A random PSK alone
    /// would leave WireGuard's current session running on keys from the old one, so each peer
    /// is reset too, which ends its sessions.
    pub fn stop(&mut self, now: Instant, rng: &mut dyn Entropy) {
        for i in 0..self.peers.len() {
            if self.peers[i].added
                && let Err(e) = self.install(i, &Psk::random(rng), true, now)
            {
                log!(
                    Error,
                    "dark_failed peer={} error=\"{e}\"",
                    self.peers[i].name
                );
            }
        }
    }

    /// The health document (`docs/spec/health.md`).
    pub fn health(&self, now: Instant) -> Health {
        let secs = |d: Duration| d.as_secs();
        Health {
            version: crate::health::VERSION,
            role: self.role.to_string(),
            uptime_s: secs(now - self.started),
            peers: self
                .peers
                .iter()
                .map(|p| PeerHealth {
                    name: p.name.clone(),
                    dark: p.dark,
                    epoch: p.epoch,
                    epoch_id: p.epoch_id.map(|e| hex(&e.0)),
                    epoch_age_s: p.installed_at.map(|t| secs(now - t)),
                    last_handshake_age_s: p.handshake_seen.map(|t| secs(now - t)),
                    exchanges: p.exchanges,
                    exchanges_failed: p.exchanges_failed,
                    recoveries: p.recoveries,
                    recovery: (p.dark && p.recovery_failing).then_some(
                        "recovery exchanges are failing: is the recovery path reachable?",
                    ),
                })
                .collect(),
            drops: self
                .drops
                .iter()
                .map(|(r, n)| (r.to_string(), *n))
                .collect(),
            nts: self.nts.clone(),
        }
    }
}

/// Why the daemon stopped with an error.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// The config, or a key it names, didn't load.
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
    /// WireGuard couldn't be configured.
    #[error("wireguard: {0}")]
    DataPlane(String),
    /// A socket or signal handler couldn't be set up.
    #[error("{what}: {source}")]
    Io {
        /// What was being set up.
        what: String,
        /// The error.
        source: std::io::Error,
    },
}

fn io(what: impl Into<String>) -> impl FnOnce(std::io::Error) -> DaemonError {
    let what = what.into();
    move |source| DaemonError::Io { what, source }
}

/// What a reload compares: everything but the log level, by public values only. Any difference
/// restarts the exchange, so changed keys start dark (`docs/spec/state-machine.md`).
#[derive(PartialEq, Eq)]
struct Fingerprint {
    config: crate::config::Config,
    host: PeerId,
    wireguard: [u8; 32],
    peers: Vec<(PeerId, WgPeer)>,
}

impl Fingerprint {
    fn of(l: &Loaded) -> Self {
        Self {
            config: crate::config::Config {
                log: crate::config::LogLevel::Info,
                ..l.config.clone()
            },
            host: l.host.identity.public.id,
            wireguard: kilotun_proto::crypto::x25519::public(&l.host.wireguard),
            peers: l
                .peers
                .iter()
                .map(|p| (p.keys.peer.id, p.keys.wireguard))
                .collect(),
        }
    }
}

/// A UDP socket on `bind`, for traffic through `device` only when one is named. The device comes
/// before the port: a port bound first would take datagrams from every interface until then.
fn udp(bind: SocketAddr, device: Option<&str>) -> Result<tokio::net::UdpSocket, DaemonError> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))
        .map_err(io("creating a UDP socket"))?;
    if let Some(device) = device {
        // Only datagrams that came through WireGuard reach the in-tunnel socket.
        socket
            .bind_device(Some(device.as_bytes()))
            .map_err(io(format!("binding to {device}")))?;
    }
    socket
        .bind(&bind.into())
        .map_err(io(format!("binding {bind}")))?;
    socket
        .set_nonblocking(true)
        .and_then(|()| tokio::net::UdpSocket::from_std(socket.into()))
        .map_err(io(format!("using the socket on {bind}")))
}

fn unspecified(like: std::net::IpAddr) -> std::net::IpAddr {
    match like {
        std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    }
}

enum Exit {
    Stop,
    Reload(Box<Loaded>),
}

/// Runs the daemon on the config at `path` until `SIGTERM` or `SIGINT`. Call
/// [`crate::hardening::harden`] first. `epoch_interval` replaces the spec's, for tests only.
pub async fn run(
    path: &std::path::Path,
    epoch_interval: Option<Duration>,
) -> Result<(), DaemonError> {
    let mut rng = crate::entropy::OsEntropy;
    let mut loaded = crate::config::Config::load(path, &mut rng)?;
    // The interface the last `serve` configured: a reload may change the host's keys on it.
    let mut ours: Option<String> = None;
    loop {
        crate::logging::set_level(loaded.config.log);
        let interface = loaded.config.interface.clone();
        let already_ours = ours.replace(interface.clone()) == Some(interface);
        match serve(loaded, path, &mut rng, epoch_interval, already_ours).await? {
            Exit::Stop => return Ok(()),
            Exit::Reload(next) => loaded = *next,
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one select loop over every event source"
)]
async fn serve(
    loaded: Loaded,
    path: &std::path::Path,
    rng: &mut crate::entropy::OsEntropy,
    epoch_interval: Option<Duration>,
    already_ours: bool,
) -> Result<Exit, DaemonError> {
    use tokio::io::AsyncWriteExt as _;
    use tokio::signal::unix::{SignalKind, signal};

    let config = loaded.config.clone();
    let peer = &loaded.peers[0];
    let (tunnel_bind, recovery_bind) = match config.role {
        Role::Initiator => {
            let recovery = peer.recovery.expect("checked when loading");
            (
                SocketAddr::new(unspecified(peer.tunnel_address), 0),
                SocketAddr::new(unspecified(recovery.ip()), 0),
            )
        }
        Role::Responder => (
            SocketAddr::new(unspecified(peer.tunnel_address), config.tunnel_port),
            config.recovery_listen.expect("checked when loading"),
        ),
    };
    let fingerprint = Fingerprint::of(&loaded);

    let dataplane = crate::dataplane::KernelWireGuard::new(&config.interface)
        .map_err(|e| DaemonError::DataPlane(e.to_string()))?
        .already_ours(already_ours);
    let now = Instant::now();
    let (mut core, mut pending) = Core::start(loaded, dataplane, now, rng, epoch_interval)
        .map_err(|e| DaemonError::DataPlane(e.to_string()))?;
    let tunnel = udp(tunnel_bind, Some(&config.interface))?;
    let recovery = udp(recovery_bind, None)?;
    log!(
        Info,
        "started role={} interface={} tunnel={} recovery={}",
        config.role,
        config.interface,
        tunnel.local_addr().map_err(io("tunnel socket"))?,
        recovery.local_addr().map_err(io("recovery socket"))?
    );

    let _ = std::fs::remove_file(&config.health_socket);
    let health = tokio::net::UnixListener::bind(&config.health_socket)
        .map_err(io(format!("binding {}", config.health_socket.display())))?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            &config.health_socket,
            std::fs::Permissions::from_mode(0o660),
        )
        .map_err(io("health socket mode"))?;
    }
    let mut sigterm = signal(SignalKind::terminate()).map_err(io("SIGTERM handler"))?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(io("SIGINT handler"))?;
    let mut sighup = signal(SignalKind::hangup()).map_err(io("SIGHUP handler"))?;

    // One task per NTS server; samples come back over a channel. Aborted when this returns.
    let (nts_tx, mut nts_rx) = tokio::sync::mpsc::channel(16);
    let mut nts_tasks = tokio::task::JoinSet::new();
    for (index, server) in config.nts.servers.iter().enumerate() {
        let mut source = match crate::nts::Source::new(server.clone()) {
            Ok(source) => source,
            Err(e) => {
                log!(Error, "nts_server server={server} error=\"{e}\"");
                continue;
            }
        };
        let tx = nts_tx.clone();
        nts_tasks.spawn(async move {
            loop {
                let result = source.sample().await;
                if tx.send((index, result, source.rejected())).await.is_err() {
                    return;
                }
                let mut random = [0; 4];
                crate::entropy::OsEntropy.fill(&mut random);
                tokio::time::sleep(crate::nts::poll_interval(random)).await;
            }
        });
    }
    let mut samples = crate::nts::Samples::new(config.nts.servers.len());

    let mut next_poll = now + POLL;
    let mut tunnel_buf = vec![0; 2048];
    let mut recovery_buf = vec![0; 2048];
    loop {
        for s in pending.drain(..) {
            let socket = match s.path {
                Path::Tunnel => &tunnel,
                Path::Recovery => &recovery,
            };
            if let Err(e) = socket.send_to(&s.datagram, s.to).await {
                log!(
                    Debug,
                    "send_failed path={} to={} error=\"{e}\"",
                    s.path,
                    s.to
                );
            }
        }
        let wake = core.deadline().map_or(next_poll, |d| d.min(next_poll));
        tokio::select! {
            r = tunnel.recv_from(&mut tunnel_buf) => match r {
                Ok((n, from)) => pending = core.datagram(Instant::now(), Path::Tunnel, from, &tunnel_buf[..n], rng),
                Err(e) => log!(Debug, "recv_failed path=tunnel error=\"{e}\""),
            },
            r = recovery.recv_from(&mut recovery_buf) => match r {
                Ok((n, from)) => pending = core.datagram(Instant::now(), Path::Recovery, from, &recovery_buf[..n], rng),
                Err(e) => log!(Debug, "recv_failed path=recovery error=\"{e}\""),
            },
            () = tokio::time::sleep_until(wake.into()) => {
                let now = Instant::now();
                if now >= next_poll {
                    next_poll = now + POLL;
                    pending = core.poll_wireguard(now, rng);
                }
                if core.deadline().is_some_and(|d| d <= now) {
                    pending.extend(core.tick(now, rng));
                }
            }
            Some((index, result, rejected)) = nts_rx.recv() => {
                samples.record_rejected(index, rejected);
                match result {
                    Ok(sample) => {
                        samples.record(index, sample);
                        log!(Debug, "nts_sample server={} offset_ms={}", config.nts.servers[index], sample.offset_ns / 1_000_000);
                    }
                    Err(e) => log!(Warn, "nts_failed server={} error=\"{e}\"", config.nts.servers[index]),
                }
            }
            r = health.accept() => if let Ok((mut stream, _)) = r {
                core.nts = samples.health(config.nts.quorum, Instant::now());
                let mut doc = serde_json::to_vec(&core.health(Instant::now())).expect("serializable");
                doc.push(b'\n');
                // A client that doesn't read gets nothing; it can't hold the loop.
                let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&doc)).await;
            },
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
            _ = sighup.recv() => match crate::config::Config::load(path, rng) {
                Ok(next) if Fingerprint::of(&next) == fingerprint => {
                    crate::logging::set_level(next.config.log);
                    log!(Info, "reload unchanged=true");
                }
                Ok(next) => {
                    log!(Info, "reload unchanged=false");
                    core.stop(Instant::now(), rng);
                    return Ok(Exit::Reload(Box::new(next)));
                }
                Err(e) => log!(Error, "reload_refused error=\"{e}\""),
            },
        }
    }
    core.stop(Instant::now(), rng);
    let _ = std::fs::remove_file(&config.health_socket);
    log!(Info, "stopped");
    Ok(Exit::Stop)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::IpAddr;
    use std::rc::Rc;

    use kilotun_proto::Secret;
    use kilotun_proto::keys::{Peer, StaticSecretKeys};
    use kilotun_proto::machine::Identity;

    use super::*;
    use crate::config::{Config, LoadedPeer};
    use crate::dataplane::PeerStatus;
    use crate::entropy::OsEntropy;
    use crate::keyfiles::{HostKeys, PeerKeys};

    /// Both ends' WireGuard: a handshake completes whenever both hold the same PSK. As in the
    /// kernel, a PSK change keeps the current session until the next handshake attempt, which
    /// here is the next poll.
    #[derive(Default)]
    struct Wg {
        psk: [Option<[u8; 32]>; 2],
        session: Option<[u8; 32]>,
        handshakes: i64,
        stamp: [i64; 2],
        /// How many of each end's next peer or PSK changes fail.
        failing: [u32; 2],
        /// The last operation each end asked for, failed or not.
        last: [&'static str; 2],
    }

    impl Wg {
        fn up(&self) -> bool {
            self.psk[0].is_some() && self.psk[0] == self.psk[1]
        }
    }

    struct FakeDp(usize, Rc<RefCell<Wg>>);

    impl FakeDp {
        fn set(&mut self, op: &'static str, psk: &Psk) -> Result<(), std::io::Error> {
            let mut wg = self.1.borrow_mut();
            wg.last[self.0] = op;
            if wg.failing[self.0] > 0 {
                wg.failing[self.0] -= 1;
                return Err(std::io::Error::other("injected"));
            }
            wg.psk[self.0] = Some(*psk.0.expose());
            Ok(())
        }
    }

    impl DataPlane for FakeDp {
        type Error = std::io::Error;
        fn open(&mut self, _: &Secret<32>, _: Option<u16>) -> Result<(), Self::Error> {
            Ok(())
        }
        fn set_peer(&mut self, _: WgPeer, _: &PeerSettings, psk: &Psk) -> Result<(), Self::Error> {
            self.set("set_peer", psk)
        }
        fn set_psk(&mut self, _: WgPeer, psk: &Psk) -> Result<(), Self::Error> {
            self.set("set_psk", psk)
        }
        fn reset_peer(
            &mut self,
            _: WgPeer,
            _: &PeerSettings,
            psk: &Psk,
        ) -> Result<(), Self::Error> {
            self.set("reset_peer", psk)?;
            self.1.borrow_mut().stamp[self.0] = 0;
            Ok(())
        }
        fn status(&mut self, _: WgPeer) -> Result<PeerStatus, Self::Error> {
            let mut wg = self.1.borrow_mut();
            if !wg.up() {
                wg.session = None;
            } else if wg.session != wg.psk[0] {
                wg.session = wg.psk[0];
                wg.handshakes += 1;
                wg.stamp = [wg.handshakes; 2];
            }
            let stamp = wg.stamp[self.0];
            Ok(PeerStatus {
                last_handshake: (stamp > 0).then_some(HandshakeStamp {
                    secs: stamp,
                    nanos: 0,
                }),
            })
        }
    }

    const I_CONFIG: &str = r#"
role = "initiator"
interface = "wg0"
private_keys = "/unused"
[nts]
servers = ["a.example"]
quorum = 1
[[peer]]
name = "r"
public_keys = "/unused"
endpoint = "192.0.2.2:51820"
recovery = "192.0.2.2:51822"
tunnel_address = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
"#;

    const R_CONFIG: &str = r#"
role = "responder"
interface = "wg0"
private_keys = "/unused"
listen_port = 51820
recovery_listen = "0.0.0.0:51822"
[nts]
servers = ["a.example"]
quorum = 1
[[peer]]
name = "i"
public_keys = "/unused"
tunnel_address = "10.0.0.1"
allowed_ips = ["10.0.0.1/32"]
"#;

    fn loaded(text: &str, me: (Peer, StaticSecretKeys), other: &Peer, wg: u8) -> Loaded {
        let config = Config::parse(text, std::path::Path::new("test")).unwrap();
        let p = &config.peers[0];
        let peer = LoadedPeer {
            name: p.name.clone(),
            keys: PeerKeys {
                peer: other.clone(),
                wireguard: WgPeer([wg; 32]),
            },
            endpoint: p.endpoint,
            recovery: p.recovery,
            tunnel_address: p.tunnel_address,
            allowed_ips: vec![(p.tunnel_address, 32)],
        };
        let host = HostKeys {
            identity: Identity {
                public: me.0,
                secret: me.1,
            },
            wireguard: Secret::default(),
        };
        Loaded {
            config,
            host,
            peers: vec![peer],
        }
    }

    fn host(rng: &mut OsEntropy) -> (Peer, StaticSecretKeys) {
        let (public, secret) = StaticSecretKeys::generate(rng);
        (Peer::from(public), secret)
    }

    struct Pair {
        now: Instant,
        rng: OsEntropy,
        i: Core<FakeDp>,
        r: Core<FakeDp>,
        wg: Rc<RefCell<Wg>>,
        queue: Vec<(bool, Send)>,
        next_poll: Instant,
    }

    impl Pair {
        fn new() -> Self {
            let mut rng = OsEntropy;
            let (ih, rh) = (host(&mut rng), host(&mut rng));
            let (ip, rp) = (ih.0.clone(), rh.0.clone());
            let wg = Rc::new(RefCell::new(Wg::default()));
            let now = Instant::now();
            let (r, rs) = Core::start(
                loaded(R_CONFIG, rh, &ip, 1),
                FakeDp(1, wg.clone()),
                now,
                &mut rng,
                None,
            )
            .unwrap();
            let (i, is) = Core::start(
                loaded(I_CONFIG, ih, &rp, 2),
                FakeDp(0, wg.clone()),
                now,
                &mut rng,
                None,
            )
            .unwrap();
            let mut queue: Vec<_> = rs.into_iter().map(|s| (false, s)).collect();
            queue.extend(is.into_iter().map(|s| (true, s)));
            Self {
                now,
                rng,
                i,
                r,
                wg,
                queue,
                next_poll: now,
            }
        }

        fn deliver(&mut self) {
            while !self.queue.is_empty() {
                for (from_i, s) in std::mem::take(&mut self.queue) {
                    if s.path == Path::Tunnel && self.wg.borrow().session.is_none() {
                        continue;
                    }
                    let (core, from) = if from_i {
                        let from: IpAddr = if s.path == Path::Tunnel {
                            [10, 0, 0, 1].into()
                        } else {
                            [192, 0, 2, 1].into()
                        };
                        (&mut self.r, SocketAddr::new(from, 40000))
                    } else {
                        (
                            &mut self.i,
                            match s.path {
                                Path::Tunnel => "10.0.0.2:51821".parse().unwrap(),
                                Path::Recovery => "192.0.2.2:51822".parse().unwrap(),
                            },
                        )
                    };
                    let sends = core.datagram(self.now, s.path, from, &s.datagram, &mut self.rng);
                    self.queue.extend(sends.into_iter().map(|x| (!from_i, x)));
                }
            }
        }

        fn run_for(&mut self, d: Duration) {
            let end = self.now + d;
            while self.now < end {
                self.now += Duration::from_millis(100);
                if self.now >= self.next_poll {
                    self.next_poll += POLL;
                    let s = self.i.poll_wireguard(self.now, &mut self.rng);
                    self.queue.extend(s.into_iter().map(|x| (true, x)));
                    let s = self.r.poll_wireguard(self.now, &mut self.rng);
                    self.queue.extend(s.into_iter().map(|x| (false, x)));
                }
                if self.i.deadline().is_some_and(|d| d <= self.now) {
                    let s = self.i.tick(self.now, &mut self.rng);
                    self.queue.extend(s.into_iter().map(|x| (true, x)));
                }
                if self.r.deadline().is_some_and(|d| d <= self.now) {
                    let s = self.r.tick(self.now, &mut self.rng);
                    self.queue.extend(s.into_iter().map(|x| (false, x)));
                }
                self.deliver();
            }
        }
    }

    #[test]
    fn two_daemons_agree_rotate_and_report_it() {
        let mut p = Pair::new();
        let h = p.i.health(p.now);
        assert!(h.peers[0].dark && h.peers[0].epoch_id.is_none());
        assert!(!p.wg.borrow().up(), "dark ends share no PSK");

        p.run_for(Duration::from_secs(5));
        let (hi, hr) = (p.i.health(p.now), p.r.health(p.now));
        assert!(!hi.peers[0].dark && !hr.peers[0].dark);
        assert_eq!(hi.peers[0].epoch_id, hr.peers[0].epoch_id);
        assert_eq!(hi.peers[0].recoveries, 1);
        assert!(p.wg.borrow().up());
        assert!(hi.peers[0].last_handshake_age_s.is_some());
        assert_eq!(hr.role, "responder");
        assert!(hr.drops.contains_key("cookie_required"), "{:?}", hr.drops);

        p.run_for(Duration::from_secs(125));
        let (hi, hr) = (p.i.health(p.now), p.r.health(p.now));
        assert_eq!(hi.peers[0].epoch, 2);
        assert_eq!(hi.peers[0].epoch_id, hr.peers[0].epoch_id);
        assert!(p.wg.borrow().up());

        let json = serde_json::to_string(&hi).unwrap();
        assert!(json.contains("\"epoch\":2"), "{json}");

        p.i.stop(p.now, &mut p.rng);
        assert!(!p.wg.borrow().up(), "stopping goes dark");
    }

    #[test]
    fn a_responder_that_cannot_install_leaves_both_ends_dark() {
        let mut p = Pair::new();
        p.wg.borrow_mut().failing[1] = u32::MAX;
        p.run_for(Duration::from_secs(100));
        let (hi, hr) = (p.i.health(p.now), p.r.health(p.now));
        assert!(hr.peers[0].dark && hr.peers[0].epoch_id.is_none());
        assert!(
            hi.peers[0].dark && hi.peers[0].epoch_id.is_none(),
            "no Ack, so the initiator must not think the epoch is live"
        );

        p.wg.borrow_mut().failing[1] = 0;
        p.run_for(Duration::from_secs(100));
        let (hi, hr) = (p.i.health(p.now), p.r.health(p.now));
        assert!(!hi.peers[0].dark && p.wg.borrow().up());
        assert_eq!(hi.peers[0].epoch_id, hr.peers[0].epoch_id);
    }

    #[test]
    fn a_failed_rotation_is_retried_with_the_whole_peer() {
        for end in [0, 1] {
            let mut p = Pair::new();
            p.run_for(Duration::from_secs(5));
            p.wg.borrow_mut().failing[end] = 1;
            while p.wg.borrow().failing[end] > 0 {
                p.run_for(Duration::from_millis(100));
            }
            assert_eq!(p.wg.borrow().last[end], "set_psk");
            assert_eq!(p.i.health(p.now).peers[0].epoch, 1, "not adopted yet");

            p.run_for(Duration::from_secs(10));
            let (hi, hr) = (p.i.health(p.now), p.r.health(p.now));
            assert_eq!(p.wg.borrow().last[end], "set_peer");
            assert_eq!(hi.peers[0].epoch, 2);
            assert_eq!(hi.peers[0].epoch_id, hr.peers[0].epoch_id);
            assert!(p.wg.borrow().up());
        }
    }

    /// With both the device and the port unusable, the error says which was tried first.
    #[tokio::test]
    async fn a_socket_takes_its_device_before_its_port() {
        let holder = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let taken = holder.local_addr().unwrap();
        let failed = |device| match udp(taken, device) {
            Err(DaemonError::Io { what, .. }) => what,
            other => panic!("{other:?}"),
        };
        assert_eq!(failed(Some("kilotun-none")), "binding to kilotun-none");
        assert_eq!(failed(None), format!("binding {taken}"));
    }

    #[tokio::test]
    async fn a_socket_on_a_device_receives() {
        let socket = udp("127.0.0.1:0".parse().unwrap(), Some("lo")).unwrap();
        assert_eq!(socket.device().unwrap().as_deref(), Some(&b"lo"[..]));
        let from = udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        from.send_to(b"hi", socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0; 8];
        let (n, source) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            (&buf[..n], source),
            (&b"hi"[..], from.local_addr().unwrap())
        );
    }
}
