//! The initiator and responder state machines (`docs/spec/state-machine.md`).
//!
//! Each is driven by [`Machine::handle`] with the current time and one [`Input`], and answers with
//! [`Output`]s: datagrams to send, PSKs to install, drops to count. It never reads a clock or a
//! socket. The caller calls `handle` with [`Input::Tick`] no later than [`Machine::deadline`].

mod initiator;
mod responder;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub use initiator::Initiator;
pub use responder::Responder;

use crate::keys::{Peer, StaticSecretKeys};
use crate::open_port::DropReason;
use crate::{Entropy, EpochId, PeerId, Psk};

/// Which path a datagram travels (`docs/spec/state-machine.md`, Paths).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Path {
    /// Inside the WireGuard tunnel.
    Tunnel,
    /// Outside it, over a path assumed hostile.
    Recovery,
}

impl std::fmt::Display for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tunnel => "tunnel",
            Self::Recovery => "recovery",
        })
    }
}

/// What happens to a machine.
#[derive(Debug)]
pub enum Input<'a> {
    /// A datagram arrived.
    Datagram {
        /// The path it came in on.
        path: Path,
        /// Its source address.
        from: SocketAddr,
        /// Its bytes, as received.
        bytes: &'a [u8],
    },
    /// The age of WireGuard's last handshake with a peer, or `None` if there has been none since
    /// the PSK was last installed. The caller reports it at least every second.
    Handshake {
        /// The peer.
        peer: PeerId,
        /// Time since the last handshake.
        age: Option<Duration>,
    },
    /// Whether an [`Output::Install`] reached WireGuard. The caller reports one for each, before
    /// any other input: R sends its Ack, and I adopts the epoch, only once the PSK is in.
    InstallResult {
        /// The peer.
        peer: PeerId,
        /// The epoch the install was for.
        epoch_id: EpochId,
        /// False if the install failed, whatever that left in WireGuard.
        installed: bool,
    },
    /// A deadline passed.
    Tick,
}

/// What a machine asks its caller to do, in order.
#[derive(Debug)]
pub enum Output {
    /// Send a datagram.
    Send {
        /// The path to send it on.
        path: Path,
        /// The destination.
        to: SocketAddr,
        /// The datagram, at most [`crate::wire::MAX_DATAGRAM`] bytes.
        datagram: Vec<u8>,
    },
    /// Install a PSK for a peer in WireGuard, and answer with [`Input::InstallResult`].
    Install {
        /// The peer.
        peer: PeerId,
        /// The PSK. The caller passes it to WireGuard and drops it.
        psk: Psk,
        /// The epoch it starts.
        epoch_id: EpochId,
        /// Remove and re-add the WireGuard peer first, which clears its stored handshake
        /// timestamp (`docs/spec/time.md`). Set when R installs from a recovery exchange.
        reset_peer: bool,
    },
    /// Install a random PSK nobody knows: the peer goes dark (`docs/spec/state-machine.md`, Dark).
    Dark {
        /// The peer.
        peer: PeerId,
    },
    /// A datagram was dropped; count it.
    Dropped(DropReason),
    /// Something the health socket reports happened.
    Note(Note),
}

/// Events the health socket counts (`docs/spec/health.md`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// An exchange started on a path.
    ExchangeStarted(Path),
    /// An exchange was abandoned at `EXCHANGE_TIMEOUT`.
    ExchangeFailed(Path),
    /// Handshakes stopped; the initiator is trying `unacked`.
    Fallback,
    /// The initiator started a recovery exchange.
    Recovery,
}

/// A state machine for one role.
pub trait Machine: Sized {
    /// What it is built from.
    type Config;

    /// A machine in its starting state, and its first outputs: every peer dark, and for the
    /// initiator, an exchange on the recovery path.
    fn start(
        config: Self::Config,
        now: Instant,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) -> Self;

    /// Handles one input at `now`, appending to `out`.
    fn handle(
        &mut self,
        now: Instant,
        input: Input<'_>,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    );

    /// The time by which the caller must next pass [`Input::Tick`].
    fn deadline(&self) -> Option<Instant>;
}

/// This host's identity: its peer description and its static secret keys. `Debug` shows the
/// peer ID only; the secret keys' own `Debug` is redacted.
#[derive(Debug)]
pub struct Identity {
    /// Its own peer ID and public keys.
    pub public: Peer,
    /// Its static secret keys.
    pub secret: StaticSecretKeys,
}

/// What the initiator is built from.
pub struct InitiatorConfig {
    /// This host.
    pub identity: Identity,
    /// The responder.
    pub responder: Peer,
    /// R's address for the in-tunnel path: its tunnel address and [`Timers::tunnel_port`].
    pub tunnel: SocketAddr,
    /// R's address for the recovery path.
    pub recovery: SocketAddr,
    /// Timers and limits.
    pub timers: Timers,
}

/// What the responder is built from.
pub struct ResponderConfig {
    /// This host.
    pub identity: Identity,
    /// Every initiator it accepts, each with its tunnel address: in-tunnel datagrams claiming a
    /// peer must come from that peer's address.
    pub peers: Vec<(Peer, std::net::IpAddr)>,
    /// Timers and limits.
    pub timers: Timers,
}

/// Every timer and limit of `docs/spec/state-machine.md` and `docs/spec/open-port.md`.
/// [`Timers::default`] gives the spec's values; tests shorten them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timers {
    /// How often the initiator starts an exchange.
    pub epoch_interval: Duration,
    /// First retransmission delay; doubles up to `retransmit_max`.
    pub retransmit_initial: Duration,
    /// Longest retransmission delay.
    pub retransmit_max: Duration,
    /// When an exchange is abandoned.
    pub exchange_timeout: Duration,
    /// First delay before retrying a failed recovery; doubles up to `recovery_backoff_max`.
    pub recovery_backoff_initial: Duration,
    /// Longest delay between recovery attempts.
    pub recovery_backoff_max: Duration,
    /// A handshake older than this means handshakes are failing.
    pub desync_after: Duration,
    /// How long the initiator tries `unacked` before recovery.
    pub fallback_wait: Duration,
    /// How often R replaces its biscuit key.
    pub biscuit_key_lifetime: Duration,
    /// How often R replaces its cookie secret.
    pub cookie_secret_lifetime: Duration,
    /// How long I keeps a cookie.
    pub cookie_lifetime: Duration,
    /// `InitHello` fragments per second inside the tunnel above which R requires cookies there.
    pub load_threshold: u32,
    /// `CookieReply` messages per second, in all.
    pub cookie_reply_rate: u32,
    /// Complete `InitHello`s per second from one source address, and the burst allowed.
    pub rate_per_source: (u32, u32),
    /// Complete `InitHello`s per second in all, and the burst allowed.
    pub rate_global: (u32, u32),
    /// R's in-tunnel UDP port.
    pub tunnel_port: u16,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            epoch_interval: Duration::from_secs(120),
            retransmit_initial: Duration::from_secs(1),
            retransmit_max: Duration::from_secs(8),
            exchange_timeout: Duration::from_secs(30),
            recovery_backoff_initial: Duration::from_secs(1),
            recovery_backoff_max: Duration::from_secs(60),
            desync_after: Duration::from_secs(160),
            fallback_wait: Duration::from_secs(15),
            biscuit_key_lifetime: Duration::from_secs(120),
            cookie_secret_lifetime: Duration::from_secs(120),
            cookie_lifetime: Duration::from_secs(110),
            load_threshold: 32,
            cookie_reply_rate: 100,
            rate_per_source: (1, 5),
            rate_global: (5, 10),
            tunnel_port: 51821,
        }
    }
}

impl Timers {
    /// `d` scaled by a random factor in [0.8, 1.2): retransmission jitter.
    fn jitter(d: Duration, rng: &mut dyn Entropy) -> Duration {
        let mut b = [0; 4];
        rng.fill(&mut b);
        let unit = f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX);
        d.mul_f64(0.8 + 0.4 * unit)
    }
}

/// The drop reason a wire error counts as.
fn wire_drop(e: crate::wire::WireError) -> DropReason {
    use crate::wire::WireError;
    match e {
        WireError::BadVersion => DropReason::BadVersion,
        WireError::BadLength
        | WireError::UnknownType
        | WireError::BadFragment
        | WireError::BadPadding => DropReason::BadLength,
    }
}

/// The drop reason an exchange error counts as.
fn exchange_drop(e: crate::exchange::ExchangeError) -> DropReason {
    use crate::exchange::ExchangeError;
    match e {
        // An invalid public key counts as a failed authentication: no honest peer sends one.
        ExchangeError::BadAead | ExchangeError::LowOrder | ExchangeError::InvalidMlKemKey => {
            DropReason::BadAead
        }
        ExchangeError::UnknownPeer => DropReason::UnknownPeer,
    }
}
