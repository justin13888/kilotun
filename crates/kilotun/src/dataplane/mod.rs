//! The data plane: kernel WireGuard, configured over netlink (`docs/decisions/0003-data-plane.md`).
//!
//! The daemon reaches WireGuard only through [`DataPlane`], so the exchange's logic is tested
//! against a fake and the kernel can be swapped for another implementation without touching it.
//! [`KernelWireGuard`] is Linux's WireGuard, driven over generic netlink.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use kilotun_proto::Psk;

mod kernel;
mod netlink;
mod wireguard;

#[cfg(test)]
mod kernel_tests;
#[cfg(test)]
mod tests;

pub use kernel::KernelWireGuard;

/// A WireGuard peer, by its X25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct WgPeer(pub [u8; 32]);

/// What the daemon sets on a peer. Everything else on the interface is the OS's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSettings {
    /// Where to send to; `None` for the responder, which learns it from handshakes.
    pub endpoint: Option<SocketAddr>,
    /// Allowed IPs as `(address, prefix length)`.
    pub allowed_ips: Vec<(std::net::IpAddr, u8)>,
    /// Persistent keepalive; the initiator sets 25 s.
    pub keepalive: Option<Duration>,
}

/// WireGuard's stamp of a peer's last completed handshake: the kernel's wall-clock time, only
/// ever compared for change, never read as a time.
///
/// Wall time can step, so an age computed from it could be anything; a stamp that differs from
/// the last one seen means a handshake completed in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeStamp {
    /// Seconds, as the kernel's `__kernel_timespec` has them.
    pub secs: i64,
    /// Nanoseconds, as the kernel's `__kernel_timespec` has them.
    pub nanos: i64,
}

/// One peer's state, as WireGuard reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    /// The stamp of the last completed handshake, or `None` if none since the peer was added.
    pub last_handshake: Option<HandshakeStamp>,
}

/// The WireGuard the daemon drives.
///
/// Every method acts on the interface the data plane was opened for. A PSK passed in is copied
/// once, into the request to WireGuard, and that copy is zeroized after sending.
pub trait DataPlane {
    /// Why an operation failed. Carries no key bytes.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Creates the interface if it doesn't exist, sets its private key and listen port, and
    /// removes every peer: the daemon owns them. Refuses an existing interface that something
    /// else configured, and leaves it as it was.
    fn open(
        &mut self,
        private_key: &kilotun_proto::Secret<32>,
        listen_port: Option<u16>,
    ) -> Result<(), Self::Error>;

    /// Adds a peer, or updates one, with `psk` as its preshared key. Updating keeps its sessions.
    fn set_peer(
        &mut self,
        peer: WgPeer,
        settings: &PeerSettings,
        psk: &Psk,
    ) -> Result<(), Self::Error>;

    /// Replaces a peer's preshared key, keeping its sessions.
    fn set_psk(&mut self, peer: WgPeer, psk: &Psk) -> Result<(), Self::Error>;

    /// Removes a peer and adds it back with `psk`, which clears its stored handshake timestamp
    /// and its sessions (`docs/spec/time.md`).
    fn reset_peer(
        &mut self,
        peer: WgPeer,
        settings: &PeerSettings,
        psk: &Psk,
    ) -> Result<(), Self::Error>;

    /// The peer's state.
    fn status(&mut self, peer: WgPeer) -> Result<PeerStatus, Self::Error>;
}

/// Why [`KernelWireGuard`] failed. Carries no key bytes: only operation names, errnos and the
/// interface name.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A system call failed, or the kernel refused a request.
    #[error("{op}: {error}")]
    Io {
        /// What was being done.
        op: &'static str,
        /// The errno, from the system call or the kernel's netlink error.
        error: io::Error,
    },
    /// The kernel's reply didn't parse.
    #[error("malformed netlink reply: {0}")]
    Malformed(&'static str),
    /// Not a name Linux accepts for an interface.
    #[error("invalid interface name {0:?}")]
    InvalidInterfaceName(String),
    /// The interface exists with another key, or with peers and no key.
    #[error(
        "{0} is a WireGuard interface something else configured, and taking it over would end its \
         tunnel: set another `interface`, or, if it is left from this host's old kilotun keys, \
         remove it with `ip link delete {0}`"
    )]
    InterfaceInUse(String),
    /// Peer settings WireGuard can't take.
    #[error("invalid peer settings: {0}")]
    InvalidSettings(&'static str),
    /// The peer isn't on the interface.
    #[error("peer not on the interface")]
    PeerNotFound,
}

impl Error {
    fn io(op: &'static str, error: io::Error) -> Self {
        Self::Io { op, error }
    }

    /// The errno, if this is a failed system call or a refusal from the kernel.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Io { error, .. } => error.raw_os_error(),
            _ => None,
        }
    }
}
