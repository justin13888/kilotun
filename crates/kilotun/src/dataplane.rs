//! The data plane: kernel WireGuard, configured over netlink (`docs/decisions/0003-data-plane.md`).
//!
//! The daemon reaches WireGuard only through [`DataPlane`], so the exchange's logic is tested
//! against a fake and the kernel can be swapped for another implementation without touching it.

use std::net::SocketAddr;
use std::time::Duration;

use kilotun_proto::Psk;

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

/// One peer's state, as WireGuard reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerStatus {
    /// Time since the last completed handshake, or `None` if none since the peer was added.
    pub last_handshake: Option<Duration>,
}

/// The WireGuard the daemon drives.
///
/// Every method acts on the interface the data plane was opened for. A PSK passed in is copied
/// once, into the request to WireGuard, and that copy is zeroized after sending.
pub trait DataPlane {
    /// Why an operation failed. Carries no key bytes.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Creates the interface if it doesn't exist, sets its private key and listen port, and
    /// removes every peer: the daemon owns them.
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
