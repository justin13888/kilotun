//! [`KernelWireGuard`]: Linux's WireGuard over generic netlink, and rtnetlink for the interface.

use std::fmt;

use kilotun_proto::crypto::x25519;
use kilotun_proto::{Psk, Secret};
use rustix::io::Errno;
use rustix::net::netlink;

use super::netlink::Socket;
use super::wireguard::{self, OwnerScan, PeerOp, PeerScan};
use super::{DataPlane, Error, PeerSettings, PeerStatus, WgPeer};

/// How many times a dump the kernel marks inconsistent (`NLM_F_DUMP_INTR`) is run.
const DUMP_ATTEMPTS: usize = 3;

/// Kernel WireGuard on one interface. Needs `CAP_NET_ADMIN` in the interface's network
/// namespace.
pub struct KernelWireGuard {
    interface: String,
    family: u16,
    genl: Socket,
    /// Whether this process configured the interface already.
    ours: bool,
}

impl fmt::Debug for KernelWireGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelWireGuard")
            .field("interface", &self.interface)
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

impl KernelWireGuard {
    /// Opens a generic netlink socket and resolves WireGuard's family. Touches no interface.
    ///
    /// Fails with `ENOENT` if the kernel has no WireGuard and can't load it.
    pub fn new(interface: &str) -> Result<Self, Error> {
        if !wireguard::valid_ifname(interface) {
            return Err(Error::InvalidInterfaceName(interface.to_owned()));
        }
        let mut genl = Socket::open(Some(netlink::GENERIC))?;
        let seq = genl.next_seq();
        let mut family = None;
        genl.request(
            "resolve the wireguard netlink family",
            seq,
            wireguard::get_family(seq),
            |r| {
                family = family.or(wireguard::parse_family(r.payload)?);
                Ok(())
            },
        )?;
        Ok(Self {
            interface: interface.to_owned(),
            family: family.ok_or(Error::Malformed("no CTRL_ATTR_FAMILY_ID"))?,
            genl,
            ours: false,
        })
    }

    /// Says this process configured the interface already, so [`DataPlane::open`] takes it
    /// whatever its key: a reload may have changed the host's keys.
    #[must_use]
    pub fn already_ours(mut self, ours: bool) -> Self {
        self.ours = ours;
        self
    }

    /// The interface's name.
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// Removes every peer, with its PSK and sessions, if the interface's key is `public_key`:
    /// what a daemon that crashed left behind. Returns `false`, having changed nothing, if the
    /// interface is gone or nothing has configured it, and refuses one something else did.
    pub fn remove_peers(&mut self, public_key: &[u8; 32]) -> Result<bool, Error> {
        let owner = match self.scan(OwnerScan::default, OwnerScan::message) {
            Err(e) if e.raw_os_error() == Some(Errno::NODEV.raw_os_error()) => return Ok(false),
            r => r?,
        };
        if !owner.is(public_key) {
            return if owner.free_for(public_key) {
                Ok(false)
            } else {
                Err(Error::InterfaceInUse(self.interface.clone()))
            };
        }
        let seq = self.genl.next_seq();
        let msg = wireguard::remove_peers(self.family, seq, &self.interface);
        self.genl
            .request("remove every peer", seq, msg, |_| Ok(()))?;
        Ok(true)
    }

    fn set_peers(&mut self, op: &'static str, ops: &[PeerOp<'_>]) -> Result<(), Error> {
        let seq = self.genl.next_seq();
        let msg = wireguard::set_peers(self.family, seq, &self.interface, ops)?;
        self.genl.request(op, seq, msg, |_| Ok(()))
    }

    /// Dumps the interface into a scan from `new`, starting over if the kernel says it changed
    /// meanwhile.
    fn scan<S>(
        &mut self,
        new: impl Fn() -> S,
        message: impl Fn(&mut S, &[u8]) -> Result<(), Error>,
    ) -> Result<S, Error> {
        for _ in 0..DUMP_ATTEMPTS {
            let mut scan = new();
            let seq = self.genl.next_seq();
            let msg = wireguard::get_device(self.family, seq, &self.interface);
            let family = self.family;
            let consistent = self.genl.dump("read the interface", seq, msg, |r| {
                if r.ty == family {
                    message(&mut scan, r.payload)
                } else {
                    Ok(())
                }
            })?;
            if consistent {
                return Ok(scan);
            }
        }
        Err(Error::Malformed(
            "the interface kept changing during the dump",
        ))
    }
}

impl DataPlane for KernelWireGuard {
    type Error = Error;

    fn open(&mut self, private_key: &Secret<32>, listen_port: Option<u16>) -> Result<(), Error> {
        let mut route = Socket::open(None)?;
        let seq = route.next_seq();
        match route.request(
            "create the interface",
            seq,
            wireguard::new_link(seq, &self.interface),
            |_| Ok(()),
        ) {
            Err(e) if e.raw_os_error() == Some(Errno::EXIST.raw_os_error()) => {
                // Taking it over drops its key and every peer, so never someone else's tunnel.
                let owner = self.scan(OwnerScan::default, OwnerScan::message)?;
                if !self.ours && !owner.free_for(&x25519::public(private_key)) {
                    return Err(Error::InterfaceInUse(self.interface.clone()));
                }
            }
            r => r?,
        }

        let seq = self.genl.next_seq();
        let msg = wireguard::set_device(
            self.family,
            seq,
            &self.interface,
            private_key.expose(),
            listen_port,
        );
        self.genl
            .request("set the private key and listen port", seq, msg, |_| Ok(()))?;

        let seq = route.next_seq();
        route.request(
            "bring the interface up",
            seq,
            wireguard::link_up(seq, &self.interface),
            |_| Ok(()),
        )
    }

    fn set_peer(&mut self, peer: WgPeer, settings: &PeerSettings, psk: &Psk) -> Result<(), Error> {
        self.set_peers("set the peer", &[PeerOp::Set(peer, settings, psk)])
    }

    /// The kernel accepts an update of a peer it doesn't have and changes nothing, so the peer is
    /// read back: a missing one is [`Error::PeerNotFound`].
    fn set_psk(&mut self, peer: WgPeer, psk: &Psk) -> Result<(), Error> {
        self.set_peers("set the peer's PSK", &[PeerOp::Psk(peer, psk)])?;
        self.status(peer).map(|_| ())
    }

    /// One request: the kernel applies its peers in order, and the removal takes the peer out
    /// of its public key table before the second entry looks it up, so that entry makes a new
    /// peer with no handshake behind it.
    fn reset_peer(
        &mut self,
        peer: WgPeer,
        settings: &PeerSettings,
        psk: &Psk,
    ) -> Result<(), Error> {
        self.set_peers(
            "reset the peer",
            &[PeerOp::Remove(peer), PeerOp::Set(peer, settings, psk)],
        )
    }

    fn status(&mut self, peer: WgPeer) -> Result<PeerStatus, Error> {
        let scan = self.scan(|| PeerScan::new(peer), PeerScan::message)?;
        Ok(PeerStatus {
            last_handshake: scan.finish()?,
        })
    }
}
