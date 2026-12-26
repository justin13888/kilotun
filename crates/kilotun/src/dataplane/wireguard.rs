//! The requests [`super::KernelWireGuard`] sends and the replies it reads, as bytes. No I/O here,
//! so the tests check the encoding exactly.
//!
//! Constants are named as in `linux/wireguard.h`.

use std::net::{IpAddr, SocketAddr};

use kilotun_proto::Psk;
use zeroize::Zeroizing;

use super::netlink::{
    AF_INET, AF_INET6, AF_UNSPEC, CTRL_ATTR_FAMILY_ID, CTRL_ATTR_FAMILY_NAME, CTRL_CMD_GETFAMILY,
    GENL_CTRL_VERSION, GENL_HDRLEN, GENL_ID_CTRL, IFF_UP, IFLA_IFNAME, IFLA_INFO_KIND,
    IFLA_LINKINFO, Msg, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST,
    RTM_NEWLINK, attrs,
};
use super::{Error, HandshakeStamp, PeerSettings, WgPeer};

pub(super) const WG_GENL_NAME: &str = "wireguard";
pub(super) const WG_GENL_VERSION: u8 = 1;

pub(super) const WG_CMD_GET_DEVICE: u8 = 0;
pub(super) const WG_CMD_SET_DEVICE: u8 = 1;

pub(super) const WGDEVICE_F_REPLACE_PEERS: u32 = 1;

pub(super) const WGPEER_F_REMOVE_ME: u32 = 1;
pub(super) const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
pub(super) const WGPEER_F_UPDATE_ONLY: u32 = 4;

pub(super) const WGDEVICE_A_IFNAME: u16 = 2;
pub(super) const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
pub(super) const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
pub(super) const WGDEVICE_A_FLAGS: u16 = 5;
pub(super) const WGDEVICE_A_LISTEN_PORT: u16 = 6;
pub(super) const WGDEVICE_A_PEERS: u16 = 8;

pub(super) const WGPEER_A_PUBLIC_KEY: u16 = 1;
pub(super) const WGPEER_A_PRESHARED_KEY: u16 = 2;
pub(super) const WGPEER_A_FLAGS: u16 = 3;
pub(super) const WGPEER_A_ENDPOINT: u16 = 4;
pub(super) const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
pub(super) const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
pub(super) const WGPEER_A_ALLOWEDIPS: u16 = 9;

pub(super) const WGALLOWEDIP_A_FAMILY: u16 = 1;
pub(super) const WGALLOWEDIP_A_IPADDR: u16 = 2;
pub(super) const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

/// `IFNAMSIZ`, which counts the NUL.
const IFNAMSIZ: usize = 16;
/// Bytes a peer takes in a request besides its allowed IPs: the nest, public key, PSK, flags,
/// endpoint, keepalive and the allowed IPs' nest.
const PEER_BYTES: usize = 4 + 36 + 36 + 8 + 32 + 8 + 4;
/// Bytes one allowed IP takes: the nest, family, address and prefix length.
const ALLOWED_IP_BYTES: usize = 4 + 8 + 20 + 8;
/// Headers and the interface name.
const HEADER_BYTES: usize = 16 + 4 + 20 + 4;

/// Checks a name the way the kernel's `dev_valid_name` does.
pub(super) fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < IFNAMSIZ
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b':' || b == 0 || b.is_ascii_whitespace())
}

/// `CTRL_CMD_GETFAMILY` for WireGuard's family.
pub(super) fn get_family(seq: u32) -> Zeroizing<Vec<u8>> {
    let mut m = Msg::new(64, GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, seq);
    m.genl(CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION);
    m.attr_str(CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
    m.finish()
}

/// The family id from a `CTRL_CMD_NEWFAMILY` reply's payload.
pub(super) fn parse_family(payload: &[u8]) -> Result<Option<u16>, Error> {
    let body = payload
        .get(GENL_HDRLEN..)
        .ok_or(Error::Malformed("short genetlink message"))?;
    for (ty, v) in attrs(body)? {
        if ty == CTRL_ATTR_FAMILY_ID {
            let b: [u8; 2] = v
                .try_into()
                .map_err(|_| Error::Malformed("CTRL_ATTR_FAMILY_ID"))?;
            return Ok(Some(u16::from_ne_bytes(b)));
        }
    }
    Ok(None)
}

/// `struct ifinfomsg` with `ifi_flags` and `ifi_change` set.
fn ifinfomsg(m: &mut Msg, flags: u32, change: u32) {
    m.put_aligned(&[AF_UNSPEC, 0, 0, 0]); // family, pad, type
    m.put_aligned(&0i32.to_ne_bytes()); // index
    m.put_aligned(&flags.to_ne_bytes());
    m.put_aligned(&change.to_ne_bytes());
}

/// `RTM_NEWLINK` creating a WireGuard interface, failing with `EEXIST` if the name is taken.
pub(super) fn new_link(seq: u32, ifname: &str) -> Zeroizing<Vec<u8>> {
    let mut m = Msg::new(
        96,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    ifinfomsg(&mut m, 0, 0);
    m.attr_str(IFLA_IFNAME, ifname);
    let info = m.nest_begin(IFLA_LINKINFO);
    m.attr_str(IFLA_INFO_KIND, WG_GENL_NAME);
    m.nest_end(info);
    m.finish()
}

/// `RTM_NEWLINK` setting `IFF_UP` on an existing interface.
pub(super) fn link_up(seq: u32, ifname: &str) -> Zeroizing<Vec<u8>> {
    let mut m = Msg::new(64, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    ifinfomsg(&mut m, IFF_UP, IFF_UP);
    m.attr_str(IFLA_IFNAME, ifname);
    m.finish()
}

/// `WG_CMD_SET_DEVICE` setting the private key and listen port and removing every peer.
pub(super) fn set_device(
    family: u16,
    seq: u32,
    ifname: &str,
    private_key: &[u8; 32],
    listen_port: Option<u16>,
) -> Zeroizing<Vec<u8>> {
    let mut m = Msg::new(128, family, NLM_F_REQUEST | NLM_F_ACK, seq);
    m.genl(WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    m.attr_str(WGDEVICE_A_IFNAME, ifname);
    m.attr(WGDEVICE_A_PRIVATE_KEY, private_key);
    if let Some(port) = listen_port {
        m.attr_u16(WGDEVICE_A_LISTEN_PORT, port);
    }
    m.attr_u32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    m.finish()
}

/// `WG_CMD_SET_DEVICE` removing every peer and leaving the private key and listen port.
pub(super) fn remove_peers(family: u16, seq: u32, ifname: &str) -> Zeroizing<Vec<u8>> {
    let mut m = Msg::new(64, family, NLM_F_REQUEST | NLM_F_ACK, seq);
    m.genl(WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    m.attr_str(WGDEVICE_A_IFNAME, ifname);
    m.attr_u32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    m.finish()
}

/// One peer in a `WG_CMD_SET_DEVICE`.
pub(super) enum PeerOp<'a> {
    /// `WGPEER_F_REMOVE_ME`.
    Remove(WgPeer),
    /// Adds or updates the peer with everything in the settings; replaces its allowed IPs.
    Set(WgPeer, &'a PeerSettings, &'a Psk),
    /// Replaces an existing peer's PSK, with `WGPEER_F_UPDATE_ONLY`.
    Psk(WgPeer, &'a Psk),
}

/// `WG_CMD_SET_DEVICE` applying `ops` in order, leaving every other peer alone.
pub(super) fn set_peers(
    family: u16,
    seq: u32,
    ifname: &str,
    ops: &[PeerOp<'_>],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut peers_len = 4;
    for op in ops {
        peers_len += PEER_BYTES;
        if let PeerOp::Set(_, s, _) = op {
            validate(s)?;
            peers_len += s.allowed_ips.len() * ALLOWED_IP_BYTES;
        }
    }
    if peers_len > usize::from(u16::MAX) {
        return Err(Error::InvalidSettings(
            "too many allowed IPs for one request",
        ));
    }
    let mut m = Msg::new(
        HEADER_BYTES + peers_len,
        family,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
    );
    m.genl(WG_CMD_SET_DEVICE, WG_GENL_VERSION);
    m.attr_str(WGDEVICE_A_IFNAME, ifname);
    let peers = m.nest_begin(WGDEVICE_A_PEERS);
    for op in ops {
        let p = m.nest_begin(0);
        match op {
            PeerOp::Remove(peer) => {
                m.attr(WGPEER_A_PUBLIC_KEY, &peer.0);
                m.attr_u32(WGPEER_A_FLAGS, WGPEER_F_REMOVE_ME);
            }
            PeerOp::Psk(peer, psk) => {
                m.attr(WGPEER_A_PUBLIC_KEY, &peer.0);
                m.attr(WGPEER_A_PRESHARED_KEY, psk.0.expose());
                m.attr_u32(WGPEER_A_FLAGS, WGPEER_F_UPDATE_ONLY);
            }
            PeerOp::Set(peer, s, psk) => {
                m.attr(WGPEER_A_PUBLIC_KEY, &peer.0);
                m.attr(WGPEER_A_PRESHARED_KEY, psk.0.expose());
                m.attr_u32(WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
                if let Some(ep) = s.endpoint {
                    put_endpoint(&mut m, ep);
                }
                m.attr_u16(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, keepalive(s)?);
                if !s.allowed_ips.is_empty() {
                    let ips = m.nest_begin(WGPEER_A_ALLOWEDIPS);
                    for &(addr, cidr) in &s.allowed_ips {
                        let ip = m.nest_begin(0);
                        match addr {
                            IpAddr::V4(a) => {
                                m.attr_u16(WGALLOWEDIP_A_FAMILY, AF_INET);
                                m.attr(WGALLOWEDIP_A_IPADDR, &a.octets());
                            }
                            IpAddr::V6(a) => {
                                m.attr_u16(WGALLOWEDIP_A_FAMILY, AF_INET6);
                                m.attr(WGALLOWEDIP_A_IPADDR, &a.octets());
                            }
                        }
                        m.attr_u8(WGALLOWEDIP_A_CIDR_MASK, cidr);
                        m.nest_end(ip);
                    }
                    m.nest_end(ips);
                }
            }
        }
        m.nest_end(p);
    }
    m.nest_end(peers);
    Ok(m.finish())
}

fn validate(s: &PeerSettings) -> Result<(), Error> {
    keepalive(s)?;
    for &(addr, cidr) in &s.allowed_ips {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if cidr > max {
            return Err(Error::InvalidSettings("allowed IP prefix too long"));
        }
    }
    Ok(())
}

/// The keepalive in seconds, 0 for none.
fn keepalive(s: &PeerSettings) -> Result<u16, Error> {
    match s.keepalive {
        None => Ok(0),
        Some(d) if d.subsec_nanos() == 0 => match u16::try_from(d.as_secs()) {
            Ok(secs) if secs > 0 => Ok(secs),
            _ => Err(Error::InvalidSettings(
                "keepalive must be 1 to 65535 whole seconds",
            )),
        },
        Some(_) => Err(Error::InvalidSettings(
            "keepalive must be 1 to 65535 whole seconds",
        )),
    }
}

/// `WGPEER_A_ENDPOINT`: a `struct sockaddr_in` or `struct sockaddr_in6`.
fn put_endpoint(m: &mut Msg, ep: SocketAddr) {
    match ep {
        SocketAddr::V4(a) => {
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
            sa[2..4].copy_from_slice(&a.port().to_be_bytes());
            sa[4..8].copy_from_slice(&a.ip().octets());
            m.attr(WGPEER_A_ENDPOINT, &sa);
        }
        SocketAddr::V6(a) => {
            let mut sa = [0u8; 28];
            sa[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            sa[2..4].copy_from_slice(&a.port().to_be_bytes());
            sa[4..8].copy_from_slice(&a.flowinfo().to_be_bytes());
            sa[8..24].copy_from_slice(&a.ip().octets());
            sa[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
            m.attr(WGPEER_A_ENDPOINT, &sa);
        }
    }
}

/// `WG_CMD_GET_DEVICE` dumping one interface.
pub(super) fn get_device(family: u16, seq: u32, ifname: &str) -> Zeroizing<Vec<u8>> {
    let mut m = Msg::new(64, family, NLM_F_REQUEST | NLM_F_DUMP, seq);
    m.genl(WG_CMD_GET_DEVICE, WG_GENL_VERSION);
    m.attr_str(WGDEVICE_A_IFNAME, ifname);
    m.finish()
}

/// Looks for one peer through the messages of a `WG_CMD_GET_DEVICE` dump.
///
/// The kernel splits a device across messages when it doesn't fit one. A peer split that way
/// appears again in the next message with only its public key and the rest of its allowed IPs;
/// its handshake time is in the first part only.
pub(super) struct PeerScan {
    peer: WgPeer,
    /// Whether the peer was in the dump at all.
    seen: bool,
    /// Whether its handshake time was.
    stamped: bool,
    stamp: Option<HandshakeStamp>,
}

impl PeerScan {
    pub(super) fn new(peer: WgPeer) -> Self {
        Self {
            peer,
            seen: false,
            stamped: false,
            stamp: None,
        }
    }

    /// Reads one message's payload: `genlmsghdr` and the device's attributes.
    pub(super) fn message(&mut self, payload: &[u8]) -> Result<(), Error> {
        let body = payload
            .get(GENL_HDRLEN..)
            .ok_or(Error::Malformed("short genetlink message"))?;
        for (ty, peers) in attrs(body)? {
            if ty != WGDEVICE_A_PEERS {
                continue;
            }
            for (_, peer) in attrs(peers)? {
                let peer = attrs(peer)?;
                let is_ours = peer
                    .iter()
                    .any(|&(t, v)| t == WGPEER_A_PUBLIC_KEY && v == self.peer.0);
                if !is_ours {
                    continue;
                }
                self.seen = true;
                if let Some(&(_, t)) = peer
                    .iter()
                    .find(|&&(t, _)| t == WGPEER_A_LAST_HANDSHAKE_TIME)
                {
                    self.stamp = parse_stamp(t)?;
                    self.stamped = true;
                }
            }
        }
        Ok(())
    }

    /// The peer's stamp once the dump is over.
    pub(super) fn finish(self) -> Result<Option<HandshakeStamp>, Error> {
        match (self.stamped, self.seen) {
            (true, _) => Ok(self.stamp),
            (false, true) => Err(Error::Malformed(
                "peer without WGPEER_A_LAST_HANDSHAKE_TIME",
            )),
            (false, false) => Err(Error::PeerNotFound),
        }
    }
}

/// Reads whose interface it is from the messages of a `WG_CMD_GET_DEVICE` dump.
///
/// The dump also holds the interface's private key and its peers' PSKs. Those stay in the receive
/// buffer, which is zeroized; only the public key is copied out.
#[derive(Default)]
pub(super) struct OwnerScan {
    public_key: Option<[u8; 32]>,
    has_peers: bool,
}

impl OwnerScan {
    /// Reads one message's payload: `genlmsghdr` and the device's attributes.
    pub(super) fn message(&mut self, payload: &[u8]) -> Result<(), Error> {
        let body = payload
            .get(GENL_HDRLEN..)
            .ok_or(Error::Malformed("short genetlink message"))?;
        for (ty, v) in attrs(body)? {
            match ty {
                WGDEVICE_A_PUBLIC_KEY => {
                    let key = v
                        .try_into()
                        .map_err(|_| Error::Malformed("WGDEVICE_A_PUBLIC_KEY"))?;
                    self.public_key = Some(key);
                }
                WGDEVICE_A_PEERS => self.has_peers |= !attrs(v)?.is_empty(),
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether the interface has `ours` as its key.
    pub(super) fn is(&self, ours: &[u8; 32]) -> bool {
        self.public_key == Some(*ours)
    }

    /// Whether the interface is free to take: it has `ours` as its key, or neither a key (the
    /// kernel then sends none) nor a peer, as `ip link add` leaves it.
    pub(super) fn free_for(&self, ours: &[u8; 32]) -> bool {
        self.is(ours) || (self.public_key.is_none() && !self.has_peers)
    }
}

/// A `struct __kernel_timespec`; all zeros means never.
fn parse_stamp(v: &[u8]) -> Result<Option<HandshakeStamp>, Error> {
    let v: &[u8; 16] = v
        .try_into()
        .map_err(|_| Error::Malformed("WGPEER_A_LAST_HANDSHAKE_TIME"))?;
    let mut secs = [0u8; 8];
    let mut nanos = [0u8; 8];
    secs.copy_from_slice(&v[..8]);
    nanos.copy_from_slice(&v[8..]);
    let stamp = HandshakeStamp {
        secs: i64::from_ne_bytes(secs),
        nanos: i64::from_ne_bytes(nanos),
    };
    Ok((stamp.secs != 0 || stamp.nanos != 0).then_some(stamp))
}
