//! The encodings against bytes worked out by hand from the uapi headers, and the parsing of
//! `WG_CMD_GET_DEVICE` dumps built by hand. Multi-byte fields are host order, so the expected
//! bytes are written for little-endian hosts.
#![cfg(target_endian = "little")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use kilotun_proto::{Psk, Secret};

use super::netlink::{End, Msg, NLMSG_DONE, NLMSG_ERROR, attrs, dispatch};
use super::wireguard::{
    self, OwnerScan, PeerOp, PeerScan, WGDEVICE_A_IFNAME, WGDEVICE_A_PEERS, WGDEVICE_A_PUBLIC_KEY,
    WGPEER_A_ALLOWEDIPS, WGPEER_A_FLAGS, WGPEER_A_LAST_HANDSHAKE_TIME, WGPEER_A_PRESHARED_KEY,
    WGPEER_A_PUBLIC_KEY,
};
use super::{Error, HandshakeStamp, PeerSettings, WgPeer};

const FAMILY: u16 = 0x15;
/// `NLM_F_MULTI`, as on every message of a dump.
const MULTI: u16 = 0x02;

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn psk(byte: u8) -> Psk {
    let mut s = Secret::default();
    s.expose_mut().fill(byte);
    Psk(s)
}

#[test]
fn set_device_bytes() {
    let msg = wireguard::set_device(FAMILY, 7, "wg0", &[0x11; 32], Some(51820));
    let expected = cat(&[
        // nlmsghdr: len 80, type = family, flags REQUEST|ACK, seq 7, port 0
        &[80, 0, 0, 0, 0x15, 0, 0x05, 0, 7, 0, 0, 0, 0, 0, 0, 0],
        // genlmsghdr: WG_CMD_SET_DEVICE, version 1
        &[1, 1, 0, 0],
        // WGDEVICE_A_IFNAME "wg0\0"
        &[8, 0, 2, 0, b'w', b'g', b'0', 0],
        // WGDEVICE_A_PRIVATE_KEY
        &[36, 0, 3, 0],
        &[0x11; 32],
        // WGDEVICE_A_LISTEN_PORT 51820 (0xca6c), padded
        &[6, 0, 6, 0, 0x6c, 0xca, 0, 0],
        // WGDEVICE_A_FLAGS = WGDEVICE_F_REPLACE_PEERS
        &[8, 0, 5, 0, 1, 0, 0, 0],
    ]);
    assert_eq!(&msg[..], &expected[..]);
}

#[test]
fn set_peer_bytes() {
    let settings = PeerSettings {
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820)),
        allowed_ips: vec![
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 32),
            (IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)), 128),
        ],
        keepalive: Some(Duration::from_secs(25)),
    };
    let psk = psk(0x22);
    let msg = wireguard::set_peers(
        FAMILY,
        9,
        "wg0",
        &[PeerOp::Set(WgPeer([0xaa; 32]), &settings, &psk)],
    )
    .unwrap();
    let expected = cat(&[
        // nlmsghdr: len 216
        &[216, 0, 0, 0, 0x15, 0, 0x05, 0, 9, 0, 0, 0, 0, 0, 0, 0],
        &[1, 1, 0, 0],
        &[8, 0, 2, 0, b'w', b'g', b'0', 0],
        // WGDEVICE_A_PEERS | NLA_F_NESTED, len 188
        &[188, 0, 8, 0x80],
        // peer 0 | NLA_F_NESTED, len 184
        &[184, 0, 0, 0x80],
        // WGPEER_A_PUBLIC_KEY
        &[36, 0, 1, 0],
        &[0xaa; 32],
        // WGPEER_A_PRESHARED_KEY
        &[36, 0, 2, 0],
        &[0x22; 32],
        // WGPEER_A_FLAGS = WGPEER_F_REPLACE_ALLOWEDIPS
        &[8, 0, 3, 0, 2, 0, 0, 0],
        // WGPEER_A_ENDPOINT: sockaddr_in { AF_INET, port 51820 big-endian, 127.0.0.1, zero[8] }
        &[
            20, 0, 4, 0, 2, 0, 0xca, 0x6c, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        // WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL 25, padded
        &[6, 0, 5, 0, 25, 0, 0, 0],
        // WGPEER_A_ALLOWEDIPS | NLA_F_NESTED, len 72
        &[72, 0, 9, 0x80],
        // allowed IP 0 | NLA_F_NESTED, len 28: AF_INET, 10.0.0.2, /32
        &[28, 0, 0, 0x80],
        &[6, 0, 1, 0, 2, 0, 0, 0],
        &[8, 0, 2, 0, 10, 0, 0, 2],
        &[5, 0, 3, 0, 32, 0, 0, 0],
        // allowed IP 0 | NLA_F_NESTED, len 40: AF_INET6, fd00::2, /128
        &[40, 0, 0, 0x80],
        &[6, 0, 1, 0, 10, 0, 0, 0],
        &[
            20, 0, 2, 0, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ],
        &[5, 0, 3, 0, 128, 0, 0, 0],
    ]);
    assert_eq!(&msg[..], &expected[..]);
}

#[test]
fn set_psk_bytes() {
    let psk = psk(0x33);
    let msg =
        wireguard::set_peers(FAMILY, 1, "wg0", &[PeerOp::Psk(WgPeer([0xbb; 32]), &psk)]).unwrap();
    let expected = cat(&[
        &[116, 0, 0, 0, 0x15, 0, 0x05, 0, 1, 0, 0, 0, 0, 0, 0, 0],
        &[1, 1, 0, 0],
        &[8, 0, 2, 0, b'w', b'g', b'0', 0],
        &[88, 0, 8, 0x80],
        &[84, 0, 0, 0x80],
        &[36, 0, 1, 0],
        &[0xbb; 32],
        &[36, 0, 2, 0],
        &[0x33; 32],
        // WGPEER_A_FLAGS = WGPEER_F_UPDATE_ONLY
        &[8, 0, 3, 0, 4, 0, 0, 0],
    ]);
    assert_eq!(&msg[..], &expected[..]);
}

#[test]
fn new_link_and_up_bytes() {
    let expected = cat(&[
        // nlmsghdr: len 60, RTM_NEWLINK, REQUEST|ACK|EXCL|CREATE
        &[60, 0, 0, 0, 16, 0, 0x05, 0x06, 3, 0, 0, 0, 0, 0, 0, 0],
        // ifinfomsg: AF_UNSPEC, index 0, flags 0, change 0
        &[0; 16],
        // IFLA_IFNAME
        &[8, 0, 3, 0, b'w', b'g', b'0', 0],
        // IFLA_LINKINFO | NLA_F_NESTED, len 20; IFLA_INFO_KIND "wireguard\0", padded
        &[20, 0, 18, 0x80],
        &[14, 0, 1, 0],
        b"wireguard\0\0\0",
    ]);
    assert_eq!(&wireguard::new_link(3, "wg0")[..], &expected[..]);

    let expected = cat(&[
        &[40, 0, 0, 0, 16, 0, 0x05, 0, 4, 0, 0, 0, 0, 0, 0, 0],
        // ifinfomsg: flags IFF_UP, change IFF_UP
        &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0],
        &[8, 0, 3, 0, b'w', b'g', b'0', 0],
    ]);
    assert_eq!(&wireguard::link_up(4, "wg0")[..], &expected[..]);
}

#[test]
fn get_family_bytes() {
    let expected = cat(&[
        // GENL_ID_CTRL, REQUEST|ACK
        &[36, 0, 0, 0, 0x10, 0, 0x05, 0, 2, 0, 0, 0, 0, 0, 0, 0],
        // CTRL_CMD_GETFAMILY
        &[3, 1, 0, 0],
        // CTRL_ATTR_FAMILY_NAME "wireguard\0"
        &[14, 0, 2, 0],
        b"wireguard\0\0\0",
    ]);
    assert_eq!(&wireguard::get_family(2)[..], &expected[..]);
}

#[test]
fn get_device_bytes() {
    let expected = cat(&[
        // REQUEST|DUMP, no ACK
        &[28, 0, 0, 0, 0x15, 0, 0x01, 0x03, 5, 0, 0, 0, 0, 0, 0, 0],
        &[0, 1, 0, 0],
        &[8, 0, 2, 0, b'w', b'g', b'0', 0],
    ]);
    assert_eq!(&wireguard::get_device(FAMILY, 5, "wg0")[..], &expected[..]);
}

#[test]
fn reset_removes_then_adds() {
    let settings = PeerSettings {
        endpoint: None,
        allowed_ips: vec![],
        keepalive: None,
    };
    let psk = psk(0x44);
    let peer = WgPeer([0xcc; 32]);
    let msg = wireguard::set_peers(
        FAMILY,
        1,
        "wg0",
        &[PeerOp::Remove(peer), PeerOp::Set(peer, &settings, &psk)],
    )
    .unwrap();
    let top = attrs(&msg[20..]).unwrap();
    assert_eq!(top[0], (WGDEVICE_A_IFNAME, &b"wg0\0"[..]));
    assert_eq!(top[1].0, WGDEVICE_A_PEERS);
    let peers = attrs(top[1].1).unwrap();
    assert_eq!(peers.len(), 2);
    let remove = attrs(peers[0].1).unwrap();
    assert_eq!(
        remove,
        vec![
            (WGPEER_A_PUBLIC_KEY, &[0xcc; 32][..]),
            (WGPEER_A_FLAGS, &1u32.to_ne_bytes()[..])
        ]
    );
    let add = attrs(peers[1].1).unwrap();
    assert_eq!(add[0], (WGPEER_A_PUBLIC_KEY, &[0xcc; 32][..]));
    assert_eq!(add[1], (WGPEER_A_PRESHARED_KEY, &[0x44; 32][..]));
    assert_eq!(add[2], (WGPEER_A_FLAGS, &2u32.to_ne_bytes()[..]));
    // No endpoint, keepalive 0, and no allowed IPs nest: REPLACE_ALLOWEDIPS empties them.
    assert_eq!(add.len(), 4);
    assert!(add.iter().all(|&(t, _)| t != WGPEER_A_ALLOWEDIPS));
}

#[test]
fn ipv6_endpoint_is_sockaddr_in6() {
    let settings = PeerSettings {
        endpoint: Some("[fe80::1%3]:443".parse().unwrap()),
        allowed_ips: vec![],
        keepalive: None,
    };
    let psk = psk(0);
    let msg = wireguard::set_peers(
        FAMILY,
        1,
        "wg0",
        &[PeerOp::Set(WgPeer([0; 32]), &settings, &psk)],
    )
    .unwrap();
    let top = attrs(&msg[20..]).unwrap();
    let peer = attrs(attrs(top[1].1).unwrap()[0].1).unwrap();
    let ep = peer.iter().find(|&&(t, _)| t == 4).unwrap().1;
    let expected = cat(&[
        &[10, 0, 0x01, 0xbb, 0, 0, 0, 0],
        &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        &[3, 0, 0, 0],
    ]);
    assert_eq!(ep, &expected[..]);
}

#[test]
fn rejects_bad_settings() {
    let psk = psk(0);
    let bad = [
        PeerSettings {
            endpoint: None,
            allowed_ips: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 33)],
            keepalive: None,
        },
        PeerSettings {
            endpoint: None,
            allowed_ips: vec![],
            keepalive: Some(Duration::from_millis(1500)),
        },
        PeerSettings {
            endpoint: None,
            allowed_ips: vec![],
            keepalive: Some(Duration::from_secs(65536)),
        },
        PeerSettings {
            endpoint: None,
            allowed_ips: vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), 32); 2000],
            keepalive: None,
        },
    ];
    for s in &bad {
        let r = wireguard::set_peers(FAMILY, 1, "wg0", &[PeerOp::Set(WgPeer([0; 32]), s, &psk)]);
        assert!(matches!(r, Err(Error::InvalidSettings(_))));
    }
}

#[test]
fn interface_names() {
    for ok in ["wg0", "a", "kilotun-0123456"] {
        assert!(wireguard::valid_ifname(ok), "{ok}");
    }
    for bad in ["", ".", "..", "a/b", "a:b", "a b", "kilotun-01234567"] {
        assert!(!wireguard::valid_ifname(bad), "{bad}");
    }
}

/// A `WG_CMD_GET_DEVICE` reply message, as the kernel lays one out.
fn device_message(seq: u32, flags: u16, peers: &[Vec<(u16, Vec<u8>)>]) -> Vec<u8> {
    let mut m = Msg::new(4096, FAMILY, MULTI | flags, seq);
    m.genl(0, 1);
    m.attr_u32(1, 7); // WGDEVICE_A_IFINDEX
    m.attr_str(WGDEVICE_A_IFNAME, "wg0");
    m.attr(3, &[0x99; 32]); // WGDEVICE_A_PRIVATE_KEY
    let n = m.nest_begin(WGDEVICE_A_PEERS);
    for peer in peers {
        let p = m.nest_begin(0);
        for (ty, v) in peer {
            if *ty == WGPEER_A_ALLOWEDIPS {
                let ips = m.nest_begin(WGPEER_A_ALLOWEDIPS);
                let ip = m.nest_begin(0);
                m.attr_u16(1, 2);
                m.attr(2, v);
                m.attr_u8(3, 32);
                m.nest_end(ip);
                m.nest_end(ips);
            } else {
                m.attr(*ty, v);
            }
        }
        m.nest_end(p);
    }
    m.nest_end(n);
    m.finish().to_vec()
}

fn stamp_bytes(secs: i64, nanos: i64) -> Vec<u8> {
    cat(&[&secs.to_ne_bytes(), &nanos.to_ne_bytes()])
}

fn done(seq: u32, error: i32) -> Vec<u8> {
    let mut m = Msg::new(32, NLMSG_DONE, MULTI, seq);
    m.put_aligned(&error.to_ne_bytes());
    m.finish().to_vec()
}

/// Runs datagrams through the dispatcher and a [`PeerScan`], as `status` does.
fn scan(peer: WgPeer, seq: u32, datagrams: &[Vec<u8>]) -> Result<Option<HandshakeStamp>, Error> {
    let mut s = PeerScan::new(peer);
    let mut interrupted = false;
    for (i, d) in datagrams.iter().enumerate() {
        let end = dispatch(
            "test",
            d,
            seq,
            &mut |r| {
                if r.ty == FAMILY {
                    s.message(r.payload)
                } else {
                    Ok(())
                }
            },
            &mut interrupted,
        )?;
        let last = i == datagrams.len() - 1;
        assert_eq!(end, if last { End::Done } else { End::More });
    }
    assert!(!interrupted);
    s.finish()
}

#[test]
fn parses_multi_message_dump() {
    let ours = WgPeer([0xaa; 32]);
    let other = vec![
        (WGPEER_A_PUBLIC_KEY, vec![0xee; 32]),
        (WGPEER_A_PRESHARED_KEY, vec![0x55; 32]),
        (WGPEER_A_LAST_HANDSHAKE_TIME, stamp_bytes(5, 6)),
    ];
    // Ours, split: the first part has its handshake time and one allowed IP...
    let first = vec![
        (WGPEER_A_PUBLIC_KEY, vec![0xaa; 32]),
        (WGPEER_A_PRESHARED_KEY, vec![0x66; 32]),
        (
            WGPEER_A_LAST_HANDSHAKE_TIME,
            stamp_bytes(1_765_432_100, 123_456_789),
        ),
        (WGPEER_A_ALLOWEDIPS, vec![10, 0, 0, 1]),
    ];
    // ...and the next message continues it with only its public key and allowed IPs.
    let rest = vec![
        (WGPEER_A_PUBLIC_KEY, vec![0xaa; 32]),
        (WGPEER_A_ALLOWEDIPS, vec![10, 0, 0, 2]),
    ];
    let datagrams = [
        // Two messages in one datagram, plus a stale one from another request.
        cat(&[
            &device_message(41, 0, std::slice::from_ref(&other)),
            &device_message(42, 0, &[other.clone(), first]),
        ]),
        cat(&[&device_message(42, 0, &[rest]), &done(42, 0)]),
    ];
    assert_eq!(
        scan(ours, 42, &datagrams).unwrap(),
        Some(HandshakeStamp {
            secs: 1_765_432_100,
            nanos: 123_456_789
        })
    );
}

#[test]
fn zero_stamp_is_never() {
    let ours = WgPeer([0xaa; 32]);
    let peer = vec![
        (WGPEER_A_PUBLIC_KEY, vec![0xaa; 32]),
        (WGPEER_A_LAST_HANDSHAKE_TIME, stamp_bytes(0, 0)),
    ];
    let datagrams = [device_message(1, 0, &[peer]), done(1, 0)];
    assert_eq!(scan(ours, 1, &datagrams).unwrap(), None);
}

#[test]
fn missing_peer() {
    let datagrams = [device_message(1, 0, &[]), done(1, 0)];
    assert!(matches!(
        scan(WgPeer([1; 32]), 1, &datagrams),
        Err(Error::PeerNotFound)
    ));
}

/// A one-message dump of a device with these attributes, read by an [`OwnerScan`].
fn owner(public_key: Option<&[u8]>, peers: usize) -> Result<OwnerScan, Error> {
    let mut m = Msg::new(1024, FAMILY, MULTI, 1);
    m.genl(0, 1);
    m.attr_str(WGDEVICE_A_IFNAME, "wg0");
    if let Some(key) = public_key {
        m.attr(3, &[0x99; 32]); // WGDEVICE_A_PRIVATE_KEY
        m.attr(WGDEVICE_A_PUBLIC_KEY, key);
    }
    let n = m.nest_begin(WGDEVICE_A_PEERS);
    for _ in 0..peers {
        let p = m.nest_begin(0);
        m.attr(WGPEER_A_PUBLIC_KEY, &[0xee; 32]);
        m.nest_end(p);
    }
    m.nest_end(n);
    let mut scan = OwnerScan::default();
    scan.message(&m.finish()[16..])?;
    Ok(scan)
}

#[test]
fn only_our_own_or_an_untouched_interface_is_free() {
    let (ours, other) = ([0xaa; 32], [0xbb; 32]);
    for (key, peers, free) in [
        (None, 0, true),
        (None, 1, false),
        (Some(&ours), 0, true),
        (Some(&ours), 2, true),
        (Some(&other), 0, false),
        (Some(&other), 1, false),
    ] {
        let scan = owner(key.map(|k| &k[..]), peers).unwrap();
        assert_eq!(scan.free_for(&ours), free, "{key:?} with {peers} peers");
    }
    assert!(matches!(owner(Some(&[1; 31]), 0), Err(Error::Malformed(_))));
}

#[test]
fn kernel_errors() {
    // NLMSG_ERROR: nlmsgerr { error -ENODEV, the request's header }
    let mut m = Msg::new(64, NLMSG_ERROR, 0, 3);
    m.put_aligned(&(-19i32).to_ne_bytes());
    m.put_aligned(&[0; 16]);
    let err = scan(WgPeer([1; 32]), 3, &[m.finish().to_vec()]).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(19));
    // An error at the end of a dump, in NLMSG_DONE.
    let err = scan(WgPeer([1; 32]), 3, &[done(3, -12)]).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(12));
}

#[test]
fn interrupted_dump_is_flagged() {
    const NLM_F_DUMP_INTR: u16 = 0x10;
    let mut interrupted = false;
    let d = cat(&[&device_message(1, NLM_F_DUMP_INTR, &[]), &done(1, 0)]);
    let end = dispatch("test", &d, 1, &mut |_| Ok(()), &mut interrupted).unwrap();
    assert_eq!(end, End::Done);
    assert!(interrupted);
}

#[test]
fn malformed_attribute() {
    assert!(matches!(
        attrs(&[200, 0, 1, 0, 0, 0, 0, 0]),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(attrs(&[2, 0, 1, 0]), Err(Error::Malformed(_))));
}

#[test]
#[should_panic(expected = "outgrew")]
fn buffer_never_reallocates() {
    let mut m = Msg::new(16, 0, 0, 0);
    m.attr(1, &[0; 32]);
}
