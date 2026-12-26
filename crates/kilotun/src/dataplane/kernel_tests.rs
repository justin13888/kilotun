//! [`KernelWireGuard`] against the real kernel: two interfaces in one network namespace, peered
//! over 127.0.0.1.
//!
//! Needs `CAP_NET_ADMIN` and a namespace of its own, so it's ignored by default. Run it as
//! `unshare -rn cargo test -p kilotun dataplane -- --ignored`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::thread::sleep;
use std::time::{Duration, Instant};

use kilotun_proto::crypto::x25519;
use kilotun_proto::{Psk, Secret};

use super::netlink::Socket;
use super::wireguard;
use super::{DataPlane, Error, HandshakeStamp, KernelWireGuard, PeerSettings, WgPeer};

const PORT_A: u16 = 51001;
const PORT_B: u16 = 51002;

fn secret(byte: u8) -> Secret<32> {
    let mut s = Secret::default();
    s.expose_mut().fill(byte);
    s
}

fn psk(byte: u8) -> Psk {
    Psk(secret(byte))
}

fn settings(port: u16, ip: [u8; 4], keepalive: Option<u64>) -> PeerSettings {
    PeerSettings {
        endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        allowed_ips: vec![(IpAddr::V4(Ipv4Addr::from(ip)), 32)],
        keepalive: keepalive.map(Duration::from_secs),
    }
}

/// A fresh namespace has `lo` down.
fn loopback_up() {
    let mut route = Socket::open(None).unwrap();
    let seq = route.next_seq();
    route
        .request(
            "bring lo up",
            seq,
            wireguard::link_up(seq, "lo"),
            |_| Ok(()),
        )
        .unwrap();
}

/// Polls until `pred` holds of the peer's stamp, or panics after `within`.
fn wait_for(
    wg: &mut KernelWireGuard,
    peer: WgPeer,
    within: Duration,
    what: &str,
    pred: impl Fn(Option<HandshakeStamp>) -> bool,
) -> Option<HandshakeStamp> {
    let deadline = Instant::now() + within;
    loop {
        let stamp = wg.status(peer).unwrap().last_handshake;
        if pred(stamp) {
            return stamp;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(20));
    }
}

/// Run as `unshare -rn cargo test -p kilotun dataplane -- --ignored`.
#[test]
#[ignore = "needs CAP_NET_ADMIN in its own network namespace: unshare -rn"]
fn two_interfaces_over_loopback() {
    loopback_up();
    let (sk_a, sk_b) = (secret(0x0a), secret(0x0b));
    let peer_a = WgPeer(x25519::public(&sk_a));
    let peer_b = WgPeer(x25519::public(&sk_b));

    let mut a = KernelWireGuard::new("kt-a").unwrap();
    let mut b = KernelWireGuard::new("kt-b").unwrap();
    a.open(&sk_a, Some(PORT_A)).unwrap();
    b.open(&sk_b, Some(PORT_B)).unwrap();
    assert!(matches!(a.status(peer_b), Err(Error::PeerNotFound)));

    // B knows A first, so A's first initiation, sent as soon as its keepalive is set, lands.
    let to_a = settings(PORT_A, [10, 0, 0, 1], None);
    let to_b = settings(PORT_B, [10, 0, 0, 2], Some(1));
    b.set_peer(peer_a, &to_a, &psk(1)).unwrap();
    assert_eq!(b.status(peer_a).unwrap().last_handshake, None);
    a.set_peer(peer_b, &to_b, &psk(1)).unwrap();
    let a1 = wait_for(
        &mut a,
        peer_b,
        Duration::from_secs(3),
        "A's handshake",
        |s| s.is_some(),
    );
    wait_for(
        &mut b,
        peer_a,
        Duration::from_secs(3),
        "B's handshake",
        |s| s.is_some(),
    );

    // A's PSK changes; B resets its peer, which clears its stamp and, with a keepalive set,
    // initiates at once. A answers under the other PSK, so neither side completes.
    a.set_psk(peer_b, &psk(2)).unwrap();
    let to_a_keepalive = settings(PORT_A, [10, 0, 0, 1], Some(1));
    b.reset_peer(peer_a, &to_a_keepalive, &psk(1)).unwrap();
    assert_eq!(b.status(peer_a).unwrap().last_handshake, None);
    sleep(Duration::from_millis(2500));
    assert_eq!(b.status(peer_a).unwrap().last_handshake, None);
    assert_eq!(a.status(peer_b).unwrap().last_handshake, a1);

    // Matching again: B's next initiation, from another reset, completes on both sides.
    a.set_psk(peer_b, &psk(1)).unwrap();
    b.reset_peer(peer_a, &to_a_keepalive, &psk(1)).unwrap();
    wait_for(
        &mut b,
        peer_a,
        Duration::from_secs(3),
        "B's new handshake",
        |s| s.is_some(),
    );
    wait_for(
        &mut a,
        peer_b,
        Duration::from_secs(3),
        "A's new stamp",
        |s| s.is_some() && s != a1,
    );

    // Opening an existing interface again tolerates EEXIST and removes every peer.
    a.open(&sk_a, Some(PORT_A)).unwrap();
    assert!(matches!(a.status(peer_b), Err(Error::PeerNotFound)));

    // A PSK for a peer that isn't there is an error, not a silent success.
    assert!(matches!(
        a.set_psk(peer_b, &psk(1)),
        Err(Error::PeerNotFound)
    ));
}

/// Run as `unshare -rn cargo test -p kilotun dataplane -- --ignored`.
#[test]
#[ignore = "needs CAP_NET_ADMIN in its own network namespace: unshare -rn"]
fn refuses_an_interface_something_else_configured() {
    let (ours, other) = (secret(0x0a), secret(0x0b));
    let peer = WgPeer(x25519::public(&secret(0x0c)));

    // As `ip link add` leaves it: no key, no peer.
    let mut route = Socket::open(None).unwrap();
    let seq = route.next_seq();
    route
        .request("create kt-c", seq, wireguard::new_link(seq, "kt-c"), |_| {
            Ok(())
        })
        .unwrap();
    let mut theirs = KernelWireGuard::new("kt-c").unwrap();
    theirs.open(&other, Some(51003)).unwrap();
    theirs
        .set_peer(peer, &settings(51004, [10, 0, 0, 3], None), &psk(3))
        .unwrap();

    let mut wg = KernelWireGuard::new("kt-c").unwrap();
    let refused = wg.open(&ours, Some(51005)).unwrap_err();
    assert!(matches!(&refused, Error::InterfaceInUse(name) if name == "kt-c"));
    assert!(theirs.status(peer).is_ok(), "its peer is still there");

    // The same key is a restart, and a reload may bring new keys.
    KernelWireGuard::new("kt-c")
        .unwrap()
        .open(&other, Some(51003))
        .unwrap();
    wg.already_ours(true).open(&ours, Some(51005)).unwrap();
}

/// Run as `unshare -rn cargo test -p kilotun dataplane -- --ignored`.
#[test]
#[ignore = "needs CAP_NET_ADMIN in its own network namespace: unshare -rn"]
fn removes_the_peers_only_of_an_interface_with_our_key() {
    let key = secret(0x0a);
    let (ours, other) = (x25519::public(&key), x25519::public(&secret(0x0b)));
    let peer = WgPeer(x25519::public(&secret(0x0c)));

    let mut wg = KernelWireGuard::new("kt-d").unwrap();
    assert!(!wg.remove_peers(&ours).unwrap(), "no such interface");

    // As `ip link add` leaves it: no key, no peer.
    let mut route = Socket::open(None).unwrap();
    let seq = route.next_seq();
    route
        .request("create kt-d", seq, wireguard::new_link(seq, "kt-d"), |_| {
            Ok(())
        })
        .unwrap();
    assert!(!wg.remove_peers(&ours).unwrap(), "nothing configured it");

    wg.open(&key, Some(51006)).unwrap();
    wg.set_peer(peer, &settings(51007, [10, 0, 0, 4], None), &psk(4))
        .unwrap();
    let refused = wg.remove_peers(&other).unwrap_err();
    assert!(matches!(&refused, Error::InterfaceInUse(name) if name == "kt-d"));
    assert!(wg.status(peer).is_ok(), "its peer is still there");

    // As a restarted process, which has no handle on the interface but its key.
    let mut later = KernelWireGuard::new("kt-d").unwrap();
    assert!(later.remove_peers(&ours).unwrap());
    assert!(matches!(wg.status(peer), Err(Error::PeerNotFound)));
    assert!(later.remove_peers(&ours).unwrap(), "the key stays");
}
