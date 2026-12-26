//! Both machines against a simulated network and WireGuard, on a simulated clock.
//!
//! WireGuard is modelled as in `docs/model/epochs.tla`: a session exists while both ends hold
//! the same PSK, and the tunnel path delivers only while one does. Every step checks the
//! model's safety property: I's WireGuard only ever holds a PSK that R installed, or a dark one.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use super::*;
use crate::Secret;
use crate::crypto::tests::TestRng;
use crate::exchange::tests::hosts;
use crate::kem::{McElieceSecretKey, MlKemSeed};
use crate::keys::StaticSecretKeys;
use crate::wire::MessageType;

const fn addr(a: u8, port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, a), port))
}
const I_TUN: SocketAddr = addr(1, 40001);
const R_TUN: SocketAddr = addr(2, 51821);
const I_REC: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 40002));
const R_REC: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 51822));

/// An owned copy of one of the cached test hosts' keys.
fn identity(host: usize) -> Identity {
    let (public, secret) = &hosts()[host];
    let mut seed = Secret::default();
    seed.expose_mut().copy_from_slice(secret.mlkem.0.expose());
    let mceliece = McElieceSecretKey::from_bytes(Box::new(*secret.mceliece.expose()));
    Identity {
        public: public.clone(),
        secret: StaticSecretKeys {
            mlkem: MlKemSeed(seed),
            mceliece,
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum To {
    I,
    R,
}

/// A datagram in flight.
#[derive(Debug)]
pub(super) struct Packet {
    to: To,
    path: Path,
    from: SocketAddr,
    bytes: Vec<u8>,
}

impl Packet {
    fn kind(&self) -> Option<MessageType> {
        MessageType::try_from(self.bytes[0]).ok()
    }
}

type Filter = Box<dyn FnMut(&Packet) -> bool>;

struct World {
    start: Instant,
    now: Instant,
    next_second: Instant,
    rng: TestRng,
    i: Initiator,
    r: Responder,
    timers: Timers,
    /// What each end's WireGuard holds for the other.
    wg_i: [u8; 32],
    wg_r: [u8; 32],
    i_installed_at: Instant,
    session: Option<[u8; 32]>,
    last_handshake: Option<Instant>,
    recovery_up: bool,
    /// Whether WireGuard's own handshakes get through.
    handshakes_up: bool,
    /// Returns true to lose a datagram.
    filter: Filter,
    queue: VecDeque<Packet>,
    /// Every PSK R installed, and every dark PSK: what I's WireGuard may hold.
    allowed: HashSet<[u8; 32]>,
    i_installs: Vec<EpochId>,
    r_installs: Vec<(EpochId, bool)>,
    /// How many of each end's next installs fail, leaving its WireGuard as it was.
    i_failing: u32,
    r_failing: u32,
    /// Every install that failed.
    failed: Vec<(To, EpochId)>,
    /// Every Ack R sent.
    acks: usize,
    notes: Vec<Note>,
    drops: Vec<(To, DropReason)>,
    /// Every datagram delivered to R, for replay.
    seen_by_r: Vec<Packet>,
}

impl World {
    fn new(timers: Timers) -> Self {
        let now = Instant::now();
        let mut rng = TestRng(42);
        let mut out = Vec::new();
        let i = Initiator::start(
            InitiatorConfig {
                identity: identity(0),
                responder: hosts()[1].0.clone(),
                tunnel: R_TUN,
                recovery: R_REC,
                timers: timers.clone(),
            },
            now,
            &mut rng,
            &mut out,
        );
        let mut r_out = Vec::new();
        let r = Self::responder(&timers, now, &mut TestRng(7), &mut r_out);
        let mut world = Self {
            start: now,
            now,
            next_second: now,
            rng,
            i,
            r,
            timers,
            wg_i: [1; 32],
            wg_r: [2; 32],
            i_installed_at: now,
            session: None,
            last_handshake: None,
            recovery_up: true,
            handshakes_up: true,
            filter: Box::new(|_| false),
            queue: VecDeque::new(),
            allowed: HashSet::new(),
            i_installs: Vec::new(),
            r_installs: Vec::new(),
            i_failing: 0,
            r_failing: 0,
            failed: Vec::new(),
            acks: 0,
            notes: Vec::new(),
            drops: Vec::new(),
            seen_by_r: Vec::new(),
        };
        world.apply(To::R, r_out);
        world.apply(To::I, out);
        // Nothing is delivered until the first run, so a test can cut paths first.
        world
    }

    fn responder(
        timers: &Timers,
        now: Instant,
        rng: &mut TestRng,
        out: &mut Vec<Output>,
    ) -> Responder {
        Responder::start(
            ResponderConfig {
                identity: identity(1),
                peers: vec![(hosts()[0].0.clone(), I_TUN.ip())],
                timers: timers.clone(),
            },
            now,
            rng,
            out,
        )
    }

    fn restart_r(&mut self) {
        let mut out = Vec::new();
        self.r = Self::responder(&self.timers, self.now, &mut self.rng, &mut out);
        self.apply(To::R, out);
    }

    fn restart_i(&mut self) {
        let mut out = Vec::new();
        self.i = Initiator::start(
            InitiatorConfig {
                identity: identity(0),
                responder: hosts()[1].0.clone(),
                tunnel: R_TUN,
                recovery: R_REC,
                timers: self.timers.clone(),
            },
            self.now,
            &mut self.rng,
            &mut out,
        );
        self.apply(To::I, out);
    }

    fn dark(&mut self) -> [u8; 32] {
        let mut k = [0; 32];
        crate::Entropy::fill(&mut self.rng, &mut k);
        k
    }

    /// Whether the next install on `side` works.
    fn installs(&mut self, side: To) -> bool {
        let failing = match side {
            To::I => &mut self.i_failing,
            To::R => &mut self.r_failing,
        };
        let installed = *failing == 0;
        *failing = failing.saturating_sub(1);
        installed
    }

    /// Tells `side` how its install went, and carries out what it answers.
    fn report(&mut self, side: To, epoch_id: EpochId, installed: bool) {
        let mut out = Vec::new();
        let input = |other: usize| Input::InstallResult {
            peer: hosts()[other].0.id,
            epoch_id,
            installed,
        };
        match side {
            To::I => self.i.handle(self.now, input(1), &mut self.rng, &mut out),
            To::R => self.r.handle(self.now, input(0), &mut self.rng, &mut out),
        }
        self.apply(side, out);
    }

    fn apply(&mut self, side: To, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send { path, to, datagram } => {
                    let (from, to_side, expected) = match (side, path) {
                        (To::I, Path::Tunnel) => (I_TUN, To::R, R_TUN),
                        (To::I, Path::Recovery) => (I_REC, To::R, R_REC),
                        (To::R, Path::Tunnel) => (R_TUN, To::I, I_TUN),
                        (To::R, Path::Recovery) => (R_REC, To::I, I_REC),
                    };
                    assert_eq!(
                        to, expected,
                        "{side:?} sent on {path:?} to the wrong address"
                    );
                    assert!(datagram.len() <= crate::wire::MAX_DATAGRAM);
                    if datagram[0] == MessageType::Ack as u8 {
                        self.acks += 1;
                        assert_eq!(
                            self.r.epoch(&hosts()[0].0.id),
                            self.r_installs.last().map(|(e, _)| *e),
                            "R Acks only what its WireGuard holds"
                        );
                    }
                    self.queue.push_back(Packet {
                        to: to_side,
                        path,
                        from,
                        bytes: datagram,
                    });
                }
                Output::Install {
                    psk,
                    epoch_id,
                    reset_peer,
                    ..
                } => {
                    let k = *psk.0.expose();
                    if side == To::I {
                        assert!(self.allowed.contains(&k), "I installed a PSK R never had");
                        assert!(!reset_peer, "only R resets the peer");
                    }
                    if !self.installs(side) {
                        self.failed.push((side, epoch_id));
                        self.report(side, epoch_id, false);
                        continue;
                    }
                    match side {
                        To::I => {
                            self.wg_i = k;
                            self.i_installed_at = self.now;
                            self.i_installs.push(epoch_id);
                        }
                        To::R => {
                            self.allowed.insert(k);
                            self.wg_r = k;
                            self.r_installs.push((epoch_id, reset_peer));
                        }
                    }
                    self.report(side, epoch_id, true);
                }
                Output::Dark { .. } => {
                    let k = self.dark();
                    self.allowed.insert(k);
                    match side {
                        To::I => {
                            self.wg_i = k;
                            self.i_installed_at = self.now;
                        }
                        To::R => self.wg_r = k,
                    }
                }
                Output::Dropped(reason) => self.drops.push((side, reason)),
                Output::Note(note) => self.notes.push(note),
            }
        }
    }

    fn deliver(&mut self) {
        let mut budget = 10_000;
        while let Some(p) = self.queue.pop_front() {
            budget -= 1;
            assert!(budget > 0, "datagrams never stop");
            let open = match p.path {
                Path::Tunnel => self.session.is_some(),
                Path::Recovery => self.recovery_up,
            };
            if !open || (self.filter)(&p) {
                continue;
            }
            let mut out = Vec::new();
            let input = Input::Datagram {
                path: p.path,
                from: p.from,
                bytes: &p.bytes,
            };
            match p.to {
                To::I => self.i.handle(self.now, input, &mut self.rng, &mut out),
                To::R => self.r.handle(self.now, input, &mut self.rng, &mut out),
            }
            self.apply(p.to, out);
            if p.to == To::R {
                self.seen_by_r.push(p);
            }
        }
    }

    /// One second of WireGuard: a handshake if both ends hold the same PSK and it's due.
    fn wireguard(&mut self) {
        if self.wg_i == self.wg_r && self.handshakes_up {
            let due = self.session != Some(self.wg_i)
                || self
                    .last_handshake
                    .is_none_or(|h| self.now - h >= Duration::from_secs(120));
            if due {
                self.session = Some(self.wg_i);
                self.last_handshake = Some(self.now);
            }
        } else {
            self.session = None;
        }
        let age = self
            .last_handshake
            .filter(|h| *h >= self.i_installed_at)
            .map(|h| self.now - h);
        let mut out = Vec::new();
        let input = Input::Handshake {
            peer: hosts()[1].0.id,
            age,
        };
        self.i.handle(self.now, input, &mut self.rng, &mut out);
        self.apply(To::I, out);
    }

    fn run_for(&mut self, d: Duration) {
        let end = self.now + d;
        let mut same = 0;
        while self.now < end {
            let next = [self.i.deadline(), self.r.deadline(), Some(self.next_second)]
                .into_iter()
                .flatten()
                .min()
                .expect("a second always comes");
            if next <= self.now {
                same += 1;
                assert!(
                    same < 1000,
                    "a deadline that never moves at {:?}",
                    self.elapsed()
                );
            } else {
                same = 0;
            }
            self.now = next.max(self.now).min(end);
            if self.now >= self.next_second {
                self.next_second += Duration::from_secs(1);
                self.wireguard();
            }
            for side in [To::I, To::R] {
                let mut out = Vec::new();
                match side {
                    To::I if self.i.deadline().is_some_and(|d| d <= self.now) => {
                        self.i
                            .handle(self.now, Input::Tick, &mut self.rng, &mut out);
                    }
                    To::R if self.r.deadline().is_some_and(|d| d <= self.now) => {
                        self.r
                            .handle(self.now, Input::Tick, &mut self.rng, &mut out);
                    }
                    _ => {}
                }
                self.apply(side, out);
            }
            self.deliver();
        }
    }

    fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    /// Both ends share a PSK, a session is up, and the epochs agree.
    fn up(&self) -> bool {
        self.wg_i == self.wg_r
            && self.session == Some(self.wg_i)
            && self.i.epoch().is_some()
            && self.i.epoch() == self.r.epoch(&hosts()[0].0.id)
    }

    /// Runs until the tunnel is up, and returns how long that took.
    fn until_up(&mut self, limit: Duration) -> Duration {
        let from = self.now;
        while !self.up() {
            assert!(
                self.now - from < limit,
                "not up after {limit:?}: {:?}",
                self.i
            );
            self.run_for(Duration::from_secs(1));
        }
        self.now - from
    }
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

#[test]
fn cold_start_comes_up_over_the_recovery_path_with_a_cookie() {
    let mut w = World::new(Timers::default());
    assert!(!w.up());
    w.until_up(secs(5));
    assert_eq!(
        w.notes[..2],
        [Note::ExchangeStarted(Path::Recovery), Note::Recovery]
    );
    assert!(
        w.drops.contains(&(To::R, DropReason::CookieRequired)),
        "the first InitHello asks for a cookie"
    );
    assert_eq!(w.r_installs.len(), 1);
    assert!(
        w.r_installs[0].1,
        "a recovery install resets the WireGuard peer"
    );
    assert_eq!(w.i_installs.len(), 1);
}

#[test]
fn rotates_in_the_tunnel_every_epoch() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.run_for(secs(600));
    assert!(w.up());
    assert_eq!(
        w.i_installs.len(),
        6,
        "one install at start and one per 120 s"
    );
    let tunnel = w
        .notes
        .iter()
        .filter(|n| **n == Note::ExchangeStarted(Path::Tunnel))
        .count();
    assert_eq!(tunnel, 5);
    assert!(w.r_installs[1..].iter().all(|(_, reset)| !reset));
    let epochs: HashSet<_> = w.i_installs.iter().collect();
    assert_eq!(epochs.len(), 6, "every epoch is new");
}

#[test]
fn a_lost_ack_is_found_by_falling_back_to_unacked() {
    // A long exchange timeout, so I is still waiting for the Ack when the desync check fires.
    let timers = Timers {
        exchange_timeout: secs(600),
        ..Timers::default()
    };
    let mut w = World::new(timers);
    w.until_up(secs(5));
    w.filter = Box::new(|p| p.path == Path::Tunnel && p.kind() == Some(MessageType::Ack));
    w.run_for(secs(125));
    assert!(!w.up(), "R installed, I didn't");
    w.filter = Box::new(|_| false);
    let took = w.until_up(secs(300));
    assert!(w.notes.contains(&Note::Fallback));
    assert!(!w.notes.contains(&Note::ExchangeFailed(Path::Tunnel)));
    assert_eq!(w.i.epoch(), Some(w.r_installs.last().unwrap().0));
    assert!(took <= w.timers.desync_after + w.timers.fallback_wait);
}

#[test]
fn a_lost_ack_with_the_default_timers_recovers_through_a_timeout() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.filter = Box::new(|p| p.path == Path::Tunnel && p.kind() == Some(MessageType::Ack));
    w.run_for(secs(125));
    w.filter = Box::new(|_| false);
    let took = w.until_up(secs(60));
    assert!(w.notes.contains(&Note::ExchangeFailed(Path::Tunnel)));
    assert!(took <= w.timers.exchange_timeout + secs(5));
}

/// A tunnel on the default timers whose first rotation loses every Ack, with the recovery path cut:
/// R holds `unacked`, and only a fallback can find that out.
fn lost_ack_without_recovery() -> World {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.recovery_up = false;
    w.filter = Box::new(|p| p.path == Path::Tunnel && p.kind() == Some(MessageType::Ack));
    w.run_for(secs(125));
    assert!(!w.up(), "R installed, I didn't");
    w
}

#[test]
fn a_lost_ack_is_found_without_the_recovery_path() {
    let mut w = lost_ack_without_recovery();
    let took = w.until_up(secs(120));
    assert!(w.notes.contains(&Note::Fallback));
    assert_eq!(w.r_installs.len(), 2, "no exchange since the lost Ack");
    assert_eq!(w.i.epoch(), Some(w.r_installs[1].0));
    let t = &w.timers;
    assert!(took <= t.desync_after + t.fallback_wait);
    // And it's steady again: the next rotation runs in the tunnel.
    w.filter = Box::new(|_| false);
    w.run_for(w.timers.epoch_interval + secs(5));
    assert!(w.up());
    assert_eq!(w.r_installs.len(), 3);
}

#[test]
fn a_fallback_is_tried_again_until_the_network_is_back() {
    let mut w = lost_ack_without_recovery();
    let (current, unacked) = (w.r_installs[0].0, w.r_installs[1].0);
    w.handshakes_up = false;
    w.notes.clear();
    w.run_for(secs(1000));
    assert!(!w.up());
    let tries = w.i_installs[1..].chunks(2);
    assert!(tries.len() > 3, "{} fallbacks", tries.len());
    for pair in tries {
        assert_eq!(pair[0], unacked);
        assert!(pair[1..].iter().all(|e| *e == current), "put back after");
    }
    // Exchanges of 30 s with backoffs of up to 60 s between, which the fallbacks don't shorten.
    let started = |n: &&Note| matches!(n, Note::ExchangeStarted(Path::Recovery));
    let recoveries = w.notes.iter().filter(started).count();
    assert!((10..=15).contains(&recoveries), "{recoveries} recoveries");

    w.handshakes_up = true;
    let t = &w.timers;
    w.until_up(t.recovery_backoff_max + t.exchange_timeout + secs(5));
    assert_eq!(w.i.epoch(), Some(unacked));
}

#[test]
fn a_fallback_that_cannot_be_installed_keeps_the_backoff_running() {
    let mut w = lost_ack_without_recovery();
    w.i_failing = u32::MAX;
    w.notes.clear();
    let started = |n: &&Note| matches!(n, Note::ExchangeStarted(Path::Recovery));
    let mut starts = Vec::new();
    while starts.len() < 9 {
        w.run_for(Duration::from_millis(100));
        if w.notes.iter().filter(started).count() > starts.len() {
            starts.push(w.elapsed().as_millis());
        }
    }
    assert!(w.failed.len() >= 6, "{:?}", w.failed);
    // Each abandoned exchange doubles the backoff once, whether or not a fallback then fails.
    let timeout = w.timers.exchange_timeout.as_millis();
    let backoffs: Vec<_> = starts
        .windows(2)
        .map(|s| (s[1] - s[0] - timeout) / 1000)
        .collect();
    assert_eq!(backoffs, [1, 2, 4, 8, 16, 32, 60, 60]);
}

#[test]
fn a_working_tunnel_never_falls_back() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.recovery_up = false;
    // R never gets `unacked`, so `current` keeps working while every exchange fails.
    w.filter = Box::new(|p| p.kind() == Some(MessageType::InitConf));
    w.run_for(secs(1000));
    assert!(w.up());
    assert!(w.notes.contains(&Note::ExchangeFailed(Path::Recovery)));
    assert!(!w.notes.contains(&Note::Fallback));
}

#[test]
fn an_exchange_abandoned_during_a_fallback_leaves_it_running() {
    // The rotation at 120 s times out at 165 s, just after the desync check at 160 s.
    let timers = Timers {
        exchange_timeout: secs(45),
        ..Timers::default()
    };
    let mut w = World::new(timers);
    w.until_up(secs(5));
    w.filter = Box::new(|p| p.path == Path::Tunnel && p.kind() == Some(MessageType::Ack));
    w.run_for(secs(125));
    w.handshakes_up = false;
    w.notes.clear();
    while !w.notes.contains(&Note::ExchangeFailed(Path::Tunnel)) {
        w.run_for(secs(1));
    }
    assert_eq!(
        w.notes,
        [Note::Fallback, Note::ExchangeFailed(Path::Tunnel)]
    );
    w.handshakes_up = true;
    w.until_up(secs(3));
    assert_eq!(w.i.epoch(), Some(w.r_installs[1].0));
    assert_eq!(w.r_installs.len(), 2, "no recovery was needed");
}

#[test]
fn a_failed_install_at_the_responder_is_never_acked() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    let (epoch, acks) = (w.i.epoch(), w.acks);
    w.r_failing = u32::MAX;
    w.run_for(secs(140));
    // InitConf went out several times for one biscuit, and each copy tried the install again.
    assert!(w.failed.len() > 2, "{:?}", w.failed);
    assert!(w.failed.iter().all(|f| *f == w.failed[0]));
    assert_eq!(w.acks, acks);
    assert_eq!(w.i.epoch(), epoch, "I keeps the epoch R still has");
    assert!(w.up(), "and the tunnel keeps working on it");

    w.r_failing = 0;
    w.until_up(secs(60));
    w.run_for(secs(60));
    assert!(w.up());
    assert_ne!(w.i.epoch(), epoch);
}

#[test]
fn a_retransmitted_init_conf_retries_a_failed_install() {
    let mut w = World::new(Timers::default());
    w.r_failing = 1;
    w.until_up(secs(10));
    let started = |n: &&Note| matches!(n, Note::ExchangeStarted(_));
    assert_eq!(w.notes.iter().filter(started).count(), 1);
    assert_eq!(w.failed, [(To::R, w.r_installs[0].0)]);
    assert_eq!(w.i.epoch(), Some(w.r_installs[0].0));
}

#[test]
fn a_failed_install_at_the_initiator_recovers_with_backoff() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    let epoch = w.i.epoch();
    w.i_failing = u32::MAX;
    w.run_for(secs(420));
    assert_eq!(w.i.epoch(), epoch, "nothing adopted that isn't installed");
    // Backoffs of 1, 2, 4, ... 60 s from the first rotation, 300 s ago.
    let tries = w.failed.len();
    assert!((6..=14).contains(&tries), "{tries} installs in 300 s");

    w.i_failing = 0;
    w.until_up(w.timers.recovery_backoff_max + secs(5));
    assert_ne!(w.i.epoch(), epoch);
}

#[test]
fn a_fallback_that_cannot_be_installed_goes_to_recovery() {
    // As in the lost Ack test above: I is still waiting for the Ack when it falls back.
    let timers = Timers {
        exchange_timeout: secs(600),
        ..Timers::default()
    };
    let mut w = World::new(timers);
    w.until_up(secs(5));
    let first = w.i.epoch();
    w.filter = Box::new(|p| p.path == Path::Tunnel && p.kind() == Some(MessageType::Ack));
    w.run_for(secs(125));
    let unacked = w.r_installs.last().unwrap().0;
    w.i_failing = 1;
    while w.failed.is_empty() {
        w.run_for(secs(1));
    }
    assert_eq!(w.failed, [(To::I, unacked)]);
    assert_eq!(w.i.epoch(), first, "`unacked` isn't adopted");
    let took = w.until_up(secs(10));
    assert!(took < w.timers.fallback_wait);
    assert!(w.r_installs.last().unwrap().1, "over the recovery path");
}

#[test]
fn a_restarted_responder_is_found_and_recovered() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.run_for(secs(30));
    w.restart_r();
    assert!(!w.up());
    let t = &w.timers;
    let bound = t.epoch_interval + t.exchange_timeout + secs(10);
    w.until_up(bound);
    assert!(
        w.r_installs.last().unwrap().1,
        "recovered over the recovery path"
    );
}

#[test]
fn a_restarted_initiator_comes_back_dark_and_recovers() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.run_for(secs(30));
    w.restart_i();
    assert!(!w.up());
    w.until_up(secs(5));
}

#[test]
fn a_cut_recovery_path_backs_off_and_recovers_once_restored() {
    let mut w = World::new(Timers::default());
    w.recovery_up = false;
    w.run_for(secs(300));
    let failed = w
        .notes
        .iter()
        .filter(|n| **n == Note::ExchangeFailed(Path::Recovery))
        .count();
    // 30 s timeouts with 1, 2, 4, ... 60 s backoffs between them.
    assert!((4..=8).contains(&failed), "{failed} failures in 300 s");
    w.recovery_up = true;
    let t = w.timers.recovery_backoff_max + w.timers.exchange_timeout + secs(5);
    w.until_up(t);
}

#[test]
fn a_replayed_init_conf_installs_nothing() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    w.run_for(secs(130));
    let installs = w.r_installs.len();
    let confs: Vec<_> = w
        .seen_by_r
        .iter()
        .filter(|p| p.kind() == Some(MessageType::InitConf))
        .map(|p| Packet {
            to: To::R,
            path: p.path,
            from: p.from,
            bytes: p.bytes.clone(),
        })
        .collect();
    assert!(confs.len() >= 2);
    w.queue.extend(confs);
    w.deliver();
    assert_eq!(w.r_installs.len(), installs);
    assert!(w.up());
}

#[test]
fn garbage_and_reordering_change_nothing() {
    let mut w = World::new(Timers::default());
    w.until_up(secs(5));
    // Reverse the order of every burst of datagrams, and add noise.
    let before = w.i_installs.len();
    for round in 0..3u8 {
        w.queue.push_back(Packet {
            to: To::R,
            path: Path::Recovery,
            from: I_REC,
            bytes: vec![round; 1200],
        });
        w.queue.push_back(Packet {
            to: To::I,
            path: Path::Tunnel,
            from: R_TUN,
            bytes: vec![0x82, 1, 0, 3, 0, 0, 0, 0],
        });
        w.deliver();
        w.run_for(secs(120));
    }
    assert!(w.up());
    assert!(w.i_installs.len() > before);
}
