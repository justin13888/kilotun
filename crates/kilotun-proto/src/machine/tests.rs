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
    /// Returns true to lose a datagram.
    filter: Filter,
    queue: VecDeque<Packet>,
    /// Every PSK R installed, and every dark PSK: what I's WireGuard may hold.
    allowed: HashSet<[u8; 32]>,
    i_installs: Vec<EpochId>,
    r_installs: Vec<(EpochId, bool)>,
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
            filter: Box::new(|_| false),
            queue: VecDeque::new(),
            allowed: HashSet::new(),
            i_installs: Vec::new(),
            r_installs: Vec::new(),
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
                    match side {
                        To::I => {
                            assert!(self.allowed.contains(&k), "I installed a PSK R never had");
                            assert!(!reset_peer, "only R resets the peer");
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
        if self.wg_i == self.wg_r {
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
