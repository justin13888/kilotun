//! The initiator (`docs/spec/state-machine.md`, Initiator; Desync and recovery).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{
    InitiatorConfig, Input, Machine, Note, Output, Path, Timers, exchange_drop, wire_drop,
};
use crate::exchange::{self, InitiatorConf, InitiatorHello};
use crate::open_port::{self, Cookie, DropReason};
use crate::wire::fragment::Reassembler;
use crate::wire::{self, Ack, CookieReply, Datagram, InitHello, MessageType, Payload, RespHello};
use crate::{Entropy, EpochId, Psk, SessionId};

/// What the initiator is doing about the peer's PSK.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// Tunnel up, or believed up: rotate every epoch.
    Steady,
    /// Acked: `unacked` is on its way into WireGuard, and becomes `current` once it's there.
    Installing,
    /// Handshakes stopped and `unacked` is installed, to see whether R had it.
    /// If it didn't, a recovery is due at `recover_at`.
    Fallback {
        since: Instant,
        until: Instant,
        recover_at: Instant,
    },
    /// An exchange on the recovery path is due at `at`.
    Recover { at: Instant },
}

enum Phase {
    /// InitHello sent; waiting for RespHello.
    Hello(InitiatorHello, Box<InitHello>),
    /// InitConf sent; waiting for Ack.
    Conf(InitiatorConf),
}

struct Exchange {
    path: Path,
    sidi: SessionId,
    started: Instant,
    retransmit_at: Instant,
    delay: Duration,
    /// mac1 of the first datagram last sent: a cookie reply's associated data.
    last_mac1: [u8; 16],
    phase: Phase,
}

/// The initiator's state machine.
pub struct Initiator {
    cfg: InitiatorConfig,
    mac1_to_r: [u8; 32],
    mac1_mine: [u8; 32],
    current: Option<(Psk, EpochId)>,
    unacked: Option<(Psk, EpochId)>,
    mode: Mode,
    ex: Option<Exchange>,
    last_install: Instant,
    last_handshake: Option<Instant>,
    backoff: Duration,
    /// A cookie for each path's address, and when it expires.
    cookies: [Option<(Cookie, Instant)>; 2],
    reassembly: Reassembler,
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("current", &self.current.as_ref().map(|c| c.1))
            .field("unacked", &self.unacked.as_ref().map(|c| c.1))
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

fn slot(path: Path) -> usize {
    match path {
        Path::Tunnel => 0,
        Path::Recovery => 1,
    }
}

impl Initiator {
    fn timers(&self) -> &Timers {
        &self.cfg.timers
    }

    fn address(&self, path: Path) -> SocketAddr {
        match path {
            Path::Tunnel => self.cfg.tunnel,
            Path::Recovery => self.cfg.recovery,
        }
    }

    /// The epoch currently installed, if any: for health.
    pub fn epoch(&self) -> Option<EpochId> {
        self.current.as_ref().map(|c| c.1)
    }

    /// Whether the peer holds a random PSK.
    pub fn dark(&self) -> bool {
        self.current.is_none() && !matches!(self.mode, Mode::Fallback { .. })
    }

    fn begin(&mut self, path: Path, now: Instant, rng: &mut dyn Entropy, out: &mut Vec<Output>) {
        let (state, msg) = exchange::start(&self.cfg.identity.public.id, &self.cfg.responder, rng);
        out.push(Output::Note(Note::ExchangeStarted(path)));
        if path == Path::Recovery {
            out.push(Output::Note(Note::Recovery));
        }
        let initial = self.timers().retransmit_initial;
        self.ex = Some(Exchange {
            path,
            sidi: state.sidi(),
            started: now,
            retransmit_at: now,
            delay: initial,
            last_mac1: [0; 16],
            phase: Phase::Hello(state, Box::new(msg)),
        });
        self.send(now, rng, out);
    }

    /// Sends the exchange's current message and schedules its retransmission.
    fn send(&mut self, now: Instant, rng: &mut dyn Entropy, out: &mut Vec<Output>) {
        let cookie = self.cookies[slot(self.ex.as_ref().expect("an exchange").path)]
            .filter(|(_, until)| now < *until)
            .map(|(c, _)| c);
        let ex = self.ex.as_mut().expect("an exchange");
        let datagrams = match &ex.phase {
            Phase::Hello(_, msg) => wire::encode(&**msg, ex.sidi, &self.mac1_to_r, cookie.as_ref()),
            Phase::Conf(conf) => wire::encode(&conf.msg, ex.sidi, &self.mac1_to_r, cookie.as_ref()),
        };
        if let Ok(first) = Datagram::parse(&datagrams[0]) {
            ex.last_mac1 = first.mac1();
        }
        let to = match ex.path {
            Path::Tunnel => self.cfg.tunnel,
            Path::Recovery => self.cfg.recovery,
        };
        for datagram in datagrams {
            out.push(Output::Send {
                path: ex.path,
                to,
                datagram,
            });
        }
        ex.retransmit_at = now + Timers::jitter(ex.delay, rng);
        ex.delay = (ex.delay * 2).min(self.cfg.timers.retransmit_max);
    }

    fn tick(&mut self, now: Instant, rng: &mut dyn Entropy, out: &mut Vec<Output>) {
        let t = self.timers().clone();
        if let Some(ex) = &self.ex
            && now >= ex.started + t.exchange_timeout
        {
            let path = ex.path;
            self.ex = None;
            out.push(Output::Note(Note::ExchangeFailed(path)));
            match path {
                // The fallback under way decides what comes next.
                Path::Tunnel if matches!(self.mode, Mode::Fallback { .. }) => {}
                Path::Tunnel => self.mode = Mode::Recover { at: now },
                Path::Recovery => self.back_off(now),
            }
            // R may hold `unacked`, and with the recovery path cut nothing else would find out.
            if let Mode::Recover { at } = self.mode
                && self.desynced(now)
            {
                self.fall_back(now, at, out);
            }
        }
        if self.ex.as_ref().is_some_and(|ex| now >= ex.retransmit_at) {
            self.send(now, rng, out);
        }
        if let Mode::Fallback {
            until, recover_at, ..
        } = self.mode
            && now >= until
        {
            // R didn't hold `unacked`: put current back, so a late handshake can still work.
            let peer = self.cfg.responder.id;
            match &self.current {
                Some((psk, epoch_id)) => out.push(Output::Install {
                    peer,
                    psk: psk.duplicate(),
                    epoch_id: *epoch_id,
                    reset_peer: false,
                }),
                None => out.push(Output::Dark { peer }),
            }
            self.mode = Mode::Recover { at: recover_at };
        }
        match self.mode {
            Mode::Recover { at }
                if now >= at && self.ex.as_ref().is_none_or(|ex| ex.path == Path::Tunnel) =>
            {
                self.begin(Path::Recovery, now, rng, out);
            }
            Mode::Steady
                if self.ex.is_none()
                    && self.current.is_some()
                    && now >= self.last_install + t.epoch_interval =>
            {
                self.begin(Path::Tunnel, now, rng, out);
            }
            _ => {}
        }
    }

    /// Whether handshakes on `current` have failed for `desync_after`.
    fn desynced(&self, now: Instant) -> bool {
        let reference = self
            .last_handshake
            .map_or(self.last_install, |h| h.max(self.last_install));
        self.current.is_some()
            && now.saturating_duration_since(reference) > self.timers().desync_after
    }

    /// Tries `unacked`, if there is one, before the recovery due at `recover_at`.
    fn fall_back(&mut self, now: Instant, recover_at: Instant, out: &mut Vec<Output>) {
        let Some((psk, epoch_id)) = &self.unacked else {
            self.mode = Mode::Recover { at: recover_at };
            return;
        };
        out.push(Output::Install {
            peer: self.cfg.responder.id,
            psk: psk.duplicate(),
            epoch_id: *epoch_id,
            reset_peer: false,
        });
        out.push(Output::Note(Note::Fallback));
        self.mode = Mode::Fallback {
            since: now,
            until: now + self.timers().fallback_wait,
            recover_at,
        };
    }

    fn handshake(&mut self, now: Instant, age: Option<Duration>, out: &mut Vec<Output>) {
        let t = self.timers().clone();
        self.last_handshake = age.map(|a| now.checked_sub(a).unwrap_or(now));
        match self.mode {
            Mode::Fallback { since, .. } if self.last_handshake.is_some_and(|h| h >= since) => {
                // R had installed `unacked`: the Ack was lost. An exchange still waiting for that
                // Ack has nothing left to do.
                self.current = self.unacked.take();
                if self
                    .ex
                    .as_ref()
                    .is_some_and(|ex| matches!(ex.phase, Phase::Conf(_)))
                {
                    self.ex = None;
                }
                self.mode = Mode::Steady;
                self.last_install = now;
                self.backoff = t.recovery_backoff_initial;
            }
            Mode::Steady if self.desynced(now) => self.fall_back(now, now, out),
            _ => {}
        }
    }

    /// An install finished. Only one of `unacked` changes anything: `current` is reinstalled on
    /// the way into recovery, which goes ahead either way.
    fn install_result(&mut self, now: Instant, epoch_id: EpochId, installed: bool) {
        if self.unacked.as_ref().is_none_or(|u| u.1 != epoch_id) {
            return;
        }
        match self.mode {
            Mode::Installing if installed => {
                self.current = self.unacked.take();
                self.mode = Mode::Steady;
                self.last_install = now;
                self.last_handshake = None;
                self.backoff = self.timers().recovery_backoff_initial;
            }
            // `current` stays, and so does `unacked`, which R may hold. A handshake now would
            // say nothing about `unacked`, so a fallback ends here too. It keeps the backoff of
            // the exchange abandoned before it, if there is one.
            Mode::Fallback {
                since, recover_at, ..
            } if !installed && recover_at > since => self.mode = Mode::Recover { at: recover_at },
            Mode::Installing | Mode::Fallback { .. } if !installed => self.back_off(now),
            _ => {}
        }
    }

    /// Schedules a recovery after the backoff, and doubles it.
    fn back_off(&mut self, now: Instant) {
        self.mode = Mode::Recover {
            at: now + self.backoff,
        };
        self.backoff = (self.backoff * 2).min(self.timers().recovery_backoff_max);
    }

    fn datagram(
        &mut self,
        now: Instant,
        path: Path,
        from: SocketAddr,
        bytes: &[u8],
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) {
        if let Err(reason) = self.receive(now, path, from, bytes, rng, out) {
            out.push(Output::Dropped(reason));
        }
    }

    fn receive(
        &mut self,
        now: Instant,
        path: Path,
        from: SocketAddr,
        bytes: &[u8],
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) -> Result<(), DropReason> {
        if from != self.address(path) {
            return Err(DropReason::UnknownPeer);
        }
        if bytes.first() == Some(&(MessageType::CookieReply as u8)) {
            let reply = CookieReply::parse(bytes).map_err(wire_drop)?;
            let ex = self
                .ex
                .as_ref()
                .filter(|ex| ex.sidi == reply.sidi && ex.path == path);
            let ex = ex.ok_or(DropReason::Replay)?;
            let cookie =
                open_port::open_cookie_reply(&self.cfg.responder.id, &reply, &ex.last_mac1)
                    .ok_or(DropReason::BadAead)?;
            self.cookies[slot(path)] = Some((cookie, now + self.timers().cookie_lifetime));
            self.send(now, rng, out);
            return Ok(());
        }
        let d = Datagram::parse(bytes).map_err(wire_drop)?;
        if !d.mac1_ok(&self.mac1_mine) {
            return Err(DropReason::BadMac1);
        }
        let ex = self
            .ex
            .as_ref()
            .filter(|ex| ex.sidi == d.header.sidi && ex.path == path);
        if ex.is_none() {
            return Err(DropReason::Replay);
        }
        match d.header.kind {
            MessageType::RespHello => {
                let Some(payload) = self
                    .reassembly
                    .add(from, &d, now)
                    .map_err(|_| DropReason::Reassembly)?
                else {
                    return Ok(());
                };
                let msg = RespHello::decode(&payload).map_err(wire_drop)?;
                let ex = self.ex.as_mut().expect("checked");
                let Phase::Hello(state, _) = &ex.phase else {
                    return Err(DropReason::Replay);
                };
                let conf = exchange::on_resp_hello(state, &self.cfg.identity.secret, &msg)
                    .map_err(exchange_drop)?;
                // Replacing the phase drops I's ephemeral keys.
                self.unacked = Some((conf.outcome.psk.duplicate(), conf.outcome.epoch_id));
                ex.phase = Phase::Conf(conf);
                ex.delay = self.cfg.timers.retransmit_initial;
                self.send(now, rng, out);
                Ok(())
            }
            MessageType::Ack => {
                let msg = Ack::decode(d.fragment).map_err(wire_drop)?;
                let ex = self.ex.as_ref().expect("checked");
                let Phase::Conf(conf) = &ex.phase else {
                    return Err(DropReason::Replay);
                };
                if !exchange::ack_ok(conf, &msg) {
                    return Err(DropReason::BadAead);
                }
                let Some(Exchange {
                    phase: Phase::Conf(conf),
                    ..
                }) = self.ex.take()
                else {
                    unreachable!("checked above")
                };
                let (psk, epoch_id) = (conf.outcome.psk, conf.outcome.epoch_id);
                out.push(Output::Install {
                    peer: self.cfg.responder.id,
                    psk: psk.duplicate(),
                    epoch_id,
                    reset_peer: false,
                });
                self.unacked = Some((psk, epoch_id));
                self.mode = Mode::Installing;
                Ok(())
            }
            _ => Err(DropReason::BadLength),
        }
    }
}

impl Machine for Initiator {
    type Config = InitiatorConfig;

    fn start(
        cfg: InitiatorConfig,
        now: Instant,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) -> Self {
        out.push(Output::Dark {
            peer: cfg.responder.id,
        });
        let backoff = cfg.timers.recovery_backoff_initial;
        let mut me = Self {
            mac1_to_r: wire::mac1_key(&cfg.responder.id),
            mac1_mine: wire::mac1_key(&cfg.identity.public.id),
            cfg,
            current: None,
            unacked: None,
            mode: Mode::Recover { at: now },
            ex: None,
            last_install: now,
            last_handshake: None,
            backoff,
            cookies: [None, None],
            reassembly: Reassembler::default(),
        };
        me.tick(now, rng, out);
        me
    }

    fn handle(
        &mut self,
        now: Instant,
        input: Input<'_>,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) {
        match input {
            Input::Datagram { path, from, bytes } => {
                self.datagram(now, path, from, bytes, rng, out);
            }
            Input::Handshake { peer, age } if peer == self.cfg.responder.id => {
                self.handshake(now, age, out);
            }
            Input::InstallResult {
                peer,
                epoch_id,
                installed,
            } if peer == self.cfg.responder.id => self.install_result(now, epoch_id, installed),
            Input::Handshake { .. } | Input::InstallResult { .. } | Input::Tick => {}
        }
        self.tick(now, rng, out);
    }

    fn deadline(&self) -> Option<Instant> {
        let t = self.timers();
        let ex = self
            .ex
            .as_ref()
            .map(|ex| ex.retransmit_at.min(ex.started + t.exchange_timeout));
        let mode = match self.mode {
            Mode::Fallback { until, .. } => Some(until),
            // While a recovery exchange runs, its own timers are the deadline.
            Mode::Recover { at } if self.ex.as_ref().is_none_or(|ex| ex.path == Path::Tunnel) => {
                Some(at)
            }
            Mode::Recover { .. } | Mode::Installing => None,
            Mode::Steady if self.ex.is_none() && self.current.is_some() => {
                Some(self.last_install + t.epoch_interval)
            }
            Mode::Steady => None,
        };
        [ex, mode].into_iter().flatten().min()
    }
}
