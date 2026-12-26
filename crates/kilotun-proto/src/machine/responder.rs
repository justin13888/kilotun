//! The responder (`docs/spec/state-machine.md`, Responder; `docs/spec/open-port.md`).
//!
//! It holds nothing for an exchange in flight: a biscuit carries it. What it does hold is per
//! peer (the last biscuit number it accepted) and per port (keys, cookies, buckets).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{Input, Machine, Output, Path, ResponderConfig, exchange_drop, wire_drop};
use crate::exchange::{self, BiscuitKeys};
use crate::keys::Peer;
use crate::open_port::{CookieSecret, DropReason, Load, RateLimits};
use crate::wire::fragment::Reassembler;
use crate::wire::{self, Datagram, InitConf, InitHello, MessageType, Payload};
use crate::{Entropy, EpochId, PeerId};

struct PeerState {
    peer: Peer,
    tunnel_ip: IpAddr,
    /// The number of the last biscuit accepted. Its PSK is installed only if `epoch` is its epoch.
    last_biscuit: Option<u64>,
    /// The epoch of the last PSK that reached WireGuard.
    epoch: Option<EpochId>,
    /// The Ack to send once the install it acknowledges is reported done.
    pending: Option<(EpochId, Vec<Output>)>,
}

/// The responder's state machine.
pub struct Responder {
    cfg: ResponderConfig,
    mac1_mine: [u8; 32],
    peers: HashMap<PeerId, PeerState>,
    biscuits: BiscuitKeys,
    biscuits_rotate_at: Instant,
    cookie: CookieSecret,
    cookie_rotate_at: Instant,
    limits: RateLimits,
    load: Load,
    reassembly: Reassembler,
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl Responder {
    /// The epoch installed for `peer`, if any: for health.
    pub fn epoch(&self, peer: &PeerId) -> Option<EpochId> {
        self.peers.get(peer).and_then(|p| p.epoch)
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
        let t = self.cfg.timers.clone();
        let d = Datagram::parse(bytes).map_err(wire_drop)?;
        if !d.mac1_ok(&self.mac1_mine) {
            return Err(DropReason::BadMac1);
        }
        let kind = d.header.kind;
        if !matches!(kind, MessageType::InitHello | MessageType::InitConf) {
            return Err(DropReason::BadLength);
        }
        let under_load = path == Path::Tunnel
            && kind == MessageType::InitHello
            && self.load.fragment(t.load_threshold, now);
        if (path == Path::Recovery || under_load) && !d.mac2_ok(&self.cookie.cookie(from)) {
            if d.header.index == 0 && self.limits.cookie_reply(&t, now) {
                let reply = self
                    .cookie
                    .reply(&self.cfg.identity.public.id, from, &d, rng);
                out.push(Output::Send {
                    path,
                    to: from,
                    datagram: reply.encode().to_vec(),
                });
            }
            return Err(DropReason::CookieRequired);
        }
        let Some(payload) = self
            .reassembly
            .add(from, &d, now)
            .map_err(|_| DropReason::Reassembly)?
        else {
            return Ok(());
        };
        let sidi = d.header.sidi;
        if kind == MessageType::InitHello {
            let msg = InitHello::decode(&payload).map_err(wire_drop)?;
            if !self.limits.hello(&t, from.ip(), now) {
                return Err(DropReason::RateLimited);
            }
            let peers = &self.peers;
            let lookup = |pid: &PeerId| peers.get(pid).map(|p| &p.peer);
            let (pid_i, reply) = exchange::on_init_hello(
                &self.cfg.identity.public.id,
                &self.cfg.identity.secret,
                lookup,
                &mut self.biscuits,
                sidi,
                &msg,
                rng,
            )
            .map_err(exchange_drop)?;
            self.check_source(path, from, &pid_i)?;
            for datagram in wire::encode(&reply, sidi, &wire::mac1_key(&pid_i), None) {
                out.push(Output::Send {
                    path,
                    to: from,
                    datagram,
                });
            }
            return Ok(());
        }

        let msg = InitConf::decode(&payload).map_err(wire_drop)?;
        let confirmed =
            exchange::on_init_conf(&self.biscuits, sidi, &msg).map_err(exchange_drop)?;
        let pid_i = confirmed.pid_i;
        self.check_source(path, from, &pid_i)?;
        let state = self.peers.get_mut(&pid_i).ok_or(DropReason::UnknownPeer)?;
        let n = confirmed.biscuit_number;
        if state.last_biscuit.is_some_and(|last| n < last) {
            return Err(DropReason::Replay);
        }
        let epoch_id = confirmed.outcome.epoch_id;
        let ack = wire::encode(&confirmed.ack, sidi, &wire::mac1_key(&pid_i), None)
            .into_iter()
            .map(|datagram| Output::Send {
                path,
                to: from,
                datagram,
            });
        if state.last_biscuit == Some(n) && state.epoch == Some(epoch_id) {
            // A retransmission, and its PSK is installed: Ack again.
            out.extend(ack);
            return Ok(());
        }
        // A new biscuit, or a retransmission of one whose install failed: try again.
        state.last_biscuit = Some(n);
        state.pending = Some((epoch_id, ack.collect()));
        out.push(Output::Install {
            peer: pid_i,
            psk: confirmed.outcome.psk,
            epoch_id,
            reset_peer: path == Path::Recovery,
        });
        Ok(())
    }

    /// An install finished: Ack it if it worked. If not, `epoch` stays as it was, and the
    /// initiator's next InitConf tries again.
    fn install_result(
        &mut self,
        peer: &PeerId,
        epoch_id: EpochId,
        installed: bool,
        out: &mut Vec<Output>,
    ) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        if let Some((_, ack)) = state.pending.take_if(|(e, _)| *e == epoch_id)
            && installed
        {
            state.epoch = Some(epoch_id);
            out.extend(ack);
        }
    }

    /// In the tunnel, a message naming a peer must come from that peer's tunnel address.
    fn check_source(&self, path: Path, from: SocketAddr, pid: &PeerId) -> Result<(), DropReason> {
        let state = self.peers.get(pid).ok_or(DropReason::UnknownPeer)?;
        if path == Path::Tunnel && state.tunnel_ip != from.ip() {
            return Err(DropReason::UnknownPeer);
        }
        Ok(())
    }

    fn tick(&mut self, now: Instant, rng: &mut dyn Entropy) {
        let t = &self.cfg.timers;
        if now >= self.biscuits_rotate_at {
            self.biscuits.rotate(rng);
            self.biscuits_rotate_at = now + t.biscuit_key_lifetime;
        }
        if now >= self.cookie_rotate_at {
            self.cookie = CookieSecret::new(rng);
            self.cookie_rotate_at = now + t.cookie_secret_lifetime;
        }
        self.reassembly.expire(now);
    }
}

impl Machine for Responder {
    type Config = ResponderConfig;

    fn start(
        cfg: ResponderConfig,
        now: Instant,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) -> Self {
        let peers = cfg
            .peers
            .iter()
            .map(|(peer, ip)| {
                out.push(Output::Dark { peer: peer.id });
                let state = PeerState {
                    peer: peer.clone(),
                    tunnel_ip: *ip,
                    last_biscuit: None,
                    epoch: None,
                    pending: None,
                };
                (peer.id, state)
            })
            .collect();
        let t = cfg.timers.clone();
        Self {
            mac1_mine: wire::mac1_key(&cfg.identity.public.id),
            peers,
            biscuits: BiscuitKeys::new(rng),
            biscuits_rotate_at: now + t.biscuit_key_lifetime,
            cookie: CookieSecret::new(rng),
            cookie_rotate_at: now + t.cookie_secret_lifetime,
            limits: RateLimits::new(&t, now),
            load: Load::default(),
            reassembly: Reassembler::default(),
            cfg,
        }
    }

    fn handle(
        &mut self,
        now: Instant,
        input: Input<'_>,
        rng: &mut dyn Entropy,
        out: &mut Vec<Output>,
    ) {
        self.tick(now, rng);
        match input {
            Input::Datagram { path, from, bytes } => {
                if let Err(reason) = self.receive(now, path, from, bytes, rng, out) {
                    out.push(Output::Dropped(reason));
                }
            }
            Input::InstallResult {
                peer,
                epoch_id,
                installed,
            } => self.install_result(&peer, epoch_id, installed, out),
            Input::Handshake { .. } | Input::Tick => {}
        }
    }

    fn deadline(&self) -> Option<Instant> {
        Some(self.biscuits_rotate_at.min(self.cookie_rotate_at))
    }
}
