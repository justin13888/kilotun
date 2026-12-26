//! The exchange's cryptographic steps (`docs/spec/exchange.md`), over the chain of
//! `docs/spec/primitives.md`.
//!
//! Each function is one step of one side: it takes what that side holds and the message it
//! received, and returns the message to send and what to hold next. When to send what,
//! retransmission, replay and installing are [`crate::machine`]'s.

use std::fmt;

use crate::crypto::{self, AeadError, TAG_LEN, x25519};
use crate::kem::{Kem, McEliece6688128, MlKem1024, MlKemSeed};
use crate::keys::{Peer, StaticSecretKeys};
use crate::wire::messages::{BISCUIT_LEN, SEALED_ID_LEN};
use crate::wire::{Ack, InitConf, InitHello, RespHello};
use crate::{Entropy, EpochId, PROTOCOL, PeerId, Psk, Secret, SessionId};

/// Why a message didn't advance the exchange. Carries no secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum ExchangeError {
    /// An AEAD tag or sealed field didn't verify.
    #[error("authentication failed")]
    BadAead,
    /// The sealed peer ID names no configured peer.
    #[error("unknown peer")]
    UnknownPeer,
    /// An X25519 public key of low order.
    #[error("low-order X25519 key")]
    LowOrder,
    /// An ML-KEM public key that fails FIPS 203's encapsulation key check.
    #[error("invalid ML-KEM public key")]
    InvalidMlKemKey,
}

impl From<AeadError> for ExchangeError {
    fn from(_: AeadError) -> Self {
        Self::BadAead
    }
}

impl From<x25519::LowOrder> for ExchangeError {
    fn from(_: x25519::LowOrder) -> Self {
        Self::LowOrder
    }
}

const ZERO_NONCE: [u8; 12] = [0; 12];

fn ck0() -> Secret<32> {
    let mut ck = Secret::default();
    *ck.expose_mut() = crypto::hash(&[PROTOCOL.as_bytes()]);
    ck
}

/// A tag sealing nothing, under `key(ck, label)`.
fn tag(ck: &Secret<32>, label: &[u8]) -> [u8; TAG_LEN] {
    let mut out = [0; TAG_LEN];
    crypto::seal(&crypto::key(ck, label), &ZERO_NONCE, &[], &[], &mut out);
    out
}

fn check_tag(ck: &Secret<32>, label: &[u8], got: &[u8; TAG_LEN]) -> Result<(), ExchangeError> {
    Ok(crypto::open(
        &crypto::key(ck, label),
        &ZERO_NONCE,
        got,
        &[],
        &mut [],
    )?)
}

/// The chain up to and including `id`: the steps InitHello's sender and receiver share.
fn hello_chain(
    pid_r: &PeerId,
    sidi: SessionId,
    msg: &InitHello,
    ss1: &Secret<32>,
    ss2: &Secret<32>,
) -> (Secret<32>, Secret<32>) {
    let ck = crypto::mix(&ck0(), label::RESPONDER, &[&pid_r.0]);
    let ck = crypto::mix(
        &ck,
        label::INITIATOR_EPHEMERAL,
        &[&sidi.0, &msg.xpk_e, &*msg.mpk_e],
    );
    let ck = crypto::mix(&ck, label::RESPONDER_MLKEM, &[&*msg.ct1, ss1.expose()]);
    let ck = crypto::mix(&ck, label::RESPONDER_MCELIECE, &[&msg.ct2, ss2.expose()]);
    let id_key = crypto::key(&ck, label::INITIATOR_ID);
    (ck, id_key)
}

/// From R's ephemeral key to `auth`: the steps RespHello's sender and receiver share. `kems`
/// holds `(ct3, ss3)`, `(ct4, ss4)` and `(ct5, ss5)`. Returns the chain ready for `biscuit`.
fn resp_chain(
    ck: &Secret<32>,
    xpk_r: &[u8; 32],
    dh: &Secret<32>,
    kems: [(&[u8], &Secret<32>); 3],
) -> Secret<32> {
    let ck = crypto::mix(ck, label::RESPONDER_EPHEMERAL, &[xpk_r]);
    let mut ck = crypto::mix(&ck, label::EPHEMERAL_DH, &[dh.expose()]);
    let labels = [
        label::EPHEMERAL_MLKEM,
        label::INITIATOR_MLKEM,
        label::INITIATOR_MCELIECE,
    ];
    for (label, (ct, ss)) in labels.into_iter().zip(kems) {
        ck = crypto::mix(&ck, label, &[ct, ss.expose()]);
    }
    ck
}

/// What an exchange gives both ends once it completes.
pub struct Outcome {
    /// The next epoch's PSK.
    pub psk: Psk,
    /// The epoch's public name.
    pub epoch_id: EpochId,
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Outcome({:?})", self.epoch_id)
    }
}

/// From `auth` on: `auth`'s mix, `conf`, and what InitConf's sender and receiver derive.
fn finish(ck: &Secret<32>, auth: &[u8; TAG_LEN]) -> (Secret<32>, [u8; TAG_LEN]) {
    let ck = crypto::mix(ck, label::RESPONDER_AUTH, &[auth]);
    let conf = tag(&ck, label::INITIATOR_CONFIRM);
    (ck, conf)
}

fn outcome(ck: &Secret<32>, conf: &[u8; TAG_LEN]) -> (Secret<32>, Outcome) {
    let ck = crypto::mix(ck, label::INITIATOR_CONFIRM, &[conf]);
    let psk = Psk(crypto::key(&ck, label::PSK));
    let epoch = crypto::key(&ck, label::EPOCH_ID);
    let epoch_id = EpochId(epoch.expose()[..8].try_into().expect("8 bytes"));
    (ck, Outcome { psk, epoch_id })
}

// ---- Initiator ----

/// I's state between sending InitHello and receiving RespHello. Zeroized on drop.
pub struct InitiatorHello {
    sidi: SessionId,
    xsk_e: Secret<32>,
    msk_e: MlKemSeed,
    ck: Secret<32>,
}

impl fmt::Debug for InitiatorHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InitiatorHello({:?})", self.sidi)
    }
}

impl InitiatorHello {
    /// The exchange's session ID.
    pub fn sidi(&self) -> SessionId {
        self.sidi
    }
}

/// I starts an exchange with `r`: a fresh `sidi` and ephemeral keys, and InitHello.
pub fn start(pid_i: &PeerId, r: &Peer, rng: &mut dyn Entropy) -> (InitiatorHello, InitHello) {
    let mut sidi = SessionId([0; 4]);
    rng.fill(&mut sidi.0);
    let (xpk_e, xsk_e) = x25519::generate(rng);
    let (mpk_e, msk_e) = MlKem1024::generate(rng);
    let (ct1, ss1) = MlKem1024::encapsulate(&r.keys.mlkem, rng);
    let (ct2, ss2) = McEliece6688128::encapsulate(&r.keys.mceliece, rng);
    let mut msg = InitHello {
        xpk_e,
        mpk_e,
        ct1,
        ct2,
        id: [0; SEALED_ID_LEN],
    };
    let (ck, id_key) = hello_chain(&r.id, sidi, &msg, &ss1, &ss2);
    crypto::seal(&id_key, &ZERO_NONCE, &pid_i.0, &[], &mut msg.id);
    let ck = crypto::mix(&ck, label::INITIATOR_ID, &[&msg.id]);
    (
        InitiatorHello {
            sidi,
            xsk_e,
            msk_e,
            ck,
        },
        msg,
    )
}

/// I's state between sending InitConf and receiving Ack: the outcome, unacknowledged.
pub struct InitiatorConf {
    /// What the exchange gave; I installs it on Ack.
    pub outcome: Outcome,
    /// InitConf, kept for retransmission.
    pub msg: InitConf,
    ck: Secret<32>,
}

impl fmt::Debug for InitiatorConf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InitiatorConf({:?})", self.outcome.epoch_id)
    }
}

/// I receives RespHello: checks `auth` and derives InitConf and the outcome. The caller drops
/// `hello`, and with it the ephemeral keys, once this succeeds; a forged RespHello leaves the
/// exchange waiting for the real one.
pub fn on_resp_hello(
    hello: &InitiatorHello,
    me: &StaticSecretKeys,
    msg: &RespHello,
) -> Result<InitiatorConf, ExchangeError> {
    let dh = x25519::dh(&hello.xsk_e, &msg.xpk_r)?;
    let ss3 = MlKem1024::decapsulate(&hello.msk_e, &msg.ct3);
    let ss4 = MlKem1024::decapsulate(&me.mlkem, &msg.ct4);
    let ss5 = McEliece6688128::decapsulate(&me.mceliece, &msg.ct5);
    let kems = [
        (&msg.ct3[..], &ss3),
        (&msg.ct4[..], &ss4),
        (&msg.ct5[..], &ss5),
    ];
    let ck = resp_chain(&hello.ck, &msg.xpk_r, &dh, kems);
    let ck = crypto::mix(&ck, label::BISCUIT, &[&msg.biscuit]);
    check_tag(&ck, label::RESPONDER_AUTH, &msg.auth)?;
    let (ck, conf) = finish(&ck, &msg.auth);
    let (ck, outcome) = outcome(&ck, &conf);
    Ok(InitiatorConf {
        outcome,
        msg: InitConf {
            biscuit: msg.biscuit,
            conf,
        },
        ck,
    })
}

/// I receives Ack: whether it is the acknowledgement of this exchange.
pub fn ack_ok(conf: &InitiatorConf, msg: &Ack) -> bool {
    check_tag(&conf.ck, label::ACK, &msg.ack).is_ok()
}

// ---- Responder ----

/// The responder's biscuit keys and counter (`docs/spec/exchange.md`, The biscuit).
pub struct BiscuitKeys {
    current: Secret<32>,
    previous: Option<Secret<32>>,
    next: u64,
}

impl fmt::Debug for BiscuitKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BiscuitKeys(next: {})", self.next)
    }
}

impl BiscuitKeys {
    /// A fresh random key, and the counter at 0.
    pub fn new(rng: &mut dyn Entropy) -> Self {
        let mut current = Secret::default();
        rng.fill(current.expose_mut());
        Self {
            current,
            previous: None,
            next: 0,
        }
    }

    /// Replaces the key, keeping the old one as the previous key.
    pub fn rotate(&mut self, rng: &mut dyn Entropy) {
        let mut fresh = Secret::default();
        rng.fill(fresh.expose_mut());
        self.previous = Some(std::mem::replace(&mut self.current, fresh));
    }

    fn nonce(n: u64) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&n.to_le_bytes());
        nonce
    }

    fn seal(&mut self, pid_i: &PeerId, ck: &Secret<32>, sidi: SessionId) -> [u8; BISCUIT_LEN] {
        let n = self.next;
        self.next += 1;
        let mut plain = Secret::<64>::default();
        plain.expose_mut()[..32].copy_from_slice(&pid_i.0);
        plain.expose_mut()[32..].copy_from_slice(ck.expose());
        let mut out = [0; BISCUIT_LEN];
        out[..8].copy_from_slice(&n.to_le_bytes());
        crypto::seal(
            &self.current,
            &Self::nonce(n),
            plain.expose(),
            &sidi.0,
            &mut out[8..],
        );
        out
    }

    /// Opens a biscuit under the current or the previous key: its number, `pid_I` and `ck`.
    fn open(
        &self,
        biscuit: &[u8; BISCUIT_LEN],
        sidi: SessionId,
    ) -> Result<(u64, PeerId, Secret<32>), ExchangeError> {
        let n = u64::from_le_bytes(biscuit[..8].try_into().expect("8 bytes"));
        let mut plain = Secret::<64>::default();
        let ok = [Some(&self.current), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .any(|k| {
                crypto::open(
                    k,
                    &Self::nonce(n),
                    &biscuit[8..],
                    &sidi.0,
                    plain.expose_mut(),
                )
                .is_ok()
            });
        if !ok {
            return Err(ExchangeError::BadAead);
        }
        let pid = PeerId(plain.expose()[..32].try_into().expect("32 bytes"));
        let mut ck = Secret::default();
        ck.expose_mut().copy_from_slice(&plain.expose()[32..]);
        Ok((n, pid, ck))
    }
}

/// R receives InitHello: checks `mpk_e` before any decapsulation, opens `id`, finds the peer with
/// `peers`, and answers with RespHello, holding nothing. Returns the initiator's peer ID and the reply.
pub fn on_init_hello<'p>(
    pid_r: &PeerId,
    me: &StaticSecretKeys,
    peers: impl Fn(&PeerId) -> Option<&'p Peer>,
    biscuits: &mut BiscuitKeys,
    sidi: SessionId,
    msg: &InitHello,
    rng: &mut dyn Entropy,
) -> Result<(PeerId, RespHello), ExchangeError> {
    if !MlKem1024::is_valid_public_key(&msg.mpk_e) {
        return Err(ExchangeError::InvalidMlKemKey);
    }
    let ss1 = MlKem1024::decapsulate(&me.mlkem, &msg.ct1);
    let ss2 = McEliece6688128::decapsulate(&me.mceliece, &msg.ct2);
    let (ck, id_key) = hello_chain(pid_r, sidi, msg, &ss1, &ss2);
    let mut pid = [0; 32];
    crypto::open(&id_key, &ZERO_NONCE, &msg.id, &[], &mut pid)?;
    let pid_i = PeerId(pid);
    let i = peers(&pid_i).ok_or(ExchangeError::UnknownPeer)?;
    let ck = crypto::mix(&ck, label::INITIATOR_ID, &[&msg.id]);

    let (xpk_r, xsk_r) = x25519::generate(rng);
    let dh = x25519::dh(&xsk_r, &msg.xpk_e)?;
    drop(xsk_r);
    let mpk_e = Box::new(*msg.mpk_e);
    let (ct3, ss3) = MlKem1024::encapsulate(&mpk_e, rng);
    let (ct4, ss4) = MlKem1024::encapsulate(&i.keys.mlkem, rng);
    let (ct5, ss5) = McEliece6688128::encapsulate(&i.keys.mceliece, rng);
    let ck = resp_chain(
        &ck,
        &xpk_r,
        &dh,
        [(&ct3[..], &ss3), (&ct4[..], &ss4), (&ct5[..], &ss5)],
    );
    let biscuit = biscuits.seal(&pid_i, &ck, sidi);
    let ck = crypto::mix(&ck, label::BISCUIT, &[&biscuit]);
    let auth = tag(&ck, label::RESPONDER_AUTH);
    Ok((
        pid_i,
        RespHello {
            xpk_r,
            ct3,
            ct4,
            ct5,
            biscuit,
            auth,
        },
    ))
}

/// What R learns from a valid InitConf. The caller checks `biscuit_number` against replay
/// before installing.
pub struct Confirmed {
    /// The initiator.
    pub pid_i: PeerId,
    /// The biscuit's number.
    pub biscuit_number: u64,
    /// The PSK and epoch.
    pub outcome: Outcome,
    /// The Ack to send.
    pub ack: Ack,
}

impl fmt::Debug for Confirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Confirmed({:?}, {}, {:?})",
            self.pid_i, self.biscuit_number, self.outcome
        )
    }
}

/// R receives InitConf: opens the biscuit, recomputes `auth`, and checks `conf`.
pub fn on_init_conf(
    biscuits: &BiscuitKeys,
    sidi: SessionId,
    msg: &InitConf,
) -> Result<Confirmed, ExchangeError> {
    let (n, pid_i, ck) = biscuits.open(&msg.biscuit, sidi)?;
    let ck = crypto::mix(&ck, label::BISCUIT, &[&msg.biscuit]);
    let auth = tag(&ck, label::RESPONDER_AUTH);
    let (ck, conf) = finish(&ck, &auth);
    if !crypto::tag_eq(&conf, &msg.conf) {
        return Err(ExchangeError::BadAead);
    }
    let (ck, outcome) = outcome(&ck, &conf);
    let ack = Ack {
        ack: tag(&ck, label::ACK),
    };
    Ok(Confirmed {
        pid_i,
        biscuit_number: n,
        outcome,
        ack,
    })
}

/// The labels of the chain's steps, in the order the exchange uses them. Every one is distinct.
pub mod label {
    /// Mixes R's peer ID.
    pub const RESPONDER: &[u8] = b"responder";
    /// Mixes `sidi`, I's ephemeral X25519 and ML-KEM public keys.
    pub const INITIATOR_EPHEMERAL: &[u8] = b"initiator ephemeral";
    /// Mixes `ct1 || ss1`.
    pub const RESPONDER_MLKEM: &[u8] = b"responder mlkem";
    /// Mixes `ct2 || ss2`.
    pub const RESPONDER_MCELIECE: &[u8] = b"responder mceliece";
    /// Keys the sealed `pid_I`, then mixes it.
    pub const INITIATOR_ID: &[u8] = b"initiator id";
    /// Mixes R's ephemeral X25519 public key.
    pub const RESPONDER_EPHEMERAL: &[u8] = b"responder ephemeral";
    /// Mixes the X25519 shared secret.
    pub const EPHEMERAL_DH: &[u8] = b"ephemeral dh";
    /// Mixes `ct3 || ss3`.
    pub const EPHEMERAL_MLKEM: &[u8] = b"ephemeral mlkem";
    /// Mixes `ct4 || ss4`.
    pub const INITIATOR_MLKEM: &[u8] = b"initiator mlkem";
    /// Mixes `ct5 || ss5`.
    pub const INITIATOR_MCELIECE: &[u8] = b"initiator mceliece";
    /// Mixes the biscuit.
    pub const BISCUIT: &[u8] = b"biscuit";
    /// Keys `auth`, then mixes it.
    pub const RESPONDER_AUTH: &[u8] = b"responder auth";
    /// Keys `conf`, then mixes it.
    pub const INITIATOR_CONFIRM: &[u8] = b"initiator confirm";
    /// Derives the PSK.
    pub const PSK: &[u8] = b"psk";
    /// Derives the epoch ID.
    pub const EPOCH_ID: &[u8] = b"epoch id";
    /// Keys `ack`.
    pub const ACK: &[u8] = b"ack";
    /// Prefix of the peer ID hash (`docs/spec/keys.md`).
    pub const PEER_ID: &[u8] = b"kilotun v1 peer id";
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::crypto::tests::TestRng;
    use crate::keys::StaticPublicKeys;

    /// Two hosts' static keys and a third, generated once: McEliece key generation is slow.
    pub(crate) fn hosts() -> &'static [(Peer, StaticSecretKeys); 3] {
        static HOSTS: OnceLock<[(Peer, StaticSecretKeys); 3]> = OnceLock::new();
        HOSTS.get_or_init(|| {
            let mut rng = TestRng(1000);
            std::array::from_fn(|_| {
                let (public, secret): (StaticPublicKeys, _) = StaticSecretKeys::generate(&mut rng);
                (Peer::from(public), secret)
            })
        })
    }

    struct Run {
        hello: InitHello,
        resp: RespHello,
        sidi: SessionId,
        i: Result<InitiatorConf, ExchangeError>,
    }

    fn run(rng: &mut TestRng, biscuits: &mut BiscuitKeys) -> Run {
        let [(i, _), (r, r_sk), _] = hosts();
        let (i_hello, hello) = start(&i.id, r, rng);
        let sidi = i_hello.sidi();
        let lookup = |pid: &PeerId| (pid == &i.id).then_some(i);
        let (pid, resp) =
            on_init_hello(&r.id, r_sk, lookup, biscuits, sidi, &hello, rng).expect("R answers");
        assert_eq!(pid, i.id);
        let i_conf = on_resp_hello(&i_hello, &hosts()[0].1, &resp);
        Run {
            hello,
            resp,
            sidi,
            i: i_conf,
        }
    }

    #[test]
    fn both_ends_derive_the_same_psk_and_epoch() {
        let mut rng = TestRng(1);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let run = run(&mut rng, &mut biscuits);
        let i = run.i.expect("I accepts auth");
        let r = on_init_conf(&biscuits, run.sidi, &i.msg).expect("R accepts conf");
        assert_eq!(i.outcome.psk.0.expose(), r.outcome.psk.0.expose());
        assert_eq!(i.outcome.epoch_id, r.outcome.epoch_id);
        assert_eq!(r.pid_i, hosts()[0].0.id);
        assert_eq!(r.biscuit_number, 0);
        assert!(ack_ok(&i, &r.ack));
        assert!(!ack_ok(&i, &Ack { ack: [0; 16] }));
    }

    #[test]
    fn every_exchange_gives_a_new_psk() {
        let mut rng = TestRng(2);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let a = run(&mut rng, &mut biscuits).i.unwrap();
        let b = run(&mut rng, &mut biscuits).i.unwrap();
        assert_ne!(a.outcome.psk.0.expose(), b.outcome.psk.0.expose());
        assert_ne!(a.outcome.epoch_id, b.outcome.epoch_id);
    }

    #[test]
    fn tampering_with_any_resp_hello_field_fails_at_auth() {
        let mut rng = TestRng(3);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let [(i, i_sk), (r, _), _] = hosts();
        let base = run(&mut rng, &mut biscuits);
        let tampers: [fn(&mut RespHello); 6] = [
            |m| m.xpk_r[0] ^= 1,
            |m| m.ct3[0] ^= 1,
            |m| m.ct4[0] ^= 1,
            |m| m.ct5[0] ^= 1,
            |m| m.biscuit[20] ^= 1,
            |m| m.auth[0] ^= 1,
        ];
        for t in tampers {
            let (hello, msg) = start(&i.id, r, &mut rng);
            let lookup = |pid: &PeerId| (pid == &i.id).then_some(i);
            let (_, mut resp) = on_init_hello(
                &r.id,
                &hosts()[1].1,
                lookup,
                &mut biscuits,
                hello.sidi(),
                &msg,
                &mut rng,
            )
            .unwrap();
            t(&mut resp);
            assert!(on_resp_hello(&hello, i_sk, &resp).is_err());
        }
        assert!(base.i.is_ok());
    }

    #[test]
    fn tampering_with_init_hello_or_init_conf_fails() {
        let mut rng = TestRng(4);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let [(i, _), (r, r_sk), _] = hosts();
        let base = run(&mut rng, &mut biscuits);
        let lookup = |pid: &PeerId| (pid == &i.id).then_some(i);
        let mut h = base.hello.clone();
        h.id[0] ^= 1;
        let res = on_init_hello(&r.id, r_sk, lookup, &mut biscuits, base.sidi, &h, &mut rng);
        assert_eq!(res.map(|_| ()), Err(ExchangeError::BadAead));
        // Changing ct1 changes ss1, so the id key, so id doesn't open.
        let mut h = base.hello.clone();
        h.ct1[0] ^= 1;
        let res = on_init_hello(&r.id, r_sk, lookup, &mut biscuits, base.sidi, &h, &mut rng);
        assert_eq!(res.map(|_| ()), Err(ExchangeError::BadAead));
        // A different sidi changes the chain too.
        let res = on_init_hello(
            &r.id,
            r_sk,
            lookup,
            &mut biscuits,
            SessionId([9; 4]),
            &base.hello,
            &mut rng,
        );
        assert_eq!(res.map(|_| ()), Err(ExchangeError::BadAead));

        let conf = base.i.unwrap().msg;
        let mut c = conf.clone();
        c.conf[0] ^= 1;
        assert_eq!(
            on_init_conf(&biscuits, base.sidi, &c).map(|_| ()),
            Err(ExchangeError::BadAead)
        );
        let mut c = conf.clone();
        c.biscuit[0] ^= 1;
        assert_eq!(
            on_init_conf(&biscuits, base.sidi, &c).map(|_| ()),
            Err(ExchangeError::BadAead)
        );
        assert_eq!(
            on_init_conf(&biscuits, SessionId([9; 4]), &conf).map(|_| ()),
            Err(ExchangeError::BadAead),
            "the biscuit is bound to sidi"
        );
        let _ = base.resp;
    }

    /// An InitHello from I with an `mpk_e` that isn't reduced modulo q, sealed over that key as a
    /// faulty or hostile I would, so nothing else about it is wrong.
    fn hello_with_invalid_mpk_e(rng: &mut TestRng) -> (SessionId, InitHello) {
        let [(i, _), (r, r_sk), _] = hosts();
        let (state, mut hello) = start(&i.id, r, rng);
        hello.mpk_e[..2].fill(0xff);
        let ss1 = MlKem1024::decapsulate(&r_sk.mlkem, &hello.ct1);
        let ss2 = McEliece6688128::decapsulate(&r_sk.mceliece, &hello.ct2);
        let (_, id_key) = hello_chain(&r.id, state.sidi(), &hello, &ss1, &ss2);
        crypto::seal(&id_key, &ZERO_NONCE, &i.id.0, &[], &mut hello.id);
        (state.sidi(), hello)
    }

    #[test]
    fn r_refuses_an_invalid_mpk_e_before_decapsulating() {
        let mut rng = TestRng(8);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let [(i, _), (r, r_sk), _] = hosts();
        let lookup = |pid: &PeerId| (pid == &i.id).then_some(i);
        let (sidi, mut hello) = hello_with_invalid_mpk_e(&mut rng);
        let res = on_init_hello(&r.id, r_sk, lookup, &mut biscuits, sidi, &hello, &mut rng);
        assert_eq!(res.map(|_| ()), Err(ExchangeError::InvalidMlKemKey));
        // Opening `id` needs both decapsulations; an `id` that can't open isn't reached.
        hello.id[0] ^= 1;
        let res = on_init_hello(&r.id, r_sk, lookup, &mut biscuits, sidi, &hello, &mut rng);
        assert_eq!(res.map(|_| ()), Err(ExchangeError::InvalidMlKemKey));
    }

    #[test]
    fn the_responder_counts_an_invalid_mpk_e_as_a_drop_and_sends_nothing() {
        use std::net::SocketAddr;
        use std::time::Instant;

        use crate::machine::{
            Identity, Input, Machine as _, Output, Path, Responder, ResponderConfig, Timers,
        };
        use crate::open_port::DropReason;

        let mut rng = TestRng(9);
        let [(i, _), (r, r_sk), _] = hosts();
        let from = SocketAddr::from(([10, 0, 0, 1], 40001));
        let secret = StaticSecretKeys {
            mlkem: crate::keys::mlkem_seed(r_sk.mlkem.0.expose()),
            mceliece: crate::kem::McElieceSecretKey::from_bytes(Box::new(*r_sk.mceliece.expose())),
        };
        let config = ResponderConfig {
            identity: Identity {
                public: r.clone(),
                secret,
            },
            peers: vec![(i.clone(), from.ip())],
            timers: Timers::default(),
        };
        let now = Instant::now();
        let mut machine = Responder::start(config, now, &mut rng, &mut Vec::new());
        let (sidi, hello) = hello_with_invalid_mpk_e(&mut rng);
        let mut out = Vec::new();
        for bytes in crate::wire::encode(&hello, sidi, &crate::wire::mac1_key(&r.id), None) {
            let input = Input::Datagram {
                path: Path::Tunnel,
                from,
                bytes: &bytes,
            };
            machine.handle(now, input, &mut rng, &mut out);
        }
        assert!(
            matches!(out[..], [Output::Dropped(DropReason::BadAead)]),
            "{out:?}"
        );
    }

    #[test]
    fn r_refuses_an_initiator_it_does_not_know() {
        let mut rng = TestRng(5);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let [(i, _), (r, r_sk), _] = hosts();
        let (_, hello) = start(&i.id, r, &mut rng);
        let res = on_init_hello(
            &r.id,
            r_sk,
            |_| None,
            &mut biscuits,
            SessionId([0; 4]),
            &hello,
            &mut rng,
        );
        assert!(res.is_err());
    }

    #[test]
    fn only_the_holder_of_i_static_keys_can_confirm() {
        // Key-compromise impersonation of I: the attacker holds R's keys and sends InitHello in
        // I's name, but RespHello encapsulates to I's static keys, so it can't derive `conf`.
        let mut rng = TestRng(6);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let [(i, _), (r, r_sk), (_, x_sk)] = hosts();
        let (hello_state, hello) = start(&i.id, r, &mut rng);
        let lookup = |pid: &PeerId| (pid == &i.id).then_some(i);
        let (_, resp) = on_init_hello(
            &r.id,
            r_sk,
            lookup,
            &mut biscuits,
            hello_state.sidi(),
            &hello,
            &mut rng,
        )
        .unwrap();
        assert!(on_resp_hello(&hello_state, x_sk, &resp).is_err());
    }

    #[test]
    fn biscuits_open_under_the_previous_key_but_not_older() {
        let mut rng = TestRng(7);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let run = run(&mut rng, &mut biscuits);
        let conf = run.i.unwrap().msg;
        biscuits.rotate(&mut rng);
        assert!(on_init_conf(&biscuits, run.sidi, &conf).is_ok());
        biscuits.rotate(&mut rng);
        assert!(on_init_conf(&biscuits, run.sidi, &conf).is_err());
    }

    /// The exchange, byte for byte: `docs/spec/test-vectors/exchange.txt`.
    fn vectors() -> String {
        use std::fmt::Write as _;

        use crate::crypto::tests::hex;
        let mut v = String::new();
        let mut line = |k: &str, b: &[u8]| writeln!(v, "{k} = {}", hex(b)).expect("a String");
        line("ck0", ck0().expose());
        let [(i, i_sk), (r, r_sk), _] = hosts();
        for (name, peer, sk) in [("i", i, i_sk), ("r", r, r_sk)] {
            line(&format!("{name}.mlkem_seed"), sk.mlkem.0.expose());
            line(&format!("{name}.mlkem_pk"), &*peer.keys.mlkem);
            line(
                &format!("{name}.mceliece_pk_sha256"),
                &crypto::hash(&[&*peer.keys.mceliece]),
            );
            line(&format!("{name}.mceliece_sk"), sk.mceliece.expose());
            line(&format!("{name}.pid"), &peer.id.0);
        }
        let mut rng = TestRng(1);
        let mut biscuits = BiscuitKeys::new(&mut rng);
        let (state, hello) = start(&i.id, r, &mut rng);
        let sidi = state.sidi();
        let lookup = |pid: &PeerId| (pid == &i.id).then_some(i);
        let (_, resp) =
            on_init_hello(&r.id, r_sk, lookup, &mut biscuits, sidi, &hello, &mut rng).unwrap();
        let conf = on_resp_hello(&state, i_sk, &resp).unwrap();
        let confirmed = on_init_conf(&biscuits, sidi, &conf.msg).unwrap();
        // What only the KEMs give, so the rest can be checked without them.
        line("sidi", &sidi.0);
        line("i.xsk_e", state.xsk_e.expose());
        line("i.msk_e_seed", state.msk_e.0.expose());
        line(
            "dh",
            x25519::dh(&state.xsk_e, &resp.xpk_r).unwrap().expose(),
        );
        let ss = [
            MlKem1024::decapsulate(&r_sk.mlkem, &hello.ct1),
            McEliece6688128::decapsulate(&r_sk.mceliece, &hello.ct2),
            MlKem1024::decapsulate(&state.msk_e, &resp.ct3),
            MlKem1024::decapsulate(&i_sk.mlkem, &resp.ct4),
            McEliece6688128::decapsulate(&i_sk.mceliece, &resp.ct5),
        ];
        for (n, ss) in ss.iter().enumerate() {
            line(&format!("ss{}", n + 1), ss.expose());
        }
        line("biscuit_key", biscuits.current.expose());
        let (to_r, to_i) = (crate::wire::mac1_key(&r.id), crate::wire::mac1_key(&i.id));
        let datagrams = [
            ("init_hello", crate::wire::encode(&hello, sidi, &to_r, None)),
            ("resp_hello", crate::wire::encode(&resp, sidi, &to_i, None)),
            (
                "init_conf",
                crate::wire::encode(&conf.msg, sidi, &to_r, None),
            ),
            (
                "ack",
                crate::wire::encode(&confirmed.ack, sidi, &to_i, None),
            ),
        ];
        for (name, list) in datagrams {
            for (n, d) in list.iter().enumerate() {
                line(&format!("{name}.{n}"), d);
            }
        }
        line("psk", confirmed.outcome.psk.0.expose());
        line("epoch_id", &confirmed.outcome.epoch_id.0);
        v
    }

    #[test]
    fn test_vectors_match_the_code() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/spec/test-vectors/exchange.txt"
        );
        let want = vectors();
        if std::env::var_os("KILOTUN_BLESS").is_some() {
            std::fs::write(path, &want).expect("write the vectors");
        }
        let have = std::fs::read_to_string(path).expect("docs/spec/test-vectors/exchange.txt");
        assert!(have == want, "the code no longer matches the test vectors");
    }
}
