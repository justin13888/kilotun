//! The responder on arbitrary datagrams, on both paths. Half the inputs get a correct mac1, so
//! the fuzzer reaches reassembly, decoding and decapsulation, not just the MAC check. Whatever
//! arrives, the responder must not panic, and nothing unauthenticated may install a PSK.
#![no_main]

use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use kilotun_proto::keys::{Peer, StaticSecretKeys};
use kilotun_proto::machine::{
    Identity, Input, Machine, Output, Path, Responder, ResponderConfig, Timers,
};
use kilotun_proto::{Entropy, crypto, wire};
use libfuzzer_sys::fuzz_target;

/// Not random: deterministic, so crashes reproduce. Never used for anything secret.
struct Counter(u64);

impl Entropy for Counter {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            self.0 += 1;
            let block = crypto::hash(&[b"fuzz", &self.0.to_le_bytes()]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

struct State {
    responder: Responder,
    mac1: [u8; 32],
    start: Instant,
    rng: Counter,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        let mut rng = Counter(0);
        let (r_pub, r_sk) = StaticSecretKeys::generate(&mut rng);
        let (i_pub, _) = StaticSecretKeys::generate(&mut rng);
        let r = Peer::from(r_pub);
        let mac1 = wire::mac1_key(&r.id);
        let config = ResponderConfig {
            identity: Identity { public: r, secret: r_sk },
            peers: vec![(Peer::from(i_pub), [10, 0, 0, 1].into())],
            timers: Timers::default(),
        };
        let start = Instant::now();
        let responder = Responder::start(config, start, &mut rng, &mut Vec::new());
        Mutex::new(State { responder, mac1, start, rng })
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, bytes)) = data.split_first() else { return };
    let mut bytes = bytes.to_vec();
    if control & 1 == 1 && bytes.len() >= 32 {
        let end = bytes.len() - 32;
        let mac = crypto::mac(&state().lock().unwrap().mac1, &bytes[..end]);
        bytes[end..end + 16].copy_from_slice(&mac);
    }
    let path = if control & 2 == 0 { Path::Tunnel } else { Path::Recovery };
    let from: SocketAddr = if path == Path::Tunnel { ([10, 0, 0, 1], 40000) } else { ([192, 0, 2, 1], 40000) }.into();
    let mut s = state().lock().unwrap();
    let now = s.start + Duration::from_millis(u64::from(control >> 2) * 100);
    let State { responder, rng, .. } = &mut *s;
    let mut out = Vec::new();
    responder.handle(now, Input::Datagram { path, from, bytes: &bytes }, rng, &mut out);
    for o in out {
        match o {
            Output::Install { .. } => panic!("installed a PSK from fuzzed input"),
            Output::Send { datagram, .. } => assert!(datagram.len() <= bytes.len().max(64)),
            _ => {}
        }
    }
});
