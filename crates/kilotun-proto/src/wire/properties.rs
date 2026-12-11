//! Randomized properties of the codecs, on the deterministic test generator: decoders never
//! panic, encoding round-trips, mac1 catches every flipped bit it covers, and reassembly gives
//! back the message intact whatever the order and duplication.

use std::net::SocketAddr;
use std::time::Instant;

use super::fragment::Reassembler;
use super::{Ack, CookieReply, Datagram, InitConf, InitHello, Payload, RespHello, encode};
use crate::crypto::tests::TestRng;
use crate::{Entropy, SessionId};

const CASES: usize = 2000;

fn below(rng: &mut TestRng, n: usize) -> usize {
    let mut b = [0; 8];
    rng.fill(&mut b);
    usize::try_from(u64::from_le_bytes(b) % n as u64).expect("small")
}

fn bytes(rng: &mut TestRng, len: usize) -> Vec<u8> {
    let mut v = vec![0; len];
    rng.fill(&mut v);
    v
}

#[test]
fn decoders_never_panic_on_any_input() {
    let mut rng = TestRng(1);
    for _ in 0..CASES {
        let len = below(&mut rng, 1300);
        let mut b = bytes(&mut rng, len);
        // Mostly plausible headers, so the checks past the first byte run too.
        if len >= 4 && below(&mut rng, 4) != 0 {
            b[0] = 0x81 + u8::try_from(below(&mut rng, 5)).expect("small");
            b[1] = 1;
            b[2] = u8::try_from(below(&mut rng, 4)).expect("small");
            b[3] = u8::try_from(below(&mut rng, 4)).expect("small");
        }
        if let Ok(d) = Datagram::parse(&b) {
            let _ = d.mac1_ok(&[0; 32]);
            let _ = d.mac2_ok(&[0; 16]);
        }
        let _ = CookieReply::parse(&b);
        let _ = InitConf::decode(&b);
        let _ = Ack::decode(&b);
    }
    for len in [0, 1, 3479, 3480, 3481] {
        let b = bytes(&mut rng, len);
        let _ = InitHello::decode(&b);
        let _ = RespHello::decode(&b);
    }
}

#[test]
fn encoding_round_trips_and_mac1_covers_every_bit_before_it() {
    let mut rng = TestRng(2);
    for _ in 0..CASES / 10 {
        let key: [u8; 32] = bytes(&mut rng, 32).try_into().expect("32");
        let sidi = SessionId(bytes(&mut rng, 4).try_into().expect("4"));
        let msg = InitConf {
            biscuit: bytes(&mut rng, 88).try_into().expect("88"),
            conf: bytes(&mut rng, 16).try_into().expect("16"),
        };
        let datagram = encode(&msg, sidi, &key, None).remove(0);
        let d = Datagram::parse(&datagram).expect("its own encoding parses");
        assert!(d.mac1_ok(&key));
        assert_eq!(d.header.sidi, sidi);
        assert_eq!(InitConf::decode(d.fragment).expect("decodes"), msg);

        // Any bit up to and including mac1 breaks the datagram or its mac1.
        let bit = below(&mut rng, (datagram.len() - 16) * 8);
        let mut flipped = datagram.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        assert!(
            Datagram::parse(&flipped).is_err_and(|_| true)
                || !Datagram::parse(&flipped).is_ok_and(|d| d.mac1_ok(&key))
        );
    }
}

#[test]
fn reassembly_yields_the_message_intact_in_any_order() {
    let mut rng = TestRng(3);
    let source = SocketAddr::from(([192, 0, 2, 1], 1));
    let now = Instant::now();
    for _ in 0..CASES / 20 {
        let payload = bytes(&mut rng, InitHello::LEN);
        let msg = InitHello::decode(&{
            let mut p = payload.clone();
            p[3424..].fill(0);
            p
        })
        .expect("a valid InitHello");
        let sidi = SessionId(bytes(&mut rng, 4).try_into().expect("4"));
        let datagrams = encode(&msg, sidi, &[0; 32], None);
        // Each fragment one to three times, shuffled.
        let mut sends: Vec<&Vec<u8>> = datagrams
            .iter()
            .flat_map(|d| std::iter::repeat_n(d, 1 + below(&mut rng, 3)))
            .collect();
        for i in (1..sends.len()).rev() {
            sends.swap(i, below(&mut rng, i + 1));
        }
        let mut r = Reassembler::default();
        let mut done = Vec::new();
        for d in sends {
            let d = Datagram::parse(d).expect("parses");
            if let Some(p) = r.add(source, &d, now).expect("consistent") {
                done.push(p);
            }
        }
        // Duplicates arriving after completion can complete it again: the machines take
        // repeated messages as retransmissions. Never a mixture, and never nothing.
        assert_ne!(done.len(), 0);
        for p in &done {
            assert_eq!(InitHello::decode(p).expect("decodes"), msg);
        }
    }
}
