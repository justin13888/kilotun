//! Every decoder on arbitrary bytes: none may panic, and reassembly stays bounded.
#![no_main]

use std::net::SocketAddr;
use std::time::Instant;

use kilotun_proto::wire::fragment::Reassembler;
use kilotun_proto::wire::{Ack, CookieReply, Datagram, InitConf, InitHello, Payload, RespHello};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = CookieReply::parse(data);
    let _ = InitHello::decode(data);
    let _ = RespHello::decode(data);
    let _ = InitConf::decode(data);
    let _ = Ack::decode(data);
    // The same bytes as a run of datagrams, each prefixed by a length byte, into one reassembler.
    let mut r = Reassembler::default();
    let now = Instant::now();
    let mut rest = data;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len) * 5;
        let (d, tail) = tail.split_at(len.min(tail.len()));
        rest = tail;
        if let Ok(d) = Datagram::parse(d) {
            let _ = d.mac1_ok(&[0; 32]);
            let source = SocketAddr::from(([192, 0, 2, d.header.sidi.0[0]], 1));
            if let Ok(Some(payload)) = r.add(source, &d, now) {
                let _ = InitHello::decode(&payload);
                let _ = RespHello::decode(&payload);
            }
            assert!(r.len() <= kilotun_proto::wire::fragment::REASSEMBLY_SLOTS);
        }
    }
});
