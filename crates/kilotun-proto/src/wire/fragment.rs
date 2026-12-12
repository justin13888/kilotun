//! Putting messages back together from their fragments (`docs/spec/wire/README.md`, Fragments).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{Datagram, FRAGMENT_LEN, MessageType};
use crate::SessionId;

/// How long an incomplete message may wait for its other fragments.
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
/// How many messages may be in reassembly at once, from all sources.
pub const REASSEMBLY_SLOTS: usize = 64;

/// What a message being reassembled is keyed by.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ReassemblyKey {
    /// Where the fragments came from.
    pub source: SocketAddr,
    /// The message type.
    pub kind: MessageType,
    /// The initiator's session ID.
    pub sidi: SessionId,
}

/// The fragment contradicted an earlier one of the same message, so the message was dropped.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("inconsistent fragments")]
pub struct Inconsistent;

struct Slot {
    started: Instant,
    count: u8,
    have: u8,
    payload: Vec<u8>,
}

/// Messages in reassembly: at most one per source address and type, and [`REASSEMBLY_SLOTS`]
/// in all. Fragments must have passed every check before mac2's; nothing here is cryptographic.
#[derive(Default)]
pub struct Reassembler {
    slots: HashMap<(SocketAddr, MessageType), (SessionId, Slot)>,
}

impl Reassembler {
    /// Adds a fragment from `source`. Returns the whole payload once every fragment is in.
    pub fn add(
        &mut self,
        source: SocketAddr,
        d: &Datagram<'_>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, Inconsistent> {
        let h = d.header;
        let len = h
            .kind
            .payload_len()
            .expect("Datagram::parse refuses cookie replies");
        if h.count == 1 {
            return Ok(Some(d.fragment.to_vec()));
        }
        self.expire(now);
        let at = (source, h.kind);
        // A new sidi from the same source replaces the message it was reassembling.
        if self.slots.get(&at).is_some_and(|(sidi, _)| *sidi != h.sidi) {
            self.slots.remove(&at);
        }
        if !self.slots.contains_key(&at) && self.slots.len() >= REASSEMBLY_SLOTS {
            let oldest = self
                .slots
                .iter()
                .min_by_key(|(_, (_, s))| s.started)
                .map(|(k, _)| *k);
            self.slots.remove(&oldest.expect("full, so not empty"));
        }
        let (_, slot) = self.slots.entry(at).or_insert_with(|| {
            (
                h.sidi,
                Slot {
                    started: now,
                    count: h.count,
                    have: 0,
                    payload: vec![0; len],
                },
            )
        });
        if slot.count != h.count {
            self.slots.remove(&at);
            return Err(Inconsistent);
        }
        let bit = 1 << h.index;
        if slot.have & bit == 0 {
            let start = usize::from(h.index) * FRAGMENT_LEN;
            slot.payload[start..start + d.fragment.len()].copy_from_slice(d.fragment);
            slot.have |= bit;
        }
        if slot.have.count_ones() == u32::from(slot.count) {
            let (_, slot) = self.slots.remove(&at).expect("present");
            return Ok(Some(slot.payload));
        }
        Ok(None)
    }

    /// Drops every message waiting longer than [`REASSEMBLY_TIMEOUT`].
    pub fn expire(&mut self, now: Instant) {
        self.slots
            .retain(|_, (_, s)| now.duration_since(s.started) < REASSEMBLY_TIMEOUT);
    }

    /// Messages in reassembly.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{InitHello, encode};

    fn hello_datagrams(sidi: u8) -> Vec<Vec<u8>> {
        let m = InitHello {
            xpk_e: [1; 32],
            mpk_e: Box::new([2; 1568]),
            ct1: Box::new([3; 1568]),
            ct2: [4; 208],
            id: [sidi; 48],
        };
        encode(&m, SessionId([sidi; 4]), &[0; 32], None)
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn any_order_and_duplicates_reassemble() {
        let ds = hello_datagrams(1);
        let whole: Vec<u8> = ds
            .iter()
            .flat_map(|d| d[8..d.len() - 32].to_vec())
            .collect();
        let mut r = Reassembler::default();
        let now = Instant::now();
        for i in [2, 0, 2, 0] {
            assert_eq!(
                r.add(addr(1), &Datagram::parse(&ds[i]).unwrap(), now),
                Ok(None)
            );
        }
        let out = r
            .add(addr(1), &Datagram::parse(&ds[1]).unwrap(), now)
            .unwrap();
        assert_eq!(out, Some(whole));
        assert!(r.is_empty());
    }

    #[test]
    fn incomplete_messages_expire() {
        let ds = hello_datagrams(1);
        let mut r = Reassembler::default();
        let now = Instant::now();
        r.add(addr(1), &Datagram::parse(&ds[0]).unwrap(), now)
            .unwrap();
        r.expire(now + REASSEMBLY_TIMEOUT);
        assert!(r.is_empty());
    }

    #[test]
    fn slots_are_bounded() {
        let ds = hello_datagrams(1);
        let mut r = Reassembler::default();
        let now = Instant::now();
        for port in 0..=u16::try_from(REASSEMBLY_SLOTS).unwrap() {
            let at = now + Duration::from_millis(port.into());
            r.add(addr(port), &Datagram::parse(&ds[0]).unwrap(), at)
                .unwrap();
        }
        assert_eq!(r.len(), REASSEMBLY_SLOTS);
    }

    #[test]
    fn a_new_session_replaces_the_old_one_from_the_same_source() {
        let (a, b) = (hello_datagrams(1), hello_datagrams(2));
        let mut r = Reassembler::default();
        let now = Instant::now();
        r.add(addr(1), &Datagram::parse(&a[0]).unwrap(), now)
            .unwrap();
        r.add(addr(1), &Datagram::parse(&b[0]).unwrap(), now)
            .unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(
            r.add(addr(1), &Datagram::parse(&b[1]).unwrap(), now),
            Ok(None)
        );
        assert!(
            r.add(addr(1), &Datagram::parse(&b[2]).unwrap(), now)
                .unwrap()
                .is_some()
        );
    }
}
