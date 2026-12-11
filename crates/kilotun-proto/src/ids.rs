//! Identifiers that are not secret.

use std::fmt;

/// A peer's ID: `HASH("kilotun v1 peer id" || mpk || cpk)` (`docs/spec/keys.md`).
///
/// Public: it names a peer in the exchange and keys mac1.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId(pub [u8; 32]);

/// An epoch's ID: the first 8 bytes of `key(ck, "epoch id")` (`docs/spec/exchange.md`, Ack).
///
/// Both ends of an exchange derive the same one; it reveals nothing about the PSK.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EpochId(pub [u8; 8]);

/// The initiator's random session ID, `sidi`, which ties an exchange's messages together.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SessionId(pub [u8; 4]);

fn hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

impl fmt::Display for PeerId {
    /// The first 8 bytes in hex, enough to tell peers apart in a log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(f, &self.0[..8])
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({self})")
    }
}

impl fmt::Display for EpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(f, &self.0)
    }
}

impl fmt::Debug for EpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EpochId({self})")
    }
}
