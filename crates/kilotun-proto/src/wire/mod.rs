//! Datagrams: the envelope, fragments and each message's payload (`docs/spec/wire/`).

pub mod fragment;
pub mod messages;

use crate::SessionId;

pub use messages::{Ack, CookieReply, InitConf, InitHello, RespHello};

/// The largest datagram kilotun sends.
pub const MAX_DATAGRAM: usize = 1200;
/// Header: type, version, index, count and `sidi`.
pub const HEADER_LEN: usize = 8;
/// mac1 and mac2 are 16 bytes each.
pub const MAC_LEN: usize = 16;
/// Payload bytes one datagram carries: `MAX_DATAGRAM - HEADER_LEN - 2 * MAC_LEN`.
pub const FRAGMENT_LEN: usize = MAX_DATAGRAM - HEADER_LEN - 2 * MAC_LEN;
/// The most fragments any message has.
pub const MAX_FRAGMENTS: u8 = 3;

/// The first byte of a kilotun datagram. WireGuard's are 1 to 4, so one port carries both.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum MessageType {
    /// I to R: the first message.
    InitHello = 0x81,
    /// R to I: the reply.
    RespHello = 0x82,
    /// I to R: the confirmation.
    InitConf = 0x83,
    /// R to I: the acknowledgement.
    Ack = 0x84,
    /// R to I: a cookie in place of a reply.
    CookieReply = 0x85,
}

/// The 8-byte header every datagram starts with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    /// What the message is.
    pub kind: MessageType,
    /// This fragment's position, from 0.
    pub index: u8,
    /// How many fragments the message has.
    pub count: u8,
    /// The initiator's session ID.
    pub sidi: SessionId,
}

/// A message's payload, as one type per message.
///
/// The envelope (header, fragments, mac1 and mac2) is the same for every message and is added by
/// [`fragment`]; a `Payload` is only the bytes the spec's layout table lists.
pub trait Payload: Sized {
    /// The type byte.
    const KIND: MessageType;
    /// Exact payload size in bytes.
    const LEN: usize;

    /// Writes the payload into `out`, which is exactly [`Self::LEN`] bytes.
    fn encode(&self, out: &mut [u8]);

    /// Reads a payload of exactly [`Self::LEN`] bytes, checking every fixed field (padding).
    fn decode(bytes: &[u8]) -> Result<Self, WireError>;
}

/// Why a datagram or message was rejected. Each maps to one drop reason the health socket counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum WireError {
    /// Too short, too long, or a length the type doesn't allow.
    #[error("bad length")]
    BadLength,
    /// The first byte is no kilotun type.
    #[error("unknown message type")]
    UnknownType,
    /// A version this implementation doesn't speak.
    #[error("unsupported version")]
    BadVersion,
    /// `index` or `count` out of range for the type.
    #[error("bad fragment header")]
    BadFragment,
    /// Padding that isn't all zeros.
    #[error("nonzero padding")]
    BadPadding,
}
