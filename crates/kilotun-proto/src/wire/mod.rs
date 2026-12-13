//! Datagrams: the envelope, fragments and each message's payload (`docs/spec/datagrams.md`, `docs/spec/exchange.md`).
//!
//! Sending: [`encode`] splits a payload into datagrams and adds each one's header, mac1 and mac2.
//! Receiving: [`Datagram::parse`] checks a datagram's length and header, [`Datagram::mac1_ok`]
//! and [`Datagram::mac2_ok`] its MACs, and [`fragment::Reassembler`] puts payloads back
//! together, in that order (`docs/spec/datagrams.md`, Fragments).

pub mod fragment;
pub mod messages;
#[cfg(test)]
mod properties;

use crate::crypto::{self, MAC_LEN};
use crate::{SessionId, VERSION};

pub use messages::{Ack, InitConf, InitHello, RespHello};

/// The largest datagram kilotun sends.
pub const MAX_DATAGRAM: usize = 1200;
/// Header: type, version, index, count and `sidi`.
pub const HEADER_LEN: usize = 8;
/// Payload bytes one datagram carries: `MAX_DATAGRAM - HEADER_LEN - 2 * MAC_LEN`.
pub const FRAGMENT_LEN: usize = MAX_DATAGRAM - HEADER_LEN - 2 * MAC_LEN;
/// The most fragments any message has.
pub const MAX_FRAGMENTS: u8 = 3;
/// A cookie reply's size.
pub const COOKIE_REPLY_LEN: usize = 64;

/// The first byte of a kilotun datagram. WireGuard's are 1 to 4, so one port could carry both.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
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

impl MessageType {
    /// The payload length of a message of this type; `None` for a cookie reply, which has none.
    pub const fn payload_len(self) -> Option<usize> {
        match self {
            Self::InitHello => Some(InitHello::LEN),
            Self::RespHello => Some(RespHello::LEN),
            Self::InitConf => Some(InitConf::LEN),
            Self::Ack => Some(Ack::LEN),
            Self::CookieReply => None,
        }
    }

    /// How many fragments a message of this type has.
    pub const fn fragments(self) -> u8 {
        match self.payload_len() {
            #[expect(clippy::cast_possible_truncation, reason = "at most MAX_FRAGMENTS")]
            Some(len) => len.div_ceil(FRAGMENT_LEN) as u8,
            None => 1,
        }
    }
}

impl TryFrom<u8> for MessageType {
    type Error = WireError;

    fn try_from(b: u8) -> Result<Self, WireError> {
        Ok(match b {
            0x81 => Self::InitHello,
            0x82 => Self::RespHello,
            0x83 => Self::InitConf,
            0x84 => Self::Ack,
            0x85 => Self::CookieReply,
            _ => return Err(WireError::UnknownType),
        })
    }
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

impl Header {
    fn encode(self) -> [u8; HEADER_LEN] {
        let s = self.sidi.0;
        [
            self.kind as u8,
            VERSION,
            self.index,
            self.count,
            s[0],
            s[1],
            s[2],
            s[3],
        ]
    }
}

/// A message's payload, as one type per message.
///
/// The envelope (header, fragments, mac1 and mac2) is the same for every message and is added by
/// [`encode`]; a `Payload` is only the bytes the spec's layout table lists.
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

/// The key mac1 is computed with for datagrams to `pid`: `KEYHASH("kilotun v1 mac1" || pid)`.
pub fn mac1_key(pid: &crate::PeerId) -> [u8; 32] {
    crypto::keyhash(&[crate::open_port::MAC1_LABEL, &pid.0])
}

/// The datagrams carrying `payload`: one per fragment, each with its header, mac1 under
/// `mac1_key`, and mac2 under `cookie`, or zeros without one.
pub fn encode<P: Payload>(
    payload: &P,
    sidi: SessionId,
    mac1_key: &[u8; 32],
    cookie: Option<&[u8; MAC_LEN]>,
) -> Vec<Vec<u8>> {
    let mut bytes = vec![0; P::LEN];
    payload.encode(&mut bytes);
    let count = P::KIND.fragments();
    bytes
        .chunks(FRAGMENT_LEN)
        .zip(0..)
        .map(|(chunk, index)| {
            let header = Header {
                kind: P::KIND,
                index,
                count,
                sidi,
            };
            let mut d = Vec::with_capacity(HEADER_LEN + chunk.len() + 2 * MAC_LEN);
            d.extend_from_slice(&header.encode());
            d.extend_from_slice(chunk);
            let mac1 = crypto::mac(mac1_key, &d);
            d.extend_from_slice(&mac1);
            let mac2 = cookie.map_or([0; MAC_LEN], |c| crypto::mac(c, &d));
            d.extend_from_slice(&mac2);
            d
        })
        .collect()
}

/// One received datagram other than a cookie reply, its length and header checked.
#[derive(Clone, Copy, Debug)]
pub struct Datagram<'a> {
    /// Its header.
    pub header: Header,
    /// Its share of the payload.
    pub fragment: &'a [u8],
    bytes: &'a [u8],
}

impl<'a> Datagram<'a> {
    /// Checks length, type, version, and that `index`, `count` and the fragment's length fit the
    /// type. Cookie replies are refused here: [`CookieReply::parse`] reads them.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, WireError> {
        if bytes.len() < HEADER_LEN + 2 * MAC_LEN || bytes.len() > MAX_DATAGRAM {
            return Err(WireError::BadLength);
        }
        let kind = MessageType::try_from(bytes[0])?;
        if bytes[1] != VERSION {
            return Err(WireError::BadVersion);
        }
        let Some(len) = kind.payload_len() else {
            return Err(WireError::UnknownType);
        };
        let (index, count) = (bytes[2], bytes[3]);
        if count != kind.fragments() || index >= count {
            return Err(WireError::BadFragment);
        }
        let start = usize::from(index) * FRAGMENT_LEN;
        let expected = (len - start).min(FRAGMENT_LEN);
        let fragment = &bytes[HEADER_LEN..bytes.len() - 2 * MAC_LEN];
        if fragment.len() != expected {
            return Err(WireError::BadLength);
        }
        let sidi = SessionId(bytes[4..8].try_into().expect("4 bytes"));
        Ok(Self {
            header: Header {
                kind,
                index,
                count,
                sidi,
            },
            fragment,
            bytes,
        })
    }

    /// The datagram's mac1, which the cookie reply's associated data is.
    pub fn mac1(&self) -> [u8; MAC_LEN] {
        let n = self.bytes.len();
        self.bytes[n - 2 * MAC_LEN..n - MAC_LEN]
            .try_into()
            .expect("16 bytes")
    }

    /// Whether mac1 is right under `key`. Constant time.
    pub fn mac1_ok(&self, key: &[u8; 32]) -> bool {
        let n = self.bytes.len();
        crypto::tag_eq(
            &crypto::mac(key, &self.bytes[..n - 2 * MAC_LEN]),
            &self.mac1(),
        )
    }

    /// Whether mac2 is right for `cookie`. Constant time.
    pub fn mac2_ok(&self, cookie: &[u8; MAC_LEN]) -> bool {
        let n = self.bytes.len();
        let mac2: [u8; MAC_LEN] = self.bytes[n - MAC_LEN..].try_into().expect("16 bytes");
        crypto::tag_eq(&crypto::mac(cookie, &self.bytes[..n - MAC_LEN]), &mac2)
    }
}

/// R to I, in place of a reply (`docs/spec/open-port.md`, Cookies). Has no mac1 or mac2.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CookieReply {
    /// The triggering datagram's `sidi`.
    pub sidi: SessionId,
    /// Random XAEAD nonce.
    pub nonce: [u8; 24],
    /// The cookie, sealed: 16 bytes and a 16-byte tag.
    pub sealed_cookie: [u8; 32],
}

impl CookieReply {
    /// The 64-byte datagram.
    pub fn encode(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut d = [0; COOKIE_REPLY_LEN];
        d[0] = MessageType::CookieReply as u8;
        d[1] = VERSION;
        d[4..8].copy_from_slice(&self.sidi.0);
        d[8..32].copy_from_slice(&self.nonce);
        d[32..].copy_from_slice(&self.sealed_cookie);
        d
    }

    /// Reads a cookie reply, checking its length, type, version and zero bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let d: &[u8; COOKIE_REPLY_LEN] = bytes.try_into().map_err(|_| WireError::BadLength)?;
        if MessageType::try_from(d[0])? != MessageType::CookieReply {
            return Err(WireError::UnknownType);
        }
        if d[1] != VERSION {
            return Err(WireError::BadVersion);
        }
        if d[2] != 0 || d[3] != 0 {
            return Err(WireError::BadPadding);
        }
        Ok(Self {
            sidi: SessionId(d[4..8].try_into().expect("4 bytes")),
            nonce: d[8..32].try_into().expect("24 bytes"),
            sealed_cookie: d[32..].try_into().expect("32 bytes"),
        })
    }
}

// No amplification (`docs/spec/open-port.md`): every reply is no larger than its trigger. A cookie
// reply answers one InitHello or InitConf datagram, the smaller being InitConf's.
const _: () = {
    assert!(messages::RespHello::LEN <= messages::InitHello::LEN);
    assert!(messages::Ack::LEN <= messages::InitConf::LEN);
    assert!(COOKIE_REPLY_LEN <= HEADER_LEN + messages::InitConf::LEN + 2 * crate::crypto::MAC_LEN);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_spec() {
        assert_eq!(FRAGMENT_LEN, 1160);
        assert_eq!(MessageType::InitHello.fragments(), 3);
        assert_eq!(MessageType::RespHello.fragments(), 3);
        assert_eq!(MessageType::InitConf.fragments(), 1);
        assert_eq!(MessageType::Ack.fragments(), 1);
        // docs/spec/datagrams.md, Messages: datagram bytes.
        let key = [0; 32];
        let conf = InitConf {
            biscuit: [0; 88],
            conf: [0; 16],
        };
        assert_eq!(encode(&conf, SessionId([0; 4]), &key, None)[0].len(), 144);
        assert_eq!(
            encode(&Ack { ack: [0; 16] }, SessionId([0; 4]), &key, None)[0].len(),
            56
        );
    }

    #[test]
    fn datagrams_parse_and_check_their_macs() {
        let key = [7; 32];
        let cookie = [9; 16];
        let conf = InitConf {
            biscuit: [1; 88],
            conf: [2; 16],
        };
        let d = &encode(&conf, SessionId([1, 2, 3, 4]), &key, Some(&cookie))[0];
        let p = Datagram::parse(d).unwrap();
        assert_eq!(p.header.kind, MessageType::InitConf);
        assert_eq!(p.header.sidi, SessionId([1, 2, 3, 4]));
        assert!(p.mac1_ok(&key));
        assert!(!p.mac1_ok(&[8; 32]));
        assert!(p.mac2_ok(&cookie));
        assert!(!p.mac2_ok(&[0; 16]));
        let mut bad = d.clone();
        bad[20] ^= 1;
        assert!(!Datagram::parse(&bad).unwrap().mac1_ok(&key));
    }

    #[test]
    fn malformed_headers_are_refused() {
        let key = [0; 32];
        let d = encode(&Ack { ack: [0; 16] }, SessionId([0; 4]), &key, None).remove(0);
        let with = |i: usize, b: u8| {
            let mut x = d.clone();
            x[i] = b;
            Datagram::parse(&x).map(|_| ())
        };
        assert_eq!(with(0, 0x01), Err(WireError::UnknownType));
        assert_eq!(with(0, 0x85), Err(WireError::UnknownType));
        assert_eq!(with(1, 2), Err(WireError::BadVersion));
        assert_eq!(with(2, 1), Err(WireError::BadFragment));
        assert_eq!(with(3, 2), Err(WireError::BadFragment));
        assert_eq!(
            Datagram::parse(&d[..d.len() - 1]).map(|_| ()),
            Err(WireError::BadLength)
        );
        assert_eq!(
            Datagram::parse(&[0x84; 1201]).map(|_| ()),
            Err(WireError::BadLength)
        );
    }

    #[test]
    fn cookie_reply_round_trips() {
        let c = CookieReply {
            sidi: SessionId([1; 4]),
            nonce: [2; 24],
            sealed_cookie: [3; 32],
        };
        let d = c.encode();
        assert_eq!(CookieReply::parse(&d).unwrap(), c);
        let mut bad = d;
        bad[2] = 1;
        assert_eq!(CookieReply::parse(&bad), Err(WireError::BadPadding));
    }
}
