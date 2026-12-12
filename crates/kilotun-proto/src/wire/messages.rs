//! Message payloads: one struct per message, fields in wire order (`docs/spec/exchange.md`).
//!
//! Public keys and ciphertexts are boxed, so a message moves without copying kilobytes.

use super::{MessageType, Payload, WireError};
use crate::kem::{mceliece6688128, mlkem1024};

/// X25519 public keys.
pub const X25519_LEN: usize = 32;
/// Size of a sealed peer ID: 32 bytes and a 16-byte tag.
pub const SEALED_ID_LEN: usize = 48;
/// Size of a biscuit: an 8-byte number, then 64 sealed bytes and their tag.
pub const BISCUIT_LEN: usize = 88;
/// Size of an authentication tag carrying no plaintext.
pub const TAG_LEN: usize = 16;
/// `InitHello` and `RespHello` payloads are this size, which is three full fragments.
pub const HELLO_LEN: usize = 3480;

const ML: usize = mlkem1024::CIPHERTEXT_LEN;
const CM: usize = mceliece6688128::CIPHERTEXT_LEN;

/// I to R (`docs/spec/exchange.md`, InitHello). Padded with zeros to [`HELLO_LEN`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InitHello {
    /// I's ephemeral X25519 public key.
    pub xpk_e: [u8; X25519_LEN],
    /// I's ephemeral ML-KEM public key.
    pub mpk_e: Box<[u8; mlkem1024::PUBLIC_KEY_LEN]>,
    /// ML-KEM ciphertext to R's static key.
    pub ct1: Box<[u8; ML]>,
    /// Classic McEliece ciphertext to R's static key.
    pub ct2: [u8; CM],
    /// I's peer ID, sealed.
    pub id: [u8; SEALED_ID_LEN],
}

/// R to I (`docs/spec/exchange.md`, RespHello).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RespHello {
    /// R's ephemeral X25519 public key.
    pub xpk_r: [u8; X25519_LEN],
    /// ML-KEM ciphertext to I's ephemeral key.
    pub ct3: Box<[u8; ML]>,
    /// ML-KEM ciphertext to I's static key.
    pub ct4: Box<[u8; ML]>,
    /// Classic McEliece ciphertext to I's static key.
    pub ct5: [u8; CM],
    /// R's sealed state.
    pub biscuit: [u8; BISCUIT_LEN],
    /// R's authentication tag.
    pub auth: [u8; TAG_LEN],
}

/// I to R (`docs/spec/exchange.md`, InitConf).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InitConf {
    /// The biscuit from `RespHello`, byte for byte.
    pub biscuit: [u8; BISCUIT_LEN],
    /// I's confirmation tag.
    pub conf: [u8; TAG_LEN],
}

/// R to I (`docs/spec/exchange.md`, Ack).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ack {
    /// R's acknowledgement tag.
    pub ack: [u8; TAG_LEN],
}

/// Reads consecutive fixed-size fields.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, rest) = self.0.split_at(N);
        self.0 = rest;
        head.try_into().expect("split at N")
    }

    fn boxed<const N: usize>(&mut self) -> Box<[u8; N]> {
        let (head, rest) = self.0.split_at(N);
        self.0 = rest;
        Box::new(head.try_into().expect("split at N"))
    }
}

/// Writes consecutive fields.
struct Writer<'a>(&'a mut [u8]);

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let (head, rest) = std::mem::take(&mut self.0).split_at_mut(bytes.len());
        head.copy_from_slice(bytes);
        self.0 = rest;
    }
}

fn exact(bytes: &[u8], len: usize) -> Result<Reader<'_>, WireError> {
    if bytes.len() == len {
        Ok(Reader(bytes))
    } else {
        Err(WireError::BadLength)
    }
}

impl Payload for InitHello {
    const KIND: MessageType = MessageType::InitHello;
    const LEN: usize = HELLO_LEN;

    fn encode(&self, out: &mut [u8]) {
        let mut w = Writer(out);
        w.put(&self.xpk_e);
        w.put(&*self.mpk_e);
        w.put(&*self.ct1);
        w.put(&self.ct2);
        w.put(&self.id);
        w.0.fill(0);
    }

    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = exact(bytes, Self::LEN)?;
        let msg = Self {
            xpk_e: r.take(),
            mpk_e: r.boxed(),
            ct1: r.boxed(),
            ct2: r.take(),
            id: r.take(),
        };
        if r.0.iter().any(|&b| b != 0) {
            return Err(WireError::BadPadding);
        }
        Ok(msg)
    }
}

impl Payload for RespHello {
    const KIND: MessageType = MessageType::RespHello;
    const LEN: usize = HELLO_LEN;

    fn encode(&self, out: &mut [u8]) {
        let mut w = Writer(out);
        w.put(&self.xpk_r);
        w.put(&*self.ct3);
        w.put(&*self.ct4);
        w.put(&self.ct5);
        w.put(&self.biscuit);
        w.put(&self.auth);
    }

    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = exact(bytes, Self::LEN)?;
        Ok(Self {
            xpk_r: r.take(),
            ct3: r.boxed(),
            ct4: r.boxed(),
            ct5: r.take(),
            biscuit: r.take(),
            auth: r.take(),
        })
    }
}

impl Payload for InitConf {
    const KIND: MessageType = MessageType::InitConf;
    const LEN: usize = BISCUIT_LEN + TAG_LEN;

    fn encode(&self, out: &mut [u8]) {
        let mut w = Writer(out);
        w.put(&self.biscuit);
        w.put(&self.conf);
    }

    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = exact(bytes, Self::LEN)?;
        Ok(Self {
            biscuit: r.take(),
            conf: r.take(),
        })
    }
}

impl Payload for Ack {
    const KIND: MessageType = MessageType::Ack;
    const LEN: usize = TAG_LEN;

    fn encode(&self, out: &mut [u8]) {
        out.copy_from_slice(&self.ack);
    }

    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = exact(bytes, Self::LEN)?;
        Ok(Self { ack: r.take() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_the_spec() {
        // docs/spec/exchange.md, InitHello: fields end at 3424, then 56 bytes of padding.
        assert_eq!(
            X25519_LEN + mlkem1024::PUBLIC_KEY_LEN + ML + CM + SEALED_ID_LEN,
            3424
        );
        // docs/spec/exchange.md, RespHello: no padding.
        assert_eq!(X25519_LEN + 2 * ML + CM + BISCUIT_LEN + TAG_LEN, HELLO_LEN);
        assert_eq!(InitConf::LEN, 104);
        assert_eq!(HELLO_LEN, 3 * super::super::FRAGMENT_LEN);
    }

    fn hello() -> InitHello {
        InitHello {
            xpk_e: [1; 32],
            mpk_e: Box::new([2; 1568]),
            ct1: Box::new([3; 1568]),
            ct2: [4; 208],
            id: [5; 48],
        }
    }

    #[test]
    fn init_hello_round_trips_and_checks_padding() {
        let mut buf = vec![0xff; HELLO_LEN];
        hello().encode(&mut buf);
        assert_eq!(InitHello::decode(&buf).unwrap(), hello());
        buf[HELLO_LEN - 1] = 1;
        assert_eq!(InitHello::decode(&buf), Err(WireError::BadPadding));
        assert_eq!(InitHello::decode(&buf[1..]), Err(WireError::BadLength));
    }

    #[test]
    fn short_messages_round_trip() {
        let conf = InitConf {
            biscuit: [7; 88],
            conf: [8; 16],
        };
        let mut buf = [0; 104];
        conf.encode(&mut buf);
        assert_eq!(InitConf::decode(&buf).unwrap(), conf);
        let ack = Ack { ack: [9; 16] };
        let mut buf = [0; 16];
        ack.encode(&mut buf);
        assert_eq!(Ack::decode(&buf).unwrap(), ack);
    }
}
