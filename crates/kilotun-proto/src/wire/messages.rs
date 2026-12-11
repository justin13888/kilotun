//! Message payloads: one struct per message, fields in wire order (`docs/spec/wire/*.md`).
//!
//! Public keys and ciphertexts are boxed, so a message moves without copying kilobytes.

use crate::kem::{mceliece6688128, mlkem1024, x25519};

/// Size of a sealed peer ID: 32 bytes and a 16-byte tag.
pub const SEALED_ID_LEN: usize = 48;
/// Size of a biscuit: an 8-byte number, then 64 sealed bytes and their tag.
pub const BISCUIT_LEN: usize = 88;
/// Size of an authentication tag carrying no plaintext.
pub const TAG_LEN: usize = 16;
/// `InitHello` and `RespHello` payloads are this size, which is three full fragments.
pub const HELLO_LEN: usize = 3480;

/// I to R (`docs/spec/wire/init-hello.md`). Padded with zeros to [`HELLO_LEN`].
pub struct InitHello {
    /// I's ephemeral X25519 public key.
    pub xpk_e: [u8; x25519::LEN],
    /// I's ephemeral ML-KEM public key.
    pub mpk_e: Box<[u8; mlkem1024::PUBLIC_KEY_LEN]>,
    /// ML-KEM ciphertext to R's static key.
    pub ct1: Box<[u8; mlkem1024::CIPHERTEXT_LEN]>,
    /// Classic McEliece ciphertext to R's static key.
    pub ct2: Box<[u8; mceliece6688128::CIPHERTEXT_LEN]>,
    /// I's peer ID, sealed.
    pub id: [u8; SEALED_ID_LEN],
}

/// R to I (`docs/spec/wire/resp-hello.md`).
pub struct RespHello {
    /// R's ephemeral X25519 public key.
    pub xpk_r: [u8; x25519::LEN],
    /// ML-KEM ciphertext to I's ephemeral key.
    pub ct3: Box<[u8; mlkem1024::CIPHERTEXT_LEN]>,
    /// ML-KEM ciphertext to I's static key.
    pub ct4: Box<[u8; mlkem1024::CIPHERTEXT_LEN]>,
    /// Classic McEliece ciphertext to I's static key.
    pub ct5: Box<[u8; mceliece6688128::CIPHERTEXT_LEN]>,
    /// R's sealed state.
    pub biscuit: [u8; BISCUIT_LEN],
    /// R's authentication tag.
    pub auth: [u8; TAG_LEN],
}

/// I to R (`docs/spec/wire/init-conf.md`).
pub struct InitConf {
    /// The biscuit from `RespHello`, byte for byte.
    pub biscuit: [u8; BISCUIT_LEN],
    /// I's confirmation tag.
    pub conf: [u8; TAG_LEN],
}

/// R to I (`docs/spec/wire/ack.md`).
pub struct Ack {
    /// R's acknowledgement tag.
    pub ack: [u8; TAG_LEN],
}

/// R to I, in place of a reply (`docs/spec/wire/cookie-reply.md`). Has no mac1 or mac2.
pub struct CookieReply {
    /// Random XAEAD nonce.
    pub nonce: [u8; 24],
    /// The cookie, sealed: 16 bytes and a 16-byte tag.
    pub sealed_cookie: [u8; 32],
}
