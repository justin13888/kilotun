//! The KDF chain and the exchange's steps (`docs/spec/exchange.md`, `docs/spec/primitives.md`).
//!
//! These are the cryptographic steps only: given the keys and a message, the next message and
//! chain, kept in the chaining key `ck`: 32 secret bytes that absorb every input in order, through
//! `mix(ck, label, x)` and `key(ck, label)`, both HKDF-SHA256. When to send what, retransmission and installing are in [`crate::machine`].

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
