//! The key encapsulation mechanisms and X25519 (`docs/spec/primitives.md`).
//!
//! Version 1 fixes one suite, so these are concrete types, not a negotiation. The [`Kem`] trait
//! is the slot the README keeps for a later static KEM (HQC, if standardized): a new suite is a
//! new protocol version with different types behind the same trait.

use crate::{Entropy, Secret};

/// A KEM with fixed sizes: key generation, encapsulation and decapsulation.
pub trait Kem {
    /// Public key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Ciphertext size in bytes.
    const CIPHERTEXT_LEN: usize;
    /// The public key.
    type PublicKey;
    /// The secret key, zeroized on drop.
    type SecretKey;
    /// The ciphertext.
    type Ciphertext;

    /// A fresh key pair.
    fn generate(rng: &mut dyn Entropy) -> (Self::PublicKey, Self::SecretKey);

    /// A ciphertext to `pk` and the 32-byte shared secret it carries.
    fn encapsulate(pk: &Self::PublicKey, rng: &mut dyn Entropy) -> (Self::Ciphertext, Secret<32>);

    /// The shared secret in `ct`. Never fails: a tampered ciphertext gives an unrelated secret
    /// (ML-KEM's implicit rejection; Classic McEliece's likewise), and the exchange then fails at
    /// its next AEAD check.
    fn decapsulate(sk: &Self::SecretKey, ct: &Self::Ciphertext) -> Secret<32>;
}

/// ML-KEM-1024 (FIPS 203): static and ephemeral keys.
pub struct MlKem1024;

/// Classic McEliece mceliece6688128: static keys only.
pub struct McEliece6688128;

/// Sizes of ML-KEM-1024.
pub mod mlkem1024 {
    /// Public key.
    pub const PUBLIC_KEY_LEN: usize = 1568;
    /// Ciphertext.
    pub const CIPHERTEXT_LEN: usize = 1568;
    /// The seed a key pair is derived from, `d || z`: what the key file stores.
    pub const SEED_LEN: usize = 64;
}

/// Sizes of Classic McEliece mceliece6688128.
pub mod mceliece6688128 {
    /// Public key.
    pub const PUBLIC_KEY_LEN: usize = 1_044_992;
    /// Secret key.
    pub const SECRET_KEY_LEN: usize = 13_932;
    /// Ciphertext.
    pub const CIPHERTEXT_LEN: usize = 208;
}

/// Sizes of X25519.
pub mod x25519 {
    /// Public key, secret key and shared secret.
    pub const LEN: usize = 32;
}
