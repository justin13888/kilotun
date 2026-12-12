//! kilotun's key exchange as a library with no I/O: the wire format, the KDF chain, the open
//! port's defences, and the initiator and responder state machines.
//!
//! The normative description is the spec in `docs/spec/` of the repository; each module names the
//! file it implements. The crate never reads a clock, a socket or the OS's randomness. The caller
//! passes the time ([`std::time::Instant`]), the datagrams and an [`Entropy`] source in, and gets
//! datagrams to send and PSKs to install out ([`machine`]). That keeps every behaviour
//! deterministic under test, and keeps this crate to what the formal model covers.
//!
//! Secrets ([`secret`]) are zeroized on drop, live on the heap so moves don't copy them, and have
//! no `Clone` or printing `Debug`.

pub mod crypto;
pub mod exchange;
pub mod ids;
pub mod kem;
pub mod keys;
pub mod machine;
pub mod open_port;
pub mod secret;
pub mod wire;

pub use ids::{EpochId, PeerId, SessionId};
pub use secret::{Psk, Secret};

/// The protocol version this crate speaks: the version byte of every datagram
/// (`docs/spec/README.md`, Versioning).
pub const VERSION: u8 = 1;

/// The suite's name, hashed into the chain's first key (`docs/spec/primitives.md`).
pub const PROTOCOL: &str =
    "kilotun v1 X25519 ML-KEM-1024 mceliece6688128 HKDF-SHA256 ChaCha20-Poly1305";

/// Randomness for key generation, session IDs, nonces and secrets.
///
/// The daemon passes the OS's CSPRNG; tests pass a seeded generator, so test vectors are
/// reproducible.
pub trait Entropy {
    /// Fills `dest` with uniformly random bytes.
    fn fill(&mut self, dest: &mut [u8]);
}
