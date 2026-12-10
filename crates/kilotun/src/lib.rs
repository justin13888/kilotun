//! kilotun: WireGuard whose preshared key (PSK) a small daemon replaces on a schedule, from a
//! hybrid post-quantum key exchange.
//!
//! WireGuard carries the packets. The daemon runs a three-message, KEM-only exchange inside the
//! tunnel, combining X25519 and ML-KEM-1024 ephemeral keys with ML-KEM-1024 and Classic McEliece
//! static keys in one KDF, and installs the result as the PSK of the next epoch. PSKs live only in
//! RAM; after a restart or a desync the initiator runs the same exchange over a recovery path, and
//! until a post-quantum PSK exists the tunnel holds a random one nobody knows, so it never comes up
//! classical-only.
//!
//! Nothing is built yet. The README is the spec under review: requirements, design, verification
//! and open questions.
