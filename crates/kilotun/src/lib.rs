//! kilotun: WireGuard whose preshared key (PSK) a small daemon replaces on a schedule, from a
//! hybrid post-quantum key exchange.
//!
//! WireGuard carries the packets. The daemon runs the exchange of [`kilotun_proto`] inside the
//! tunnel, and over a recovery listener outside it after a restart or desync, and installs each
//! result as the PSK of the next epoch. PSKs live only in RAM. Until a post-quantum PSK exists the
//! tunnel holds a random one nobody knows, so it never comes up classical-only.
//!
//! The protocol is specified in `docs/spec/`; this crate is everything with I/O around it.

pub mod cli;
pub mod config;
pub mod daemon;
pub mod dataplane;
pub mod entropy;
pub mod hardening;
pub mod health;
pub mod keyfiles;
pub mod logging;
pub mod nts;
