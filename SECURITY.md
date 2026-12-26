# Security

## Reporting a vulnerability

Use GitHub's [private vulnerability reporting](https://github.com/justin13888/kilotun/security/advisories/new). Please don't open a public issue. You'll get an answer within a week, and the advisory is published with the fix.

Every 0.x release is alpha quality, and nobody independent has reviewed the design or the code ([Decisions](README.md#decisions)). A flaw in the design is as welcome as one in code: the protocol is specified in [docs/spec](docs/spec/README.md) and modelled in [docs/model](docs/model/README.md).

## Design decisions a reviewer should know

The README holds the reasons; these are the choices that aren't obvious from the outside.

- **Two families for every kind of key, never ML-KEM alone.** Static keys are ML-KEM-1024 and Classic McEliece, ephemeral keys X25519 and ML-KEM-1024, all in one KDF chain ([Key exchange](README.md#key-exchange), [Why two static KEMs](README.md#why-two-static-kems)).
- **Never a classical-only session.** Until a post-quantum PSK exists, WireGuard holds a random PSK no peer knows, so every handshake fails; availability is the cost ([Rotation and recovery](README.md#rotation-and-recovery)).
- **PSKs live only in RAM.** A restart always needs a fresh exchange, and a stolen disk opens no recorded traffic.
- **The recovery path is hostile by assumption.** It can delay or drop the exchange, never complete it or learn the PSK; the listener is silent without a MAC and keeps no state before the initiator is authenticated ([The open port](README.md#the-open-port)).
- **The OS clock is checked, not trusted.** Schedules run on the monotonic clock and wall time comes from NTS ([Time](README.md#time)).
- **No negotiation.** A version number changes the whole suite at once ([Non-goals](README.md#non-goals)).
- **Process and supply chain.** No root beyond `CAP_NET_ADMIN`, locked memory, no core dumps; every crate is vetted under cargo-vet or listed as an exemption, its review backlog, and passes cargo-deny. The key exchange's cryptographic crates are exemptions ([Hardening](README.md#hardening)).
