# 0002: Crates for key material

2026-12-11. Proposed; Classic McEliece is open (below).

## Question

Which crate implements each primitive of [primitives.md](../spec/primitives.md), judged by the README's [criteria](../../README.md#crates), in order: a published audit or machine-checked proof of the exact code; constant-time claims and zeroization; maintained, with a security policy; pure Rust over FFI, other things being equal.

## Decision

| Primitive | Crate | Why |
| --- | --- | --- |
| ML-KEM-1024 | `libcrux-ml-kem` | The Rust code is proved with hax: portable fully, AVX2 mostly, NEON not at all, so aarch64 builds use the portable code. Zeroizes. Pure Rust |
| X25519 | `libcrux-curve25519` | HACL\* code proved in F\*, compiled to safe Rust. It doesn't zeroize, so kilotun holds the keys in its own zeroizing type |
| HKDF-SHA256, SHA-256 | `libcrux-hkdf`, `libcrux-sha2` | HACL\* |
| ChaCha20-Poly1305, XChaCha20-Poly1305 | `libcrux-chacha20poly1305` | HACL\* |
| Keyed BLAKE2s | `libcrux-blake2` | HACL\*; WireGuard's own MAC construction |
| Classic McEliece 6688128 | open: `classic-mceliece-rust` or `pqcrypto-classicmceliece` | Below |
| NTS client | `ntp-proto`, pinned exactly | The only Rust NTS client; audited, `forbid(unsafe_code)`. Its API promises no stability, hence the exact pin. It brings rustls with aws-lc-rs, so the build needs a C compiler whatever else is chosen |
| Secret memory | `zeroize` | Audited by several of the organisations cargo-vet imports from |

libcrux is pre-1.0 (0.0.x) with a published security policy that names no supported versions; kilotun pins exact versions and follows its advisories. None of these crates is covered by an imported cargo-vet audit, so each starts as an exemption.

## Evidence

[`scripts/bench/primitives`](../../scripts/bench/primitives) (`mise run bench:primitives`) checks that independent implementations agree, then times each. On 2026-12-11, on a Ryzen 7 7800X3D under Linux 7.3 with other load present:

- ML-KEM-1024: libcrux and aws-lc-rs agree on 200 random encapsulations, each direction half.
- X25519: RFC 7748's first vector passes in libcrux and x25519-dalek, and they agree on 1000 random pairs.
- mceliece6688128: classic-mceliece-rust and PQClean agree on 6 random encapsulations, each direction half.

| Operation | Median µs |
| --- | --- |
| ML-KEM-1024 keygen / encaps / decaps, libcrux | 23.8 / 20.9 / 21.9 |
| ML-KEM-1024 keygen / encaps / decaps, aws-lc-rs | 14.6 / 15.3 / 17.9 |
| X25519, libcrux / x25519-dalek | 30.2 / 35.7 |
| mceliece6688128 keygen / encaps / decaps, classic-mceliece-rust | 1,257,782 / 75.6 / 40,326 |
| mceliece6688128 keygen / encaps / decaps, PQClean | 104,193 / 28.9 / 49.6 |

ML-KEM and X25519 cost tens of microseconds in every candidate, against an exchange every two minutes, so speed decides nothing there and proofs decide everything.

## Classic McEliece is open

Neither candidate meets the first criterion: no audited or verified implementation exists, in Rust or in liboqs. They differ on the rest:

| | classic-mceliece-rust 3.1.0 | pqcrypto-classicmceliece 0.2.1 |
| --- | --- | --- |
| Code | A Rust port of the reference implementation | PQClean's C, AVX2 where available, behind a safe Rust API |
| Decapsulation | 40 ms | 0.05 ms |
| Zeroization | Yes, with the `zeroize` feature | Not in the Rust wrapper's key types; kilotun would copy into its own |
| Maintenance | Last release 2025-02; no security policy | PQClean is no longer actively maintained |
| `unsafe` in kilotun | None | None: the FFI is inside the crate |

Decapsulation speed is a denial-of-service budget. The responder decapsulates McEliece for every InitHello that passes mac1, the cookie and the rate limits, so with `RATE_GLOBAL` at 20 per second a flood from addresses that each prove reachability costs the pure-Rust code 0.8 of a core, and PQClean about 0.1% of one. Honest use costs nothing either way: one exchange per peer per two minutes.

The choice: the pure-Rust port with `RATE_GLOBAL` lowered to 5 per second (a quarter of a core under flood; still ample for one peer, but it caps the many-peer future), or PQClean's faster C, whose memory kilotun can't zeroize.
