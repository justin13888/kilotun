# 0002: Crates for key material

2026-12-11. Proposed.

## Question

Which crate implements each primitive of [primitives.md](../spec/primitives.md), judged by the README's [criteria](../../README.md#crates), in order: a published audit or machine-checked proof of the exact code; constant-time claims and zeroization; maintained, with a security policy; pure Rust over FFI, other things being equal.

## Decision

| Primitive | Crate | Why |
| --- | --- | --- |
| ML-KEM-1024 | `libcrux-ml-kem` | The Rust code is proved with hax: portable fully, AVX2 mostly, NEON not at all, so aarch64 builds use the portable code. Zeroizes private keys on drop and its own intermediate values (below). Pure Rust |
| X25519 | `libcrux-curve25519` | HACL\* code proved in F\*, compiled to safe Rust. It doesn't zeroize, so kilotun holds the keys in its own zeroizing type |
| HKDF-SHA256, SHA-256 | `libcrux-hkdf`, `libcrux-sha2` | HACL\* |
| ChaCha20-Poly1305, XChaCha20-Poly1305 | `libcrux-chacha20poly1305` | HACL\* |
| Keyed BLAKE2s | `libcrux-blake2` | HACL\*; WireGuard's own MAC construction |
| Classic McEliece 6688128 | `classic-mceliece-rust` | The only maintained candidate; zeroizes; pure Rust. Unaudited, as every implementation is (below) |
| NTS client | `ntp-proto`, pinned exactly | The only Rust NTS client; audited, `forbid(unsafe_code)`. Its API promises no stability, hence the exact pin. It brings rustls with aws-lc-rs, so the build needs a C compiler whatever else is chosen |
| Secret memory | `zeroize` | Audited by several of the organisations cargo-vet imports from |

libcrux is pre-1.0 (0.0.x) with a published security policy that names no supported versions; kilotun pins exact versions and follows its advisories. None of these crates is covered by an imported cargo-vet audit, so each starts as an exemption.

What `libcrux-ml-kem` zeroizes, read from the source of the pinned 0.0.13: `MlKemPrivateKey` on drop, so also the key pair kilotun expands from its seed for each use; the intermediate values of key generation, encapsulation and decapsulation; and the seed or randomness passed to them by value. It leaves the caller's own copy of those, and the shared secret, which it returns as a plain array; kilotun zeroizes both. Copies the compiler makes, as when a key pair is moved, are not wiped by anyone.

## Evidence

[`scripts/bench/primitives`](../../scripts/bench/primitives) (`mise run bench:primitives`) checks that independent implementations agree, then times each. On 2026-12-11, on a Ryzen 7 7800X3D under Linux 7.3 with other load present:

- ML-KEM-1024: libcrux and aws-lc-rs agree on 200 random encapsulations, each direction half.
- X25519: RFC 7748's first vector passes in libcrux and x25519-dalek, and they agree on 1000 random pairs.
- mceliece6688128: no maintained second implementation exists to agree with, so it is checked against NIST's known-answer vectors instead. The crate's own harness, run from its repository at tag v3.1.0 (whose `src/` is identical to the published crate's), produced all 100 counts of `PQCkemKAT_13932.rsp` with md5 `e7ad02c431ac9019820b7ce96654b240`, the value its `tests/katkem.sh` expects. `kilotun-proto`'s test `mceliece_passes_nist_known_answer_count_0` repeats count 0 through kilotun's own wrapper on every run, with NIST's CTR_DRBG.

| Operation | Median µs |
| --- | --- |
| ML-KEM-1024 keygen / encaps / decaps, libcrux | 24.5 / 21.8 / 22.1 |
| ML-KEM-1024 keygen / encaps / decaps, aws-lc-rs | 15.2 / 16.0 / 18.2 |
| X25519, libcrux / x25519-dalek | 30.9 / 36.3 |
| mceliece6688128 keygen / encaps / decaps, classic-mceliece-rust | 959,524 / 63.0 / 39,637 |

ML-KEM and X25519 cost tens of microseconds in every candidate, against an exchange every two minutes, so speed decides nothing there and proofs decide everything.

## Classic McEliece

No audited or verified implementation exists, in Rust or in liboqs. The other candidate, `pqcrypto-classicmceliece` (PQClean's C behind a safe API, 0.05 ms per decapsulation), is unmaintained along with PQClean itself ([RUSTSEC-2026-0167](https://rustsec.org/advisories/RUSTSEC-2026-0167), [RUSTSEC-2026-0162](https://rustsec.org/advisories/RUSTSEC-2026-0162)) and its key types don't zeroize. `classic-mceliece-rust` is a port of the reference code, zeroizes with its `zeroize` feature, and had its last release in 2025-02 with no security policy; kilotun pins it exactly and checks NIST's known-answer vectors (above).

Its 40 ms decapsulation is a denial-of-service budget: the responder decapsulates for every InitHello that passes mac1, the cookie and the rate limits. `rate_global` is therefore 5 a second, a fifth of a core under a flood from addresses that each prove reachability, and still far above one peer's one exchange every two minutes.
