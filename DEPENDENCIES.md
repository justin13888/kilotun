# Dependencies

Every direct dependency, what it's for, and why it was picked over the alternatives.
`mise run deps:check` fails when a dependency has no row here, or a row has no dependency.

**Vetting.** Rust crates go through [cargo-vet](https://mozilla.github.io/cargo-vet/) (`supply-chain/`)
and [cargo-deny](https://embarkstudios.github.io/cargo-deny/) (`deny.toml`: licences, RustSec
advisories, crates.io only). A crate counts as vetted when an audit imported from Mozilla, Google,
the Bytecode Alliance, ISRG, Zcash or Embark covers it, or its publisher is trusted here. The trust
rule: at least two of those organisations already trust the publisher, or the publisher maintains
the crate's project. Everything else is listed as an exemption, the review backlog. A crate that
touches key material needs more than this: a published audit or machine-checked proof of the exact
code (README, [Crates](README.md#crates)).

## Rust

The cryptographic crates are chosen in [decision 0002](docs/decisions/0002-crates.md), against the README's [crate criteria](README.md#crates), and pinned exactly.

| Crate | Used for | Why this one | Vet |
|---|---|---|---|
| aes | Tests only: NIST's CTR_DRBG, to run Classic McEliece's known-answer test | RustCrypto's, the common choice; never built into kilotun | See `supply-chain/` |
| classic-mceliece-rust | Classic McEliece mceliece6688128 | The only maintained implementation; zeroizes; pure Rust; passes NIST's known-answer test. Unaudited ([decision 0002](docs/decisions/0002-crates.md#classic-mceliece)) | See `supply-chain/` |
| clap | The command line | The standard; derive keeps the CLI's docs and parsing in one place | See `supply-chain/` |
| libcrux-blake2 | mac1, mac2 and KEYHASH | HACL\* code proved in F\* | See `supply-chain/` |
| libcrux-chacha20poly1305 | The exchange's AEAD, and XChaCha20-Poly1305 for cookie replies | HACL\* | See `supply-chain/` |
| libcrux-curve25519 | X25519 | HACL\*; kilotun zeroizes the keys itself | See `supply-chain/` |
| libcrux-hkdf | The KDF chain | HACL\* | See `supply-chain/` |
| libcrux-ml-kem | ML-KEM-1024 | Proved with hax; zeroizes private keys on drop and its own intermediate values, but not the caller's seed or the shared secret it returns, which kilotun zeroizes itself | See `supply-chain/` |
| libcrux-sha2 | SHA-256: peer IDs and `ck0` | HACL\* | See `supply-chain/` |
| ntp-proto | The NTS client: key exchange and authenticated NTP | The only Rust NTS client, from ntpd-rs; audited, `forbid(unsafe_code)`. Its API is behind `__internal-api` and promises no stability, so it is pinned exactly ([decision 0002](docs/decisions/0002-crates.md)). It brings rustls with aws-lc-rs | See `supply-chain/` |
| rand_core | The RNG traits classic-mceliece-rust takes; kilotun passes its own entropy source through them | Its API names version 0.6 | See `supply-chain/` |
| rustix | Hardening (capabilities, `prctl`, `mlockall`, rlimits), `getrandom`, and netlink sockets | Safe bindings with no libc; audited by the Bytecode Alliance; lets kilotun keep `unsafe_code = "forbid"` | See `supply-chain/` |
| serde | The config file and the health document | The standard; `deny_unknown_fields` refuses typos in the config | See `supply-chain/` |
| serde_json | The health document | The standard; already behind serde | See `supply-chain/` |
| socket2 | Creating the UDP sockets | Ties the in-tunnel socket to the WireGuard interface before its port is bound, which tokio can't; safe, and already behind tokio | See `supply-chain/` |
| thiserror | Error types in both crates | Derives `Error` with no runtime cost and nothing in the public API | See `supply-chain/` |
| tokio | The daemon's event loop: UDP, the health socket, signals, timers | The standard | See `supply-chain/` |
| toml | The config file | The standard; with `deny_unknown_fields`, typos are errors | See `supply-chain/` |
| zeroize | Wiping every secret on drop | Audited, `no_std`, and the crate every candidate crypto crate already uses | See `supply-chain/` |

### Considered and rejected

| Crate | For | Why not |
|---|---|---|
