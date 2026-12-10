# Notes for coding agents

Read README.md for what kilotun is and must guarantee, CONTRIBUTING.md for tools and conventions, and SECURITY.md before touching the key exchange, key storage or the open ports.

## Layout

| Path | |
| --- | --- |
| `crates/kilotun` | The `kilotun` daemon and its library |
| `supply-chain/`, `deny.toml`, `DEPENDENCIES.md` | cargo-vet audits, cargo-deny policy, and why each dependency is there |
| `scripts/` | What the mise tasks run |
| `.github/workflows/` | CI: the light and full tiers, and nightly |

## Rules that aren't enforced by a tool

- Secrets (static private keys, ephemeral keys, PSKs, shared secrets) never reach a log, an error message or the disk. PSKs live only in RAM.
- Every type that holds a secret zeroizes it on drop, and copies are avoided.
- A new dependency needs a DEPENDENCIES.md row and a cargo-vet entry; one that touches key material also meets the README's [crate criteria](README.md#crates).
- README lines must each earn their place; code-level detail goes in doc comments.

## Before committing

The hooks run fmt and clippy over the staged files. Also run `mise run test` for the crate you changed. Commit messages are Conventional Commits with a scope from `hk.pkl`, or no scope when a change spans several.
