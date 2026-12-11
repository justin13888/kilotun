# Notes for coding agents

Read SECURITY.md before touching the key exchange, key storage or the open ports.

- Secrets (static private keys, ephemeral keys, PSKs, shared secrets) never reach a log, an error message or the disk. PSKs live only in RAM.
- Every type that holds a secret zeroizes it on drop, and copies are avoided.
- A protocol change changes docs/spec, docs/model and the code together, and `mise run model` must still pass.
- A new dependency needs a DEPENDENCIES.md row and a cargo-vet entry; one that touches key material also meets the README's [crate criteria](README.md#crates).
- Anything a script downloads is pinned by version and verified by checksum or signature.
- Commit messages are Conventional Commits with a scope from `hk.pkl`, or none when a change spans several. Run `mise run test` before committing.
