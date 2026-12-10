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

None yet. The cryptographic crates wait on the crate review ([Crates](README.md#crates)).

| Crate | Used for | Why this one | Vet |
|---|---|---|---|

### Considered and rejected

| Crate | For | Why not |
|---|---|---|
