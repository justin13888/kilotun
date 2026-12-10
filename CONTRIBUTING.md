# Contributing

## Setup

[mise](https://mise.jdx.dev) installs every tool at a pinned version (`mise.toml`, checksums in `mise.lock`); Rust comes from rustup, on stable (`rust-toolchain.toml`).

```sh
mise install
mise run setup      # toolchain and git hooks
```

## Checks

Every check is a `mise run <task>`; hooks and CI run the same tasks.

| Task | |
| --- | --- |
| `check`, `clippy`, `test`, `doc` | Build, lint (warnings denied), nextest and doctests, docs (warnings denied) |
| `fmt`, `lint`, `fix` | Format everything; run every hook linter over the tree, checking or fixing |
| `deny`, `vet`, `deps:check` | Licences and advisories; audits; DEPENDENCIES.md complete |
| `msrv` | Build on the oldest supported Rust (`rust-version` in Cargo.toml) |
| `commits:check` | Every commit on the branch follows the convention |
| `ci:light`, `ci:full` | What pull requests and pushes to master run; what a manual dispatch and nightly add |

What runs when:

| When | What |
| --- | --- |
| pre-commit | Over the staged files, fixing what it can: rustfmt, clippy, taplo, typos, shellcheck, actionlint, zizmor |
| commit-msg | The message follows the convention (hk's `check_conventional_commit`) |
| pre-push | Every pushed commit's message (`scripts/commits.sh`; on a branch's first push, from the root), cargo-deny, cargo-vet, the dependency ledger, docs with warnings denied |
| CI | The light tier always; the full tier adds clippy, tests, docs and MSRV. Tests, the MSRV build and, once it exists, the formal model run only here |

## Changes

- **Commits and pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org) with the scopes in `hk.pkl`. Pull requests are squash-merged, so the title becomes the commit and the changelog entry: write it for users.
- **Release notes**: git-cliff writes CHANGELOG.md from the commits (`cliff.toml`), but it can't open this SHA-256 repository yet (orhun/git-cliff#1025).
- **Dependencies**: a new Rust crate needs a row in DEPENDENCIES.md and a cargo-vet audit, trust entry or exemption (`cargo vet` says which). A crate that touches key material also needs what the README's [crate criteria](README.md#crates) ask. Prefer what's already in the graph.
- **Docs**: the README is the design, entirely; anything about one piece of code lives with that code. Every README line should give a reader something they need.
- **Protocol changes** change the README's design, the formal model and the code together.

## CI

`ci-success` is the only required check; it passes when every job that ran passed.

- **Pull requests and pushes to master**: the light tier: hook linters over the tree, cargo-deny, cargo-vet, the dependency ledger, commit messages, and the pull request title.
- **Manual dispatch** and **nightly**: the full tier on top: clippy, tests, docs and MSRV. Nightly runs on master only when master changed since the last passing nightly and nothing has landed for two hours.
