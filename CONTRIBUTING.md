# Contributing

## Setup

[mise](https://mise.jdx.dev) installs every tool at a pinned version (`mise.toml`, checksums in `mise.lock`); Rust comes from rustup, on stable (`rust-toolchain.toml`).

```sh
mise install
mise run setup      # toolchain and git hooks
```

## Checks

Every check is a `mise run <task>`, and hooks run the same tasks. CI runs most of them through [vibe-check](https://github.com/getkono/vibe-check), which [vibe-check.toml](vibe-check.toml) configures to make the same checks.

| Task | |
| --- | --- |
| `check`, `clippy`, `test`, `doc` | Build, lint (warnings denied), nextest and doctests, docs (warnings denied) |
| `fmt`, `lint`, `fix` | Format everything; run every hook linter over the tree, checking or fixing |
| `deny`, `vet`, `deps:check` | Licences and advisories; audits; DEPENDENCIES.md complete |
| `model` | The formal models, each result checked against what it must be ([docs/model](docs/model/README.md)) |
| `bench:dataplane`, `bench:primitives` | The measurements behind decisions [0003](docs/decisions/0003-data-plane.md) and [0002](docs/decisions/0002-crates.md) |
| `msrv` | Build on the oldest supported Rust (`rust-version` in Cargo.toml) |
| `e2e` | Two daemons over kernel WireGuard in rootless network namespaces, through the README's failure scenarios ([scripts/e2e.sh](scripts/e2e.sh)); needs `unshare`, `ip`, `nft` and the `wireguard` module |
| `fuzz` | Each target in [fuzz/](fuzz/) for `FUZZ_SECONDS`, on a nightly toolchain |
| `vm-stress` | Two VMs of different distributions and kernels, installed as [docs/deploy.md](docs/deploy.md) says, under injected faults for `VM_DURATION` (24 h) while invariants are checked ([scripts/vm-stress.sh](scripts/vm-stress.sh)); needs `/dev/kvm`, QEMU and `xorriso`. Nightly runs 30 minutes of it |
| `unit` | [dist/kilotun.service](dist/kilotun.service) installed and started for real, checking the daemon's capabilities, seccomp, locked memory and health ([scripts/unit-test.sh](scripts/unit-test.sh)); needs sudo, so only on a disposable machine |
| `commits:check` | Every commit on the branch follows the convention |
| `ci:light`, `ci:full` | What vibe-check runs in CI, except the tests, docs and MSRV build; everything CI runs on a pull request, except `unit` |

What runs when:

| When | What |
| --- | --- |
| pre-commit | Over the staged files, fixing what it can: rustfmt, clippy, taplo, typos, shellcheck, actionlint, zizmor |
| commit-msg | The message follows the convention (hk's `check_conventional_commit`) |
| pre-push | Every pushed commit's message (`commits:check`; on a branch's first push, from the root), cargo-deny, cargo-vet, the dependency ledger, docs with warnings denied |
| CI | vibe-check always: all of the above over the whole tree, plus tests and MSRV; on pull requests the full tier adds the formal models, end-to-end tests, fuzzing and the systemd unit |

## Changes

- **Commits and pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org) with the scopes in `hk.pkl`. Pull requests are squash-merged, so the title becomes the commit and the changelog entry: write it for users.
- **Releases**: from the first crates.io publish, release-plz keeps a release PR open; merging it publishes. Until then the bump is a pull request made by hand ([decision 0004](docs/decisions/0004-releases.md)). release-plz writes CHANGELOG.md from the commits with git-cliff's rules in `cliff.toml`.
- **Dependencies**: a new Rust crate needs a row in DEPENDENCIES.md and a cargo-vet audit, trust entry or exemption (`cargo vet` says which). A crate that touches key material also needs what the README's [crate criteria](README.md#crates) ask. Prefer what's already in the graph.
- **Docs**: the README is the design and its reasons; [docs/spec](docs/spec/README.md) says exactly what the code does; anything about one piece of code lives with that code. Every README line should give a reader something they need.
- **Protocol changes** change the spec, the formal models and the code together, and the README if a guarantee moves.
- **Decisions** settled by measurement get a record in [docs/decisions](docs/decisions/README.md), with the script that reproduces them. Raw results stay out of the repository.

## CI

`ci-success` is the only required check; it passes when every job that ran passed.

- **Every run**: the light tier, which is the `vibe-check` job: hook linters over the tree, clippy, tests, docs, MSRV, cargo-deny, cargo-vet, the dependency ledger, commit messages, and on a pull request its title. A `[[waive]]` entry in vibe-check.toml, or a `Vibe-Check-Waive:` trailer on the head commit, lets a failing check through; the job summary lists each one.
- **Pull requests**, **manual dispatch** and **nightly**: the full tier on top: the formal models, end-to-end tests, fuzzing and the systemd unit installed for real. A push to master runs only the light tier, since its pull request ran the full one. Nightly runs the full tier only when no nightly has passed it on master's head yet and nothing has landed for two hours; a night that skipped it does not count as a pass. On every other night it runs only the licence and advisory checks (`mise run deny`), so a new advisory shows up even while master is unchanged; a change in the runner image shows up at the next full run.
- **Release pull requests** from release-plz are opened by the workflow's token, so GitHub holds their run until a maintainer approves it; then they get the full tier like any other ([decision 0004](docs/decisions/0004-releases.md#maintainer-setup)).
