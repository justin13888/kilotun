# 0004: Releases

2026-12-11. Accepted 2026-12-12, after cutting [v0.1.0-alpha.2](https://github.com/justin13888/kilotun/releases/tag/v0.1.0-alpha.2) through it; see [Results](#results).

## Question

How a release is cut, what it contains, and how a deployer checks it.

## Decision

- **What ships.** Both crates on crates.io, `kilotun-proto` and `kilotun`, released together under one version; and on the GitHub release, static Linux binaries for x86_64 and aarch64 (musl), the systemd unit `kilotun.service`, `SHA256SUMS`, and a Sigstore-signed build provenance attestation. The checksums and the attestation cover the unit as well as the binaries, because it defines the daemon's sandbox; releases up to v0.1.0 don't have it.
- **Release PRs from [release-plz](https://release-plz.dev).** Every push to master refreshes one PR that bumps the version from the Conventional Commits since the last release and writes CHANGELOG.md with git-cliff's rules in `cliff.toml`. Merging it releases ([`release.yml`](../../.github/workflows/release.yml)). This starts with the first crates.io publish: release-plz compares with the published crate, and stops at a tag crates.io doesn't have. Until then the version and its changelog section are bumped by hand in a `chore(release)` pull request.
- **Pre-releases.** A version with a pre-release part, such as `0.1.0-alpha.1`, ships its binaries, unit, checksums and attestation as a GitHub pre-release, cut by the manual path below; crates.io gets its first version at `0.1.0`.
- **crates.io by Trusted Publishing.** CI publishes with a short-lived token from GitHub's OIDC identity, so no crates.io token is stored anywhere. The first version is published by hand, because Trusted Publishing can only be configured for a crate that exists.
- **Reproducible binaries.** Each target is built twice, on two runners, in one build environment pinned whole: a Rust image by digest, with its C compiler, and musl from the Debian snapshot that image was built from ([`scripts/release/Containerfile`](../../scripts/release/Containerfile)). `SOURCE_DATE_EPOCH` comes from the commit and every build path is remapped ([`scripts/release-build.sh`](../../scripts/release-build.sh)). The release fails unless both copies match byte for byte. Pinning only the Rust toolchain wasn't enough: aws-lc-sys is C, and v0.1.0-alpha.1, built on the runner's own compiler, carries that compiler's exact package revision.

## Why release-plz

git-cliff can't open this repository's SHA-256 objects (orhun/git-cliff#1025). release-plz 0.5.0 can: on a clone, `release-plz update` read the history and grouped commits by type and scope through cliff.toml, so the changelog rules stay where they are. It also publishes to crates.io itself, in dependency order, and checks semver. release-please reads history through the GitHub API instead, so it would work too, but it can't publish crates and needs its own changelog configuration.

## What a deployer checks

With `$VERSION` and `$TARGET` as in [deploy.md](../deploy.md):

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify "kilotun-$VERSION-$TARGET" --repo justin13888/kilotun
gh attestation verify kilotun.service --repo justin13888/kilotun   # releases after v0.1.0
```

The attestation binds each file's hash to this repository, the workflow and the commit, signed through Sigstore's public-good instance. Anyone can rebuild with `scripts/release-build.sh <target> <tag> out` on a checkout of the tag, with podman or docker, and compare hashes. A release dispatched by hand records the branch it was dispatched from, not the tag, so dispatch with `--ref <tag>` to have the attestation name the tag's commit.

## Maintainer setup

Already in place, set with `gh`:

- A GitHub App, installed on this repository only with contents and pull requests write, opens the release pull request. Its client ID is the variable `RELEASE_APP_CLIENT_ID` and its key the secret `RELEASE_APP_PRIVATE_KEY`. No personal token is stored. CI starts on its pull request by itself and runs the full tier like any other, where GitHub held the run of one opened with the workflow's own token until a maintainer approved it. Actions may no longer open pull requests (`can_approve_pull_request_reviews` is off).
- The environment `crates-io`, deployable only from protected branches.
- The variable `TRUSTED_PUBLISHING`, `false`, which also keeps release-plz from running.

After the first manual publish: add each crate's Trusted Publishing entry on crates.io for this repository, `release.yml` and the `crates-io` environment, then `gh variable set TRUSTED_PUBLISHING --body true`.

## Results

v0.1.0-alpha.2, cut on 2026-12-12 by the manual path ([run 48956176630](https://github.com/justin13888/kilotun/actions/runs/48956176630)):

- Both copies of each target matched in CI, and a rebuild of the tag on a Fedora host with `scripts/release-build.sh` matched the released x86_64 binary byte for byte (`9927057b…`).
- `sha256sum -c SHA256SUMS` passes, and `gh attestation verify` names `refs/tags/v0.1.0-alpha.2` at the tag's commit.
- The downloaded binary passed the end-to-end scenarios ([`scripts/e2e.sh`](../../scripts/e2e.sh) with `E2E_BIN`).

Cutting v0.1.0-alpha.1 first found what this decision now covers: the build jobs skipped whenever the crates.io job was skipped, `dist/` clashed with the checkout's, a CI run dispatched on the release PR never counted as its check, and the runner's own C compiler made the binary depend on its exact package revision. That release stays published, marked as superseded.
