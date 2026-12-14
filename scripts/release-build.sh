#!/usr/bin/env bash
# Build the release binary for one target, reproducibly: the same commit and target give the same
# bytes on any host, since the build runs in the pinned image scripts/release/Containerfile
# describes. CI builds releases with this, and anyone can rebuild one to compare hashes.
#
#   release-build.sh TARGET TAG OUTDIR
#
# Needs podman or docker, and the commit checked out. Writes OUTDIR/kilotun-TAG-TARGET.
set -euo pipefail
cd "$(dirname "$0")/.."

[[ $# -eq 3 ]] || { echo "usage: release-build.sh TARGET TAG OUTDIR" >&2; exit 2; }
engine=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 1; }
"$engine" build -q -t localhost/kilotun-release scripts/release >/dev/null
# CARGO_TARGET_DIR stays inside the checkout so the remapped paths are the same everywhere; a
# target/ from a host build is a different toolchain's, so the image gets its own.
# OUTDIR may be anywhere on the host, so it is mounted on its own.
mkdir -p "$3"
out=$(cd "$3" && pwd)
"$engine" run --rm --security-opt label=disable -v "$PWD:/src" -v "$out:/out" \
  -e CARGO_TARGET_DIR=/src/target/release-image \
  localhost/kilotun-release scripts/release/build.sh "$1" "$2" /out
