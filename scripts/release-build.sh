#!/usr/bin/env bash
# Build the release binary for one target, reproducibly: the same commit, toolchain and target
# give the same bytes on any host with the same C toolchain.
#
#   release-build.sh TARGET TAG OUTDIR
#
# Needs RELEASE_RUST (the pinned toolchain) and musl-gcc. Writes OUTDIR/kilotun-TAG-TARGET.
set -euo pipefail
cd "$(dirname "$0")/.."

target=$1 tag=$2 out=$3
: "${RELEASE_RUST:?set RELEASE_RUST to the release toolchain}"
# The tag names the version the binary reports; a mismatch would mislabel every download.
version=$(cargo metadata --format-version 1 --no-deps --locked |
  python3 -I -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "kilotun"))')
[[ $tag == "v$version" ]] || { echo "tag $tag doesn't match kilotun's version $version" >&2; exit 1; }
if ! command -v musl-gcc >/dev/null; then
  if [[ -n ${CI:-} ]]; then
    sudo apt-get update -qq && sudo apt-get install -y -qq musl-tools
  else
    echo "musl-gcc is missing (Debian and Ubuntu: musl-tools; Fedora: musl-gcc)" >&2; exit 1
  fi
fi
rustup toolchain install "$RELEASE_RUST" --profile minimal --target "$target" --no-self-update

cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTUP_TOOLCHAIN=$RELEASE_RUST
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
# No build path, home directory or timestamp may reach the binary.
export RUSTFLAGS="--remap-path-prefix=$PWD=/kilotun --remap-path-prefix=$cargo_home=/cargo"
export CFLAGS="-ffile-prefix-map=$PWD=/kilotun -ffile-prefix-map=$cargo_home=/cargo"
export "CC_${target//-/_}=musl-gcc"
cargo build --release --locked --target "$target" -p kilotun --bin kilotun

mkdir -p "$out"
cp "target/$target/release/kilotun" "$out/kilotun-$tag-$target"
