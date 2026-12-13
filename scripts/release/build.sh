#!/usr/bin/env bash
# Inside the release image (Containerfile): build the binary for one target. Run it through
# scripts/release-build.sh, which provides the image.
#
#   build.sh TARGET TAG OUTDIR
set -euo pipefail
cd /src

target=$1 tag=$2 out=$3
# The toolchain is the image's; rust-toolchain.toml floats, so it doesn't choose, and rustup
# downloads nothing. Set before the first cargo call.
export RUSTUP_TOOLCHAIN=1.100.1

# The tag names the version the binary reports; a mismatch would mislabel every download.
version=$(cargo metadata --format-version 1 --no-deps --locked |
  python3 -I -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "kilotun"))')
[[ $tag == "v$version" ]] || { echo "tag $tag doesn't match kilotun's version $version" >&2; exit 1; }

export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
# No build path, home directory or timestamp may reach the binary.
export RUSTFLAGS="--remap-path-prefix=/src=/kilotun --remap-path-prefix=$CARGO_HOME=/cargo"
export CFLAGS="-ffile-prefix-map=/src=/kilotun -ffile-prefix-map=$CARGO_HOME=/cargo"
export "CC_${target//-/_}=musl-gcc"
cargo build --release --locked --target "$target" -p kilotun --bin kilotun

mkdir -p "$out"
cp "$CARGO_TARGET_DIR/$target/release/kilotun" "$out/kilotun-$tag-$target"
