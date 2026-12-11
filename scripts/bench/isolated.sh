#!/usr/bin/env bash
# Run the data-plane benchmark on a host that must be left as it was found: every toolchain,
# tool, key and result lives under DIR, and DIR is deleted on exit. Nothing is installed
# system-wide and nothing persists. The results are printed between two marker lines, to be
# copied back.
#
#   isolated.sh DIR
#
# Typical use, from a shell on the host:
#   d=$(mktemp -d) && git clone -q --depth 1 -b BRANCH https://github.com/justin13888/kilotun "$d/src" \
#     && "$d/src/scripts/bench/isolated.sh" "$d"
#
# Needs: curl, git, a C compiler (for the Rust implementations), iperf3, wg, jq, ethtool, ip,
# the wireguard module loaded, and unprivileged user namespaces or root. Takes RUNS (default 5),
# DURATION (20), STREAMS (4), IMPLS, and runs both offload conditions.
set -euo pipefail

dir=$(cd "${1:?usage: isolated.sh DIR}" && pwd)
src=$(cd "$(dirname "$0")/../.." && pwd)
# Go's module cache is read-only, so make everything writable before removing it.
cleanup() {
  chmod -R u+w "$dir" 2>/dev/null || true
  rm -rf "$dir"
  if [[ -e $dir ]]; then echo "could not remove $dir" >&2; else echo "removed $dir" >&2; fi
}
trap cleanup EXIT

missing=()
for t in curl git cc iperf3 wg jq ethtool ip unshare; do command -v "$t" >/dev/null || missing+=("$t"); done
[[ -d /sys/module/wireguard ]] || missing+=("wireguard module")
if (( ${#missing[@]} )); then echo "missing: ${missing[*]}" >&2; exit 1; fi
if [[ $EUID -ne 0 ]] && ! unshare --user --map-root-user --net true 2>/dev/null; then
  echo "unprivileged user namespaces are off here; run this script as root instead" >&2; exit 1
fi

export CARGO_HOME=$dir/cargo RUSTUP_HOME=$dir/rustup GOPATH=$dir/gopath GOCACHE=$dir/gocache
export GOMODCACHE=$dir/gomod GOTOOLCHAIN=local TOOLS=$dir/tools
export PATH=$CARGO_HOME/bin:$dir/go/bin:$PATH

echo "fetching toolchains into $dir" >&2
curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o "$dir/rustup-init.sh"
RUSTUP_INIT_SKIP_PATH_CHECK=yes sh "$dir/rustup-init.sh" -y -q --no-modify-path --profile minimal --default-toolchain stable >/dev/null
go_version=$(sed -n 's/^GO_VERSION=//p' "$src/scripts/bench/dataplane.sh")
arch=$(uname -m); case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
curl --proto '=https' --tlsv1.2 -fsSL "https://go.dev/dl/go$go_version.linux-$arch.tar.gz" | tar -xz -C "$dir"

echo "building the implementations" >&2
(cd "$src" && RUSTUP_TOOLCHAIN=stable scripts/bench/dataplane.sh tools) >"$dir/tools.log" 2>&1 ||
  { tail -20 "$dir/tools.log" >&2; exit 1; }

for o in on off; do
  echo "benchmarking, offloads $o" >&2
  OFFLOADS=$o RUNS=${RUNS:-5} DURATION=${DURATION:-20} OUT=$dir/out/$o \
    "$src/scripts/bench/dataplane.sh" run
done

echo "----- kilotun dataplane results begin -----"
for o in on off; do
  echo "### env offloads=$o"; cat "$dir/out/$o/env.txt"
  echo "### results offloads=$o"; cat "$dir/out/$o/results.csv"
done
echo "----- kilotun dataplane results end -----"
for o in on off; do
  echo; echo "offloads $o:"; python3 "$src/scripts/bench/summarize.py" "$dir/out/$o/results.csv" 2>/dev/null || true
done
