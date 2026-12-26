#!/usr/bin/env bash
# Install Tamarin and the Maude it runs on into PREFIX (default: target/tools): pinned release
# binaries, each checked against its SHA-256. Linux x86_64 only. Tamarin needs libgmp, libffi and
# zlib at run time; on Ubuntu 24.04: apt-get install libgmp10 libffi8 zlib1g
set -euo pipefail

TAMARIN_VERSION=1.12.0
TAMARIN_SHA256=201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6
TAMARIN_URL="https://github.com/tamarin-prover/tamarin-prover/releases/download/$TAMARIN_VERSION/tamarin-prover-$TAMARIN_VERSION-linux64-ubuntu.tar.gz"
# Tamarin 1.12 supports Maude up to 3.5.1.
MAUDE_VERSION=3.5.1
MAUDE_SHA256=72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c
MAUDE_URL="https://github.com/maude-lang/Maude/releases/download/Maude$MAUDE_VERSION/Maude-$MAUDE_VERSION-linux-x86_64.zip"

prefix=${1:-$(cd "$(dirname "$0")/../.." && pwd)/target/tools}
if [[ -x "$prefix/bin/tamarin-prover" && -x "$prefix/bin/maude" ]] &&
  grep -q "tamarin-prover $TAMARIN_VERSION," <<<"$(PATH="$prefix/bin:$PATH" "$prefix/bin/tamarin-prover" --version 2>&1)" &&
  grep -qx "$MAUDE_VERSION" <<<"$("$prefix/bin/maude" --version 2>&1)"; then
  exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/tamarin" "$work/maude"
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --retry-max-time 60 "$TAMARIN_URL" -o "$work/tamarin.tar.gz"
echo "$TAMARIN_SHA256  $work/tamarin.tar.gz" | sha256sum -c --quiet
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --retry-max-time 60 "$MAUDE_URL" -o "$work/maude.zip"
echo "$MAUDE_SHA256  $work/maude.zip" | sha256sum -c --quiet
tar --no-same-owner -xzf "$work/tamarin.tar.gz" -C "$work/tamarin"
unzip -q "$work/maude.zip" -d "$work/maude"
mkdir -p "$prefix/bin" "$prefix/lib/maude"
install -m 0755 "$work/tamarin/tamarin-prover" "$prefix/bin/tamarin-prover"
install -m 0644 "$work"/maude/*.maude "$prefix/lib/maude/"
install -m 0755 "$work/maude/maude" "$prefix/lib/maude/maude"
# Tamarin calls `maude` from PATH, and Maude finds prelude.maude through MAUDE_LIB.
rm -f "$prefix/bin/maude"
# shellcheck disable=SC2016 # expanded by the wrapper, at run time
printf '#!/bin/sh\nMAUDE_LIB="$(dirname "$0")/../lib/maude" exec "$(dirname "$0")/../lib/maude/maude" "$@"\n' \
  >"$prefix/bin/maude"
chmod 0755 "$prefix/bin/maude"
