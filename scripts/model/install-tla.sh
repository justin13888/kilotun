#!/usr/bin/env bash
# Fetch the TLA+ tools (TLC) at a pinned version and checksum into PREFIX (default target/tools).
set -euo pipefail

VERSION=1.7.4
SHA256=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
prefix=${1:-$(cd "$(dirname "$0")/../.." && pwd)/target/tools}
jar=$prefix/tla2tools-$VERSION.jar

if [[ -f $jar ]] && echo "$SHA256  $jar" | sha256sum -c --quiet 2>/dev/null; then
  echo "$jar"; exit 0
fi
mkdir -p "$prefix"
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --retry-max-time 60 -o "$jar.part" \
  "https://github.com/tlaplus/tlaplus/releases/download/v$VERSION/tla2tools.jar"
echo "$SHA256  $jar.part" | sha256sum -c --quiet
mv "$jar.part" "$jar"
echo "$jar"
