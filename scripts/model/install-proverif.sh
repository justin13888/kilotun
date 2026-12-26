#!/usr/bin/env bash
# Build ProVerif from its pinned source release into PREFIX/bin (default: target/tools).
# Needs OCaml with ocamlfind and ocamlbuild; on Ubuntu 24.04:
#   apt-get install ocaml-nox ocaml-findlib ocamlbuild
# opam's package pulls in GTK for the interactive simulator, which kilotun doesn't use.
set -euo pipefail

VERSION=2.05
SHA256=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
URL="https://bblanche.gitlabpages.inria.fr/proverif/proverif$VERSION.tar.gz"
# opam's copy of the same tarball, for when ProVerif's own host is down.
MIRROR="https://opam.ocaml.org/cache/sha256/${SHA256:0:2}/$SHA256"

prefix=${1:-$(cd "$(dirname "$0")/../.." && pwd)/target/tools}
if [[ -x "$prefix/bin/proverif" ]] && grep -q "$VERSION" <<<"$("$prefix/bin/proverif" -help 2>&1)"; then
  exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# No retry starts after 60 s, so a host that only times out soon gives way to the mirror. curl 8.21
# exits 0 without a file when the server's Retry-After is past that limit, hence the last test.
fetch() {
  curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 60 \
    "$1" -o "$work/proverif.tar.gz" && [[ -s "$work/proverif.tar.gz" ]]
}
fetch "$URL" || fetch "$MIRROR"
echo "$SHA256  $work/proverif.tar.gz" | sha256sum -c --quiet
tar --no-same-owner -xzf "$work/proverif.tar.gz" -C "$work"
(cd "$work/proverif$VERSION" && ./build -nointeract >/dev/null)
mkdir -p "$prefix/bin"
install -m 0755 "$work/proverif$VERSION/proverif" "$prefix/bin/proverif"
