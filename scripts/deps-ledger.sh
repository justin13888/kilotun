#!/usr/bin/env bash
# Every direct Rust dependency has a row in DEPENDENCIES.md, and every row there names a dependency
# still in use.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import json, re, subprocess, sys

meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"]))
used = {d["name"] for p in meta["packages"] for d in p["dependencies"] if not d.get("path")}

doc = open("DEPENDENCIES.md").read()
body = next(s for s in re.split(r"^## ", doc, flags=re.M) if s.startswith("Rust"))
body = body.split("### Considered and rejected")[0]
listed = set(re.findall(r"^\| ([^ |]+) \|", body, flags=re.M)) - {"Crate"}

bad = False
for n in sorted(used - listed):
    print(f"DEPENDENCIES.md: `{n}` is a dependency with no row"); bad = True
for n in sorted(listed - used):
    print(f"DEPENDENCIES.md: `{n}` has a row but isn't a dependency"); bad = True
sys.exit(1 if bad else 0)
PY
