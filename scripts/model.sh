#!/usr/bin/env bash
# Run the formal models (docs/model/) and check every result.
#
#   model.sh [CHECK...]    every checked scenario and epochs, or only the checks named
#
# Checks are the ProVerif scenarios of docs/model/scenarios.tsv, each run on kilotun.pv with its
# defines and compared with the results the table expects, and `epochs`, TLC on epochs.tla.
# ProVerif comes from PATH or target/tools/bin; failing both, from a podman image built from
# scripts/model/Containerfile. TLC needs java on PATH (mise provides it). Output: target/model/.
set -euo pipefail
cd "$(dirname "$0")/.."

wanted() { (( ! ${#checks[@]} )) || grep -qx "$1" <<<"$(printf '%s\n' "${checks[@]}")"; }
checks=("$@")
out=target/model
mkdir -p "$out"
timeout=${MODEL_TIMEOUT:-1800}
bad=0

proverif_cmd=()
if command -v proverif >/dev/null; then
  proverif_cmd=(proverif)
elif [[ -x target/tools/bin/proverif ]]; then
  proverif_cmd=(target/tools/bin/proverif)
fi

while IFS=$'\t' read -r name defines expect status; do
  [[ $name == \#* || $name == name || -z $name ]] && continue
  if (( ${#checks[@]} )); then wanted "$name" || continue
  elif [[ $status != checked ]]; then echo "$name: skipped, open" >&2; continue; fi
  if (( ! ${#proverif_cmd[@]} )); then
    podman build -q -t localhost/kilotun-proverif scripts/model >/dev/null
    proverif_cmd=(container)
  fi
  flags=()
  [[ $defines != - ]] && for d in $defines; do flags+=("-D$d"); done
  cpp -P -undef -w "${flags[@]}" docs/model/kilotun.pv >"$out/$name.pv"
  # Each run gets only its own model, read-only, and the timeout runs where ProVerif does, so it
  # kills ProVerif and not just a container client; runs may go in parallel.
  run=(timeout -s KILL "$timeout")
  if [[ ${proverif_cmd[0]} == container ]]; then
    run=(podman run --rm --security-opt label=disable -v "$PWD/$out/$name.pv:/model.pv:ro"
      localhost/kilotun-proverif "${run[@]}" proverif /model.pv)
  else
    run+=("${proverif_cmd[@]}" "$out/$name.pv")
  fi
  start=$(date +%s)
  if ! "${run[@]}" >"$out/$name.log" 2>&1; then
    echo "$name: proverif failed or timed out; see $out/$name.log" >&2; bad=1; continue
  fi
  got=$(grep -E '^RESULT [^(]' "$out/$name.log" |
    sed -E -e 's/.* is true\.?$/true/' -e 's/.* is false\.?$/false/' -e 's/.* cannot be proved\.?$/unproved/' |
    paste -sd' ')
  secs=$(( $(date +%s) - start ))
  if [[ $got == "$expect" ]]; then
    echo "$name: ok ($got) in ${secs}s"
  else
    echo "$name: expected ($expect), got ($got); see $out/$name.log" >&2; bad=1
  fi
done <docs/model/scenarios.tsv

if wanted epochs; then
  jar=$(scripts/model/install-tla.sh)
  start=$(date +%s)
  if timeout "$timeout" java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers auto -cleanup \
      -metadir "$out/tlc" -config docs/model/epochs.cfg docs/model/epochs.tla >"$out/epochs.log" 2>&1; then
    echo "epochs: ok in $(( $(date +%s) - start ))s ($(grep -oE '[0-9,]+ distinct states found' "$out/epochs.log" | tail -1))"
  else
    echo "epochs: TLC found a violation or failed; see $out/epochs.log" >&2; bad=1
  fi
fi
exit $bad
