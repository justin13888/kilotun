#!/usr/bin/env bash
# Run the formal models (docs/model/) and check every result.
#
#   model.sh [CHECK...]    every check, or only the checks named
#
# A check is a scenario of docs/model/scenarios.tsv or `epochs`. A scenario runs Tamarin on
# kilotun.spthy with its flags, one process per lemma, and, where the table says so, ProVerif on
# kilotun.pv with its defines; each result is compared with the one the table expects. All these
# runs share one pool of MODEL_JOBS processes (by default the number of CPUs), each limited to
# MODEL_TIMEOUT seconds. `epochs` is TLC on epochs.tla, after them.
# Tamarin and ProVerif come from PATH or target/tools/bin; failing both, from podman images built
# from scripts/model/. TLC needs java on PATH (mise provides it). Output: target/model/.
set -euo pipefail
cd "$(dirname "$0")/.."

checks=("$@")
wanted() { (( ! ${#checks[@]} )) || grep -qx "$1" <<<"$(printf '%s\n' "${checks[@]}")"; }
out=target/model
mkdir -p "$out/tamarin" "$out/proverif"
timeout=${MODEL_TIMEOUT:-1800}
jobs=${MODEL_JOBS:-$(nproc)}
bad=0

# Each tool from PATH, else target/tools/bin, else "container".
find_tool() {
  if command -v "$1" >/dev/null; then echo "$1"
  elif [[ -x target/tools/bin/$1 ]]; then echo "$PWD/target/tools/bin/$1"
  else echo container; fi
}

# The Tamarin lemmas, in the order of scenarios.tsv's expect column. `honest` also proves
# `executable`, that the honest run is reachable: every other scenario only adds rules for the
# attacker (and FORWARD drops a restriction), so the same run is reachable in all of them.
lemmas=(secret_i secret_r auth_i auth_r)
lemmas_of() { if [[ $1 == honest ]]; then echo executable "${lemmas[@]}"; else echo "${lemmas[@]}"; fi; }
expect_of() { if [[ $1 == honest ]]; then echo true "${sc_expect[$1]}"; else echo "${sc_expect[$1]}"; fi; }

# One run: tool, scenario, flags, lemma (Tamarin only). Prints "tool scenario lemma result
# seconds", the result a word for Tamarin and comma-separated for ProVerif's four queries. Each
# run gets only its own model, read-only, and the timeout runs where the tool does, so it kills
# the tool and not just a container client.
# shellcheck disable=SC2329 # run by xargs
run_one() {
  local tool=$1 name=$2 defines=$3 lemma=$4 flags=() run log start result
  start=$(date +%s)
  if [[ $tool == tamarin ]]; then
    log=$out/tamarin/$name.$lemma.log
    for d in ${defines/#-/}; do flags+=("-D=$d"); done
    run=(timeout -s KILL "$timeout")
    if [[ $tamarin == container ]]; then
      run=(podman run --rm --security-opt label=disable
        -v "$PWD/docs/model/kilotun.spthy:/model.spthy:ro"
        localhost/kilotun-tamarin "${run[@]}" tamarin-prover /model.spthy)
    else
      run+=(env PATH="$(dirname "$tamarin"):$PATH" "$tamarin" docs/model/kilotun.spthy)
    fi
    # -d=0 turns off the derivation checks' timeout, so a slow host can't skip them. One thread
    # each: the pool runs one process per CPU, and Tamarin's parallel GC only adds contention.
    "${run[@]}" --prove="$lemma" -d=0 "${flags[@]}" +RTS -N1 -RTS >"$log" 2>&1 || true
    result=$(grep -aE "^  $lemma \((all-traces|exists-trace)\): " "$log" |
      sed -E -e 's/.*: verified .*/true/' -e 's/.*: falsified .*/false/' -e 's/.*: analysis incomplete.*/unproved/')
  else
    log=$out/proverif/$name.log
    for d in ${defines/#-/}; do flags+=("-D$d"); done
    cpp -P -undef -w "${flags[@]}" docs/model/kilotun.pv >"$out/proverif/$name.pv"
    run=(timeout -s KILL "$timeout")
    if [[ $proverif == container ]]; then
      run=(podman run --rm --security-opt label=disable -v "$PWD/$out/proverif/$name.pv:/model.pv:ro"
        localhost/kilotun-proverif "${run[@]}" proverif /model.pv)
    else
      run+=("$proverif" "$out/proverif/$name.pv")
    fi
    "${run[@]}" >"$log" 2>&1 || true
    result=$(grep -E '^RESULT [^(]' "$log" |
      sed -E -e 's/.* is true\.?$/true/' -e 's/.* is false\.?$/false/' -e 's/.* cannot be proved\.?$/unproved/' |
      paste -sd,)
  fi
  echo "$tool $name $lemma ${result:-failed} $(( $(date +%s) - start ))"
}

# Scenarios to run, from the table.
declare -A sc_defines sc_expect sc_proverif
names=()
while IFS=$'\t' read -r name defines expect proverif; do
  [[ $name == \#* || $name == name || -z $name ]] && continue
  wanted "$name" || continue
  names+=("$name"); sc_defines[$name]=$defines; sc_expect[$name]=$expect; sc_proverif[$name]=$proverif
done <docs/model/scenarios.tsv

if (( ${#names[@]} )); then
  tamarin=$(find_tool tamarin-prover)
  if [[ $tamarin == container ]]; then
    podman build -q -f scripts/model/tamarin.Containerfile -t localhost/kilotun-tamarin scripts/model >/dev/null
  fi
  proverif=
  for name in "${names[@]}"; do
    [[ ${sc_proverif[$name]} == yes && -z $proverif ]] || continue
    proverif=$(find_tool proverif)
    if [[ $proverif == container ]]; then
      podman build -q -t localhost/kilotun-proverif scripts/model >/dev/null
    fi
  done
  export -f run_one
  export out timeout tamarin proverif
  start=$(date +%s)
  # The longest runs first, so the pool ends together: ProVerif, then the searches for traces.
  # A run that must find a trace (executable, or a lemma expected false) gets BOUNDED: one
  # session per role, which makes the search fast, and a trace found there is a trace of the full
  # model. Every lemma expected true is proved without it, over unboundedly many sessions.
  {
    for name in "${names[@]}"; do
      if [[ ${sc_proverif[$name]} == yes ]]; then
        printf 'proverif\t%s\t%s\t-\n' "$name" "${sc_defines[$name]}"
      fi
    done
    for pass in trace proof; do
      for name in "${names[@]}"; do
        read -ra ls <<<"$(lemmas_of "$name")"
        read -ra want <<<"$(expect_of "$name")"
        for i in "${!ls[@]}"; do
          d=${sc_defines[$name]/#-/}
          if [[ ${ls[$i]} == executable || ${want[$i]} == false ]]; then
            if [[ $pass == trace ]]; then printf 'tamarin\t%s\t%s\t%s\n' "$name" "$d BOUNDED" "${ls[$i]}"; fi
          elif [[ $pass == proof ]]; then
            printf 'tamarin\t%s\t%s\t%s\n' "$name" "${d:--}" "${ls[$i]}"
          fi
        done
      done
    done
  } | xargs -P "$jobs" -L 1 -d '\n' bash -c \
    'IFS=$'"'\t'"' read -r t n d l <<<"$0"; run_one "$t" "$n" "$d" "$l"' >"$out/results"
  echo "models: ${#names[@]} scenarios in $(( $(date +%s) - start ))s, $jobs runs at a time"

  for name in "${names[@]}"; do
    got=() secs=0
    for lemma in $(lemmas_of "$name"); do
      read -r _ _ _ r s < <(grep -E "^tamarin $name $lemma " "$out/results") || { r=missing s=0; }
      got+=("$r"); secs=$(( secs > s ? secs : s ))
    done
    if [[ ${got[*]} == "$(expect_of "$name")" ]]; then
      echo "$name: tamarin ok (${got[*]}) in ${secs}s"
    else
      echo "$name: tamarin expected ($(expect_of "$name")), got (${got[*]}); see $out/tamarin/$name.*.log" >&2
      bad=1
    fi
    [[ ${sc_proverif[$name]} == yes ]] || continue
    read -r _ _ _ r s < <(grep -E "^proverif $name " "$out/results") || { r=missing s=0; }
    if [[ ${r//,/ } == "${sc_expect[$name]}" ]]; then
      echo "$name: proverif ok (${r//,/ }) in ${s}s"
    else
      echo "$name: proverif expected (${sc_expect[$name]}), got (${r//,/ }); see $out/proverif/$name.log" >&2
      bad=1
    fi
  done
fi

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
