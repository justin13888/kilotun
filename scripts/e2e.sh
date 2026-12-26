#!/usr/bin/env bash
# End-to-end: two kilotun daemons, each in its own network namespace, over kernel WireGuard and a
# veth pair standing in for the network (README, Verification). Runs rootless: it re-executes
# itself in a new user, mount and network namespace, so it needs no privileges and leaves nothing
# behind. Usage: scripts/e2e.sh [scenario ...]; with none, every scenario runs. E2E_BIN=PATH tests
# that binary instead of a fresh build.
#
# Stepping the OS clock needs root outside the namespace, so the clock_step scenario runs only
# with E2E_CLOCK=sudo, which lets a helper here run `sudo date` when the scenario asks. The step
# moves the whole host's clock, so use it only on a disposable machine such as a CI runner.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${KILOTUN_E2E_INNER:-}" != 1 ]]; then
  # E2E_BIN tests a given binary, such as a release download, instead of building one.
  [[ -n ${E2E_BIN:-} ]] || cargo build --release --locked -p kilotun
  clock=()
  if [[ ${E2E_CLOCK:-} == sudo ]]; then
    ctl=$(mktemp -d)
    mkfifo "$ctl/ask" "$ctl/done"
    # Steps are relative, so the clock ends where it would have been.
    while read -r step <"$ctl/ask"; do
      sudo date -s "now $step" >/dev/null
      echo stepped >"$ctl/done"
    done &
    helper=$!
    trap 'kill $helper 2>/dev/null || true; rm -rf "$ctl"' EXIT
    clock=(E2E_CLOCK_CTL="$ctl")
  fi
  status=0
  unshare -rnm --propagation private env KILOTUN_E2E_INNER=1 "${clock[@]}" "$0" "$@" || status=$?
  exit "$status"
fi

BIN=$(realpath "${E2E_BIN:-target/release/kilotun}")
WORK=$(mktemp -d)
# E2E_KEEP=1 keeps the logs and measurements for a look afterwards.
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true
  if [[ ${E2E_KEEP:-} == 1 ]]; then echo "kept $WORK"; else rm -rf "$WORK"; fi' EXIT

# Private /run, so `ip netns` and the health sockets live only in this mount namespace.
mount -t tmpfs none /run
mkdir -p /run/netns

fail() {
  echo "FAIL: $*" >&2
  for h in i r; do
    echo "--- $h log (last 20 lines)" >&2
    tail -20 "$WORK/$h.log" >&2 || true
  done
  exit 1
}

# health HOST EXPR: a Python expression over the host's health document `d` and its first
# peer `p`, e.g. `p["epoch_id"]` or `d["drops"].get("bad_mac1", 0)`.
health() {
  ip netns exec "$1" "$BIN" health --socket "$WORK/$1/health.sock" 2>/dev/null |
    python3 -I -c "import json,sys; d=json.load(sys.stdin); p=d['peers'][0]; print($2)" 2>/dev/null
}

# up: both ends report the same, non-null epoch ID.
up() {
  local a b
  a=$(health i 'p["epoch_id"]') || return 1
  b=$(health r 'p["epoch_id"]') || return 1
  [[ "$a" != None && "$a" == "$b" ]]
}

# wait_for SECONDS COMMAND...: polls every 0.5 s.
wait_for() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < deadline)) || return 1
    sleep 0.5
  done
}

ping_tunnel() {
  ip netns exec i ping -c 1 -W 1 10.0.0.2 >/dev/null
}

setup() {
  ip netns add i
  ip netns add r
  ip link add veth-i netns i type veth peer veth-r netns r
  ip -n i addr add 192.0.2.1/24 dev veth-i
  ip -n r addr add 192.0.2.2/24 dev veth-r
  local h n
  for h in i r; do
    ip -n "$h" link set lo up
    ip -n "$h" link set "veth-$h" up
    mkdir -p "$WORK/$h"
    "$BIN" keygen "$WORK/$h/private" >/dev/null
  done
  # Each side gets the other's public keys, as an operator would copy them.
  for h in i r; do
    n=$([[ $h == i ]] && echo r || echo i)
    mkdir -p "$WORK/$h/peer"
    cp "$WORK/$n/private/"{mlkem.pub,mceliece.pub,wireguard.pub} "$WORK/$h/peer/"
  done
  # The interface and its address are the OS's; kilotun owns its peers.
  ip -n i link add wg0 type wireguard
  ip -n i addr add 10.0.0.1/24 dev wg0
  ip -n r link add wg0 type wireguard
  ip -n r addr add 10.0.0.2/24 dev wg0

  cat >"$WORK/i/kilotun.toml" <<EOF
role = "initiator"
interface = "wg0"
private_keys = "$WORK/i/private"
health_socket = "$WORK/i/health.sock"
log = "debug"
[nts]
servers = ["nts.invalid"]
quorum = 1
[[peer]]
name = "r"
public_keys = "$WORK/i/peer"
endpoint = "192.0.2.2:51820"
recovery = "192.0.2.2:51822"
tunnel_address = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
EOF
  cat >"$WORK/r/kilotun.toml" <<EOF
role = "responder"
interface = "wg0"
private_keys = "$WORK/r/private"
listen_port = 51820
recovery_listen = "192.0.2.2:51822"
health_socket = "$WORK/r/health.sock"
log = "debug"
[nts]
servers = ["nts.invalid"]
quorum = 1
[[peer]]
name = "i"
public_keys = "$WORK/r/peer"
tunnel_address = "10.0.0.1"
allowed_ips = ["10.0.0.1/32"]
EOF
}

declare -A PID
# start HOST [ARG...]: extra arguments go to `kilotun run`.
start() {
  local h=$1
  shift
  # The namespace's memlock limit can't be raised from inside it: see docs/hardening.md.
  # Each log line gets the wall-clock time, to line events up with the measurements.
  ip netns exec "$h" "$BIN" run --config "$WORK/$h/kilotun.toml" --allow-unlocked-memory "$@" \
    > >(while IFS= read -r line; do echo "$EPOCHREALTIME $line"; done >>"$WORK/$h.log") 2>&1 &
  PID[$h]=$!
}

stop() {
  kill "${PID[$1]}"
  wait "${PID[$1]}" || true
}

# teardown HOST [CONFIG]: what the systemd unit's ExecStopPost runs.
teardown() {
  ip netns exec "$1" "$BIN" teardown --config "$WORK/$1/${2:-kilotun.toml}" --allow-unlocked-memory
}

scenario_up() {
  wait_for 20 up || fail "the tunnel didn't come up"
  wait_for 10 ping_tunnel || fail "no traffic through the tunnel"
  [[ $(health i 'p["dark"]') == False ]] || fail "initiator still dark"
  # No NTS server is reachable here: the tunnel runs regardless, and health says so.
  [[ $(health i 'd["nts"]["quorum"]') == False ]] || fail "NTS quorum without NTS"
}

# An interface something else configured: the daemon refuses to start on it, and leaves its key
# and its peer as they were.
scenario_foreign_interface() {
  local before status=0
  ip -n i link add theirs type wireguard
  ip netns exec i wg set theirs private-key <(wg genkey) listen-port 51901 \
    peer "$(wg genkey | wg pubkey)" allowed-ips 10.8.0.2/32
  before=$(ip netns exec i wg show theirs dump)
  sed 's/^interface = .*/interface = "theirs"/' "$WORK/i/kilotun.toml" >"$WORK/i/foreign.toml"
  timeout 20 ip netns exec i "$BIN" run --config "$WORK/i/foreign.toml" --allow-unlocked-memory \
    >"$WORK/foreign.log" 2>&1 || status=$?
  [[ $status == 1 ]] || fail "exit $status on someone else's interface: $(cat "$WORK/foreign.log")"
  grep -q 'theirs is a WireGuard interface something else configured' "$WORK/foreign.log" ||
    fail "no reason given: $(cat "$WORK/foreign.log")"
  [[ $(ip netns exec i wg show theirs dump) == "$before" ]] || fail "it changed the interface"
  # Nor does the teardown the unit runs after that failed start touch it.
  status=0
  teardown i foreign.toml >"$WORK/foreign.log" 2>&1 || status=$?
  [[ $status == 1 ]] || fail "teardown: exit $status on someone else's interface: $(cat "$WORK/foreign.log")"
  [[ $(ip netns exec i wg show theirs dump) == "$before" ]] || fail "teardown changed the interface"
  ip -n i link delete theirs
  up || fail "the running tunnel went down"
}

scenario_initiator_restart() {
  local before
  before=$(health i 'p["epoch_id"]')
  stop i
  # Stopping goes dark: no traffic on the old PSK.
  ! ping_tunnel || fail "traffic flowed after the initiator stopped"
  start i
  wait_for 20 up || fail "no recovery after the initiator restarted"
  [[ $(health i 'p["epoch_id"]') != "$before" ]] || fail "the old epoch came back"
  wait_for 10 ping_tunnel || fail "no traffic after recovery"
}

# A crash runs none of the daemon's own code, so the kernel keeps the peer and traffic flows on the
# old PSK, until the teardown.
scenario_crash() {
  local h
  for h in i r; do
    kill -KILL "${PID[$h]}"
    wait "${PID[$h]}" 2>/dev/null || true
  done
  ping_tunnel || fail "the session died with the daemons: is the teardown still needed?"
  teardown i || fail "teardown failed after a crash"
  [[ -z $(ip netns exec i wg show wg0 peers) ]] || fail "teardown left the peer"
  ! ping_tunnel || fail "traffic flowed after the teardown"
  start r
  start i
  wait_for 60 up || fail "no recovery after the crash"
  wait_for 10 ping_tunnel || fail "no traffic after recovery"
}

scenario_responder_restart() {
  stop r
  start r
  # Found at the next in-tunnel exchange or desync check, then recovered.
  wait_for 200 up || fail "no recovery after the responder restarted"
  wait_for 10 ping_tunnel || fail "no traffic after recovery"
  [[ $(health i 'p["recoveries"]') -ge 2 ]] || fail "no recovery counted"
}

# PSK desync: R installs the next epoch and its Ack is lost; recovery puts both on a fresh PSK.
scenario_lost_ack() {
  FAILED_BEFORE=$(health i 'p["exchanges_failed"]')
  # An Ack is 56 bytes; with the UDP header, 64. Nothing else kilotun sends is that size.
  ip netns exec r nft -f - <<'NFT'
table inet e2e {
  chain out {
    type filter hook output priority 0;
    udp sport 51821 udp length 64 drop
  }
}
NFT
  wait_for 150 r_ahead || fail "R never got ahead"
  # Every retransmitted Ack is lost too, so the in-tunnel exchange times out and recovery runs
  # on the recovery path, which the rule leaves alone.
  wait_for 60 exchange_failed || fail "the lost Ack went uncounted"
  wait_for 60 up || fail "no recovery from the lost Ack"
  ip netns exec r nft delete table inet e2e
  wait_for 10 ping_tunnel || fail "no traffic after recovery"
}

exchange_failed() {
  [[ $(health i 'p["exchanges_failed"]') -gt $FAILED_BEFORE ]]
}

# r_ahead: R is on an epoch I isn't on. It compares IDs, which both ends share, not the `epoch`
# counters, which restart with each daemon. Neither end may be dark (a null ID).
r_ahead() {
  local a b
  a=$(health i 'p["epoch_id"]') || return 1
  b=$(health r 'p["epoch_id"]') || return 1
  [[ "$a" != None && "$b" != None && "$a" != "$b" ]]
}

# drops HOST: every drop the host counted.
drops() {
  health "$1" 'sum(d["drops"].values())'
}

# Unauthenticated flood on every open port: no reply, every datagram dropped, tunnel unharmed.
scenario_flood() {
  local before replies
  before=$(drops r)
  replies=$(ip netns exec i python3 -I - <<'PY'
import os, random, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.2)
targets = [("192.0.2.2", 51822), ("192.0.2.2", 51820), ("10.0.0.2", 51821)]
for n in range(3000):
    size = random.choice([1, 8, 56, 64, 144, 1200, random.randrange(1, 1400)])
    body = bytearray(os.urandom(size))
    if size >= 8 and n % 2:
        body[0:4] = bytes([random.randrange(0x81, 0x86), 1, 0, 1])  # plausible header
    s.sendto(bytes(body), random.choice(targets))
replies = 0
try:
    while True:
        s.recv(2048)
        replies += 1
except socket.timeout:
    pass
print(replies)
PY
  )
  [[ $replies == 0 ]] || fail "$replies replies to unauthenticated datagrams"
  [[ $(drops r) -gt $before ]] || fail "the flood went uncounted"
  up || fail "the flood brought the tunnel down"
  ping_tunnel || fail "no traffic after the flood"
}

# Recovery needed while its path is down: the tunnel stays dark, health says why, and it comes
# back by itself once the path does.
scenario_recovery_down() {
  ip -n i link set veth-i down
  stop i
  start i
  # One reading, so dark and the reason come from the same moment.
  wait_for 60 recovery_blocked ||
    fail "health never said dark with recovery blocked: $(health i 'p["dark"], p["recovery"]')"
  ! ping_tunnel || fail "traffic without a PSK"
  ip -n i link set veth-i up
  wait_for 120 up || fail "no recovery once the path was back"
  wait_for 10 ping_tunnel || fail "no traffic after recovery"
}

listening() {
  [[ -n $(ip netns exec r ss -Hltn src "$1") ]]
}

recovery_blocked() {
  [[ $(health i 'p["dark"] and p["recovery"] is not None') == True ]]
}

# Hostile recovery path: I's recovery goes through a proxy that replays, reorders, truncates and
# rewrites every datagram. Nothing it alters installs a PSK, both ends count the drops, and
# recovery succeeds once clean datagrams get through.
scenario_hostile_recovery() {
  local before_i before_r altered
  before_i=$(drops i)
  before_r=$(drops r)
  mkfifo "$WORK/proxy.in"
  ip netns exec i python3 -I scripts/e2e-proxy.py 51830 192.0.2.2 51822 \
    <"$WORK/proxy.in" >"$WORK/proxy.out" &
  exec 3>"$WORK/proxy.in"
  sed -i 's/^recovery = .*/recovery = "127.0.0.1:51830"/' "$WORK/i/kilotun.toml"
  # A changed configuration drops the PSK and recovers, through the proxy.
  kill -HUP "${PID[i]}"
  wait_for 120 up || fail "no recovery through the hostile path"
  wait_for 10 ping_tunnel || fail "no traffic after recovery"
  exec 3>&-
  wait_for 5 test -s "$WORK/proxy.out"
  altered=$(cat "$WORK/proxy.out")
  [[ $altered -gt 0 ]] || fail "the proxy altered nothing"
  [[ $(drops r) -gt $before_r && $(drops i) -gt $before_i ]] || fail "altered datagrams went uncounted"
  echo "  $altered altered datagrams; drops: i $(health i 'd["drops"]'), r $(health r 'd["drops"]')"
  sed -i 's/^recovery = .*/recovery = "192.0.2.2:51822"/' "$WORK/i/kilotun.toml"
  kill -HUP "${PID[i]}"
  wait_for 60 up || fail "no recovery once the path was clean"
}

# OS clock stepped an hour back, then forward: rotation keeps its schedule on the monotonic
# clock; WireGuard, which timestamps handshakes with the OS clock, may refuse handshakes after
# the step back, and recovery brings the tunnel back within the spec's bound. Both namespaces
# share one kernel, so the step hits both ends.
scenario_clock_step() {
  if [[ -z ${E2E_CLOCK_CTL:-} ]]; then
    echo "  skipped: needs E2E_CLOCK=sudo"
    return
  fi
  EPOCH_BEFORE=$(health i 'p["epoch"]')
  step "-1 hour"
  # Two epochs at the spec's 120 s, and the recovery bound of 210 s: the tunnel must carry
  # traffic at the end, and rotation must not have stopped.
  wait_for 300 rotated_twice || fail "rotation stopped after the clock stepped back"
  wait_for 210 ping_tunnel || fail "no traffic after the clock stepped back"
  step "+1 hour"
  EPOCH_BEFORE=$(health i 'p["epoch"]')
  wait_for 150 rotated_once || fail "rotation stopped after the clock stepped forward"
  wait_for 210 ping_tunnel || fail "no traffic after the clock stepped forward"
}

rotated_twice() {
  [[ $(health i 'p["epoch"]') -ge $((EPOCH_BEFORE + 2)) ]]
}

rotated_once() {
  [[ $(health i 'p["epoch"]') -gt $EPOCH_BEFORE ]]
}

# step "-1 hour" | "+1 hour": asks the helper outside the namespace.
step() {
  echo "$1" >"$E2E_CLOCK_CTL/ask"
  read -r _ <"$E2E_CLOCK_CTL/done"
}

# A revoked initiator: R reloads without its keys, drops the peer, and refuses its exchanges.
scenario_revocation() {
  "$BIN" keygen "$WORK/other" >/dev/null
  mv "$WORK/r/peer" "$WORK/r/peer.revoked"
  mkdir "$WORK/r/peer"
  cp "$WORK/other/"{mlkem.pub,mceliece.pub,wireguard.pub} "$WORK/r/peer/"
  kill -HUP "${PID[r]}"
  wait_for 10 no_traffic || fail "traffic flowed after revocation"
  wait_for 200 refused || fail "R never refused the revoked peer's exchange"
  ! ping_tunnel || fail "traffic from a revoked peer"
}

no_traffic() {
  ! ping_tunnel
}

refused() {
  [[ $(health r 'd["drops"].get("unknown_peer", 0)') -gt 0 ]]
}

# Performance (README, Verification; decision 0005): kilotun's tunnel against bare WireGuard
# with a fixed PSK on the same veth, alternating runs of parallel streams in both directions,
# under netem when the kernel has it, at the spec's epoch interval and at a 10 s stress interval.
# Passes when kilotun is no slower than the runs' own error (two standard errors of the
# difference of the means) explains, and the switch probe loses
# nothing across PSK switches.
PERF_SECONDS=${PERF_SECONDS:-20}
PERF_ROUNDS=${PERF_ROUNDS:-5}
PERF_PHASES=${PERF_PHASES:-spec stress}

scenario_performance() {
  bare_link
  if netem "loss gemodel 0.5% 20%"; then
    echo "  netem: delay 5 ms ± 1 ms, bursty loss 0.5%, reordering 1%, both ways"
  elif [[ ${E2E_NETEM:-} == require ]]; then
    fail "netem required but unavailable (modprobe sch_netem)"
  else
    echo "  netem unavailable here (sch_netem not loaded): measuring without it"
  fi
  # One server per link: iperf3 serves one test at a time, and a test that bursty loss leaves
  # half torn down must not make the other link's runs fail as busy.
  ip netns exec r iperf3 -s -B 10.0.0.2 >/dev/null 2>&1 &
  ip netns exec r iperf3 -s -B 10.1.0.2 >/dev/null 2>&1 &
  # Listening is checked on r itself: a test run across the impaired link could stall for
  # seconds in a loss burst, and the measured runs retry for that already.
  for addr in 10.0.0.2 10.1.0.2; do
    wait_for 5 listening "$addr:5201" || fail "no iperf3 server on $addr"
  done
  if [[ $PERF_PHASES == *spec* ]]; then
    perf_compare spec
  fi
  if [[ $PERF_PHASES == *stress* ]]; then
    stop i
    start i --epoch-interval 10
    wait_for 60 up || fail "no tunnel with the stress interval"
    perf_compare stress
    switch_probe
  fi
}

# netem [LOSS]: delay with jitter and reordering on both veths, and LOSS if given. Fails when
# the kernel has no netem.
netem() {
  local h
  for h in i r; do
    # shellcheck disable=SC2086 # LOSS is several words
    ip netns exec "$h" tc qdisc replace dev "veth-$h" root netem delay 5ms 1ms \
      distribution normal ${1:-} reorder 1% 25% 2>/dev/null || return 1
  done
}

# switch_probe: whether a PSK switch ever stalls the tunnel. Under netem's loss no gap can be
# told from the network's, and its bursts, counted in packets, last seconds on a sparse flow;
# so here netem keeps its delay, jitter and reordering but loses nothing, and any ping lost is
# the tunnel's. 20 Mbit/s of TCP keeps it busy while a ping every 50 ms watches it, for six
# switches at the stress interval.
switch_probe() {
  local epochs lost
  netem || true
  epochs=$(health i 'p["epoch"]')
  ip netns exec i iperf3 -c 10.0.0.2 -b 20M -t 62 >/dev/null 2>&1 &
  lost=$(ip netns exec i ping -i 0.05 -c 1200 -W 1 -q 10.0.0.2 |
    sed -n 's/.* \([0-9]*\) received.*/\1/p')
  wait $! || true
  lost=$((1200 - lost))
  echo "  switch probe: $(($(health i 'p["epoch"]') - epochs)) switches, $lost of 1200 pings lost"
  [[ $lost == 0 ]] || fail "the tunnel lost packets across PSK switches"
}

# bare_link: wg1 on 10.1.0.0/24, a fixed PSK, no daemon.
bare_link() {
  local psk h n
  umask 077
  psk=$(wg genpsk)
  for h in i r; do
    wg genkey >"$WORK/$h/bare.key"
    wg pubkey <"$WORK/$h/bare.key" >"$WORK/$h/bare.pub"
  done
  for h in i r; do
    n=$([[ $h == i ]] && echo r || echo i)
    ip -n "$h" link add wg1 type wireguard
    ip -n "$h" addr add "10.1.0.$([[ $h == i ]] && echo 1 || echo 2)/24" dev wg1
    ip netns exec "$h" wg set wg1 private-key "$WORK/$h/bare.key" listen-port 51900 \
      peer "$(cat "$WORK/$n/bare.pub")" preshared-key <(echo "$psk") \
      endpoint "192.0.2.$([[ $n == i ]] && echo 1 || echo 2):51900" \
      allowed-ips "10.1.0.$([[ $n == i ]] && echo 1 || echo 2)/32"
    ip -n "$h" link set wg1 up
  done
  ip netns exec i ping -c 1 -W 2 10.1.0.2 >/dev/null || fail "bare link down"
}

# perf_compare LABEL: alternating bare and kilotun runs, both directions.
# perf_compare PHASE: kilotun against bare WireGuard under the current settings. Four one-sided
# comparisons at two standard errors would fail one run in eleven on noise alone, so a phase
# that misses is measured again on fresh runs and fails only if those miss too
# (docs/decisions/0005-epoch-interval.md).
perf_compare() {
  local epochs_before recoveries_before
  epochs_before=$(health i 'p["epoch"]')
  recoveries_before=$(health i 'p["recoveries"]')
  perf_rounds "$1"
  echo "  $1: $(($(health i 'p["epoch"]') - epochs_before)) epochs," \
    "$(($(health i 'p["recoveries"]') - recoveries_before)) recoveries"
  perf_judge "$1" && return
  echo "  $1: outside the bar; measuring again to confirm"
  perf_rounds "again-$1"
  perf_judge "again-$1" || fail "performance bar missed ($1), twice"
}

perf_rounds() {
  local round dir
  for ((round = 0; round < PERF_ROUNDS; round++)); do
    for dir in up down; do
      iperf bare "$dir" 10.1.0.2 "$1-$round"
      iperf kilotun "$dir" 10.0.0.2 "$1-$round"
    done
  done
}

# perf_judge LABEL: whether the runs tagged LABEL keep kilotun within the bar, both ways.
perf_judge() {
  python3 -I - "$WORK/perf" "$1" <<'PY'
import glob, json, statistics, sys
work, label = sys.argv[1], sys.argv[2]
ok = True
for d in ("up", "down"):
    rates, empty = {}, {}
    for link in ("bare", "kilotun"):
        rates[link], empty[link] = [], 0
        for f in sorted(glob.glob(f"{work}/{link}-{d}-{label}-*.json")):
            r = json.load(open(f))
            rates[link].append(r["end"]["sum_received"]["bits_per_second"] / 1e6)
            empty[link] += sum(1 for i in r["intervals"] if i["sum"]["bytes"] == 0)
    b, k = rates["bare"], rates["kilotun"]
    # The run-to-run error: two standard errors of the difference of the means, so kilotun
    # fails only when it is slower than the noise of both links' runs explains.
    error = 2 * (statistics.variance(b) / len(b) + statistics.variance(k) / len(k)) ** 0.5
    slower = statistics.mean(b) - statistics.mean(k)
    within = slower <= error
    ok &= within
    # Seconds that carried nothing are the loss model's on either link; the switch probe is
    # what judges stalls.
    print(f"    {d}: bare {statistics.mean(b):.1f} Mbit/s, kilotun {statistics.mean(k):.1f} "
          f"Mbit/s, slower by {slower:.1f} against an error of {error:.1f}: "
          f"{'within' if within else 'OUTSIDE'}; empty seconds: bare {empty['bare']}, "
          f"kilotun {empty['kilotun']}")
sys.exit(0 if ok else 1)
PY
}

# iperf LINK DIRECTION ADDRESS TAG
iperf() {
  local reverse=() attempt status out="$WORK/perf/$1-$2-$4.json"
  [[ $2 == down ]] && reverse=(-R)
  mkdir -p "$WORK/perf"
  # Bursty loss can cost iperf3 its control connection, on either link: up to three tries. iperf3
  # can also crash under it (a segfault, seen in CI), server and client together, so a server gone is started again.
  for attempt in 1 2 3; do
    if ! listening "$3:5201"; then
      echo "  iperf3 server on $3 had exited: starting it again"
      ip netns exec r iperf3 -s -B "$3" >/dev/null 2>&1 &
      wait_for 5 listening "$3:5201" || fail "no iperf3 server on $3"
    fi
    status=0
    ip netns exec i iperf3 -c "$3" -P 4 -t "$PERF_SECONDS" -J "${reverse[@]}" >"$out" || status=$?
    ((status == 0)) && return
    echo "  iperf3 over $1 ($2), try $attempt: exit $status, $(python3 -I -c \
      'import json,sys; print(json.load(open(sys.argv[1])).get("error"))' "$out" 2>/dev/null ||
      echo "no report")"
    sleep 5
  done
  fail "iperf3 over $1 failed three times"
}

setup
start r
start i
scenarios=("$@")
[[ ${#scenarios[@]} -gt 0 ]] || scenarios=(up foreign_interface flood lost_ack hostile_recovery initiator_restart crash responder_restart recovery_down clock_step performance revocation)
for s in "${scenarios[@]}"; do
  echo "--- $s"
  started=$SECONDS
  "scenario_$s"
  echo "ok $s ($((SECONDS - started)) s)"
done
