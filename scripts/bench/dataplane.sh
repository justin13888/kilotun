#!/usr/bin/env bash
# Data-plane benchmark: plain WireGuard, no kilotun, one implementation at a time, between two
# network namespaces joined by a veth pair (README, Data plane; docs/decisions/0003-data-plane.md).
#
#   dataplane.sh tools    build the userspace implementations into $TOOLS at pinned versions
#   dataplane.sh run      benchmark every implementation in $IMPLS; raw results go to $OUT
#
# Every implementation gets the same fixed PSK, MTU and offload settings. Runs interleave the
# implementations so slow drift on the host (thermal, background load) spreads across all of
# them. Each run measures parallel iperf3 TCP streams in both directions and records throughput,
# retransmits, host CPU time, UDP receive-buffer drops and the host's load average. Both ends share
# one host here, so CPU time is the pair's total, and on a shared host it includes other load.
# scripts/bench/summarize.py applies the decision rule to $OUT/results.csv.
#
# Not root: the script re-runs itself in a new user, mount and network namespace, so it needs
# only unprivileged user namespaces and the wireguard module already loaded. Root: it uses the
# host's namespaces and removes what it created on exit.
#
# OFFLOADS=off turns off segmentation and receive offloads on the veth pair, so every datagram
# crosses as itself, as it would through a NIC without UDP offloads. With them on, a UDP GSO
# super-packet crosses a veth pair whole, which no physical link does; bytes_per_skb in the
# results shows how much each implementation relies on that.
#
# Knobs (environment): IMPLS, RUNS, DURATION, STREAMS, MTU, OFFLOADS, OUT, TOOLS.
set -euo pipefail
umask 077

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

IMPLS=${IMPLS:-"kernel gotatun boringtun wireguard-go"}
RUNS=${RUNS:-10}
DURATION=${DURATION:-30}
STREAMS=${STREAMS:-4}
MTU=${MTU:-1420}
OFFLOADS=${OFFLOADS:-on}
TOOLS=${TOOLS:-$repo/target/bench/tools}
OUT=${OUT:-$repo/target/bench/dataplane/$(date -u +%Y%m%dT%H%M%SZ)}

# Pinned versions of the userspace implementations. `tools` fetches only through verifying
# channels: the Rust ones from crates.io with --locked (crates.io checksums every crate in the
# lock file), Go through mise (checked against go.dev's published SHA-256), and wireguard-go by
# commit through the Go module proxy, which the Go checksum database verifies.
GOTATUN_VERSION=0.11.0
BORINGTUN_VERSION=0.7.1
# wireguard-go tags lack the "v" Go modules need, so it is pinned by commit: this one, of
# 2026-10-24, is newer than its last tag, 0.0.20250522.
WIREGUARD_GO_VERSION=b3bc704ef0ee21a36298601a9e1e5ff90377ac52
GO_VERSION=1.27.5

tools() {
  mkdir -p "$TOOLS"
  cargo install --locked --root "$TOOLS" "gotatun-cli@$GOTATUN_VERSION"
  cargo install --locked --root "$TOOLS" "boringtun-cli@$BORINGTUN_VERSION"
  GOBIN="$TOOLS/bin" GOFLAGS=-mod=mod GOTOOLCHAIN=local \
    mise x "go@$GO_VERSION" -- go install "golang.zx2c4.com/wireguard@$WIREGUARD_GO_VERSION"
}

# Start one implementation's interface $2 in namespace $1.
start_wg() {
  local ns=$1 dev=$2 impl=$3
  case $impl in
    kernel) ip -n "$ns" link add "$dev" type wireguard ;;
    gotatun) ip netns exec "$ns" env WG_SUDO=1 "$TOOLS/bin/gotatun" -f "$dev" \
      >"$OUT/log/$impl-$dev.log" 2>&1 & ;;
    boringtun) ip netns exec "$ns" "$TOOLS/bin/boringtun-cli" -f --disable-drop-privileges \
      "$dev" >"$OUT/log/$impl-$dev.log" 2>&1 & ;;
    wireguard-go) ip netns exec "$ns" env WG_PROCESS_FOREGROUND=1 "$TOOLS/bin/wireguard" -f \
      "$dev" >"$OUT/log/$impl-$dev.log" 2>&1 & ;;
    *) echo "unknown implementation: $impl" >&2; exit 2 ;;
  esac

  for _ in $(seq 100); do
    ip -n "$ns" link show "$dev" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  echo "$impl: $dev never appeared" >&2; exit 1
}

stop_wg() {
  local impl=$1
  ip -n kt-a link del wgA 2>/dev/null || true
  ip -n kt-b link del wgB 2>/dev/null || true
  if [[ $impl != kernel ]]; then
    pkill -f "$TOOLS/bin/" 2>/dev/null || true
    wait 2>/dev/null || true
  fi
  rm -f /run/wireguard/wgA.sock /run/wireguard/wgB.sock
}

configure() {
  local ns=$1 dev=$2 key=$3 peer_pub=$4 peer_ip=$5 port=$6 addr=$7
  ip netns exec "$ns" wg set "$dev" private-key "$key" listen-port "$port" \
    peer "$peer_pub" preshared-key "$OUT/psk" endpoint "$peer_ip:$port" allowed-ips 0.0.0.0/0
  ip -n "$ns" addr add "$addr/24" dev "$dev"
  ip -n "$ns" link set "$dev" mtu "$MTU" up
}

# Busy CPU seconds across every core since boot, from /proc/stat.
cpu_busy() {
  awk -v hz="$(getconf CLK_TCK)" '/^cpu / { print ($2 + $3 + $4 + $7 + $8) / hz }' /proc/stat
}

# Packets and bytes sent on both veth ends: skbs, which a GSO super-packet counts as one.
veth_tx() {
  local p=0 b=0 x y
  read -r x y < <(ip netns exec kt-a cat /sys/class/net/va/statistics/tx_packets /sys/class/net/va/statistics/tx_bytes | paste -sd' ')
  p=$(( p + x )) b=$(( b + y ))
  read -r x y < <(ip netns exec kt-b cat /sys/class/net/vb/statistics/tx_packets /sys/class/net/vb/statistics/tx_bytes | paste -sd' ')
  echo "$(( p + x )) $(( b + y ))"
}

udp_rcvbuf_errors() {
  # shellcheck disable=SC2016 # awk fields, not shell variables
  ip netns exec "$1" awk '/^Udp:/ { if (h) { print $6 } else { h = 1 } }' /proc/net/snmp
}

fingerprint() {
  {
    echo "date: $(date -u +%FT%TZ)"
    echo "kernel: $(uname -r)"
    echo "cpu: $(awk -F': ' '/model name/ { print $2; exit }' /proc/cpuinfo)"
    echo "cores: $(nproc)"
    echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
    echo "virt: $(systemd-detect-virt 2>/dev/null || true)"
    echo "iperf3: $(iperf3 --version | head -n 1)"
    echo "wg: $(wg --version)"
    echo "gotatun: $GOTATUN_VERSION"
    echo "boringtun: $BORINGTUN_VERSION"
    echo "wireguard-go: $WIREGUARD_GO_VERSION"
    echo "kilotun: $(git -C "$repo" rev-parse --short HEAD 2>/dev/null || echo unknown)"
    echo "impls: $IMPLS"
    echo "runs: $RUNS, duration: ${DURATION}s, streams: $STREAMS, mtu: $MTU, offloads: $OFFLOADS"
    echo "veth offloads:"
    ip netns exec kt-a ethtool -k va 2>/dev/null | grep -E '^(generic|tcp|udp|rx-gro|tx-udp)' | sed 's/^/  /'
  } >"$OUT/env.txt"
}

setup_namespaces() {
  if [[ ${KT_BENCH_INNER:-} == 1 ]]; then
    # A fresh user and mount namespace: give it its own /run for netns handles and the userspace
    # implementations' control sockets.
    mount -t tmpfs tmpfs /run
  fi
  mkdir -p /run/netns /run/wireguard
  ip netns add kt-a
  ip netns add kt-b
  ip link add va netns kt-a type veth peer vb netns kt-b
  ip -n kt-a addr add 10.77.0.1/24 dev va
  ip -n kt-b addr add 10.77.0.2/24 dev vb
  ip -n kt-a link set va up
  ip -n kt-b link set vb up
  ip -n kt-a link set lo up
  ip -n kt-b link set lo up
  local ns dev
  for ns in kt-a:va kt-b:vb; do
    dev=${ns#*:} ns=${ns%:*}
    if [[ $OFFLOADS == on ]]; then
      ip netns exec "$ns" ethtool -K "$dev" gro on >/dev/null 2>&1 || true
    else
      ip netns exec "$ns" ethtool -K "$dev" gso off tso off tx-udp-segmentation off gro off \
        rx-gro-list off rx-udp-gro-forwarding off >/dev/null 2>&1 || true
    fi
  done
}

cleanup() {
  for impl in $IMPLS; do stop_wg "$impl"; done
  pkill -x iperf3 2>/dev/null || true
  ip netns del kt-a 2>/dev/null || true
  ip netns del kt-b 2>/dev/null || true
}

one() {
  local run=$1 impl=$2 dir
  start_wg kt-a wgA "$impl"
  start_wg kt-b wgB "$impl"
  configure kt-a wgA "$OUT/a.key" "$(wg pubkey <"$OUT/b.key")" 10.77.0.2 51820 10.78.0.1
  configure kt-b wgB "$OUT/b.key" "$(wg pubkey <"$OUT/a.key")" 10.77.0.1 51820 10.78.0.2
  ip netns exec kt-b iperf3 -s -1 -D -B 10.78.0.2 >/dev/null
  ip netns exec kt-a ping -c 3 -i 0.2 -W 2 10.78.0.2 >/dev/null
  for dir in forward reverse; do
    local flag=() before_cpu after_cpu drops_a drops_b json p0 b0 p1 b1
    [[ $dir == reverse ]] && flag=(-R)
    pkill -x iperf3 2>/dev/null || true
    ip netns exec kt-b iperf3 -s -1 -D -B 10.78.0.2 >/dev/null
    sleep 0.3
    drops_a=$(udp_rcvbuf_errors kt-a); drops_b=$(udp_rcvbuf_errors kt-b)
    read -r p0 b0 < <(veth_tx)
    before_cpu=$(cpu_busy)
    json="$OUT/raw/$impl-$run-$dir.json"
    ip netns exec kt-a iperf3 -c 10.78.0.2 -P "$STREAMS" -t "$DURATION" -O 2 --json "${flag[@]}" >"$json"
    after_cpu=$(cpu_busy)
    read -r p1 b1 < <(veth_tx)
    drops_a=$(( $(udp_rcvbuf_errors kt-a) - drops_a )); drops_b=$(( $(udp_rcvbuf_errors kt-b) - drops_b ))
    jq -r --arg impl "$impl" --arg run "$run" --arg dir "$dir" \
      --arg cpu "$(awk -v a="$before_cpu" -v b="$after_cpu" 'BEGIN { printf "%.2f", b - a }')" \
      --arg drops "$(( drops_a + drops_b ))" --arg load "$(cut -d' ' -f1 /proc/loadavg)" \
      --arg bps "$(( (b1 - b0) / ((p1 - p0) > 0 ? (p1 - p0) : 1) ))" --arg offloads "$OFFLOADS" \
      '[$impl, $run, $dir, (.end.sum_received.bits_per_second / 1e9 | . * 1000 | round / 1000),
        (.end.sum_sent.retransmits // 0), $cpu, $drops, $load, $bps, $offloads, '"$STREAMS"'] | @csv' \
      "$json" >>"$OUT/results.csv"
  done
  stop_wg "$impl"
}

run() {
  if [[ $EUID -ne 0 && ${KT_BENCH_INNER:-} != 1 ]]; then
    exec unshare --user --map-root-user --mount --net --propagation private \
      env KT_BENCH_INNER=1 OUT="$OUT" "$0" run
  fi
  command -v iperf3 jq wg >/dev/null
  mkdir -p "$OUT/raw" "$OUT/log"
  trap cleanup EXIT
  setup_namespaces
  wg genkey >"$OUT/a.key"; wg genkey >"$OUT/b.key"; wg genpsk >"$OUT/psk"
  chmod 600 "$OUT"/*.key "$OUT/psk"
  fingerprint
  echo '"impl","run","direction","gbps","retransmits","cpu_busy_s","udp_rcvbuf_errors","loadavg","bytes_per_skb","offloads","streams"' >"$OUT/results.csv"
  local r impl
  for r in $(seq "$RUNS"); do
    # Rotate the order each run so no implementation always goes first.
    read -r -a order <<<"$IMPLS"
    local n=${#order[@]} k
    for k in $(seq 0 $(( n - 1 ))); do
      impl=${order[$(( (k + r) % n ))]}
      echo "run $r/$RUNS: $impl" >&2
      one "$r" "$impl"
    done
  done
  rm -f "$OUT"/*.key "$OUT/psk"
  echo "results: $OUT/results.csv" >&2
}

case "${1:-}" in
  tools) tools ;;
  run) run ;;
  *) sed -n '2,20p' "$0" >&2; exit 2 ;;
esac
