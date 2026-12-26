#!/usr/bin/env bash
# The VM stress test: two VMs of different distributions and kernels, kilotun installed in each
# as docs/deploy.md says, then hours of injected faults while scripts/vm/soak.py checks the
# invariants. Rootless: KVM, user-mode networking for SSH and NTS, and scripts/vm/relay.py as
# the link between the VMs, which injects the network's faults.
#
#   vm-stress.sh
#
# VM_DURATION   how long faults run: 24h (default), 45m, 300s
# VM_SEED       the fault schedule's seed (default: the time; printed)
# VM_BIN        an x86_64 binary to install (default: scripts/release-build.sh of this tree)
# VM_RELEASE    a release tag to download and verify instead, as deploy.md does
# VM_ARCH       aarch64: the initiator is an arm64 VM, emulated, on VM_RELEASE's aarch64 binary
#               (default: this tree's version's release); a short check of kills and reloads
# VM_EPOCH      the epoch interval, seconds (default 10, as e2e's stress)
# VM_FAULTS     only these faults, comma-separated: kill, reboot, reload, clock, cut, impair, mtu,
#               memory, recovery_blocked (default: all, each once per shuffled cycle)
# VM_SELF_TEST  1: prove the PSK check catches a PSK set by hand, then stop
# VM_KEEP       1: leave the VMs running
#
# Needs qemu-system-x86_64, qemu-img, xorriso, ssh, python3 and /dev/kvm; gh with VM_RELEASE;
# podman with VM_ARCH=aarch64. Writes target/vm/<run>/: samples, events, summary, consoles.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=justin13888/kilotun
ARCH=${VM_ARCH:-x86_64}
EPOCH=${VM_EPOCH:-10}
SEED=${VM_SEED:-$(date +%s)}
default_duration=24h
[[ $ARCH == aarch64 ]] && default_duration=20m
DURATION=${VM_DURATION:-$default_duration}
case $DURATION in
  *h) duration_s=$((${DURATION%h} * 3600)) ;;
  *m) duration_s=$((${DURATION%m} * 60)) ;;
  *s) duration_s=${DURATION%s} ;;
  *) duration_s=$DURATION ;;
esac

# Cloud images, pinned by version and checksum.
DEBIAN=20261209-2687
UBUNTU=release-20261017
declare -A IMAGE_URL=(
  [debian-amd64]="https://cloud.debian.org/images/cloud/trixie/$DEBIAN/debian-13-generic-amd64-$DEBIAN.qcow2"
  [debian-arm64]="https://cloud.debian.org/images/cloud/trixie/$DEBIAN/debian-13-generic-arm64-$DEBIAN.qcow2"
  [ubuntu-amd64]="https://cloud-images.ubuntu.com/releases/noble/$UBUNTU/ubuntu-24.04-server-cloudimg-amd64.img"
)
declare -A IMAGE_SUM=(
  [debian-amd64]="sha512:57c43b80ddfa1d097bbc97d4cade1b13e6804bbd292e529354a5abe492e43a4f9b215f38ec6229cd517621caa2970fba7905a3df5b7869de26faa42e5ad77795"
  [debian-arm64]="sha512:926d2b1d837b0ea2fbca66cebf07344f3510762e18f3d0a21c7688cc9992a6f099d0a4e5cd6ad28c8e0a45cc40f6849e5c9f46a61c392199ecade94a27bc92fc"
  [ubuntu-amd64]="sha256:04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94"
)

# The responder is Debian 13 (kernel 6.12); the initiator Ubuntu 24.04 (6.8), or Debian 13 on
# arm64. The link is 10.77.0.0/24, the tunnel 10.0.0.0/24 as in deploy.md.
declare -A IMAGE=([r]=debian-amd64 [i]=ubuntu-amd64)
[[ $ARCH == aarch64 ]] && IMAGE[i]=debian-arm64
declare -A LINK_IP=([r]=10.77.0.1 [i]=10.77.0.2)
declare -A TUNNEL_IP=([r]=10.0.0.1 [i]=10.0.0.2)
declare -A ROLE=([r]=responder [i]=initiator)
declare -A PEER=([r]=i [i]=r)
RECOVERY_PORT=51822

IMAGES=target/vm/images
RUN=$PWD/target/vm/run-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$IMAGES" "$RUN"
base=$((20000 + ($$ % 4000) * 10))
declare -A SSH_PORT=([r]=$base [i]=$((base + 1)))
# The relay listens on RELAY_*; each VM receives on VM_PORT_*.
declare -A RELAY_PORT=([r]=$((base + 2)) [i]=$((base + 3)))
declare -A VM_PORT=([r]=$((base + 4)) [i]=$((base + 5)))

say() { echo "[vm] $*"; }
fail() { echo "[vm] FAIL: $*" >&2; exit 1; }

cleanup() {
  local name
  if [[ ${VM_KEEP:-} == 1 ]]; then
    say "VMs left running: ssh -i $RUN/ssh -p ${SSH_PORT[r]} (or ${SSH_PORT[i]}) root@127.0.0.1"
    return
  fi
  for name in r i; do
    [[ -f $RUN/$name.pid ]] && kill "$(cat "$RUN/$name.pid")" 2>/dev/null || true
  done
  podman stop -t 5 "kt-vm-$base-i" >/dev/null 2>&1 || true
  [[ -n ${relay_pid:-} ]] && kill "$relay_pid" 2>/dev/null || true
}
trap cleanup EXIT

fetch() {
  local name=$1 url=${IMAGE_URL[$1]} sum=${IMAGE_SUM[$1]} dir
  [[ -f $IMAGES/$name.verified && -f $IMAGES/$name.qcow2 ]] && return
  say "downloading $name"
  dir=$(mktemp -d "$PWD/target/vm/download.XXXXXX")
  curl -fsSL --retry 3 -o "$dir/image" "$url"
  echo "${sum#*:}  $dir/image" | "${sum%%:*}sum" -c --quiet - || fail "$name: checksum mismatch"
  mv "$dir/image" "$IMAGES/$name.qcow2"
  rmdir "$dir"
  touch "$IMAGES/$name.verified"
}

vssh() {
  local name=$1
  shift
  ssh -i "$RUN/ssh" -p "${SSH_PORT[$name]}" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes \
    root@127.0.0.1 "$@"
}

vscp() {
  scp -q -i "$RUN/ssh" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "$@"
}

to_vm() { vscp -P "${SSH_PORT[$1]}" "${@:2:$#-2}" "root@127.0.0.1:${*: -1}"; }
from_vm() { vscp -P "${SSH_PORT[$1]}" "root@127.0.0.1:$2" "$3"; }

seed_iso() {
  local name=$1 dir=$RUN/$1-seed
  mkdir -p "$dir"
  cat >"$dir/meta-data" <<EOF
instance-id: kt-$name-$base
local-hostname: kt-$name
EOF
  cat >"$dir/user-data" <<EOF
#cloud-config
disable_root: false
users:
  - name: root
    lock_passwd: true
    ssh_authorized_keys: ["$(cat "$RUN/ssh.pub")"]
ssh_pwauth: false
package_update: true
packages: [wireguard-tools]
runcmd:
  # The VM's clock is the test's to step; nothing may set it back.
  - systemctl mask --now systemd-timesyncd.service chrony.service 2>/dev/null || true
  # The journal outlives reboots, for the scans at the end.
  - mkdir -p /var/log/journal && systemctl restart systemd-journald
EOF
  cat >"$dir/network-config" <<EOF
version: 2
ethernets:
  mgmt0:
    match: {macaddress: "52:54:00:4b:00:$([[ $name == r ]] && echo 01 || echo 02)"}
    set-name: mgmt0
    dhcp4: true
  link0:
    match: {macaddress: "52:54:00:4b:01:$([[ $name == r ]] && echo 01 || echo 02)"}
    set-name: link0
    addresses: [${LINK_IP[$name]}/24]
EOF
  xorriso -as mkisofs -quiet -o "$RUN/$name-seed.iso" -V cidata -J -r "$dir" 2>/dev/null
}

boot() {
  local name=$1 img=${IMAGE[$1]} n
  n=$([[ $name == r ]] && echo 01 || echo 02)
  qemu-img create -q -f qcow2 -F qcow2 -b "$PWD/$IMAGES/$img.qcow2" "$RUN/$name.qcow2" 12G
  seed_iso "$name"
  local net=(
    -netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:${SSH_PORT[$name]}-:22"
    -device "virtio-net-pci,netdev=mgmt,mac=52:54:00:4b:00:$n,romfile="
    -netdev "dgram,id=link,local.type=inet,local.host=127.0.0.1,local.port=${VM_PORT[$name]},remote.type=inet,remote.host=127.0.0.1,remote.port=${RELAY_PORT[$name]}"
    -device "virtio-net-pci,netdev=link,mac=52:54:00:4b:01:$n,romfile="
    -drive "if=virtio,file=$RUN/$name.qcow2"
    -drive "if=virtio,format=raw,readonly=on,file=$RUN/$name-seed.iso"
    -m 2048 -smp 2 -display none -serial "file:$RUN/$name-console.log"
  )
  if [[ $img == *arm64 ]]; then
    podman build -q -t localhost/kilotun-vm-aarch64 scripts/vm >/dev/null
    podman run -d --rm --name "kt-vm-$base-$name" --network host --security-opt label=disable \
      -v "$PWD/target/vm:$PWD/target/vm" localhost/kilotun-vm-aarch64 \
      qemu-system-aarch64 -machine virt -cpu max -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd \
      "${net[@]}" >/dev/null
  else
    qemu-system-x86_64 -machine q35,accel=kvm -cpu host "${net[@]}" \
      -daemonize -pidfile "$RUN/$name.pid"
  fi
}

alive() {
  if [[ ${IMAGE[$1]} == *arm64 ]]; then
    podman container exists "kt-vm-$base-$1"
  else
    kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null
  fi
}

wait_ssh() {
  local name=$1 limit=$2 start=$SECONDS
  until vssh "$name" true 2>/dev/null; do
    alive "$name" || fail "$name: QEMU exited; see $RUN/$name-console.log"
    ((SECONDS - start < limit)) || fail "$name: no SSH after ${limit}s; see $RUN/$name-console.log"
    sleep 5
  done
  vssh "$name" cloud-init status --wait >/dev/null || fail "$name: cloud-init failed"
}

# The binaries and the unit, and the SHA256SUMS deploy.md checks them against.
binaries() {
  local version
  version=$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -I -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "kilotun"))')
  [[ $ARCH == aarch64 && -z ${VM_RELEASE:-} ]] && VM_RELEASE=v$version
  mkdir -p "$RUN/bin"
  if [[ -n ${VM_RELEASE:-} ]]; then
    TAG=$VM_RELEASE
    say "downloading and verifying release $TAG"
    # v0.1.0 and its pre-releases have no unit among their assets, so theirs comes from the tag,
    # unchecked. Any other release without one fails below.
    local unit=("$RUN/bin/kilotun.service")
    [[ $TAG =~ ^v0\.1\.0(-.*)?$ ]] && unit=()
    gh release download "$TAG" --repo "$REPO" --dir "$RUN/bin" --pattern SHA256SUMS \
      --pattern kilotun.service \
      --pattern "kilotun-$TAG-x86_64-unknown-linux-musl" \
      --pattern "kilotun-$TAG-aarch64-unknown-linux-musl"
    (cd "$RUN/bin" && sha256sum -c SHA256SUMS --ignore-missing --quiet)
    for f in "$RUN"/bin/kilotun-* "${unit[@]}"; do
      gh attestation verify "$f" --repo "$REPO" >/dev/null || fail "attestation of $f"
    done
    [[ ${#unit[@]} -gt 0 ]] || curl -fsSLo "$RUN/bin/kilotun.service" \
      "https://raw.githubusercontent.com/$REPO/$TAG/dist/kilotun.service"
  else
    TAG=v$version
    local out=$RUN/bin/kilotun-$TAG-x86_64-unknown-linux-musl
    if [[ -n ${VM_BIN:-} ]]; then
      cp "$VM_BIN" "$out"
    else
      say "building $TAG"
      scripts/release-build.sh x86_64-unknown-linux-musl "$TAG" "$RUN/bin" >"$RUN/build.log" 2>&1 ||
        fail "build failed; see $RUN/build.log"
    fi
    cp dist/kilotun.service "$RUN/bin/"
    (cd "$RUN/bin" && sha256sum kilotun-* kilotun.service >SHA256SUMS)
  fi
}

# docs/deploy.md, step by step, on one VM.
install_kilotun() {
  local name=$1 target=x86_64-unknown-linux-musl
  [[ ${IMAGE[$name]} == *arm64 ]] && target=aarch64-unknown-linux-musl
  say "$name: installing kilotun as docs/deploy.md says"
  # 1. The binary, and 2's unit, checked against SHA256SUMS.
  vssh "$name" mkdir -p /root/kt
  to_vm "$name" "$RUN/bin/SHA256SUMS" "$RUN/bin/kilotun-$TAG-$target" \
    "$RUN/bin/kilotun.service" /root/kt/
  vssh "$name" "cd /root/kt && sha256sum -c SHA256SUMS --ignore-missing --quiet &&
    install -m 0755 kilotun-$TAG-$target /usr/bin/kilotun"
  # 2. The user and the unit.
  vssh "$name" useradd --system --no-create-home --shell /usr/sbin/nologin kilotun
  vssh "$name" install -m 0644 /root/kt/kilotun.service /etc/systemd/system/kilotun.service
  # 3. Keys, and the public ones packed for the other host.
  vssh "$name" "install -d -m 0755 /etc/kilotun /etc/kilotun/peers &&
    kilotun keygen /etc/kilotun/private >/dev/null &&
    chown -R kilotun:kilotun /etc/kilotun/private"
  vssh "$name" kilotun pubkey /etc/kilotun/private >"$RUN/$name.pubkey"
  vssh "$name" tar -C /etc/kilotun/private -cf /root/kt/kilotun-keys.tar mlkem.pub mceliece.pub wireguard.pub
  from_vm "$name" /root/kt/kilotun-keys.tar "$RUN/$name-keys.tar"
  # 4. The tunnel address.
  vssh "$name" "mkdir -p /etc/systemd/system/kilotun.service.d &&
    cat >/etc/systemd/system/kilotun.service.d/address.conf" <<EOF
[Service]
ExecStartPre=+-/usr/sbin/ip link add wg0 type wireguard
ExecStartPre=+/usr/sbin/ip address replace ${TUNNEL_IP[$name]}/24 dev wg0
EOF
}

# Step 3's unpacking of the peer's public keys, step 5's config, and 7, the start.
configure() {
  local name=$1 peer=${PEER[$1]} pin peer_name
  peer_name=${ROLE[$peer]}
  pin=$(awk '/^mceliece_sha256/ {print $2}' "$RUN/$peer.pubkey")
  [[ -n $pin ]] || fail "no mceliece_sha256 in $peer's pubkey output"
  to_vm "$name" "$RUN/$peer-keys.tar" /root/kt/kilotun-keys.tar
  vssh "$name" "PEER=$peer_name && install -d -m 0755 \"/etc/kilotun/peers/\$PEER\" &&
    tar -C \"/etc/kilotun/peers/\$PEER\" --no-same-owner -xf /root/kt/kilotun-keys.tar mlkem.pub mceliece.pub wireguard.pub"
  vssh "$name" kilotun pubkey "/etc/kilotun/peers/$peer_name" | cmp -s - "$RUN/$peer.pubkey" ||
    fail "$name: pubkey of the copied keys differs from $peer's own"
  {
    echo "role = \"${ROLE[$name]}\""
    echo 'interface = "wg0"'
    echo 'private_keys = "/etc/kilotun/private"'
    if [[ $name == r ]]; then
      echo 'listen_port = 51820'
      echo "recovery_listen = \"${LINK_IP[r]}:$RECOVERY_PORT\""
    fi
    echo
    echo '[nts]'
    echo 'servers = ["time.cloudflare.com", "nts.netnod.se", "ptbtime1.ptb.de"]'
    echo 'quorum = 2'
    echo
    echo '[[peer]]'
    echo "name = \"$peer_name\""
    echo "public_keys = \"/etc/kilotun/peers/$peer_name\""
    echo "mceliece_sha256 = \"$pin\""
    if [[ $name == i ]]; then
      echo "endpoint = \"${LINK_IP[r]}:51820\""
      echo "recovery = \"${LINK_IP[r]}:$RECOVERY_PORT\""
    fi
    echo "tunnel_address = \"${TUNNEL_IP[$peer]}\""
    echo "allowed_ips = [\"${TUNNEL_IP[$peer]}/32\"]"
  } | vssh "$name" "cat >/etc/kilotun/kilotun.toml"
  vssh "$name" runuser -u kilotun -- kilotun check-config >/dev/null || fail "$name: check-config refused the config"
  # Not in deploy.md: the stress interval, and the probe soak.py samples through.
  vssh "$name" "cat >/etc/systemd/system/kilotun.service.d/stress.conf" <<EOF
[Service]
ExecStart=
ExecStart=/usr/bin/kilotun run --config /etc/kilotun/kilotun.toml --epoch-interval $EPOCH
EOF
  to_vm "$name" scripts/vm/probe.py /usr/local/lib/kt-probe.py
  vssh "$name" "printf '#!/bin/sh\nexec python3 -I /usr/local/lib/kt-probe.py \"\$@\"\n' \
    >/usr/local/sbin/kt-probe && chmod 0755 /usr/local/sbin/kt-probe"
}

start() {
  local name=$1
  vssh "$name" "systemctl daemon-reload && systemctl enable --now kilotun"
  sleep 3
  vssh "$name" kilotun health >/dev/null || fail "$name: no health after start"
}

say "run $RUN, seed $SEED, $DURATION of faults, epoch interval ${EPOCH}s, $ARCH"
binaries
for name in r i; do fetch "${IMAGE[$name]}"; done
ssh-keygen -q -t ed25519 -N "" -C kt-vm-stress -f "$RUN/ssh"
chmod 0600 "$RUN/ssh"
python3 -I scripts/vm/relay.py "${RELAY_PORT[r]}" "${VM_PORT[r]}" "${RELAY_PORT[i]}" "${VM_PORT[i]}" \
  "$RUN/link.json" "$RUN/link-stats.json" "$SEED" &
relay_pid=$!
for name in r i; do boot "$name"; done
wait_ssh r 600
wait_ssh i "$([[ $ARCH == aarch64 ]] && echo 3600 || echo 600)"
for name in r i; do
  # shellcheck disable=SC2016 # expanded in the VM
  say "$name: $(vssh "$name" '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(uname -m)"')"
done
for name in r i; do install_kilotun "$name"; done
for name in r i; do configure "$name"; done
start r
start i

faults=null target=null
if [[ $ARCH == aarch64 ]]; then
  faults='["f_kill", "f_reload"]'
  target='"i"'
fi
if [[ -n ${VM_FAULTS:-} ]]; then
  faults=$(python3 -I -c 'import json,sys; print(json.dumps(["f_" + f for f in sys.argv[1].split(",")]))' "$VM_FAULTS")
fi
cat >"$RUN/soak.json" <<EOF
{
  "run": "$RUN", "seed": $SEED, "duration_s": $duration_s, "bound_s": 210,
  "control": "$RUN/link.json", "ssh_key": "$RUN/ssh", "recovery_port": $RECOVERY_PORT,
  "self_test": $([[ ${VM_SELF_TEST:-} == 1 ]] && echo true || echo false),
  "faults": $faults, "target": $target,
  "vms": {
    "r": {"ssh_port": ${SSH_PORT[r]}, "role": "responder", "peer_ip": "${TUNNEL_IP[i]}"},
    "i": {"ssh_port": ${SSH_PORT[i]}, "role": "initiator", "peer_ip": "${TUNNEL_IP[r]}"}
  }
}
EOF
python3 -I scripts/vm/soak.py "$RUN/soak.json"
