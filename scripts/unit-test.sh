#!/usr/bin/env bash
# The systemd unit, installed for real: dist/kilotun.service runs the daemon as its own user with
# one capability under its sandbox, and the daemon must start, harden itself, configure
# WireGuard and answer on its health socket there. The end-to-end tests can't show this: they
# run as root in a user namespace, with every capability and no seccomp filter.
#
#   unit-test.sh BINARY
#
# Needs root, systemd, the wireguard module and `wg`. It installs into /usr/bin, /etc and
# /etc/systemd/system and adds a user, so run it only on a disposable machine, such as a CI
# runner; `mise run unit` builds the binary and runs it with sudo.
set -euo pipefail
bin=$1
[[ $EUID == 0 ]] || { echo "unit-test.sh needs root" >&2; exit 1; }
cd "$(dirname "$0")/.."

fail() {
  echo "FAIL: $*" >&2
  systemctl status kilotun --no-pager >&2 || true
  journalctl -u kilotun --no-pager -n 40 >&2 || true
  exit 1
}

install -m 0755 "$bin" /usr/bin/kilotun
id kilotun >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin kilotun
install -d -m 0755 /etc/kilotun /etc/kilotun/peers
rm -rf /etc/kilotun/private /etc/kilotun/peers/initiator /tmp/kilotun-peer
umask 077
kilotun keygen /etc/kilotun/private >/dev/null
chown -R kilotun:kilotun /etc/kilotun/private
# A peer's keys, as an operator would copy them from the other host.
kilotun keygen /tmp/kilotun-peer >/dev/null
install -d -m 0755 /etc/kilotun/peers/initiator
install -m 0644 /tmp/kilotun-peer/{mlkem.pub,mceliece.pub,wireguard.pub} /etc/kilotun/peers/initiator/
rm -rf /tmp/kilotun-peer
cat >/etc/kilotun/kilotun.toml <<'EOF'
role = "responder"
interface = "kt0"
private_keys = "/etc/kilotun/private"
listen_port = 51820
recovery_listen = "127.0.0.1:51822"
health_socket = "/run/kilotun/health.sock"
log = "debug"
[nts]
servers = ["time.cloudflare.com"]
quorum = 1
[[peer]]
name = "initiator"
public_keys = "/etc/kilotun/peers/initiator"
tunnel_address = "10.9.0.2"
allowed_ips = ["10.9.0.2/32"]
EOF
chmod 0644 /etc/kilotun/kilotun.toml
kilotun check-config --config /etc/kilotun/kilotun.toml >/dev/null || fail "check-config"

install -m 0644 dist/kilotun.service /etc/systemd/system/kilotun.service
# The tunnel address as docs/deploy.md sets it: a drop-in that creates the interface first.
install -d /etc/systemd/system/kilotun.service.d
cat >/etc/systemd/system/kilotun.service.d/address.conf <<'EOF'
[Service]
ExecStartPre=+-/usr/sbin/ip link add kt0 type wireguard
ExecStartPre=+/usr/sbin/ip address replace 10.9.0.1/24 dev kt0
EOF
systemctl daemon-reload
systemctl start kilotun
sleep 5
systemctl is-active --quiet kilotun || fail "the service isn't running"

pid=$(systemctl show -p MainPID --value kilotun)
status=/proc/$pid/status
# CAP_NET_ADMIN is bit 12.
[[ $(awk '/^CapEff/ {print $2}' "$status") == 0000000000001000 ]] || fail "effective capabilities: $(grep ^Cap "$status")"
[[ $(awk '/^CapPrm/ {print $2}' "$status") == 0000000000001000 ]] || fail "permitted capabilities: $(grep ^Cap "$status")"
[[ $(awk '/^NoNewPrivs/ {print $2}' "$status") == 1 ]] || fail "no-new-privileges unset"
[[ $(awk '/^Seccomp:/ {print $2}' "$status") == 2 ]] || fail "no seccomp filter"
[[ $(awk '/^VmLck/ {print $2}' "$status") -gt 0 ]] || fail "memory not locked"
[[ $(awk '/^Uid/ {print $2}' "$status") == "$(id -u kilotun)" ]] || fail "not running as kilotun"

kilotun health --socket /run/kilotun/health.sock |
  python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["role"] == "responder", d' ||
  fail "health"
[[ -n $(wg show kt0 peers) ]] || fail "no WireGuard peer on kt0"
[[ $(ip -brief address show kt0) == *10.9.0.1/24* ]] || fail "kt0 lacks its address: $(ip -brief address show kt0)"
[[ $(cat /sys/class/net/kt0/operstate) != down ]] || fail "kt0 is down"

# A reload with nothing changed keeps it running.
systemctl reload kilotun
sleep 2
systemctl is-active --quiet kilotun || fail "the service died on reload"

# A crash: the unit removes the peer the daemon left, before the restart (RestartSec=5s) adds it
# back. The restart is held off, so an empty interface can only be the teardown's doing.
install -d /run/systemd/system/kilotun.service.d
printf '[Service]\nRestart=no\n' >/run/systemd/system/kilotun.service.d/no-restart.conf
systemctl daemon-reload
[[ -n $(wg show kt0 peers) ]] || fail "no WireGuard peer on kt0 before the crash"
systemctl kill --kill-whom=main --signal=KILL kilotun
for _ in {1..20}; do
  [[ $(systemctl show -p ActiveState --value kilotun) == failed ]] && break
  sleep 0.5
done
[[ $(systemctl show -p Result --value kilotun) == signal ]] ||
  fail "the crash ended as $(systemctl show -p ActiveState,Result kilotun)"
[[ $(systemctl show -p ExecStopPost --value kilotun) == *"code=exited ; status=0"* ]] || fail "the teardown failed"
[[ -z $(wg show kt0 peers) ]] || fail "a crash left the WireGuard peer on kt0"
rm /run/systemd/system/kilotun.service.d/no-restart.conf
systemctl daemon-reload
systemctl start kilotun
sleep 2
[[ -n $(wg show kt0 peers) ]] || fail "no WireGuard peer on kt0 after the crash and a start"

systemctl stop kilotun
[[ -z $(wg show kt0 peers) ]] || fail "stopping left the WireGuard peer on kt0"
echo "ok: the unit starts the daemon hardened as specified, it serves health and WireGuard, and a crash leaves no peer"
