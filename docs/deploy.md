# Deploying kilotun

Two Linux hosts, one tunnel: a **responder** with a public address, and an **initiator** that reaches it. Each step says which host it runs on. Every command needs root unless it says otherwise. kilotun is alpha quality, without an independent review, and not for production ([README](../README.md#decisions)).

## 1. Install the binary (both hosts)

Download the release for the host's architecture, its `SHA256SUMS` and its attestation, then check both before installing:

```sh
VERSION=v0.1.0   # the release you are installing
TARGET=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl
gh release download "$VERSION" --repo justin13888/kilotun \
  --pattern "kilotun-$VERSION-$TARGET" --pattern SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify "kilotun-$VERSION-$TARGET" --repo justin13888/kilotun
install -m 0755 "kilotun-$VERSION-$TARGET" /usr/bin/kilotun
```

The attestation proves the binary was built by this repository's release workflow from the tagged commit ([decision 0004](decisions/0004-releases.md)). The binary is static, so it needs nothing else installed, but the kernel needs the `wireguard` module, in every mainline kernel since 5.6.

From 0.1.0 the crate is on crates.io too: `cargo install --locked kilotun`. `--locked` builds with the dependency versions this release was tested and vetted with; without it cargo takes the newest compatible ones. Such a build is yours, not the attested one.

## 2. The user and the unit (both hosts)

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin kilotun
curl -fsSLo /etc/systemd/system/kilotun.service \
  "https://raw.githubusercontent.com/justin13888/kilotun/$VERSION/dist/kilotun.service"
```

The unit runs the daemon as `kilotun` with `CAP_NET_ADMIN` alone, a seccomp filter and locked memory ([hardening.md](hardening.md)).

## 3. Keys (both hosts)

Each host makes its own keys; private keys never leave it:

```sh
install -d -m 0755 /etc/kilotun /etc/kilotun/peers
kilotun keygen /etc/kilotun/private
chown -R kilotun:kilotun /etc/kilotun/private
kilotun pubkey /etc/kilotun/private
```

`pubkey` prints the peer ID and the hash of `mceliece.pub`. Copy the three public files, `mlkem.pub`, `mceliece.pub` and `wireguard.pub`, to the other host by any means, into `/etc/kilotun/peers/<name>/`, and pin the McEliece key there: set `mceliece_sha256` in that host's config to the hash `pubkey` printed here. The pin is what makes the copy trustworthy, so read it over a channel you trust, not the one the files came by.

## 4. The tunnel address (both hosts)

kilotun configures the interface's WireGuard side and brings it up; its IP address is the OS's. A drop-in creates the interface and assigns the address before the daemon starts:

```sh
mkdir -p /etc/systemd/system/kilotun.service.d
cat >/etc/systemd/system/kilotun.service.d/address.conf <<'EOF'
[Service]
ExecStartPre=+-/usr/sbin/ip link add wg0 type wireguard
ExecStartPre=+/usr/sbin/ip address replace 10.0.0.1/24 dev wg0
EOF
```

Use `10.0.0.1/24` on the responder and `10.0.0.2/24` on the initiator, or any pair of your own. If the host already has a `wg0`, use another name: see [Beside an existing tunnel](#beside-an-existing-tunnel).

## 5. Config

`/etc/kilotun/kilotun.toml`, readable by `kilotun`. [`dist/kilotun.toml`](../dist/kilotun.toml) explains every key.

On the **responder**, at `203.0.113.10`:

```toml
role = "responder"
interface = "wg0"
private_keys = "/etc/kilotun/private"
listen_port = 51820
recovery_listen = "203.0.113.10:51822"

[nts]
servers = ["time.cloudflare.com", "nts.netnod.se", "ptbtime1.ptb.de"]
quorum = 2

[[peer]]
name = "initiator"
public_keys = "/etc/kilotun/peers/initiator"
mceliece_sha256 = "<the initiator's pubkey hash>"
tunnel_address = "10.0.0.2"
allowed_ips = ["10.0.0.2/32"]
```

On the **initiator**:

```toml
role = "initiator"
interface = "wg0"
private_keys = "/etc/kilotun/private"

[nts]
servers = ["time.cloudflare.com", "nts.netnod.se", "ptbtime1.ptb.de"]
quorum = 2

[[peer]]
name = "responder"
public_keys = "/etc/kilotun/peers/responder"
mceliece_sha256 = "<the responder's pubkey hash>"
endpoint = "203.0.113.10:51820"
recovery = "203.0.113.10:51822"
tunnel_address = "10.0.0.1"
allowed_ips = ["10.0.0.1/32"]
```

`kilotun check-config` loads it and every key it names, and says what is wrong if anything is.

## 6. The firewall

The responder admits UDP 51820 (WireGuard) and 51822 (recovery), from the initiator's address if it is fixed. Both hosts need outbound TCP 4460 and UDP 123 for NTS. The initiator needs nothing inbound.

## 7. Start

```sh
systemctl daemon-reload
systemctl enable --now kilotun
kilotun health
```

The tunnel stays dark until the first exchange completes over the recovery port, a few seconds after both ends are up. Then `kilotun health` shows the same `epoch_id` on both hosts, and a new one every two minutes ([health.md](spec/health.md)). `ping 10.0.0.1` from the initiator checks the path.

## Beside an existing tunnel

kilotun runs next to another WireGuard tunnel or an overlay between the same hosts, so the two can be compared before anything moves. It needs its own of everything below; these values are examples. Set them before step 4, whose drop-in assigns the address before the daemon has checked the interface.

| What | Where | Example |
| --- | --- | --- |
| Interface | `interface`, and both lines of the drop-in in step 4 | `kt0` |
| WireGuard port | `listen_port` on the responder, `endpoint` on the initiator | 51830 |
| Recovery port | `recovery_listen` on the responder, `recovery` on the initiator | 51832 |
| In-tunnel port | `tunnel_port`, the same on both hosts, if the responder already uses UDP 51821 | 51831 |
| Tunnel subnet | the drop-in, `tunnel_address` and `allowed_ips` | `10.9.0.0/24` |

- **The interface is kilotun's alone.** It sets the private key and removes every peer it finds there, so it refuses to start on an interface that has another key, or peers and no key.
- **`endpoint` and `recovery` are the responder's own address**, not its address in the other tunnel, or kilotun's traffic runs inside that tunnel.
- **Nothing moves by itself.** kilotun adds no routes: only the drop-in's subnet uses the new tunnel, and the other keeps all its traffic. `ping` and `iperf3` to each tunnel's address compare the two.

To remove it, on both hosts: `systemctl disable --now kilotun`, then `ip link delete kt0`.

## Running it

- **Health.** `kilotun health` reads the socket at `/run/kilotun/health.sock`, as root or a member of the `kilotun` group. Alert on `dark`, on `recovery` being set, and on NTS quorum lost ([health.md](spec/health.md)).
- **Logs** go to the journal: `journalctl -u kilotun`.
- **Reload** after a config change: `systemctl reload kilotun`. A config that doesn't load is refused and the running one kept.
- **Revoke** a peer whose keys leaked: put the keys it generates anew in its peer directory and reload, and the old keys' WireGuard peer and PSK are dropped at once, every message under them refused ([state-machine.md](spec/state-machine.md#revocation-and-reload)). To cut the tunnel instead, `systemctl disable --now kilotun`: stopping drops the PSK too. A config has exactly one peer, so removing the `[[peer]]` makes a reload refuse the file.
- **New keys for this host**: after `kilotun keygen` into a fresh directory, reload. If the daemon was restarted instead, it refuses the interface, which still has the old key: `ip link delete` it and start again.
- **Upgrade**: install the new binary as in step 1 and `systemctl restart kilotun`. A restart drops the PSK; the tunnel is dark for one exchange, never classical.
