# Configuration

One TOML file, `/etc/kilotun/kilotun.toml` by default, readable by the daemon's user. `kilotun check-config` loads it and every key it names, and exits. Unknown keys are an error, so a typo can't silently fall back to a default.

```toml
role = "initiator"                       # or "responder"
interface = "wg0"                        # created by kilotun if missing
private_keys = "/etc/kilotun/private"    # the directory `kilotun keygen` wrote
listen_port = 51820                      # WireGuard's port; required for the responder
recovery_listen = "0.0.0.0:51822"        # responder only: the recovery listener
tunnel_port = 51821                      # in-tunnel exchange port, on the tunnel address
health_socket = "/run/kilotun/health.sock"
log = "info"                             # error, warn, info, debug

[nts]
servers = ["nts.a.example", "nts.b.example", "nts.c.example"]
quorum = 2

[[peer]]                                 # exactly one for now
name = "responder"
public_keys = "/etc/kilotun/peers/responder" # mlkem.pub, mceliece.pub, wireguard.pub
mceliece_sha256 = "<hex>"                # optional pin of mceliece.pub
endpoint = "203.0.113.10:51820"          # initiator only: R's WireGuard address
recovery = "203.0.113.10:51822"          # initiator only: R's recovery listener
tunnel_address = "10.0.0.1"              # the peer's address inside the tunnel
allowed_ips = ["10.0.0.1/32"]            # WireGuard's AllowedIPs for the peer
```

Each key, its default and when it is required are documented on [`Config`](../../crates/kilotun/src/config.rs), which the file deserializes into.

kilotun owns the interface's WireGuard settings: it creates the interface if it is missing, sets its private key and listen port, manages its one peer, and brings it up ([`dataplane::kernel`](../../crates/kilotun/src/dataplane/kernel.rs)). The interface's own address and routes belong to the OS: for example, a drop-in for the unit that creates the interface and assigns its address before the daemon starts ([deploy.md](../deploy.md#4-the-tunnel-address)). The in-tunnel sockets bind to the interface by name, so kilotun starts without the address, but nothing crosses the tunnel until it is assigned.

The initiator sets WireGuard's persistent keepalive for its peer to 25 s. Timers aren't configurable: they are part of the protocol ([state-machine.md](state-machine.md#timers)).

`SIGHUP` rereads the file ([state-machine.md](state-machine.md#revocation-and-reload)). A file that no longer loads is refused and the running config kept.
