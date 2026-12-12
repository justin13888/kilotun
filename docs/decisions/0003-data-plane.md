# 0003: Data plane

2026-12-12. Accepted: implemented over netlink ([`dataplane`](../../crates/kilotun/src/dataplane/)), and the end-to-end tests run every failure scenario and the performance bar on it ([decision 0005](0005-epoch-interval.md#results)).

## Question

Which WireGuard carries the packets: the kernel's, or a userspace implementation. The README asked for a benchmark on the target hardware and the kernel only if it is faster there.

## Decision

**Kernel WireGuard, configured over netlink.** kilotun sets peers and PSKs and reads each peer's last handshake through the kernel's generic netlink interface, behind a `DataPlane` trait. Recovery runs on its own UDP listener on a second port of the responder ([state-machine.md](../spec/state-machine.md#paths)), since the kernel's WireGuard port can't answer kilotun's messages.

No userspace implementation is fast enough to buy what only an embedded one would give: recovery on the WireGuard port, and NTS time in WireGuard's timestamps. The kernel needs no extra process, no Go toolchain in the supply chain, and brings its own handshake rate limits. kilotun clears the kernel's stored timestamp by re-adding the peer when a recovery installs a PSK ([time.md](../spec/time.md)).

## Evidence

[`scripts/bench/dataplane.sh`](../../scripts/bench/dataplane.sh) (`mise run bench:dataplane`): two network namespaces joined by a veth pair, plain WireGuard between them with one fixed PSK and MTU 1420, four parallel iperf3 TCP streams each way, implementations interleaved so drift spreads across all of them. Ryzen 7 7800X3D, 16 threads, Linux 7.3.4 (Fedora 45), shared with other load (load average 7 to 12). [`summarize.py`](../../scripts/bench/summarize.py) gives the tables.

Two conditions, because a veth pair can carry what no physical link can:

- **Offloads on** (the veth's defaults): a UDP GSO "super-packet" of up to 64 KB crosses the pair whole and arrives coalesced, so an implementation that sends with UDP GSO never pays for individual datagrams.
- **Offloads off** (`OFFLOADS=off`): every datagram crosses as itself, as through a NIC without UDP segmentation offload.

| Implementation | Gbit/s, offloads on | Bytes per skb on the veth | Gbit/s, offloads off |
| --- | --- | --- | --- |
| wireguard-go 0.0.20250522 | 11.66 forward, 11.08 reverse | 18,900 | 4.60 forward, 3.57 reverse |
| Kernel | 3.67, 3.67 | 1,180 | 3.32, 3.57 |
| GotaTun 0.11.0 | 3.19, 3.20 | 1,110 | 3.16, 3.19 |
| boringtun 0.7.1 | 1.55, 1.54 | 1,020 | 1.61, 1.60 |

Offloads on: 4 interleaved runs of 30 s, interquartile ranges within 2% of the median. Offloads off: 2 runs of 10 s. CPU time is recorded per run but isn't compared, because the other load on the host moved it more than the implementations did.

- **wireguard-go** reads up to 64 KB of TCP at once from a TUN with offloads on, and sends it encrypted as one UDP GSO send; its 18,900 bytes per skb show the super-packets crossing whole. With offloads off its lead shrinks from 3.2× to within the spread in one direction and 1.4× in the other. On a NIC with UDP segmentation offload some lead remains, as [Tailscale measured](https://web.archive.org/web/20261207082750/https://tailscale.com/blog/more-throughput); kilotun can't embed Go, and running it as a second process would keep the kernel's control surface and recovery listener while adding a Go toolchain to the supply chain.
- **The kernel** segments each packet before encrypting and sends datagrams one by one; here both ends and iperf3 share one CPU, so per-packet cost bounds it.
- **GotaTun**, the only embeddable implementation that is maintained and published, batches system calls and coalesces on receive, but has no UDP GSO or TUN offload yet. Its open pull requests for both ([TSO](https://github.com/mullvad/gotatun/pull/10), [UDP GSO](https://github.com/mullvad/gotatun/pull/170)) are what would make it worth measuring again. It is also MPL-2.0, which cargo-deny's policy here would have to except.
- **boringtun** locks its peer for every packet's encryption and decryption, makes one system call per packet and leaves the socket's receive buffer at its default, which overflows: with one peer, 1 thread gave 2.1 Gbit/s and 8 threads 0.7 to 1.6.

A survey of the other Rust implementations (NepTUN, the defguard, wolfSSL and Wiresock forks of boringtun, wireguard-rs, rustguard, ironguard, wiretun, sanstun, tailscale-rs) found none with both TUN segmentation offload and UDP GSO, the two that make wireguard-go fast.

## Limits

One host, a veth pair, no physical NIC. The script runs unchanged on any Linux host with unprivileged user namespaces or root; rerunning it on the deployment's hardware, or between two hosts, is how a deployer checks this decision for themselves.
