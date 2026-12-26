# How the daemon protects its keys

What the Linux daemon does to keep its secrets in RAM and itself unprivileged. This is the implementation's, not the protocol's: [the spec](spec/README.md) doesn't depend on it.

## Privileges

The daemon runs as its own unprivileged user with one capability, `CAP_NET_ADMIN`, to configure WireGuard. At start it sets no-new-privileges and drops every other capability from its permitted, effective, inheritable and ambient sets, whatever it was started with, then reads them back and refuses to start if any remains. It drops them from the bounding set too where it may: that needs `CAP_SETPCAP`, which the unit doesn't grant, and doesn't need to, since its bounding set holds `CAP_NET_ADMIN` alone, and with no-new-privileges and no `execve` the bounding set grants nothing anyway ([`hardening`](../crates/kilotun/src/hardening.rs)). The systemd unit in [`dist/`](../dist/) grants exactly that capability and sandboxes the rest:

- a seccomp filter through `SystemCallFilter=@system-service`, minus `@privileged @resources @mount @swap @reboot @module @obsolete`, plus `capset`, which the daemon needs to drop its own capabilities;
- `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `MemoryDenyWriteExecute`, `LockPersonality`;
- `LimitCORE=0` and a `LimitMEMLOCK` large enough for the whole process.

[`scripts/unit-test.sh`](../scripts/unit-test.sh) installs the unit on a CI runner and checks that the daemon runs under it with exactly these capabilities, no-new-privileges, the seccomp filter and locked memory.

## Memory

At start, before reading any key, the daemon:

1. sets `PR_SET_DUMPABLE` to 0 and `RLIMIT_CORE` to 0, so a crash writes no core and no other process of the same user can read its memory through `ptrace` or `/proc`;
2. locks every current and future page with `mlockall(MCL_CURRENT | MCL_FUTURE)`, so no secret reaches swap. Every later mapping is then locked too, so first it checks that `RLIMIT_MEMLOCK` is at least [`MEMLOCK_NEEDED`](../crates/kilotun/src/hardening.rs), 64 MiB against a measured peak of 11 MiB: under a smaller limit `mlockall` could succeed while the process is small and leave a later allocation to fail. If the limit is short or `mlockall` fails, it refuses to start. The unit sets `LimitMEMLOCK=256M`. The hidden flag `run --allow-unlocked-memory` skips locking altogether, with a warning; it exists only for the end-to-end tests, which run in unprivileged namespaces whose memlock limit nothing there can raise.

Every type that holds a secret zeroizes it on drop and has no `Clone`, `Copy`, `Debug` or `Display` that would copy or print it. A panic aborts the process ([Cargo.toml](../Cargo.toml)), so nothing is zeroized then; the kernel frees its pages, and clears them before another process gets them.

## Crashes

A daemon told to stop makes the tunnel dark itself ([Dark](spec/state-machine.md#dark)). One that crashes, by a panic, a `SIGKILL` or the OOM killer, runs none of its own code, and WireGuard is in the kernel: the peer, its PSK and its session stay, and traffic keeps flowing on a PSK nothing rotates any more.

So the unit's `ExecStopPost=` runs `kilotun teardown` whenever the daemon has ended, before any restart. It removes the interface's peers, and the PSK and session with them; the restarted daemon then recovers as from any start. It reads the config and `wireguard.pub`, and acts only on an interface that has this host's WireGuard key, so a daemon that refused to start on someone else's interface doesn't end that tunnel here either. [`scripts/unit-test.sh`](../scripts/unit-test.sh) kills the daemon under the unit and checks that the peer is gone.

What it doesn't cover:

- **A daemon run without the unit**, or under a unit without that line. The old PSK and session stay live until a daemon starts on the interface again, which removes every peer first, or until `kilotun teardown` or `ip link delete`.
- **A teardown that fails.** It needs a config that parses and the `wireguard.pub` the interface was set up with; if either changed on disk without a reload, it may refuse, and the session stays as above. The journal says so.
- **A changed `interface`.** If its name changed on disk without a reload before the crash, the teardown looks for the new name, finds no such interface and succeeds: the journal says `nothing_to_remove`, not that it failed. The restarted daemon uses the new interface too, so the old one keeps its PSK and session until you `ip link delete` it.
- **A daemon that hangs** without exiting. Nothing watches for that: the PSK stops rotating and the session stays up. `kilotun health` not answering is the sign.
- **The other host.** It keeps its PSK, and its session until WireGuard expires it, until the next recovery replaces them. They carry nothing meanwhile, since this end has neither.

A power loss or a kernel crash needs no teardown: WireGuard's state is in the kernel's memory and goes with it.

