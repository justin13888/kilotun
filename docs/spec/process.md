# The process

## Privileges

The daemon runs as its own unprivileged user with one capability, `CAP_NET_ADMIN`, to configure WireGuard. At start it sets no-new-privileges and drops every other capability from its permitted, effective, inheritable and ambient sets, whatever it was started with, then reads them back and refuses to start if any remains. It drops them from the bounding set too where it may: that needs `CAP_SETPCAP`, which the unit doesn't grant, and doesn't need to, since its bounding set holds `CAP_NET_ADMIN` alone, and with no-new-privileges and no `execve` the bounding set grants nothing anyway ([`hardening`](../../crates/kilotun/src/hardening.rs)). The systemd unit in [`dist/`](../../dist/) grants exactly that capability and sandboxes the rest:

- a seccomp filter through `SystemCallFilter=@system-service`, minus `@privileged @resources @mount @swap @reboot @module @obsolete`, plus `capset`, which the daemon needs to drop its own capabilities;
- `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `MemoryDenyWriteExecute`, `LockPersonality`;
- `LimitCORE=0` and a `LimitMEMLOCK` large enough for the whole process.

[`scripts/unit-test.sh`](../../scripts/unit-test.sh) installs the unit on a CI runner and checks that the daemon runs under it with exactly these capabilities, no-new-privileges, the seccomp filter and locked memory.

## Memory

At start, before reading any key, the daemon:

1. sets `PR_SET_DUMPABLE` to 0 and `RLIMIT_CORE` to 0, so a crash writes no core and no other process of the same user can read its memory through `ptrace` or `/proc`;
2. locks every current and future page with `mlockall(MCL_CURRENT | MCL_FUTURE)`, so no secret reaches swap. Every later mapping is then locked too, so first it checks that `RLIMIT_MEMLOCK` is at least [`MEMLOCK_NEEDED`](../../crates/kilotun/src/hardening.rs), 64 MiB against a measured peak of 11 MiB: under a smaller limit `mlockall` could succeed while the process is small and leave a later allocation to fail. If the limit is short or `mlockall` fails, it refuses to start. The unit sets `LimitMEMLOCK=256M`. The hidden flag `run --allow-unlocked-memory` skips locking altogether, with a warning; it exists only for the end-to-end tests, which run in unprivileged namespaces whose memlock limit nothing there can raise.

Every type that holds a secret zeroizes it on drop and has no `Clone`, `Copy`, `Debug` or `Display` that would copy or print it. A panic aborts the process ([Cargo.toml](../../Cargo.toml)): the kernel frees its pages, the peer finds the tunnel dark, and recovery runs.

## Logs

Logs go to stderr as structured lines, for the journal. No line carries a secret key, a PSK, a shared secret, a chaining key or packet contents. Drop logs are rate-limited ([open-port.md](open-port.md#logging)).
