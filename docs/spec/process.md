# The process

## Privileges

The daemon runs as its own unprivileged user with one capability, `CAP_NET_ADMIN`, to configure WireGuard. At start it drops every other capability from all its sets, whatever it was started with, and sets no-new-privileges. The systemd unit in [`dist/`](../../dist/) grants exactly that capability and sandboxes the rest:

- a seccomp filter through `SystemCallFilter=@system-service`, minus `@privileged @resources @mount @swap @reboot @module @obsolete`;
- `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices` (plus `/dev/net/tun` if the data plane needs it), `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `MemoryDenyWriteExecute`, `LockPersonality`;
- `LimitCORE=0` and a `LimitMEMLOCK` large enough for the whole process.

## Memory

At start, before reading any key, the daemon:

1. sets `PR_SET_DUMPABLE` to 0 and `RLIMIT_CORE` to 0, so a crash writes no core and no other process of the same user can read its memory through `ptrace` or `/proc`;
2. locks every current and future page with `mlockall(MCL_CURRENT | MCL_FUTURE)`, so no secret reaches swap. If that fails, it refuses to start. The hidden flag `run --allow-unlocked-memory` makes that failure a warning instead; it exists only for the end-to-end tests, which run in unprivileged namespaces whose memlock limit nothing there can raise.

Every type that holds a secret zeroizes it on drop and has no `Clone`, `Copy`, `Debug` or `Display` that would copy or print it. A panic aborts the process ([Cargo.toml](../../Cargo.toml)): the kernel frees its pages, the peer finds the tunnel dark, and recovery runs.

## Logs

Logs go to stderr as structured lines, for the journal. No line carries a secret key, a PSK, a shared secret, a chaining key or packet contents. Drop logs are rate-limited ([open-port.md](open-port.md#logging)).
