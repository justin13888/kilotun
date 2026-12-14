# Decisions

Each file settles one question the README left open, with the evidence and how to reproduce it. A decision changes only by a new file that supersedes it.

| | Decision | Status |
| --- | --- | --- |
| [0001](0001-formal-tools.md) | Tamarin for the exchange, ProVerif as a cross-check; TLA+ (TLC) for the epoch and recovery state machine | Proposed |
| [0002](0002-crates.md) | libcrux for ML-KEM, X25519, HKDF, ChaCha20-Poly1305 and BLAKE2s; classic-mceliece-rust; ntp-proto | Proposed |
| [0003](0003-data-plane.md) | Kernel WireGuard, configured over netlink | Accepted |
| [0004](0004-releases.md) | release-plz for release PRs and crates.io; signed reproducible binaries | Accepted |
| [0005](0005-epoch-interval.md) | Epoch interval 120 s and the recovery bound, confirmed by measurement | Accepted |
