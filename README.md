# kilotun

kilotun is WireGuard whose preshared key (PSK) a small Rust daemon replaces on a schedule, from a hybrid post-quantum key exchange. WireGuard carries the packets. The daemon runs a three-message exchange that combines X25519, ML-KEM-1024 and Classic McEliece in one KDF, and installs the result as the PSK of WireGuard's next epoch.

It's for a link between two hosts that must stay private against someone who records traffic today and breaks one family of cryptography later, while trusting nothing in between: not the network, not an overlay's coordination server, not the clock. One daemon per host, one config file, no coordination server.

> **Status: alpha.** Built, tested and formally modelled, but not independently reviewed, and not for production traffic: every 0.x [release](https://github.com/justin13888/kilotun/releases) is alpha quality ([Decisions](#decisions)). This README is the design and its reasons; [docs/spec](docs/spec/README.md) is the normative protocol, [docs/model](docs/model/README.md) its formal model, and [docs/decisions](docs/decisions/README.md) what was settled by measurement.

## Why

- **WireGuard's handshake is classical.** Its key exchange is X25519 only ([WireGuard protocol][wg-protocol]); a recorded session opens once the curve breaks. Its optional PSK is the place for a post-quantum secret, and WireGuard leaves open where that comes from.
- **An overlay's coordination server is a single point of trust.** Overlays built on WireGuard let a coordination server add nodes and rewrite who may reach whom. Headscale, for example, has no Tailnet Lock ([Headscale features][headscale]). Whoever controls the server reaches every flow; alerts on membership only detect it.
- **Rosenpass**, the nearest existing tool, adds a post-quantum PSK to WireGuard but falls short in ways its configuration can't fix ([Rosenpass whitepaper][rosenpass]): authentication rests on Classic McEliece alone, and ephemeral keys on Kyber-512; its exchange needs its own UDP port, outside the tunnel; it leaves WireGuard's timestamp check on the OS clock, which its own paper calls open to state disruption; and peer config, health and recovery would still be glue around two programs.
- **IPsec** (strongSwan with RFC 9370's multiple key exchanges) can carry hybrid keys, with a much larger code base and configuration surface than WireGuard plus one small daemon. It stays the fallback if this exchange can't be modelled.

kilotun keeps WireGuard for packets, because it is small, fast and well studied, and puts everything else in one process with one config. It takes Rosenpass's ideas (a KEM-only exchange, static keys never sent, a stateless responder) and builds them from existing primitives, machine-checked where such an implementation exists ([Crates](#crates)).

## Requirements

kilotun MUST:

- **Be hybrid, with at least two families for each kind of key.** Reading a session needs a classical curve and a post-quantum family broken, and the post-quantum part needs two families broken. Never ML-KEM alone.
- **Keep forward secrecy.** Stealing both hosts later, static keys included, opens no recorded epoch.
- **Authenticate both peers by static keys configured on each end.** Nothing is trusted on first use, and no third party vouches for a key.
- **Never run a classical-only session.** Until a post-quantum PSK exists, WireGuard holds a random PSK no peer knows.
- **Keep PSKs only in RAM.** None is ever written to disk.
- **Recover by itself** after a desync, a restart, a lost packet or a hostile path, with no human step.
- **Resist abuse on every open port:** silent to strangers, cookies before expensive work, no amplification, rate limits, and no state before the peer is authenticated.
- **Keep its own time** from NTS, and run every schedule on the monotonic clock.
- **Stay small enough to audit and formally model:** few messages, one KDF, no negotiation. A version number changes the whole suite at once.
- **Be one daemon with one config file**, and a secure default for everything else.

## Design

### Shape

- **Two roles.** The responder has a public address and listens on one WireGuard UDP port. The initiator may sit behind NAT with an ephemeral address, and only dials out. The initiator knows the responder's address; the responder learns the initiator's current address from its authenticated packets, as WireGuard's roaming does ([WireGuard][wg-home]), and the initiator's persistent keepalive holds its NAT mapping open so the responder can send while the link is idle ([WireGuard quick start][wg-quickstart]). So the initiator starts every WireGuard handshake, every key exchange and every recovery.
- **The exchange runs inside the tunnel**, so steady-state rotation needs no other port.
- **Recovery** runs the same exchange when the tunnel itself is down, over a path treated as hostile, and only the responder listens: on a second UDP port, on the public address or another path such as an overlay network ([Data plane](#data-plane)).
- **One daemon per host** owns all coordination: the key exchange, PSK rotation, peer config, health and recovery.

```mermaid
flowchart LR
    subgraph I[initiator host]
        KI[kilotun] -->|PSK, netlink| WI[kernel WireGuard]
    end
    subgraph R[responder host]
        KR[kilotun] -->|PSK, netlink| WR[kernel WireGuard]
    end
    WI <-->|tunnel: traffic, and the exchange every epoch| WR
    KI -->|recovery: the exchange, outside the tunnel| KR
```

### Data plane

Kernel WireGuard, which kilotun configures over netlink ([decision 0003](docs/decisions/0003-data-plane.md)). A benchmark of the kernel, wireguard-go, GotaTun and boringtun on one host put wireguard-go far ahead only while UDP "super-packets" crossed a veth pair whole, which no physical link allows; with every datagram crossing as itself the kernel matched it, and no Rust implementation, the only kind kilotun could embed, came close. The kernel needs no extra process and brings its own handshake rate limits.

The cost: the kernel's WireGuard port can't answer kilotun's messages, so recovery has a listener of its own on a second UDP port, and WireGuard's timestamps come from the OS clock ([Time](#time)). A deployer can rerun the benchmark on their own hardware ([`scripts/bench`](scripts/bench/)); an embeddable implementation with offloads would reopen the question.

### Key exchange

WireGuard mixes the PSK into its handshake only ([WireGuard protocol][wg-protocol]). A session that is up keeps working after the PSK changes, until its keys expire a few minutes later. That window carries the next exchange, so steady-state rotation never leaves the tunnel.

- **Static keys: ML-KEM-1024 and Classic McEliece (mceliece6688128).** Each peer has a long-term key pair of each. Each side encapsulates to both of the other's static public keys, and both shared secrets enter the KDF, so authentication survives a break of either family. The public keys are configured, never sent, so McEliece's 1 MB public key costs nothing on the wire; its ciphertext is 208 bytes ([Classic McEliece][cm-impl]). WireGuard's static X25519 keys add a classical check on top.
- **Ephemeral keys: X25519 and ML-KEM-1024.** Each exchange makes a fresh key pair of each, then deletes them. They give forward secrecy.
- **One KDF chain** absorbs every shared secret, every public key and every ciphertext, in order. The output is secret if any one input is.

A passive attacker who recorded an exchange must break all three families: every shared secret enters the chain, and the PSK is secret if any one is. One who later steals both peers' static keys still needs ML-KEM and X25519. One who wants to impersonate a peer must recover both of its static private keys, from two families. WireGuard's handshake then mixes this PSK with its own X25519 keys.

#### Why two static KEMs

Authentication is what a key-recovery attack targets: a static key sits unchanged and public for its whole life. If its private key can be recovered from its public key, an attacker can impersonate a peer, and later epochs fall to a man in the middle. In Rosenpass it rests on Classic McEliece alone.

On 2026-09-29 Germany's Federal Office for Information Security (BSI) advised that Classic McEliece "should currently no longer be used in new developments", naming FrodoKEM, ML-KEM and HQC instead, and said hybrids with it still keep at least their classical security ([BSI notes][bsi-notes]). In 2026 a series of structural attacks recover the private key from the public key: a distinguisher, then a heuristic key recovery, estimated at 2<sup>140</sup> to 2<sup>148</sup> operations for BSI's parameter sets ([ePrint 2026/1630][eprint-1630]); and an estimate of 2<sup>99</sup> to 2<sup>102</sup> operations, about 2<sup>100</sup> ([ePrint 2026/1984][eprint-1984]). Both estimates are contested: neither paper is peer reviewed, the 2<sup>100</sup> estimate doesn't charge for memory, BSI calls none of them a practical attack, and the design team disputes their significance for the scheme's security goals ([PostQuantum.com][pq-bsi]).

Standards:

- **NIST** has no final standard for it. It did not select Classic McEliece in the fourth round; HQC is the code-based KEM it will standardize, and no draft of that standard was found on 2026-12-09 ([NIST IR 8545][nist-ir-8545], [NIST HQC selection][nist-hqc]).
- **ISO/IEC** standardized Classic McEliece in June 2026, in amendment 2 to ISO/IEC 18033-2, with FrodoKEM in the same amendment ([Classic McEliece ISO][cm-iso], [FrodoKEM][frodo-site]).
- **BSI**'s guideline of January 2026 recommended Classic McEliece in hybrid only, for mceliece460896, 6688128 and 8192128, not 6960119 ([BSI TR-02102-1][bsi-tr]). Its September note takes precedence.
- **ANSSI**: no recommendation of Classic McEliece was found in its own text.

So kilotun keeps Classic McEliece and pairs it with ML-KEM-1024. Breaking authentication needs a lattice break and a code break; the attacks above, even if they hold, leave ML-KEM-1024 standing. mceliece6688128 is the set both BSI's January list and the design team's long-term advice name. The cost is one more encapsulation each way, 1568 bytes more per message ([FIPS 203][fips-203]). The static KEMs are a slot: if HQC is standardized, it can replace McEliece without changing the rest.

Not chosen: Classic McEliece alone (one family, against BSI's current advice); ML-KEM-1024 with FrodoKEM-1344 (two lattice families, but a 21,696-byte ciphertext spans many datagrams); ML-KEM-1024 alone until HQC is standardized (no second static family until then).

Sizes in bytes. Speeds are measured by the crate review, not compared here.

| | X25519 | ML-KEM-1024 | Classic McEliece 6688128 | HQC-5 | FrodoKEM-1344 |
| --- | --- | --- | --- | --- | --- |
| Role | Ephemeral | Static and ephemeral | Static | Not used; McEliece's possible successor | Not used |
| Family | Elliptic curve, classical ([RFC 7748][rfc-7748]) | Module lattices ([FIPS 203][fips-203]) | Codes | Quasi-cyclic codes ([HQC][hqc]) | Unstructured lattices (LWE) |
| Public key | 32 | 1568 | 1,044,992 ([impl][cm-impl]) | 7,237 ([HQC][hqc]) | 21,520 ([proposal][frodo-proposal]) |
| Ciphertext | 32 | 1568 | 208 | 14,421 | 21,696 |
| Standard | RFC 7748 | FIPS 203 | ISO/IEC only; BSI now advises against new use | Selected by NIST, no draft yet | ISO/IEC; named by BSI |

The exchange, initiator I and responder R; [the spec](docs/spec/exchange.md) fixes every byte.

1. **InitHello**, I to R: I's fresh ML-KEM-1024 and X25519 public keys, encapsulations to both of R's static keys, and I's identity encrypted under what they give. Padded so no reply is larger. Its mac1 is keyed by a hash of R's static public keys.
2. **RespHello**, R to I: an encapsulation to I's ephemeral ML-KEM key, R's fresh X25519 public key, encapsulations to both of I's static keys, and R's state sealed into a biscuit under a key only R knows. R keeps nothing.
3. **InitConf**, I to R: proof that I decapsulated R's encapsulations, with the biscuit echoed. R restores its state from the biscuit and checks it, and both derive the epoch's PSK.

Under load, R answers InitHello with a cookie instead, and I repeats with mac2: WireGuard's pattern, applied before any post-quantum work.

**Size and MTU.** ML-KEM-1024's public key and ciphertext (1568 bytes each) make each of the first two messages over 3 KB, more than a 1280-byte path MTU and WireGuard's usual inner MTU. Rosenpass chose Kyber-512 to fit one frame; kilotun doesn't. kilotun splits them into its own fragments, never IP fragments ([Decisions](#decisions)).

### Rotation and recovery

- **Epochs.** The initiator starts an exchange on a fixed schedule on the monotonic clock. Each exchange yields PSK n+1 from the chain and the epoch number. The interval is set against WireGuard's own rekey timers ([decision 0005](docs/decisions/0005-epoch-interval.md)).
- **Install.** The responder installs PSK n+1 when InitConf checks out, and acknowledges inside the tunnel; the initiator installs it on the acknowledgement. The live WireGuard session keeps its current keys meanwhile, so a switch costs no packets.
- **Forward secrecy in practice.** Ephemeral keys are zeroized when their exchange ends, and a PSK when it is replaced. The one exception is the desync fallback: a PSK the initiator sent in InitConf whose acknowledgement never came, which the responder may have installed; it is kept until the next exchange completes. Nothing is written to disk.
- **Replay.** InitHello carries no timestamp. A replayed one costs the responder a reply and no state, and the exchange can't complete without the initiator's ephemeral private key, so a tampered clock can't lock a peer out: the state-disruption attack Rosenpass's paper describes.

The exchange can't run inside the tunnel in three cases, and recovery breaks each:

| Case | Why the tunnel can't carry the exchange | What kilotun does |
| --- | --- | --- |
| First start | No PSK yet, so no session | The initiator runs the exchange over the recovery path |
| Restart or reboot of either end | PSKs live only in RAM, so the restarted end has none | The initiator runs recovery, whichever end restarted |
| Desync: the responder installed the next PSK, the initiator never saw the acknowledgement, and the session expired | Every handshake fails | Try the unacknowledged PSK; if that fails too, run recovery |

**When the responder restarts**, it comes back holding only an unknown random PSK, so the initiator's next handshake fails. The initiator finds out at its next in-tunnel exchange, which fails, or when handshakes stop, and runs recovery, which installs a new PSK on both ends. Its keepalive means handshakes come due even on an idle link; [the spec](docs/spec/state-machine.md#desync-and-recovery) fixes the bound. If the initiator restarts, it runs recovery as soon as it starts; if both do, it starts as on first start.

**The tunnel never comes up classical.** Until a post-quantum PSK exists, the daemon sets a random PSK no peer knows: every handshake fails, the port stays silent, and no session forms on X25519 alone. The cost is availability: with the recovery path down too, the tunnel stays down and the daemon's health says why.

**Recovery assumes a hostile path.** It is the same authenticated exchange with the same checks and rate limits. A path an attacker controls, an overlay's coordination server included, can delay or drop it, never complete it or learn the PSK.

### The open port

What WireGuard already does ([WireGuard protocol][wg-protocol]):

- **Silent to strangers.** Every handshake message carries mac1, keyed by the responder's public key; without it the packet is dropped with no reply and no state.
- **Cookies under load.** A busy responder answers a valid mac1 with a cookie reply instead of doing the Diffie-Hellman work; the initiator must echo it in mac2, which proves it owns its source address. Only then do per-address rate limits mean anything.
- **No amplification.** Every reply is smaller than what triggered it: initiation 148 bytes, response 92, cookie reply 64.
- **Replay.** A timestamp in the initiation stops an old handshake from resetting a live session.

The public key is not a secret; assume an attacker has it. A flood of valid-mac1 initiations then costs the responder cookie replies, not handshakes. Where the peer's addresses are known, a host firewall can admit only them.

What kilotun adds for recovery, on its own listener, the same properties for a heavier exchange:

- **Silent without its own mac1**, keyed by a hash of the responder's static keys.
- **A stateless cookie before any post-quantum work**, bound to the source address, so a flood costs a MAC per packet.
- **No responder state until the initiator is authenticated.** The state travels encrypted in the reply, as Rosenpass's biscuit does.
- **No reply larger than its request.** InitHello is padded to at least the size of the reply.
- **Rate limits** per source and overall, and rate-limited logs, so a flood can't fill a disk.

### Time

The daemon takes its time from NTS ([RFC 8915][rfc-8915]), from several servers run by independent operators with a quorum of two, and never trusts the OS clock alone.

- **Schedules run on the monotonic clock.** Epochs, retries and rate limits never need wall time, so a stepped clock can't stop rotation.
- **Wall time is checked, not trusted.** The daemon reports when the OS clock strays from its NTS view. That matters because WireGuard's replay check uses timestamps: a responder that once saw a timestamp far in the future refuses every later handshake ([Rosenpass whitepaper][rosenpass]). The kernel takes its timestamps from the OS clock, so when a recovery installs a PSK, the responder re-adds the peer, which clears the stored timestamp: a stepped clock costs one recovery, not an outage.
- **Cold start.** Certificates are always checked in full. An OS clock wrong enough to fail that check shows as lost NTS quorum, and rotation carries on.
- **NTS down:** rotation continues, and the daemon's health says so.

### Hardening

- **Process.** No root: only `CAP_NET_ADMIN`, to set the PSK. A systemd sandbox and a seccomp filter limit what a bug can reach. Secrets sit in locked memory, so they never reach swap, and core dumps are off, so a crash writes none to disk.
- **Static keys.** Revoking a peer is removing its static public keys from the config: its next exchange is refused and its current PSK dropped.
- **Flows inside** keep their own authentication; kilotun adds a layer under them, it doesn't replace theirs.
- **Supply chain.** Every crate is pinned, and cargo-vet requires each to be vetted or listed as an exemption, its review backlog; cargo-deny checks licences, advisories and sources. The key exchange's own crates are exemptions: libcrux is largely machine-checked, classic-mceliece-rust neither proved nor audited ([Crates](#crates)). Release binaries are signed and reproducible. No independent review: the maintainer's audit is the only one ([Decisions](#decisions)).

## Deployment

What a deployer needs to begin; [docs/deploy.md](docs/deploy.md) has the steps.

**Roles.** Each tunnel has one of each:

- **Responder:** a public address and two UDP ports open to the world: WireGuard's, and kilotun's recovery listener.
- **Initiator:** outbound UDP only, with persistent keepalive; no inbound port.

**Keys.** Each host generates its own static ML-KEM-1024, Classic McEliece and WireGuard X25519 key pairs in RAM, and keeps the private keys readable only by the daemon's user and out of every log. Public keys are exchanged out of band. A McEliece public key is about 1 MB, so each peer's public keys are files the config references, optionally pinned by hash.

**Config.** One TOML file; [`dist/kilotun.toml`](dist/kilotun.toml) shows and explains every key.

**Host.** Linux. The daemon needs only `CAP_NET_ADMIN`; run it from a systemd unit with sandboxing, a seccomp filter, `LimitCORE=0` and a `LimitMEMLOCK` large enough for its keys. The firewall admits the WireGuard port, and on the responder the recovery listener, only from the peer's addresses where they're known.

**Time.** NTS servers from several independent operators, quorum two. Allow egress TCP 4460 (NTS key exchange) and UDP 123.

**Routing.** WireGuard's `AllowedIPs` decide what enters the tunnel; list which flows use it. kilotun doesn't route.

**Health.** A local socket reports the last handshake's age, the PSK epoch's age, recoveries, rejected packets, NTS quorum and the OS clock's offset, for any monitor to alert on.

**Releases.** Install only a signed, reproducible release whose hash and attestation you check ([deploy.md](docs/deploy.md#1-install-the-binary-both-hosts)).

**First start and restarts.** The tunnel is down until the first exchange completes over recovery, after every start of either end. It never comes up classical meanwhile.

**Revocation.** Replace the peer's public keys with its new ones and reload, or stop the daemon; either drops the old PSK at once ([deploy.md](docs/deploy.md#running-it)).

## Verification

**Formal model** ([docs/model](docs/model/README.md), run in CI). A Tamarin model of the exchange, with a break switch for each family, so each property must hold with any one family broken, and must fail exactly where the design says it should:

- secrecy of every epoch's PSK, and forward secrecy after both static keys leak;
- mutual authentication, agreement on the epoch, and resistance to key-compromise impersonation;
- no PSK from a replayed, reordered or altered message, including over the recovery path.

Tamarin proves or refutes each of them in every scenario ([results](docs/model/README.md#results)); a ProVerif model of the same exchange agrees on the four scenarios it can finish.

A TLA+ model of the epoch and recovery state machine, checked by TLC: no session on a PSK nobody exchanged, and after any finite run of faults the tunnel comes back by itself. The models are the audit target: the spec stays only as large as they can cover ([decision 0001](docs/decisions/0001-formal-tools.md)).

**Failure behaviour.** Each scenario has a test in [scripts/e2e.sh](scripts/e2e.sh) (`mise run e2e`), two daemons over kernel WireGuard in network namespaces, and each must pass before kilotun carries real traffic:

- **PSK desync** (the responder installs the next epoch, the initiator doesn't): the handshake fails, the initiator falls back to the unacknowledged PSK, then runs recovery and installs a fresh PSK on both ends, within the spec's recovery bound and with no human step.
- **Daemon restart or host reboot**, either end: no PSK survives; the initiator runs recovery; a capture during the gap shows no data under a classical-only or stale PSK.
- **OS clock stepped an hour back, then forward**, on one end: the daemon's NTS time keeps its schedule and its health names the offset; WireGuard's timestamp check is the only part that sees the OS clock, and recovery brings the tunnel back if it refuses handshakes.
- **Hostile recovery path** (a proxy that replays, reorders, truncates and rewrites): every altered message is dropped silently, and every replayed one too except an InitHello, which costs the responder a stateless reply the initiator then drops ([Rotation and recovery](#rotation-and-recovery)); no PSK is installed from any of them, the rejected-packet counter rises, and a clean exchange succeeds once one gets through.
- **Recovery path down when recovery is needed:** the tunnel stays down rather than fall back to a classical key; the health says recovery is blocked and why; the tunnel recovers by itself once the path is back.
- **Unauthenticated flood** (random UDP, replayed handshakes, valid-mac1 initiations at line rate, to every open port): no reply to random packets, no reply larger than its request, and the live tunnel's throughput within the run's error.
- **NTS unreachable** for an hour: rotation continues on the monotonic clock, lost quorum is reported, and the OS clock's word alone is never taken for wall time.
- **A peer's static key revoked:** its next exchange is refused, its current PSK dropped, and no traffic flows from it within one epoch.

**Performance.** kilotun's tunnel against the bare link: WireGuard with a fixed PSK and no daemon, on the chosen data plane, so the comparison isolates kilotun's cost. The bar: parallel-stream throughput within the bare link's own run-to-run error, under netem delay with jitter, random and bursty loss, and reordering, in both directions, at the specified epoch interval and at a far shorter stress interval. Every run records epochs completed, recoveries and how long each switch took; a run that stalls at a switch fails, even if its average passes.

**Soak.** [scripts/vm-stress.sh](scripts/vm-stress.sh) (`mise run vm-stress`) installs kilotun in two VMs of different distributions and kernels exactly as [deploy.md](docs/deploy.md) says, then for 24 hours kills and reboots either end, steps its clock, cuts, impairs and narrows the link, starves it of memory and blocks recovery, at a 10 s epoch interval. Throughout, no WireGuard peer may be without a PSK, two ends on one epoch must hold one PSK, the tunnel must return within the recovery bound after every fault, no daemon may end unless the schedule ended it, no key material may reach either journal, and neither memory nor open descriptors may grow. The 24-hour run of v0.1.0-alpha.2 (2026-12-13, seed 24, responder on Debian 13 with kernel 6.12, initiator on Ubuntu 24.04 with kernel 6.8, under KVM on Fedora 45) passed: 317 faults, 35 of each kind; the tunnel came back within 56 s of every one (a kill's worst), 22 s of a link cut, 44 s of a reboot, against the 210 s bound; 6,880 epochs; no key material in 133 scans of both journals; memory grew under 26 KiB an hour and descriptors not at all.

## Crates

A crate review picks each crate and records its audit or verification, or that it has none. cargo-vet then holds each version to an audit, a trusted publisher or a listed exemption, and cargo-deny checks licences, advisories and sources. The criteria, in order:

1. a published audit or machine-checked proof of the exact code;
2. constant-time claims, and zeroization of secrets;
3. maintained, with a security policy;
4. pure Rust over a foreign-function boundary, other things being equal.

The review is [decision 0002](docs/decisions/0002-crates.md): libcrux for ML-KEM-1024 (proved with hax), X25519, HKDF-SHA256, ChaCha20-Poly1305 and BLAKE2s (HACL\*, proved in F\*), classic-mceliece-rust for Classic McEliece (unaudited, as every implementation is; checked against NIST's vectors), ntp-proto for NTS, and zeroize for secret memory, each pinned.

## Non-goals

- **No coordination server.** Peers and their keys are in each host's config.
- **No algorithm negotiation.** A version number names the whole suite.
- **Not a VPN product.** It keys WireGuard peers and leaves addressing and routing to WireGuard's own config. A mesh isn't a goal now, but the design keeps headroom for one ([Decisions](#decisions)).
- **No classical fallback.** Without a post-quantum PSK, the tunnel stays down.
- **No PSK on disk**, ever.

## Decisions

- **Peers** (2026-12-10). Exactly two per tunnel, one initiator and one responder; the spec and the model cover two. The design keeps headroom for many-to-many later, a full overlay: per-peer state keyed by a peer ID, the config a list of peers even while it accepts one, and no message format that assumes a single peer. Two is what's needed now and what a model can cover; the headroom avoids a format break later.
- **Oversized messages** (2026-12-10). kilotun's own fragments: datagrams of at most 1200 bytes, each with its own MAC, and a bounded reassembly buffer per peer. Never IP fragmentation, which hostile paths drop and floods abuse.
- **Recovery on its own port** (2026-12-11, superseding 2026-12-10's recovery on the WireGuard port). Kernel WireGuard was chosen ([decision 0003](docs/decisions/0003-data-plane.md)), and its port can't answer kilotun's messages, so the responder opens a second UDP port, with the same defences.
- **Review** (2026-12-14, superseding 2026-12-10's requirement of an independent review). The maintainer alone audits the spec, the formal model and the code, and files findings as issues; nobody independent is available. That is weaker than an outside review, because an author misses their own mistakes, so the status says so. Independent reviews are welcome ([SECURITY.md](SECURITY.md)).
- **Versions** (2026-12-14). 0.1.0 and later 0.x releases go to crates.io and stay alpha quality, not for production, until the maintainer finds kilotun ready for it.
- **Classic McEliece implementation** (2026-12-11). classic-mceliece-rust: no audited implementation exists, and the only other candidate is unmaintained ([decision 0002](docs/decisions/0002-crates.md)).
- **Epoch interval** (2026-12-12). WireGuard's two-minute rekey, confirmed by the [performance](#verification) runs: switches cost no measurable throughput, and recovery stays inside its bound ([decision 0005](docs/decisions/0005-epoch-interval.md)).
- **Releases** (2026-12-12). release-plz release PRs; static musl binaries built twice in one pinned image, so anyone can rebuild them byte for byte, with `SHA256SUMS` and a Sigstore build attestation; crates.io from 0.1.0 ([decision 0004](docs/decisions/0004-releases.md), [deploy.md](docs/deploy.md)).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for tools and conventions, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option. Unless you state otherwise, any contribution you intentionally submit for inclusion in this work, as defined in the Apache-2.0 license, is dual licensed as above, without any additional terms or conditions.

[wg-home]: https://web.archive.org/web/20261209200117/https://www.wireguard.com/
[wg-quickstart]: https://web.archive.org/web/20261209080307/https://www.wireguard.com/quickstart/
[wg-protocol]: https://web.archive.org/web/20261205140334/https://www.wireguard.com/protocol/
[headscale]: https://web.archive.org/web/20261121054843/https://headscale.net/stable/about/features/
[rosenpass]: https://web.archive.org/web/20250314134942/https://rosenpass.eu/whitepaper.pdf
[rfc-8915]: https://web.archive.org/web/20261204112026/https://www.rfc-editor.org/rfc/rfc8915.html
[rfc-7748]: https://web.archive.org/web/20261207215007/https://www.rfc-editor.org/rfc/rfc7748.html
[fips-203]: https://web.archive.org/web/20261209113052/https://csrc.nist.gov/pubs/fips/203/final
[cm-impl]: https://web.archive.org/web/20261027120958/https://classic.mceliece.org/impl.html
[cm-iso]: https://web.archive.org/web/20261024150947/https://classic.mceliece.org/iso.html
[bsi-notes]: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf
[bsi-tr]: https://web.archive.org/web/20261206215754/https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf
[eprint-1630]: https://web.archive.org/web/20261203232306/https://eprint.iacr.org/2026/1630
[eprint-1984]: https://web.archive.org/web/20261207164511/https://eprint.iacr.org/2026/1984
[pq-bsi]: https://web.archive.org/web/20261204083150/https://postquantum.com/security-pqc/classic-mceliece-key-recovery-bsi/
[nist-ir-8545]: https://web.archive.org/web/20261204155738/https://csrc.nist.gov/pubs/ir/8545/final
[nist-hqc]: https://web.archive.org/web/20261208230837/https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption
[hqc]: https://web.archive.org/web/20261209015156/https://pqc-hqc.org/
[frodo-site]: https://web.archive.org/web/20261208162651/https://frodokem.org/
[frodo-proposal]: https://web.archive.org/web/20261207104126/https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf
