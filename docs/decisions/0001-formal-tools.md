# 0001: Formal tools

2026-12-11. Proposed.

## Question

Which tool models the protocol, so the README's verification claims are checked by machine: secrecy and forward secrecy with any one family broken, mutual authentication, agreement, key-compromise impersonation, replay, and the epoch and recovery state machine.

## Decision

- **Tamarin 1.12 for the exchange** ([docs/model/kilotun.spthy](../model/kilotun.spthy)). It proves secrecy and correspondence lemmas for an unbounded number of sessions, and its proof search can be steered. Each KEM family and X25519 gets a break switch that hands the attacker any secret key of that family, and the model runs once per scenario in [scenarios.tsv](../model/scenarios.tsv), each with the results it must give: all fourteen terminate, a proof for each property that must hold and an attack trace for each that mustn't ([docs/model](../model/README.md#results)). ProVerif 2.05 was the first choice, being fully automatic; it finishes only four scenarios, and stays on those as an independent cross-check ([kilotun.pv](../model/kilotun.pv)).
- **TLA+ with the TLC model checker for the epoch and recovery state machine** ([docs/model/epochs.tla](../model/epochs.tla)), with each exchange abstracted to the fresh PSK it yields, which the exchange model shows is sound. What matters there is not secrecy but state: that no session runs on a PSK nobody exchanged, that the initiator adopts only PSKs the responder installed, and above all that after any finite run of lost or reordered messages, restarts and path outages the tunnel comes back by itself. That last is a liveness property under fairness, which TLC checks directly and exhaustively for bounded instances. ProVerif over-approximates mutable state, risking false attacks; Tamarin proves trace properties and handles state, but not liveness.

All run in CI's full tier, pinned by version and checksum: Tamarin 1.12.0 and Maude 3.5.1 as release binaries, ProVerif 2.05 built from source, TLC from the TLA+ tools 1.7.4 on a mise-pinned JDK (1.8.0 came out the day this was written; like dependabot's cooldown, kilotun waits a week for a new release).

## Considered

| Tool | Why not, for now |
| --- | --- |
| ProVerif 2.05 alone | Automatic, but its saturation doesn't terminate once the attacker holds a KEM family or a static key ([docs/model](../model/README.md#proverif)). Kept as a cross-check where it does |
| CryptoVerif 2.13 | Computational proofs, interactive and costly. A later audit target once the protocol is frozen |
| DeepSec 2.0 | Equivalence only, bounded sessions, dormant since 2023 |
| Squirrel | Interactive, no tagged release |
| hax extraction to ProVerif | The backend is experimental and needs hand-written crypto models. Worth revisiting to tie the Rust code to the model once the spec stops moving |

## Limits

- A symbolic KEM is perfectly binding. ML-KEM isn't binding against a malicious key holder (MAL-BIND); kilotun mixes every ciphertext and both peers' peer IDs, which commit to their public keys, into the chain, which is what the binding literature asks of a protocol ([Cremers, Dax, Medinger](https://eprint.iacr.org/2023/1933)).
- Cookies, mac1, fragments and rate limits only affect availability, so they aren't in the exchange model. Their checks are tested in code.
- The biscuit replay check is modelled as a set of used numbers, which is stricter than the implementation's counter only in allowing out-of-order use; the counter rejects more, never less.

## Prior art

Rosenpass checks its exchange in ProVerif with cpp-built entry files ([analysis/](https://github.com/rosenpass/rosenpass/tree/main/analysis)). Lafourcade et al. checked WireGuard and PQ-WireGuard across ProVerif, DeepSec and Tamarin and needed a 256-core server to enumerate every compromise set ([USENIX Security '25](https://www.usenix.org/system/files/usenixsecurity25-lafourcade.pdf)); kilotun's scenarios name the sets that matter instead.

## Reproduce

`mise run model` uses Tamarin and ProVerif from the path or `target/tools/bin`, or else podman images with them, and fetches TLC; runs every scenario and the state machine check, and compares each result with what it must be; raw output lands in `target/model/`.
