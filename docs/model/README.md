# The formal model

[kilotun.pv](kilotun.pv) is the exchange of [the spec](../spec/exchange.md) in ProVerif ([decision 0001](../decisions/0001-formal-tools.md)). It is the audit target: a change to the exchange changes the spec, this model and the code together.

## What it checks

Four queries, over an unbounded number of sessions between an honest initiator, an honest responder, and a third peer the responder also accepts whose keys the attacker holds:

1. the PSK the initiator installs stays secret;
2. the PSK the responder installs for the honest initiator stays secret;
3. the responder installs a PSK for the initiator only if the initiator sent InitConf with that PSK, once per InitConf (authentication of the initiator, agreement, no replay);
4. the initiator installs a PSK only if the responder installed the same one (authentication of the responder, agreement).

Each runs under every scenario in [scenarios.tsv](scenarios.tsv): no break; each family broken alone and in pairs; all three; static keys of both peers leaked after the exchange (forward secrecy), with and without a family broken; and one peer's static keys leaked from the start (key-compromise impersonation). A broken family gives the attacker any secret key of that family from its public key, modelled by publishing each honest key of the family as it is made. Every scenario names the result each query must have, so the model also has to find the attacks that must exist, such as when ML-KEM and McEliece both fall.

## What it abstracts

- **Primitives are ideal.** KEMs are perfectly correct and binding, the chain's `mix` and `key` are random oracles, the AEAD is ideal. A KEM decapsulation of a wrong ciphertext fails outright, where ML-KEM returns an unrelated secret; either way the next AEAD check fails.
- **No envelope.** mac1, mac2, cookies, fragments and rate limits protect availability, not secrecy or authentication. Their logic is tested in code.
- **One biscuit key**, never rotated. Rotation only shortens a biscuit's life.
- **The biscuit replay check** is modelled as the responder session that minted a biscuit being the only one that accepts it, since ProVerif can't treat a check and an insert as one step. The implementation keeps the highest number accepted per peer, which rejects at least as much.
- **Epochs and recovery** are out of this model, and in [epochs.tla](epochs.tla) instead.

## The state machine

[epochs.tla](epochs.tla) models [state-machine.md](../spec/state-machine.md) with each exchange abstracted to the fresh PSK it yields, the abstraction kilotun.pv justifies. TLC checks, for every behaviour with up to four faults (a lost datagram, either end restarting, the recovery path cut) on top of any reordering and duplication:

- **NeverClassical**: every WireGuard session runs on a PSK some exchange produced;
- **Agreement**: the initiator adopts only PSKs the responder installed, and its WireGuard holds only its current or unacknowledged PSK, or a dark one;
- **Recovers**: once the faults stop, the tunnel comes back and stays up with both ends on one PSK, with no human step.

Timeouts are modelled as firing only once an exchange can no longer complete, since they are far longer than a round trip; and retries into a cut recovery path are left out, since every one of them is lost.

## Open

Only four scenarios terminate so far: `honest`, `break-x25519`, `forward` and `forward-break-x25519`, each with the results it should have. In the other ten the attacker holds a static key or every key of a KEM family, and ProVerif's saturation doesn't finish in hours. Depth and hypothesis bounds, other selection strategies, `movenew`, hoisting the responder's fresh values, explicit peers instead of a table and a simpler biscuit check didn't change that. Nor did, on `break-cm` (2026-12-12): fresh names with only their session index as arguments (`new r3[]`), which made it slower; binding the biscuit's `n` into its AEAD as the spec does, which is now in the model since it is more faithful, but changed little; and `nounif` on `mix`, `kdf` and `aead` facts, which made saturation fast but never ending, its queue past 16,000 clauses after 20 minutes.

What the clauses show is not a loop but a combinatorial spread: each of the chain's thirteen `mix` steps can be known to the attacker from honest or attacker-made parts, clauses carry around twenty hypotheses, and the responder's `aead` outputs dominate the queue. The next things to try are a chain collapsed into one random oracle over the transcript so far, sound under the random-oracle model, and Tamarin, whose induction suits the epoch structure ([decision 0001](../decisions/0001-formal-tools.md)). scenarios.tsv marks them `open`; `mise run model` skips them and `scripts/model.sh NAME` still runs one.

Making them terminate blocks the v0.1.0 release: until then, secrecy and authentication with one KEM family broken, and key-compromise impersonation, are argued in [exchange.md](../spec/exchange.md#properties) but not checked by machine.

## Running it

`mise run model` runs every check; `scripts/model.sh honest kci-r epochs` runs some. ProVerif needs `cpp`, and ProVerif 2.05 on the path, in `target/tools/bin`, or else podman, with which it builds [a pinned image](../../scripts/model/Containerfile). TLC needs Java, which mise installs. Output goes to `target/model/`.
