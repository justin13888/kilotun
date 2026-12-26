# The formal model

[kilotun.spthy](kilotun.spthy) is the exchange of [the spec](../spec/exchange.md) in Tamarin ([decision 0001](../decisions/0001-formal-tools.md)). It is the audit target: a change to the exchange changes the spec, this model and the code together. [kilotun.pv](kilotun.pv) is the same exchange in ProVerif, kept as an independent check on the scenarios ProVerif can finish ([below](#proverif)).

## What it checks

Four lemmas, over an unbounded number of sessions between an honest initiator I, an honest responder R, and any number of further peers R also accepts, whose keys the attacker holds:

1. `secret_i`: the PSK I installs stays secret;
2. `secret_r`: the PSK R installs for I stays secret;
3. `auth_i`: R installs a PSK for I only if I sent InitConf with that PSK, once per InitConf (authentication of I, agreement, no replay);
4. `auth_r`: I installs a PSK only if R installed the same one (authentication of R, agreement).

A fifth, `executable`, shows the honest run completes, so the four aren't true of a model that can't run.

Each runs under every scenario in [scenarios.tsv](scenarios.tsv), a set of flags: `BREAK_MLKEM`, `BREAK_CM` and `BREAK_X25519` give the attacker every secret key of that family, static and ephemeral, as each is made; `LEAK_I` and `LEAK_R` give it that peer's static keys from the start (key-compromise impersonation); `FORWARD` lets it learn both peers' static keys at any time, and each lemma then covers the sessions that ended before (forward secrecy). Every scenario names the result each lemma must have, so the model also has to find the attacks that must exist, such as when ML-KEM and McEliece both fall: an unexpected proof fails the check as surely as an unexpected attack.

## Results

Every scenario gives the result it should. "holds" is a proof over unboundedly many sessions; "attack" is a trace Tamarin found, which `target/model/tamarin/` keeps. `executable` holds in `honest`, in 154 s. Times are each run's own, from `MODEL_JOBS=4 mise run model` on a 10-core x86-64 host (Tamarin 1.12.0, Maude 3.5.1, ProVerif 2.05 in its podman image), which took 23 minutes in all, TLC's 30 s included. Each run is single-threaded, so a four-core runner takes about that, scaled by its speed per core. The ProVerif column is its four queries, in the same order, each agreeing with Tamarin.

| scenario | `secret_i` | `secret_r` | `auth_i` | `auth_r` | ProVerif |
|---|---|---|---|---|---|
| `honest` | holds, 9 s | holds, 11 s | holds, 11 s | holds, 11 s | agrees, 401 s |
| `break-mlkem` | holds, 12 s | holds, 14 s | holds, 15 s | holds, 14 s |  |
| `break-cm` | holds, 10 s | holds, 11 s | holds, 11 s | holds, 11 s |  |
| `break-x25519` | holds, 10 s | holds, 13 s | holds, 12 s | holds, 12 s | agrees, 148 s |
| `break-mlkem-x25519` | holds, 13 s | holds, 16 s | holds, 15 s | holds, 15 s |  |
| `break-cm-x25519` | holds, 10 s | holds, 13 s | holds, 12 s | holds, 12 s |  |
| `break-mlkem-cm` | **attack**, 593 s | **attack**, 221 s | **attack**, 165 s | **attack**, 380 s |  |
| `break-all` | **attack**, 393 s | **attack**, 110 s | **attack**, 105 s | **attack**, 284 s |  |
| `forward` | holds, 14 s | holds, 16 s | holds, 12 s | holds, 12 s | agrees, 899 s |
| `forward-break-mlkem` | holds, 52 s | holds, 51 s | holds, 15 s | holds, 14 s |  |
| `forward-break-x25519` | holds, 16 s | holds, 18 s | holds, 13 s | holds, 13 s | agrees, 577 s |
| `forward-break-mlkem-x25519` | **attack**, 82 s | **attack**, 102 s | holds, 16 s | holds, 16 s |  |
| `kci-r` | **attack**, 40 s | holds, 11 s | holds, 11 s | **attack**, 51 s |  |
| `kci-i` | holds, 10 s | **attack**, 23 s | **attack**, 23 s | holds, 11 s |  |

## What it abstracts

- **Primitives are ideal.** A KEM is `menc(ss, pk(sk))` with `mdec(sk, menc(ss, pk(sk))) = ss`: perfectly correct and binding, and the shared secret is the encapsulator's fresh randomness. Decapsulating anything else gives `mdec(sk, ct)`, a value only the key holder can compute, which is ML-KEM's and McEliece's implicit rejection; the next AEAD check then fails. X25519 is Tamarin's Diffie-Hellman group, so a low-order point, which the code rejects, isn't representable. Nor is an ML-KEM public key with an unreduced coefficient, which the code also rejects, because a key here is a term with no byte encoding; the model's R accepts any `mpk_e`, which is more than the code accepts, so its results still cover the code. The AEAD is ideal and deterministic, and opening needs the key and the associated data.
- **The chain is shorter.** exchange.md mixes thirteen inputs one at a time, `ck = mix(ck, label, data)`, and derives keys with `key(ck, label)`, all random oracles. The model keeps only the chain values something else uses: `ck4` keys `id`, `ck10` goes in the biscuit, and `ck11` gives the rest. Each is one random oracle over the inputs since the last, with a distinct tag. No other intermediate value is sent, sealed or keyed, so the attacker can know one only by computing it from the inputs before it, and one oracle over all of them gives it exactly the same knowledge; honest parties get the same equalities. After `ck11`, `auth`, `conf`, `ck12` and `ck13` are each a function of `ck11` (the AEAD is deterministic and both ends check the tag equals the one they compute), so the keys from `ck12` and `ck13` are independent oracles of `ck11`.
- **No envelope.** mac1, mac2, cookies, fragments and rate limits protect availability, not secrecy or authentication. Their logic is tested in code.
- **One biscuit key**, never rotated, which only shortens a biscuit's life. A biscuit's number is fresh, as R's counter never repeats, and is bound in the AEAD's associated data, as the nonce binds it in the code. R accepts a number once (a restriction); the code keeps the highest number accepted per peer, which rejects at least as much.
- **Session IDs** are fresh values, where the code draws four random bytes. A collision only makes I drop a reply.
- **One honest pair.** Exactly one honest I and one honest R; the third peers are fresh key pairs whose secret keys are published, any number of them.
- **A break publishes keys.** A broken family's secret keys are published as each is made, the same power as recovering any secret key of that family from its public key.
- **Epochs and recovery** are out of this model, and in [epochs.tla](epochs.tla) instead.

## How the proofs terminate

No helper lemmas, oracles or extra restrictions are needed for the proofs. Two things steer Tamarin, and neither can turn a lemma that fails into one that holds:

- **A tactic** (`chain`, in the model) orders the proof steps. By default Tamarin first works out where each received message came from, splitting on every ciphertext and Diffie-Hellman variant before it reaches the secret that settles the goal; that is what made ProVerif's search spread too. The tactic first fixes the configuration and the biscuit's origin (only R can seal one), then asks whether the attacker knows a secret key or a fresh shared secret, then a chain value, and only then where messages came from. A proof is a proof whatever order its steps are in.
- **Bounded search for attacks.** A run that must find a trace, `executable` or a lemma the scenario expects to be false, gets the `BOUNDED` flag, which adds restrictions: each role step at most once, so each role runs one session; no third peers; and with `FORWARD`, only passive sessions, every message arriving as it was sent, which is the attack forward secrecy is about (record now, decrypt once the static keys leak). A restriction only removes traces, so every trace of the bounded model is a trace of the full one: a trace found there is a real attack or a real honest run. Unbounded, Tamarin looks for an attack depth first and tries every way honest sessions could have made each message before the attacker making it, which takes hours. With both KEMs broken, the bounded search also uses a second order of the same tactic, which settles the equation splits and the MACs a step checks first. Every lemma expected to hold is proved without `BOUNDED`, with none of this.

## ProVerif

[kilotun.pv](kilotun.pv) models the same exchange; its responder is two stateless handlers with the state sealed in the biscuit, as here. ProVerif finishes `honest`, `break-x25519`, `forward` and `forward-break-x25519` with the results they should have. In the other ten the attacker holds a static key or every key of a KEM family, and its saturation doesn't finish in hours: depth and hypothesis bounds, other selection strategies, `movenew`, hoisting the responder's fresh values, explicit peers, a simpler biscuit check, fresh names with only their session index as arguments, and `nounif` on the chain's facts didn't change that. Its clauses show a combinatorial spread rather than a loop: each of the chain's mixes can be known from honest or attacker-made parts, with around twenty hypotheses per clause.

`mise run model` still runs ProVerif on those four, the scenarios marked `yes` in scenarios.tsv: a second tool, with its own engine, agreeing on them. Tamarin covers every scenario, so ProVerif adds no coverage; it is 34 of the 89 minutes of runs above, and its `forward` is the longest single run, so it could be dropped if CI time matters more than the cross-check.

## The state machine

[epochs.tla](epochs.tla) models [state-machine.md](../spec/state-machine.md) with each exchange abstracted to the fresh PSK it yields, the abstraction the exchange model justifies. TLC checks, for every behaviour with up to four faults (a lost datagram, either end restarting, an install failing at either end, the recovery path cut) on top of any reordering and duplication:

- **NeverClassical**: every WireGuard session runs on a PSK some exchange produced;
- **Agreement**: the initiator adopts only PSKs the responder installed, and its WireGuard holds only its current or unacknowledged PSK, or a dark one, except that a failed install may leave an older exchanged PSK there until the recovery it starts completes;
- **Recovers**: once the faults stop, the tunnel comes back and stays up with both ends on one PSK, with no human step. If the recovery path stays cut, it still comes back wherever the responder holds the initiator's current or unacknowledged PSK.

A failed install may leave WireGuard as it was, with the new PSK, or, at the responder during a recovery, without the peer; the responder sends no Ack for it and tries again on the next InitConf.

Timeouts are modelled as firing only once an exchange can no longer complete, since they are far longer than a round trip; and retries into a cut recovery path are left out, since every one of them is lost; the fallback that follows one is kept.

## Running it

`mise run model` runs every check; `scripts/model.sh honest kci-r epochs` runs some. Tamarin runs one process per lemma and ProVerif one per scenario, `MODEL_JOBS` at a time (the number of CPUs by default), each limited to `MODEL_TIMEOUT` seconds (1800). Tamarin 1.12.0 with Maude 3.5.1, and ProVerif 2.05 with `cpp`, come from the path or `target/tools/bin` ([install-tamarin.sh](../../scripts/model/install-tamarin.sh), [install-proverif.sh](../../scripts/model/install-proverif.sh)), or else podman, with which they build pinned images ([tamarin.Containerfile](../../scripts/model/tamarin.Containerfile), [Containerfile](../../scripts/model/Containerfile)). TLC needs Java, which mise installs. Output goes to `target/model/`.
