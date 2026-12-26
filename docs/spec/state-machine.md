# Epochs, rotation and recovery

Every schedule here runs on the monotonic clock. None reads wall time. A name like `EPOCH_INTERVAL` is the field `epoch_interval` of [`Timers`](../../crates/kilotun-proto/src/machine/mod.rs) ([below](#timers)).

## Paths

- **In-tunnel**: UDP between the two peers' tunnel addresses, R listening on `TUNNEL_PORT`. WireGuard carries it, so it works only while a WireGuard session is up.
- **Recovery**: UDP to R's recovery listener, a port of its own outside the tunnel, since kernel WireGuard's port can't carry kilotun's messages ([decision 0003](../decisions/0003-data-plane.md)). It works when the tunnel doesn't, and is assumed hostile.

R answers on the path a message came in on, to the address it came from.

## What each end holds

Per peer, in RAM only:

| | Initiator | Responder |
| --- | --- | --- |
| `current` | The PSK installed in WireGuard, its `epoch_id`, and a local epoch counter | The same |
| `unacked` | A PSK sent in InitConf whose Ack never came. R may have installed it | — |
| `exchange` | The pending exchange, if any: its path, ephemeral keys, chain, and retransmit timer | — |
| `last_biscuit` | — | The number of the last biscuit accepted |

R holds nothing for an exchange in flight; the biscuit carries it.

## Dark

At start, and whenever an end has no PSK it shares with its peer, it installs a fresh random PSK that it then forgets. WireGuard handshakes fail, so no session forms on X25519 alone. An end is **dark** from start until its first install. When it stops, it installs a random PSK again before exiting, removing and re-adding the WireGuard peer so that no session made with the old PSK outlives it.

## Initiator

```mermaid
stateDiagram-v2
    [*] --> Recovering: start, dark
    Recovering --> Steady: Ack
    Recovering --> Recovering: timeout, after backoff
    Steady --> Rotating: EPOCH_INTERVAL
    Rotating --> Steady: Ack
    Rotating --> Recovering: timeout
    Rotating --> Recovering: install failed, after backoff
    Recovering --> Recovering: install failed, after backoff
    Steady --> Fallback: no handshake for DESYNC_AFTER, holds unacked
    Steady --> Recovering: no handshake for DESYNC_AFTER
    Recovering --> Fallback: timeout, no handshake for DESYNC_AFTER, holds unacked
    Fallback --> Steady: handshake, unacked becomes current
    Fallback --> Recovering: none within FALLBACK_WAIT
```

Rotating runs in the tunnel, Recovering on the recovery path.

**Starting an exchange.** The initiator starts one:

- at start, on the recovery path;
- `EPOCH_INTERVAL` after its last install, in the tunnel;
- whenever a recovery is due ([below](#desync-and-recovery)), on the recovery path.

An exchange sends InitHello and retransmits it after `RETRANSMIT_INITIAL`, doubling up to `RETRANSMIT_MAX`, each with ±20% jitter. On a valid RespHello it sends InitConf, sets `unacked`, and retransmits InitConf on the same schedule until Ack.

**On Ack**, it installs `unacked` as `current`, clears `unacked`, and resets the epoch timer. If WireGuard refuses the install, `current` and `unacked` stay as they were, and it starts a recovery after the same backoff as for an abandoned recovery exchange. The backoff starts over only after an install that worked.

**Timeout.** An exchange that hasn't completed `EXCHANGE_TIMEOUT` after it started is abandoned: its ephemeral keys are zeroized. An abandoned in-tunnel exchange is retried at once on the recovery path; an abandoned recovery exchange is retried after `RECOVERY_BACKOFF_INITIAL`, doubling up to `RECOVERY_BACKOFF_MAX`. `unacked` survives a timeout: R may have installed it. If handshakes have also failed for `DESYNC_AFTER`, I tries `unacked` before that retry ([below](#desync-and-recovery)).

Only one exchange runs at a time. A new one replaces the old.

## Responder

R answers InitHello with RespHello, or a CookieReply ([open-port.md](open-port.md)). On a valid InitConf with a new biscuit number it records the number, installs the PSK as `current` and, once WireGuard has it, sends Ack. Nothing else changes its state.

If the install fails, R sends no Ack and `current` stays as it was. I retransmits InitConf, and R tries the install again for each copy until one works; only then does it Ack. If none works before I's `EXCHANGE_TIMEOUT`, I recovers as from any lost exchange.

## Desync and recovery

R installs before it sends Ack, and I only after it receives one, so I is never ahead of R. Two ends can disagree in only two ways:

- **R ahead of I.** The Ack, or every InitConf retransmission, was lost, or I's own install failed: R installed `unacked`, I didn't.
- **R dark.** R restarted and holds a random PSK, or an install that failed left its WireGuard without the peer.

The initiator sets WireGuard's persistent keepalive for its peer to 25 s, and watches WireGuard's last handshake for it. With that keepalive, a session that is up has a handshake at least every `REKEY_AFTER_TIME` plus a few retries, so a handshake older than `DESYNC_AFTER` means handshakes are failing. Then:

1. If it holds `unacked`, it installs `unacked` in place of `current` and waits `FALLBACK_WAIT`. A handshake in that time means R was ahead; `unacked` becomes `current`. If that install fails, it doesn't wait: it goes to recovery after the backoff already running, or a new one if none is.
2. Otherwise, or if that fails, it reinstalls `current`, so a late handshake still has a chance, and starts an exchange on the recovery path.

A failed in-tunnel exchange also starts recovery ([above](#initiator)), so a restarted R is usually found at the next epoch, sooner than `DESYNC_AFTER`.

It also means I is usually recovering already when handshakes reach `DESYNC_AFTER`: a rotation is abandoned `EPOCH_INTERVAL + EXCHANGE_TIMEOUT` after the last install, which is sooner. So, unless it is dark, I makes the same check each time it abandons an exchange, and while handshakes are failing it takes step 1 before the next recovery. The recovery's backoff runs during `FALLBACK_WAIT`, not after it. I therefore tries `unacked` and `current` in turn for as long as recovery fails, and a tunnel whose recovery path is cut comes back if R holds either.

**When I restarts**, it is dark and starts on the recovery path. **When R restarts**, the initiator's next in-tunnel exchange or its desync check finds it.

**Recovery bound.** From the moment both ends can reach each other again, the tunnel is back within `DESYNC_AFTER + FALLBACK_WAIT + EXCHANGE_TIMEOUT` plus one WireGuard handshake. The end-to-end tests measure it ([decision 0005](../decisions/0005-epoch-interval.md)).

## Revocation and reload

On `SIGHUP` the daemon rereads its config. A peer whose keys were removed has its WireGuard peer removed at once, with its PSK, and every later message naming it is dropped as `unknown_peer`. A peer whose keys changed is treated as removed and added: dark until a fresh exchange.

## Timers

The values are [`Timers::default`](../../crates/kilotun-proto/src/machine/mod.rs); the protocol fixes them, and only tests change them: the end-to-end tests shorten `epoch_interval` with the daemon's hidden `run --epoch-interval SECONDS`. `epoch_interval` and the recovery bound are confirmed by measurement ([decision 0005](../decisions/0005-epoch-interval.md)). Why each is what it is:

| Timer | Why |
| --- | --- |
| `epoch_interval` | WireGuard's `REKEY_AFTER_TIME`, 120 s: rotating faster gives no session a newer PSK |
| `desync_after` | `REKEY_AFTER_TIME`, three `REKEY_TIMEOUT`s of 5 s, and one 25 s keepalive interval |
| `fallback_wait` | Three of WireGuard's handshake retries |
| `exchange_timeout` | Far longer than a round trip with every retransmission |
| `biscuit_key_lifetime` | A biscuit stays valid for one to two lifetimes, longer than `exchange_timeout` |
| `cookie_secret_lifetime`, `cookie_lifetime` | As WireGuard |
| `rate_global` | One Classic McEliece decapsulation takes 40 ms ([decision 0002](../decisions/0002-crates.md)); 5 a second caps a flood at a fifth of a core |

The initiator also sets WireGuard's persistent keepalive for its peer to 25 s. Fragment reassembly's bounds are in [`wire::fragment`](../../crates/kilotun-proto/src/wire/fragment.rs).
