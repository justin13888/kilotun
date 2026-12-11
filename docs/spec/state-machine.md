# Epochs, rotation and recovery

Every schedule here runs on the monotonic clock. None reads wall time.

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

At start, and whenever an end has no PSK it shares with its peer, it installs a fresh random PSK that it then forgets. WireGuard handshakes fail, so no session forms on X25519 alone. An end is **dark** from start until its first install. When it stops, it installs a random PSK again before exiting.

## Initiator

**Starting an exchange.** The initiator starts one:

- at start, on the recovery path;
- `EPOCH_INTERVAL` after its last install, in the tunnel;
- whenever a recovery is due ([below](#desync-and-recovery)), on the recovery path.

An exchange sends InitHello and retransmits it after `RETRANSMIT_INITIAL`, doubling up to `RETRANSMIT_MAX`, each with ±20% jitter. On a valid RespHello it sends InitConf, sets `unacked`, and retransmits InitConf on the same schedule until Ack.

**On Ack**, it installs `unacked` as `current`, clears `unacked`, and resets the epoch timer.

**Timeout.** An exchange that hasn't completed `EXCHANGE_TIMEOUT` after it started is abandoned: its ephemeral keys are zeroized. An abandoned in-tunnel exchange is retried at once on the recovery path; an abandoned recovery exchange is retried after `RECOVERY_BACKOFF_INITIAL`, doubling up to `RECOVERY_BACKOFF_MAX`. `unacked` survives a timeout: R may have installed it.

Only one exchange runs at a time. A new one replaces the old.

## Responder

R answers InitHello with RespHello, or a CookieReply ([open-port.md](open-port.md)). On a valid InitConf with a new biscuit number it installs the PSK as `current`, records the number and sends Ack. Nothing else changes its state.

## Desync and recovery

R installs before it sends Ack, and I only after it receives one, so I is never ahead of R. Two ends can disagree in only two ways:

- **R ahead of I.** The Ack, or every InitConf retransmission, was lost: R installed `unacked`, I didn't.
- **R dark.** R restarted and holds a random PSK.

The initiator watches WireGuard's last handshake for its peer. With persistent keepalive, a session that is up has a handshake at least every `REKEY_AFTER_TIME` plus a few retries, so a handshake older than `DESYNC_AFTER` means handshakes are failing. Then:

1. If it holds `unacked`, it installs `unacked` in place of `current` and waits `FALLBACK_WAIT`. A handshake in that time means R was ahead; `unacked` becomes `current`.
2. Otherwise, or if that fails, it reinstalls `current`, so a late handshake still has a chance, and starts an exchange on the recovery path.

A failed in-tunnel exchange also starts recovery ([above](#initiator)), so a restarted R is usually found at the next epoch, sooner than `DESYNC_AFTER`.

**When I restarts**, it is dark and starts on the recovery path. **When R restarts**, the initiator's next in-tunnel exchange or its desync check finds it.

**Recovery bound.** From the moment both ends can reach each other again, the tunnel is back within `DESYNC_AFTER + FALLBACK_WAIT + EXCHANGE_TIMEOUT` plus one WireGuard handshake. The end-to-end tests measure it ([decision 0005](../decisions/0005-epoch-interval.md)).

## Revocation and reload

On `SIGHUP` the daemon rereads its config. A peer whose keys were removed has its WireGuard peer removed at once, with its PSK, and every later message naming it is dropped as `unknown_peer`. A peer whose keys changed is treated as removed and added: dark until a fresh exchange.

## Timers

The values marked provisional are set by measurement ([decision 0005](../decisions/0005-epoch-interval.md)).

| Name | Value | Why |
| --- | --- | --- |
| `EPOCH_INTERVAL` | 120 s, provisional | WireGuard's `REKEY_AFTER_TIME`: rotating faster gives no session a newer PSK |
| `RETRANSMIT_INITIAL`, `RETRANSMIT_MAX` | 1 s, 8 s | |
| `EXCHANGE_TIMEOUT` | 30 s | |
| `RECOVERY_BACKOFF_INITIAL`, `RECOVERY_BACKOFF_MAX` | 1 s, 60 s | |
| `DESYNC_AFTER` | 160 s | `REKEY_AFTER_TIME` 120 s, three `REKEY_TIMEOUT`s of 5 s, one 25 s keepalive interval |
| `FALLBACK_WAIT` | 15 s | Three of WireGuard's handshake retries |
| `BISCUIT_KEY_LIFETIME` | 120 s | A biscuit stays valid for 120 to 240 s, longer than `EXCHANGE_TIMEOUT` |
| `COOKIE_SECRET_LIFETIME`, `COOKIE_LIFETIME` | 120 s, 110 s | As WireGuard |
| `REASSEMBLY_TIMEOUT`, `REASSEMBLY_SLOTS` | 5 s, 64 | |
| `LOAD_THRESHOLD` | 32 fragments per second | |
| `COOKIE_REPLY_RATE` | 100 per second | |
| `RATE_PER_SOURCE`, `BURST_PER_SOURCE` | 1 per second, 5 | |
| `RATE_GLOBAL`, `BURST_GLOBAL` | 20 per second, 40 | |
| `LOG_INTERVAL` | 10 s | |
| `TUNNEL_PORT` | 51821 | |
| `PERSISTENT_KEEPALIVE` | 25 s, set by kilotun on the initiator | |
