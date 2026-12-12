# 0005: Epoch interval and recovery bound

2026-12-12. Accepted: the end-to-end runs confirmed both values ([Results](#results)).

## Question

How often the initiator starts an exchange, and how quickly the tunnel comes back after a restart or desync.

## Values

- **`EPOCH_INTERVAL` 120 s**, WireGuard's `REKEY_AFTER_TIME`. A PSK only enters a WireGuard handshake, and a live session has a handshake about that often, so rotating faster leaves PSKs that no session ever uses; rotating slower lets a session's keys come from a PSK older than they need to. Rosenpass uses the same two minutes.
- **`DESYNC_AFTER` 160 s**, and the recovery bound `DESYNC_AFTER + FALLBACK_WAIT + EXCHANGE_TIMEOUT` plus one WireGuard handshake, at most 210 s ([state-machine.md](../spec/state-machine.md#desync-and-recovery)).

## Method

The end-to-end harness (`mise run e2e`) runs the tunnel under netem (delay with jitter, random and bursty loss, reordering) at 120 s and at 10 s as a stress interval, and records per run: exchanges completed, recoveries, the time from each failure injection to a working tunnel, and the throughput the performance bar compares against bare WireGuard. An exchange's CPU cost, dominated by one Classic McEliece decapsulation, is measured by the primitives benchmark ([decision 0002](0002-crates.md)). The interval stays 120 s unless those runs show a switch costing throughput beyond the bare link's run-to-run error, or the recovery bound being missed; this record is then updated with the numbers and the commit that produced them.

Two parts of the method came from the first runs ([scripts/e2e.sh](../../scripts/e2e.sh), `scenario_performance`):

- **The run-to-run error** is two standard errors of the difference between the two links' mean throughput. Under bursty loss a few runs of TCP vary by a fifth either way, on either link, so the spread of the bare runs alone failed kilotun runs that were faster than some bare ones. Each phase makes two comparisons, up and down, and a run makes four, so at two standard errors a run with no real difference would fail about one time in eleven. A phase that misses is therefore measured again on fresh runs and judged on those alone: it fails only if both miss, which noise does about once in two thousand comparisons, while a real slowdown of four standard errors still fails nineteen times in twenty, and one of three, seven times in ten.
- **Stalls at a switch** are judged by a probe, not by seconds of the throughput runs that carried nothing. netem counts its loss bursts in packets, so on a sparse flow, such as TCP backing off, one burst lasts seconds, and both links show such seconds at random. The probe keeps netem's delay, jitter and reordering but no loss, loads the tunnel with 20 Mbit/s of TCP, and pings through it every 50 ms across six switches at the stress interval: any ping lost is the tunnel's, and one fails the run.

## Results

CI's end-to-end job on commit `26e6122` ([run 48919735320](https://github.com/justin13888/kilotun/actions/runs/48919735320)), a GitHub-hosted `ubuntu-24.04` runner, both namespaces on one kernel, netem as above, five alternating 20 s runs per link and direction:

| Interval | Direction | Bare WireGuard | kilotun | kilotun slower by | Error |
| --- | --- | --- | --- | --- | --- |
| 120 s | initiator to responder | 39.7 Mbit/s | 40.6 Mbit/s | −0.9 | 2.9 |
| 120 s | responder to initiator | 39.4 Mbit/s | 40.1 Mbit/s | −0.7 | 3.7 |
| 10 s | initiator to responder | 34.3 Mbit/s | 39.2 Mbit/s | −4.9 | 11.2 |
| 10 s | responder to initiator | 39.2 Mbit/s | 39.5 Mbit/s | −0.3 | 4.8 |

- **Switches cost nothing measurable.** kilotun's mean was within the error everywhere (here, above bare WireGuard every time; the throughput is bounded by the loss model, not by either link). The switch probe lost 0 of 1200 pings across 6 switches; the stress runs completed 37 epochs with no recovery.
- **Recovery is inside the bound.** A lost Ack (desync) and a responder restart were each back carrying traffic 148 s after the fault, against the bound of 210 s. An initiator restart takes one exchange, a few seconds, since the initiator starts with recovery. After the OS clock stepped back an hour, WireGuard refused the next handshake and one recovery brought the tunnel back.

So `EPOCH_INTERVAL` stays 120 s: a faster interval costs nothing measurable but, as above, gives no session a newer PSK.
