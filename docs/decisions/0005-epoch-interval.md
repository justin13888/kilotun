# 0005: Epoch interval and recovery bound

2026-12-11. Proposed: the method is fixed; the values are provisional until the end-to-end runs.

## Question

How often the initiator starts an exchange, and how quickly the tunnel comes back after a restart or desync.

## Provisional values

- **`EPOCH_INTERVAL` 120 s**, WireGuard's `REKEY_AFTER_TIME`. A PSK only enters a WireGuard handshake, and a live session has a handshake about that often, so rotating faster leaves PSKs that no session ever uses; rotating slower lets a session's keys come from a PSK older than they need to. Rosenpass uses the same two minutes.
- **`DESYNC_AFTER` 160 s**, and the recovery bound `DESYNC_AFTER + FALLBACK_WAIT + EXCHANGE_TIMEOUT` plus one WireGuard handshake, at most 210 s ([state-machine.md](../spec/state-machine.md#desync-and-recovery)).

## Method

The end-to-end harness (`mise run e2e`) runs the tunnel under netem (delay with jitter, random and bursty loss, reordering) at the provisional interval and at 10 s as a stress interval, and records per run: exchanges completed, CPU time per exchange on each end, recoveries, the time from each failure injection to a working tunnel, and the throughput the performance bar compares against bare WireGuard. The interval stays 120 s unless those runs show a switch costing throughput beyond the bare link's run-to-run error, or the recovery bound being missed; this record is then updated with the numbers and the commit that produced them.

Two parts of the method came from the first runs ([scripts/e2e.sh](../../scripts/e2e.sh), `scenario_performance`):

- **The run-to-run error** is two standard errors of the difference between the two links' mean throughput. Under bursty loss a few runs of TCP vary by a fifth either way, on either link, so the spread of the bare runs alone failed kilotun runs that were faster than some bare ones.
- **Stalls at a switch** are judged by a probe, not by seconds of the throughput runs that carried nothing. netem counts its loss bursts in packets, so on a sparse flow, such as TCP backing off, one burst lasts seconds, and both links show such seconds at random. The probe keeps netem's delay, jitter and reordering but no loss, loads the tunnel with 20 Mbit/s of TCP, and pings through it every 50 ms across six switches at the stress interval: any ping lost is the tunnel's, and one fails the run.
