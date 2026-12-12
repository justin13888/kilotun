# Time

The daemon keeps its own view of wall time from NTS ([RFC 8915]) and uses it for one thing: checking the OS clock. Every schedule runs on the monotonic clock ([state-machine.md](state-machine.md)), so neither clock can stop rotation.

## The NTS view

- **Servers.** The config lists at least `quorum` NTS servers, which SHOULD be run by independent operators. The daemon runs an NTS key exchange with each (TCP 4460), then queries each over NTP (UDP 123) every `NTS_POLL`, 1024 s, with ±10% jitter.
- **Quorum.** A sample is each server's offset from the OS clock. The daemon has an NTS view when at least `quorum` servers' latest samples, none older than `3 × NTS_POLL`, agree within `NTS_AGREEMENT`, 250 ms. The view's offset is the median of the agreeing samples.
- **Cold start.** Before the daemon has a view, it can't check a certificate's validity dates: the OS clock may be what is wrong. So, as chrony's `nocerttimecheck` does, its first key exchange with each server skips the date check and verifies everything else. Once it has a view, every later key exchange checks dates against the NTS view.
- **NTS down.** Without quorum the daemon reports it ([health.md](health.md)) and carries on: rotation needs no wall time.

## The OS clock

The health socket reports the OS clock's offset from the NTS view. WireGuard's handshake carries a TAI64N timestamp from the initiator's OS clock, and a responder refuses any initiation whose timestamp isn't later than the last one it accepted ([WireGuard protocol]). An initiator whose clock jumps back refuses itself service, and a responder that once accepted a timestamp from the future refuses every honest one after it.

kilotun breaks that lock: when R installs a PSK from an exchange that came over the recovery path, it removes and re-adds the WireGuard peer, which clears the stored timestamp. A stepped clock costs at most one recovery, not an outage.

[RFC 8915]: https://web.archive.org/web/20261204112026/https://www.rfc-editor.org/rfc/rfc8915.html
[WireGuard protocol]: https://web.archive.org/web/20261205140334/https://www.wireguard.com/protocol/
