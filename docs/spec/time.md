# Time

The daemon keeps its own view of wall time from NTS ([RFC 8915]) and uses it for one thing: checking the OS clock. Every schedule runs on the monotonic clock ([state-machine.md](state-machine.md)), so neither clock can stop rotation.

## The NTS view

- **Servers.** The config lists at least `quorum` NTS servers, which SHOULD be run by independent operators. A config that names one host twice, whatever the port, is refused, because that host would count twice towards the quorum; two names of one operator can't be told apart from two operators, so that part is up to whoever writes the config. The daemon runs an NTS key exchange with each (TCP 4460), then queries each over NTP every `NTS_POLL` (UDP, at the address and port the key exchange names, usually 123), 1024 s, with ±10% jitter.
- **Quorum.** A sample is each server's offset from the OS clock. The daemon has an NTS view when at least `quorum` servers' latest samples, none older than `3 × NTS_POLL`, agree within `NTS_AGREEMENT`, 250 ms. The view's offset is the median of the agreeing samples.
- **Cold start.** Every key exchange checks the certificate in full, validity dates against the OS clock included. If the OS clock is wrong enough that the checks fail, the key exchanges fail: health reports no quorum and the log names the error, which is itself the signal. Rotation is unaffected.
- **Unauthenticated replies.** A reply that fails NTS authentication or validation, or answers no request the daemon sent, gives no sample and is counted in health's `rejected_replies`. One that echoes the request ends the query and the next one runs a new key exchange; any other is ignored while the query waits. The failure log tells a query that timed out with no reply from one whose replies were all dropped, and names interception of NTP as one possible cause: a gateway that answers UDP 123 itself looks like this.
- **NTS down.** Without quorum the daemon reports it ([health.md](health.md)) and carries on: rotation needs no wall time.

## The OS clock

The health socket reports the OS clock's offset from the NTS view. WireGuard's handshake carries a TAI64N timestamp from the initiator's OS clock, and a responder refuses any initiation whose timestamp isn't later than the last one it accepted ([WireGuard protocol]). An initiator whose clock jumps back refuses itself service, and a responder that once accepted a timestamp from the future refuses every honest one after it.

kilotun breaks that lock: when R installs a PSK from an exchange that came over the recovery path, it removes and re-adds the WireGuard peer, which clears the stored timestamp. A stepped clock costs at most one recovery, not an outage.

[RFC 8915]: https://web.archive.org/web/20261204112026/https://www.rfc-editor.org/rfc/rfc8915.html
[WireGuard protocol]: https://web.archive.org/web/20261205140334/https://www.wireguard.com/protocol/
