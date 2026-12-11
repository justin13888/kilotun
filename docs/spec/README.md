# kilotun protocol, version 1

This is the normative specification. The [README](../../README.md) says what kilotun guarantees and why; these files say exactly what an implementation does. Where they disagree, fix one of them: the README, the spec, the [formal model](../model/README.md) and the code change together.

| File | |
| --- | --- |
| [primitives.md](primitives.md) | The algorithms, and the KDF chain's operations |
| [keys.md](keys.md) | Static keys, peer IDs and the key file format |
| [exchange.md](exchange.md) | The three-message exchange and the acknowledgement, step by step |
| [wire/](wire/README.md) | Datagrams: the envelope, fragments, and each message's layout |
| [open-port.md](open-port.md) | mac1, cookies, rate limits and the no-amplification rule |
| [state-machine.md](state-machine.md) | Epochs, rotation, desync, recovery, and every timer |
| [time.md](time.md) | The NTS clock |
| [config.md](config.md) | The configuration file |
| [health.md](health.md) | The health socket |
| [process.md](process.md) | Privileges, memory and logs |

## Conventions

- MUST, MUST NOT, SHOULD and MAY are as in RFC 2119 when in capitals.
- `||` is concatenation. Integers on the wire are little-endian, like WireGuard's. `LE64(n)` is the 8-byte little-endian encoding of `n`.
- String constants are ASCII with no terminator.
- I is the initiator, R the responder. A subscript names the peer a key belongs to: `mpk_R` is R's static ML-KEM public key.
- A receiver that finds anything wrong with a datagram drops it silently: no reply and no state change. It counts the drop under the reason the [health socket](health.md) reports. This holds for every check in these files, so they don't repeat it.

## Versioning

Version 1 fixes every algorithm, size and label here. There is no negotiation: the version byte in every datagram names the whole suite, and a peer drops a version it doesn't speak. A new suite is a new version number.
