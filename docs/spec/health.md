# Health

The daemon listens on a Unix stream socket, `health_socket` in the config, mode 0660. A client connects; the daemon writes one JSON document, a newline, and closes. It reads nothing, so a client can't change anything. `kilotun health` prints it.

```json
{
  "version": 1,
  "role": "initiator",
  "uptime_s": 86400,
  "peers": [
    {
      "name": "responder",
      "dark": false,
      "epoch": 718,
      "epoch_id": "9f1c2a7b04e6d3a8",
      "epoch_age_s": 41,
      "last_handshake_age_s": 37,
      "exchanges": 720,
      "exchanges_failed": 2,
      "recoveries": 1,
      "recovery": null
    }
  ],
  "drops": { "bad_mac1": 12, "cookie_required": 0, "rate_limited": 0 },
  "nts": {
    "quorum": true,
    "agreeing": 3,
    "os_clock_offset_ms": -4,
    "last_sample_age_s": 512,
    "rejected_replies": 0
  }
}
```

Each field is documented on [`Health`](../../crates/kilotun/src/health.rs), which the daemon serializes. `epoch_id` is the [epoch ID](exchange.md#ack): both ends show the same one when they agree, and it reveals nothing about the PSK.

A field may be added in a later version of the same `version`; none is removed or changes meaning without a new `version`.
