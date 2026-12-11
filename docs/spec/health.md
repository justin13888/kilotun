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
  "nts": { "quorum": true, "agreeing": 3, "os_clock_offset_ms": -4, "last_sample_age_s": 512 }
}
```

| Field | Meaning |
| --- | --- |
| `dark` | The peer's PSK is a random one: no session can form |
| `epoch` | Local count of installs since start; the two ends' counts differ after a restart |
| `epoch_id` | The current epoch's ID in hex ([exchange.md](exchange.md#ack)). Both ends show the same one when they agree. It reveals nothing about the PSK |
| `epoch_age_s` | Seconds since the last install |
| `last_handshake_age_s` | Seconds since WireGuard's last handshake with the peer; null if none |
| `recovery` | null, or why a needed recovery can't complete: `"no_response"`, `"cookie_loop"` |
| `drops` | Every reason in [open-port.md](open-port.md#logging) with a nonzero count, since start |
| `nts.os_clock_offset_ms` | The OS clock minus the NTS view; null without quorum |

A field may be added in a later version of the same `version`; none is removed or changes meaning without a new `version`.
