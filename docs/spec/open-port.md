# The open port

Only R listens. It takes kilotun datagrams on two paths ([state-machine.md](state-machine.md#paths)): inside the tunnel, and on the recovery path, which is assumed hostile. Both get the checks below, in this order; the recovery path always requires a cookie.

```mermaid
flowchart LR
    D[datagram] --> H{header, length,<br/>version}
    H -->|ok| M1{mac1}
    M1 -->|ok| M2{mac2, if a cookie<br/>is required}
    M2 -->|missing| C[CookieReply,<br/>first fragment only]
    M2 -->|ok| F[reassemble]
    F -->|complete| B{rate limits}
    B -->|token| K[decapsulate,<br/>answer]
    H & M1 & F & B -->|no| X[drop, count]
```

## mac1

```text
mk_P = KEYHASH("kilotun v1 mac1" || pid_P)
mac1 = MAC(mk_P, datagram[0 .. len - 32])
```

`P` is the receiver: R for InitHello and InitConf, I for RespHello and Ack. A datagram without a valid mac1 gets no reply and creates no state. mac1 proves only that the sender knows the receiver's public keys, which aren't secret: it keeps the port silent to scanners, not to someone who has the config.

## Cookies

```text
cookie = MAC(cookie_secret, source IP address (4 or 16 bytes) || source port (2 bytes, big-endian))
mac2   = MAC(cookie, datagram[0 .. len - 16])       # all zeros when the sender has no cookie
```

`cookie_secret` is 32 random bytes that R replaces every `COOKIE_SECRET_LIFETIME`. A valid mac2 proves the sender receives datagrams at its source address, so rate limits per address mean something.

R requires a valid mac2 on InitHello and InitConf:

- **on the recovery path, always**: no post-quantum work for an address that hasn't proved it is reachable;
- **inside the tunnel, when under load**: when more than `LOAD_THRESHOLD` InitHello fragments arrived in the last second. Inside the tunnel WireGuard has already authenticated the source.

A datagram with a valid mac1 but no valid mac2 where one is required gets a [CookieReply](wire/cookie-reply.md) if it is the first fragment of its message, and nothing otherwise, and nothing is buffered. CookieReplies are themselves rate-limited to `COOKIE_REPLY_RATE` per second in all, so a flood of valid-mac1 datagrams costs R one MAC each, plus at most that many 64-byte replies.

## Rate limits

After mac1 and mac2, and before any KEM operation, R takes a token from two buckets: one for the source address and one for all sources.

Both count complete InitHellos; their rates and bursts are `rate_per_source` and `rate_global` in [`Timers`](../../crates/kilotun-proto/src/machine/mod.rs).

A message that finds either bucket empty is dropped. Buckets refill on the monotonic clock. The per-source table is bounded; when full, it drops its least recently used entry.

## No amplification

Every reply is no larger than its trigger in bytes and datagrams ([wire/](wire/README.md#messages)). RespHello is sent only after a complete, checked InitHello; CookieReply answers only the first fragment.

## Logging

A dropped datagram increments a counter for its reason, a [`DropReason`](../../crates/kilotun-proto/src/open_port.rs), which the [health socket](health.md) reports. Drops are logged at most once every 10 s per reason, as a count, so a flood can't fill a disk. No log line carries packet contents.
