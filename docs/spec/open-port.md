# The open port

R listens for kilotun datagrams from anyone: inside the tunnel, and on the recovery path, which is assumed hostile ([state-machine.md](state-machine.md#paths)). Post-quantum work is expensive, so before any of it R puts every datagram it receives through the checks below, cheapest first. The first check that fails drops the datagram. A datagram that passes them all reaches the [exchange](exchange.md).

```mermaid
flowchart TD
    D([datagram arrives]) --> H{"1. header: length,<br/>type, version"}
    H -->|ok| M1{2. mac1}
    M1 -->|ok| M2{"3. mac2, if R<br/>requires a cookie"}
    M2 -->|no cookie| C["CookieReply,<br/>for a first fragment only"]
    M2 -->|ok| F{"4. reassembly:<br/>message complete?"}
    F -->|yes| B{5. rate limits}
    F -->|"not yet"| W([buffered])
    B -->|ok| K([the exchange: decapsulate, reply])
    H & M1 & F & B -->|fail| X([dropped and counted])
```

Step 1 and reassembly are in [datagrams.md](datagrams.md). The recovery path always requires a cookie.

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

R requires a valid mac2:

- **on the recovery path, always, on InitHello and InitConf**: no post-quantum work for an address that hasn't proved it is reachable;
- **inside the tunnel, on InitHello only, when under load**: when more than `LOAD_THRESHOLD` InitHello fragments arrived in the last second. Inside the tunnel WireGuard has already authenticated the source. InitConf never needs a cookie there: R handles it with symmetric cryptography alone, no KEM operation.

A datagram with a valid mac1 but no valid mac2 where one is required gets a CookieReply if it is the first fragment of its message, and nothing otherwise, and nothing is buffered. CookieReplies are themselves rate-limited to `COOKIE_REPLY_RATE` per second in all, so a flood of valid-mac1 datagrams costs R one MAC each, plus at most that many 64-byte replies.

CookieReply is R to I, type 0x85, one datagram of 64 bytes with no mac1 or mac2:

```text
offset  size  field
0       1     type      0x85
1       1     version   1
2       2     zero
4       4     sidi      from the datagram that triggered it
8       24    nonce     random
32      32    cookie    sealed: XAEAD(key = KEYHASH("kilotun v1 cookie" || pid_R), nonce, cookie,
                        ad = mac1 of the triggering datagram)
```

I opens it with the same key; the associated data ties it to a datagram I sent. I keeps the cookie for `COOKIE_LIFETIME` and puts its mac2 on every datagram to R's address until then.

## Rate limits

After mac1 and mac2, and before any KEM operation, R takes a token from two buckets: one for the source address and one for all sources.

Both count complete InitHellos; their rates and bursts are `rate_per_source` and `rate_global` in [`Timers`](../../crates/kilotun-proto/src/machine/mod.rs).

A message that finds either bucket empty is dropped. Buckets refill on the monotonic clock. The per-source table is bounded; when full, it drops its least recently used entry.

## No amplification

Every reply is no larger than its trigger in bytes and datagrams ([datagrams.md](datagrams.md#messages)). RespHello is sent only after a complete, checked InitHello; CookieReply answers only the first fragment.

## Logging

A dropped datagram increments a counter for its reason, a [`DropReason`](../../crates/kilotun-proto/src/open_port.rs), which the [health socket](health.md) reports. Drops are logged at most once every 10 s per reason, as a count, so a flood can't fill a disk. No log line carries packet contents.
