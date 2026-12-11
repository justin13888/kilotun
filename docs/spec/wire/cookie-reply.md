# CookieReply

R to I, in place of a RespHello or Ack, when R requires a cookie ([open-port.md](../open-port.md#cookies)). Type 0x85, one datagram, no mac1 or mac2:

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
