# Datagrams

Every kilotun message travels in one or more UDP datagrams of at most 1200 bytes, so each fits a 1280-byte IPv6 path with room for IP and UDP headers, and fits inside WireGuard's tunnel with its usual MTU. kilotun never relies on IP fragmentation. Every size here is a constant in [`wire`](../../crates/kilotun-proto/src/wire/mod.rs), and the tests check the two agree.

## The envelope

Every datagram except CookieReply has this shape:

```text
offset  size  field
0       1     type       0x81 InitHello, 0x82 RespHello, 0x83 InitConf, 0x84 Ack, 0x85 CookieReply
1       1     version    1
2       1     index      this fragment's position, from 0
3       1     count      how many fragments the message has, 1 to 3
4       4     sidi       the initiator's session ID
8       n     fragment   bytes index * 1160 to index * 1160 + n of the message's payload
8+n     16    mac1       open-port.md#mac1
24+n    16    mac2       open-port.md#cookies
```

CookieReply has its own layout ([open-port.md](open-port.md#cookies)).

WireGuard's message types are a little-endian 32-bit 1 to 4, so their first byte is 1 to 4 and the next three are zero. kilotun's first byte is 0x81 or more, so one port can carry both and the first byte tells them apart.

## Messages

| Message | Payload | Fragments | Datagram bytes |
| --- | --- | --- | --- |
| [InitHello](exchange.md#inithello) | 3480 | 3 | 3 × 1200 |
| [RespHello](exchange.md#resphello) | 3480 | 3 | 3 × 1200 |
| [InitConf](exchange.md#initconf) | 104 | 1 | 144 |
| [Ack](exchange.md#ack) | 16 | 1 | 56 |
| [CookieReply](open-port.md#cookies) | — | 1 | 64 |

Each reply is no larger than what triggered it, in bytes and in datagrams: RespHello against InitHello, Ack against InitConf, CookieReply against any one datagram.

## Fragments

A message whose payload is over 1160 bytes is split into consecutive 1160-byte fragments, the last one shorter if the payload doesn't divide. Every fragment carries the full header and its own mac1 and mac2, so each one is checked before it is buffered.

The receiver reassembles by `(source address, type, sidi)`:

- A fragment whose `count` or `index` is out of range, or whose `count` differs from an earlier fragment of the same message, drops the whole message being reassembled.
- A fragment already received is ignored.
- A message complete in every fragment is passed on and its buffer freed; one still incomplete `REASSEMBLY_TIMEOUT` after its first fragment is dropped.
- Buffers are bounded: at most one message being reassembled per source address and type, and at most `REASSEMBLY_SLOTS` in all. When every slot is in use, a new message evicts the oldest.

The order in which the receiver checks a datagram, fragments included, is in [open-port.md](open-port.md).

Timers and limits are in [state-machine.md](state-machine.md#timers).
