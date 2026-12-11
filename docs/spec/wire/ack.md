# Ack

R to I. Type 0x84, one fragment. Payload ([exchange.md](../exchange.md#ack)):

```text
offset  size  field
0       16    ack       R's acknowledgement tag
```

mac1 is keyed by I's peer ID; mac2 is all zeros.
