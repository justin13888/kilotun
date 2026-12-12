# InitHello

I to R. Type 0x81, three fragments. Payload ([exchange.md](../exchange.md#inithello)):

```text
offset  size  field
0       32    xpk_e     I's ephemeral X25519 public key
32      1568  mpk_e     I's ephemeral ML-KEM-1024 public key
1600    1568  ct1       ML-KEM-1024 ciphertext to R's static key
3168    208   ct2       Classic McEliece ciphertext to R's static key
3376    48    id        pid_I, sealed
3424    56    padding   zeros
```

The padding makes InitHello exactly as large as RespHello, so R never sends more than it receives. R drops an InitHello whose padding isn't all zeros.

mac1 is keyed by R's peer ID. The header's `sidi` and the payload's fields other than the padding enter the chain; the header's other fields don't.
