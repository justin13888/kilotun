# RespHello

R to I. Type 0x82, three fragments. The header's `sidi` is the one from InitHello. Payload ([exchange.md](../exchange.md#resphello)):

```text
offset  size  field
0       32    xpk_r     R's ephemeral X25519 public key
32      1568  ct3       ML-KEM-1024 ciphertext to I's ephemeral key
1600    1568  ct4       ML-KEM-1024 ciphertext to I's static key
3168    208   ct5       Classic McEliece ciphertext to I's static key
3376    88    biscuit   R's sealed state
3464    16    auth      R's authentication tag
```

mac1 is keyed by I's peer ID; mac2 is all zeros.
