# InitConf

I to R. Type 0x83, one fragment. Payload ([exchange.md](../exchange.md#initconf)):

```text
offset  size  field
0       88    biscuit   echoed from RespHello, byte for byte
88      16    conf      I's confirmation tag
```

mac1 is keyed by R's peer ID.
