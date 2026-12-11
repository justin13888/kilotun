# Test vectors

[exchange.txt](exchange.txt) is one complete exchange, as `name = hex` lines: both peers' static keys, every datagram of InitHello, RespHello, InitConf and Ack (in-tunnel, so mac2 is zero), and the `psk` and `epoch_id` both ends derive.

It also gives what only the KEMs compute (`ss1` to `ss5`), the X25519 output `dh`, I's ephemeral secret keys and R's biscuit key. With those, everything else in the file can be checked with SHA-256, HMAC, ChaCha20-Poly1305, BLAKE2s and X25519 alone, by following [exchange.md](../exchange.md); no KEM implementation is needed. Classic McEliece public keys are 1 MB each, so only their SHA-256 is given.

The test `exchange::tests::test_vectors_match_the_code` fails if the code no longer produces this file. After a deliberate protocol change, regenerate it:

```sh
KILOTUN_BLESS=1 cargo test -p kilotun-proto test_vectors
```

The randomness comes from a deterministic test generator, so the vectors are reproducible but are not a recipe for an independent implementation to regenerate keys: each request for `n` bytes takes `ceil(n / 32)` blocks of `SHA-256("test rng" || LE64(counter))`, the counter incremented before each block. It starts at 1000 for the static keys and at 1 for the exchange, so their first blocks use 1001 and 2.
