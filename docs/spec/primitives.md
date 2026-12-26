# Primitives

Which crate implements each, and why, is in [DEPENDENCIES.md](../../DEPENDENCIES.md) and [decision 0002](../decisions/0002-crates.md).

| Name | Algorithm | Sizes in bytes |
| --- | --- | --- |
| `MLKEM` | ML-KEM-1024 ([FIPS 203]) | public key 1568, secret key 3168, ciphertext 1568, shared secret 32 |
| `CM` | Classic McEliece mceliece6688128, the non-`f` variant ([Classic McEliece]) | public key 1,044,992, secret key 13,932, ciphertext 208, shared secret 32 |
| `X25519` | X25519 ([RFC 7748]) | public key 32, secret key 32, shared secret 32 |
| `HASH` | SHA-256 | output 32 |
| `HMAC` | HMAC-SHA256 | output 32 |
| `AEAD` | ChaCha20-Poly1305 ([RFC 8439]) | key 32, nonce 12, tag 16 |
| `XAEAD` | XChaCha20-Poly1305 | key 32, nonce 24, tag 16 |
| `MAC` | keyed BLAKE2s ([RFC 7693]) with a 16-byte output, as WireGuard's mac1 and mac2 | key 32 (mac1) or 16 (mac2's cookie), output 16 |
| `KEYHASH` | unkeyed BLAKE2s with a 32-byte output | output 32 |

A KEM has `Encaps(pk) -> (ct, ss)` and `Decaps(sk, ct) -> ss`. ML-KEM's implicit rejection means `Decaps` never fails: a tampered ciphertext gives a pseudorandom `ss`, and the exchange fails later at an AEAD check.

An ML-KEM public key MUST pass the encapsulation key check of [FIPS 203], section 7.2, before anything is encapsulated to it: every coefficient is reduced modulo q. Static keys are checked when they are loaded ([keys.md](keys.md)), and `mpk_e` when R receives it ([exchange.md](exchange.md)).

`X25519(sk, pk)` MUST be rejected when its output is all zeros, the output for a low-order `pk`.

## The chain

One chaining key `ck` of 32 bytes absorbs every input of the exchange in order, using HKDF ([RFC 5869]) over HMAC-SHA256:

- `mix(ck, label, x) = HKDF-Expand(HKDF-Extract(salt = ck, ikm = x), label, 32)`. It returns the next chaining key.
- `key(ck, label) = HKDF-Expand(ck, label, 32)`. It derives a key from the current chaining key without advancing it.

Every `label` in [exchange.md](exchange.md) is distinct, and at each step `x` has a fixed length, so no two different transcripts feed the chain the same bytes. `ck` starts as:

```text
PROTOCOL = "kilotun v1 X25519 ML-KEM-1024 mceliece6688128 HKDF-SHA256 ChaCha20-Poly1305"
ck0 = HASH(PROTOCOL)
```

The output is secret if any one secret input is, so long as HKDF is a dual PRF in its salt and IKM inputs, which HMAC is assumed to be ([Noise], section 4.3).

Every AEAD key the chain gives is used to seal exactly one message, so its nonce is 12 zero bytes; the biscuit key ([exchange.md](exchange.md#the-biscuit)) is the one exception and uses a counter.

[FIPS 203]: https://web.archive.org/web/20261209113052/https://csrc.nist.gov/pubs/fips/203/final
[Classic McEliece]: https://web.archive.org/web/20261027120958/https://classic.mceliece.org/impl.html
[RFC 7748]: https://web.archive.org/web/20261207215007/https://www.rfc-editor.org/rfc/rfc7748.html
[RFC 8439]: https://www.rfc-editor.org/rfc/rfc8439.html
[RFC 7693]: https://www.rfc-editor.org/rfc/rfc7693.html
[RFC 5869]: https://www.rfc-editor.org/rfc/rfc5869.html
[Noise]: https://noiseprotocol.org/noise.html
