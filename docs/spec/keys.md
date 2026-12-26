# Keys

Each host has three static key pairs:

| Key | Used by | Public part |
| --- | --- | --- |
| ML-KEM-1024 | The exchange: authentication | `mpk`, 1568 bytes |
| Classic McEliece 6688128 | The exchange: authentication | `cpk`, 1,044,992 bytes |
| X25519 | WireGuard's own handshake | WireGuard's public key, 32 bytes |

The public keys travel out of band, as files. None is ever sent by kilotun.

## Peer ID

```text
pid_P = HASH("kilotun v1 peer id" || mpk_P || cpk_P)
```

It names a peer in the exchange and keys its mac1 ([open-port.md](open-port.md)). It depends only on the public keys, so it isn't secret. A host computes its own and each peer's when it loads the config.

## Files

`kilotun keygen DIR` writes a host's key pairs into `DIR`, creating it with mode 0700:

| File | Contents | Mode |
| --- | --- | --- |
| `mlkem.key` | ML-KEM-1024 seed | 0600 |
| `mlkem.pub` | ML-KEM-1024 public key | 0644 |
| `mceliece.key` | Classic McEliece secret key | 0600 |
| `mceliece.pub` | Classic McEliece public key | 0644 |
| `wireguard.key` | WireGuard private key, base64, as `wg genkey` writes it | 0600 |
| `wireguard.pub` | WireGuard public key, base64, as `wg pubkey` writes it | 0644 |

The four kilotun files share one binary format:

```text
magic   8 bytes   "kilotun1"
kind    1 byte    1 = ML-KEM-1024 seed, 2 = ML-KEM-1024 public key,
                  3 = Classic McEliece secret key, 4 = Classic McEliece public key
key     the rest  exactly the size `kind` implies
```

- **The ML-KEM secret is its 64-byte seed** `d || z` ([FIPS 203], section 7.1). The key pair is derived from it on load, so the file is small and can't hold an inconsistent pair.
- **The McEliece secret is the full secret key**, 13,932 bytes.
- **Loading checks.** The daemon refuses to start if a secret file is readable by anyone but its owner, if any file has the wrong magic, kind or length, if its own or a peer's ML-KEM public key fails the encapsulation key check ([FIPS 203], section 7.2), or if a public key doesn't match its secret key.
- **Pinning.** The config MAY pin a peer's McEliece public key by the SHA-256 of its file, as `sha256sum` prints it. The daemon refuses a file that doesn't match.

Secret keys are read into locked memory and zeroized when dropped ([hardening.md](../hardening.md)). They are never logged, never written by the daemon outside `keygen`, and never part of an error message.

[FIPS 203]: https://web.archive.org/web/20261209113052/https://csrc.nist.gov/pubs/fips/203/final
