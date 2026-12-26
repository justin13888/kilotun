# The exchange

Three messages and an acknowledgement. I starts every exchange. Both sides compute the same chain over everything exchanged, and the PSK comes out of its end. The labels are [`exchange::label`](../../crates/kilotun-proto/src/exchange.rs).

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    I->>R: InitHello, 3 datagrams of 1200 bytes
    R->>I: RespHello, 3 datagrams of 1200 bytes
    I->>R: InitConf, 1 datagram of 144 bytes
    Note over R: installs psk
    R->>I: Ack, 1 datagram of 56 bytes
    Note over I: installs psk
```

R stores nothing about an exchange between RespHello and InitConf. What it needs to finish one, it seals into the biscuit, which I echoes back in InitConf ([below](#the-biscuit)). A flood of InitHellos therefore costs R no memory, and R commits to nothing until InitConf proves I's identity.

Beforehand, each side knows its own static key pairs, and the other's static public keys and peer ID ([keys.md](keys.md)). Every message travels in the envelope of [datagrams.md](datagrams.md), which adds the type, `sidi`, mac1 and mac2. Of the envelope only `sidi` enters the chain. The payload layouts below start after it.

## InitHello

I to R, type 0x81. I picks a random 4-byte session ID `sidi`, and fresh key pairs `(xsk_e, xpk_e)` for X25519 and `(msk_e, mpk_e)` for ML-KEM. Then:

```text
ck = mix(ck0, "responder", pid_R)
ck = mix(ck, "initiator ephemeral", sidi || xpk_e || mpk_e)
(ct1, ss1) = MLKEM.Encaps(mpk_R);   ck = mix(ck, "responder mlkem", ct1 || ss1)
(ct2, ss2) = CM.Encaps(cpk_R);      ck = mix(ck, "responder mceliece", ct2 || ss2)
id = AEAD.Seal(key(ck, "initiator id"), pid_I, ad = "")
ck = mix(ck, "initiator id", id)
```

```text
offset  size  field
0       32    xpk_e     I's ephemeral X25519 public key
32      1568  mpk_e     I's ephemeral ML-KEM-1024 public key
1600    1568  ct1       ML-KEM-1024 ciphertext to R's static key
3168    208   ct2       Classic McEliece ciphertext to R's static key
3376    48    id        pid_I, sealed
3424    56    padding   zeros
```

The padding makes InitHello exactly as large as RespHello, so R never sends more than it receives. mac1 is keyed by R's peer ID. I keeps `sidi`, `xsk_e`, `msk_e` and `ck` as the pending exchange.

R drops an InitHello whose padding isn't all zeros, or whose `mpk_e` fails the encapsulation key check of [FIPS 203], section 7.2: every coefficient must be reduced modulo q. Both checks come before any decapsulation. R then repeats I's steps, decapsulating `ct1` and `ct2` with its static secret keys in place of encapsulating, and opens `id`. If `id` doesn't open, or `pid_I` names no configured peer, R drops the message.

## RespHello

R to I, type 0x82, with the `sidi` of the InitHello it answers. R picks a fresh X25519 key pair `(xsk_r, xpk_r)`, looks up I's static public keys by `pid_I`, and continues the chain:

```text
ck = mix(ck, "responder ephemeral", xpk_r)
ck = mix(ck, "ephemeral dh", X25519(xsk_r, xpk_e))
(ct3, ss3) = MLKEM.Encaps(mpk_e);   ck = mix(ck, "ephemeral mlkem", ct3 || ss3)
(ct4, ss4) = MLKEM.Encaps(mpk_I);   ck = mix(ck, "initiator mlkem", ct4 || ss4)
(ct5, ss5) = CM.Encaps(cpk_I);      ck = mix(ck, "initiator mceliece", ct5 || ss5)
biscuit = Biscuit.Seal(pid_I, ck, sidi)
ck = mix(ck, "biscuit", biscuit)
auth = AEAD.Seal(key(ck, "responder auth"), "", ad = "")
ck = mix(ck, "responder auth", auth)
```

```text
offset  size  field
0       32    xpk_r     R's ephemeral X25519 public key
32      1568  ct3       ML-KEM-1024 ciphertext to I's ephemeral key
1600    1568  ct4       ML-KEM-1024 ciphertext to I's static key
3168    208   ct5       Classic McEliece ciphertext to I's static key
3376    88    biscuit   R's sealed state
3464    16    auth      R's authentication tag
```

mac1 is keyed by I's peer ID; mac2 is all zeros. Once it has sent RespHello, R deletes `xsk_r`, the shared secrets and `ck`.

I finds the pending exchange by `sidi`, repeats R's steps with `X25519(xsk_e, xpk_r)` and its own decapsulations, and checks `auth`. A valid `auth` proves the sender decapsulated `ct1` and `ct2`, so it holds both of R's static secret keys. I then deletes `xsk_e` and `msk_e`. A RespHello whose `auth` fails is dropped and I keeps waiting, so a forged one can't end the exchange.

## InitConf

I to R, type 0x83:

```text
conf = AEAD.Seal(key(ck, "initiator confirm"), "", ad = "")
ck = mix(ck, "initiator confirm", conf)
psk = key(ck, "psk")
epoch_id = key(ck, "epoch id")[0..8]
```

```text
offset  size  field
0       88    biscuit   echoed from RespHello, byte for byte
88      16    conf      I's confirmation tag
```

mac1 is keyed by R's peer ID. I holds `psk` as unacknowledged ([state-machine.md](state-machine.md)).

R opens the biscuit, which gives `pid_I`, the `ck` it sealed and its number, and checks the number against replay ([below](#the-biscuit)). It recomputes `ck = mix(ck, "biscuit", biscuit)`, then `auth`, which is deterministic, and its mix, and checks `conf`. A valid `conf` proves the sender decapsulated `ct4` and `ct5`, so it holds both of I's static secret keys. R then derives `psk` and `epoch_id` as I did, installs `psk` as I's PSK, and sends Ack once it is installed.

## Ack

R to I, type 0x84:

```text
ack = AEAD.Seal(key(ck, "ack"), "", ad = "")
```

```text
offset  size  field
0       16    ack       R's acknowledgement tag
```

mac1 is keyed by I's peer ID; mac2 is all zeros. I checks `ack` with the same key and installs `psk`. Ack carries no secret and changes nothing at R, so R sends it again for every valid copy of the same InitConf, as long as that `psk` is installed.

`epoch_id` names the epoch on both ends without going on the wire. The health socket reports it, so a monitor can see the two ends agree.

## The biscuit

The biscuit is R's state from RespHello to InitConf, sealed under a key only R knows, as in Rosenpass:

```text
Biscuit.Seal(pid_I, ck, sidi):
    n = next biscuit number (a 64-bit counter; never reused while R runs)
    return LE64(n) || AEAD.Seal(bk, nonce = 0x00000000 || LE64(n), pid_I || ck, ad = sidi)
```

It is 88 bytes: the 8-byte number, the sealed 32-byte `pid_I` and 32-byte `ck`, and a 16-byte tag.

- **Key.** `bk` is 32 random bytes, replaced every `BISCUIT_KEY_LIFETIME` ([state-machine.md](state-machine.md#timers)). R keeps the previous key too, and tries both when opening. Both start fresh and random when R starts, so no biscuit outlives a restart.
- **Nonce.** The counter never repeats while R runs, and a restart brings a new key, so no nonce repeats under one key.
- **Replay.** R keeps, for each authenticated peer, the number of the last biscuit it accepted. An InitConf whose biscuit number is lower is dropped. One whose number is equal is a retransmission: if its PSK is installed, R sends the same Ack again and changes nothing; if that install failed, R tries it again, and sends Ack only if it works. Only a higher number installs a new PSK.

## Properties

These are what the [formal model](../model/README.md) checks.

- **Secrecy.** `psk` is secret if any one of `ss1` to `ss5` or the X25519 output is. Those come from three families: ML-KEM (`ss1`, `ss3`, `ss4`), McEliece (`ss2`, `ss5`) and X25519. A passive attacker must break all three.
- **Forward secrecy.** The ephemeral secrets are deleted when the exchange ends. An attacker who later steals every static secret key of both peers learns `ss1`, `ss2`, `ss4` and `ss5`, and still has to break both ML-KEM (for `ss3`) and X25519.
- **Authentication.** Each side proves it holds both of its static secret keys by deriving a key from shared secrets encapsulated to them: R with `auth`, I with `conf`. Forging either needs both static secret keys of one peer, so a break of two families.
- **Key-compromise impersonation.** An attacker holding R's static secret keys can send InitHello in I's name, but R's RespHello encapsulates to I's static keys, so it can't produce `conf` without I's static secret keys, and R installs nothing. The same holds the other way round.
- **Identity hiding.** `pid_I` is sealed under a key only R's static keys give.

[FIPS 203]: https://web.archive.org/web/20261209113052/https://csrc.nist.gov/pubs/fips/203/final
