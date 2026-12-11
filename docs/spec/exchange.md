# The exchange

Three messages and an acknowledgement. I starts every exchange; R keeps no state until InitConf authenticates I. Each side computes the same chain, and the PSK comes out of its end.

```text
I                                                   R
| InitHello: sidi, ephemeral X25519 and ML-KEM       |
|   public keys, encapsulations to R's two static    |
|   keys, I's peer ID sealed                         |
| -------------------------------------------------> |
|        RespHello: ephemeral X25519 public key,     |
|   encapsulations to I's ephemeral ML-KEM key and   |
|   to I's two static keys, biscuit, auth tag        |
| <------------------------------------------------- |
| InitConf: biscuit, confirmation tag                |
| -------------------------------------------------> |  R installs PSK
|                         Ack: acknowledgement tag   |
| <------------------------------------------------- |  I installs PSK
```

What each party knows beforehand: its own static key pairs; the other's static public keys and peer ID ([keys.md](keys.md)).

## InitHello

I picks a random 4-byte session ID `sidi`, and fresh key pairs `(xsk_e, xpk_e)` for X25519 and `(msk_e, mpk_e)` for ML-KEM. Then:

```text
ck = mix(ck0, "responder", pid_R)
ck = mix(ck, "initiator ephemeral", sidi || xpk_e || mpk_e)
(ct1, ss1) = MLKEM.Encaps(mpk_R);   ck = mix(ck, "responder mlkem", ct1 || ss1)
(ct2, ss2) = CM.Encaps(cpk_R);      ck = mix(ck, "responder mceliece", ct2 || ss2)
id = AEAD.Seal(key(ck, "initiator id"), pid_I, ad = "")       # 48 bytes
ck = mix(ck, "initiator id", id)
```

I keeps `sidi`, `xsk_e`, `msk_e` and `ck` as the pending exchange, and sends InitHello carrying `sidi, xpk_e, mpk_e, ct1, ct2, id` ([layout](wire/init-hello.md)).

R repeats the same steps, decapsulating `ct1` and `ct2` with its static secret keys in place of encapsulating, and opens `id`. If `id` doesn't open, or `pid_I` names no configured peer, R drops the message.

## RespHello

R picks a fresh X25519 key pair `(xsk_r, xpk_r)`, looks up I's static public keys by `pid_I`, and continues:

```text
ck = mix(ck, "responder ephemeral", xpk_r)
ck = mix(ck, "ephemeral dh", X25519(xsk_r, xpk_e))
(ct3, ss3) = MLKEM.Encaps(mpk_e);   ck = mix(ck, "ephemeral mlkem", ct3 || ss3)
(ct4, ss4) = MLKEM.Encaps(mpk_I);   ck = mix(ck, "initiator mlkem", ct4 || ss4)
(ct5, ss5) = CM.Encaps(cpk_I);      ck = mix(ck, "initiator mceliece", ct5 || ss5)
biscuit = Biscuit.Seal(pid_I, ck, sidi)                        # 88 bytes
ck = mix(ck, "biscuit", biscuit)
auth = AEAD.Seal(key(ck, "responder auth"), "", ad = "")      # 16 bytes
ck = mix(ck, "responder auth", auth)
```

R sends RespHello carrying `sidi, xpk_r, ct3, ct4, ct5, biscuit, auth` ([layout](wire/resp-hello.md)), then forgets everything: the ephemeral key, the shared secrets and `ck`. What it needs later travels in the biscuit.

I finds the pending exchange by `sidi`, repeats the steps with `X25519(xsk_e, xpk_r)` and its own decapsulations, and checks `auth`. A valid `auth` proves the sender decapsulated `ct1` and `ct2`, so it holds both of R's static secret keys. I then deletes `xsk_e` and `msk_e`.

## InitConf

```text
conf = AEAD.Seal(key(ck, "initiator confirm"), "", ad = "")  # 16 bytes
ck = mix(ck, "initiator confirm", conf)
psk = key(ck, "psk")
epoch_id = key(ck, "epoch id")[0..8]
```

I sends InitConf carrying `sidi, biscuit, conf` ([layout](wire/init-conf.md)) and holds `psk` as unacknowledged ([state-machine.md](state-machine.md)).

R opens the biscuit, which gives `pid_I`, the `ck` it sealed and its number; checks the number against replay ([below](#the-biscuit)); recomputes `ck = mix(ck, "biscuit", biscuit)`, then `auth` (the AEAD is deterministic) and its mix; and checks `conf`. A valid `conf` proves the sender decapsulated `ct4` and `ct5`, so it holds both of I's static secret keys. R then derives `psk` and `epoch_id` as I did, installs `psk` as I's PSK, and sends Ack.

## Ack

```text
ack = AEAD.Seal(key(ck, "ack"), "", ad = "")                  # 16 bytes
```

R sends Ack carrying `sidi, ack` ([layout](wire/ack.md)). I checks it with the same key and installs `psk`. Ack carries no secret and changes nothing at R, so R sends it again for every valid copy of the same InitConf.

`epoch_id` names the epoch on both ends without going on the wire. The health socket reports it, so a monitor can see the two ends agree.

## The biscuit

The biscuit carries R's state from RespHello to InitConf, sealed under a key only R knows, as in Rosenpass.

```text
Biscuit.Seal(pid_I, ck, sidi):
    n = next biscuit number (a 64-bit counter; never reused while R runs)
    return LE64(n) || AEAD.Seal(bk, nonce = 0x00000000 || LE64(n), pid_I || ck, ad = sidi)
```

- **Key.** `bk` is 32 random bytes, replaced every `BISCUIT_KEY_LIFETIME` ([state-machine.md](state-machine.md#timers)). R keeps the previous key too, and tries both when opening. Both start fresh and random when R starts, so no biscuit outlives a restart.
- **Nonce.** The counter never repeats while R runs, and a restart brings a new key, so no nonce repeats under one key.
- **Replay.** R keeps, for each authenticated peer, the number of the last biscuit it accepted. An InitConf whose biscuit number is lower is dropped. One whose number is equal is a retransmission: R sends the same Ack again, if the PSK it installed then is still current, and changes nothing. Only a higher number installs a PSK.

## Properties

These are what the [formal model](../model/README.md) checks.

- **Secrecy.** `psk` is secret if any one of `ss1` to `ss5` or the X25519 output is. Those come from three families: ML-KEM (`ss1`, `ss3`, `ss4`), McEliece (`ss2`, `ss5`) and X25519. A passive attacker must break all three.
- **Forward secrecy.** The ephemeral secrets are deleted when the exchange ends. An attacker who later steals every static secret key of both peers learns `ss1`, `ss2`, `ss4` and `ss5`, and still has to break both ML-KEM (for `ss3`) and X25519.
- **Authentication.** Each side proves it holds both of its static secret keys by deriving a key from shared secrets encapsulated to them: R with `auth`, I with `conf`. Forging either needs both static secret keys of one peer, so a break of two families.
- **Key-compromise impersonation.** An attacker holding R's static secret keys can send InitHello in I's name, but R's RespHello encapsulates to I's static keys, so it can't produce `conf` without I's static secret keys, and R installs nothing. The same holds the other way round.
- **Identity hiding.** `pid_I` is sealed under a key only R's static keys give.
