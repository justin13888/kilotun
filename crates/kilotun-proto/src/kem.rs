//! The key encapsulation mechanisms (`docs/spec/primitives.md`): ML-KEM-1024 over libcrux and
//! Classic McEliece mceliece6688128 over classic-mceliece-rust ([decision 0002]).
//!
//! Version 1 fixes one suite, so these are concrete types, not a negotiation. The [`Kem`] trait
//! is the slot the README keeps for a later static KEM (HQC, if standardized): a new suite is a
//! new protocol version with different types behind the same trait.
//!
//! [decision 0002]: https://github.com/justin13888/kilotun/blob/master/docs/decisions/0002-crates.md

use std::fmt;

use crate::crypto::Rng;
use crate::{Entropy, Secret};

/// A KEM: key generation, encapsulation and decapsulation.
pub trait Kem {
    /// The public key.
    type PublicKey;
    /// The secret key, zeroized on drop.
    type SecretKey;
    /// The ciphertext.
    type Ciphertext;

    /// A fresh key pair.
    fn generate(rng: &mut dyn Entropy) -> (Self::PublicKey, Self::SecretKey);

    /// A ciphertext to `pk` and the 32-byte shared secret it carries.
    fn encapsulate(pk: &Self::PublicKey, rng: &mut dyn Entropy) -> (Self::Ciphertext, Secret<32>);

    /// The shared secret in `ct`. Never fails: a tampered ciphertext gives an unrelated secret
    /// (implicit rejection), and the exchange then fails at its next AEAD check.
    fn decapsulate(sk: &Self::SecretKey, ct: &Self::Ciphertext) -> Secret<32>;
}

/// Sizes of ML-KEM-1024.
pub mod mlkem1024 {
    /// Public key.
    pub const PUBLIC_KEY_LEN: usize = 1568;
    /// Ciphertext.
    pub const CIPHERTEXT_LEN: usize = 1568;
    /// The seed a key pair is derived from, `d || z`: what the key file stores.
    pub const SEED_LEN: usize = 64;
}

/// Sizes of Classic McEliece mceliece6688128.
pub mod mceliece6688128 {
    /// Public key.
    pub const PUBLIC_KEY_LEN: usize = 1_044_992;
    /// Secret key.
    pub const SECRET_KEY_LEN: usize = 13_932;
    /// Ciphertext.
    pub const CIPHERTEXT_LEN: usize = 208;
}

/// ML-KEM-1024 (FIPS 203): static and ephemeral keys.
pub struct MlKem1024;

/// An ML-KEM-1024 secret key, held as the 64-byte seed `d || z` it is derived from (FIPS 203,
/// section 7.1). The expanded key exists only while the public key is derived or for one
/// decapsulation; libcrux zeroizes it on drop.
pub struct MlKemSeed(pub Secret<{ mlkem1024::SEED_LEN }>);

impl MlKemSeed {
    fn pair(&self) -> libcrux_ml_kem::mlkem1024::MlKem1024KeyPair {
        let mut seed = *self.0.expose();
        let pair = libcrux_ml_kem::mlkem1024::generate_key_pair(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        pair
    }

    /// The public key this seed gives.
    pub fn public_key(&self) -> Box<[u8; mlkem1024::PUBLIC_KEY_LEN]> {
        Box::new(*self.pair().public_key().as_slice())
    }
}

impl fmt::Debug for MlKemSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlKemSeed(redacted)")
    }
}

impl MlKem1024 {
    /// Whether `pk` passes FIPS 203's encapsulation key check (section 7.2): every coefficient is
    /// reduced modulo q, so `pk` re-encodes to itself. A key from outside must pass it before
    /// anything is encapsulated to it.
    pub fn is_valid_public_key(pk: &[u8; mlkem1024::PUBLIC_KEY_LEN]) -> bool {
        libcrux_ml_kem::mlkem1024::validate_public_key(&pk.into())
    }
}

impl Kem for MlKem1024 {
    type PublicKey = Box<[u8; mlkem1024::PUBLIC_KEY_LEN]>;
    type SecretKey = MlKemSeed;
    type Ciphertext = Box<[u8; mlkem1024::CIPHERTEXT_LEN]>;

    fn generate(rng: &mut dyn Entropy) -> (Self::PublicKey, Self::SecretKey) {
        let mut seed = Secret::default();
        rng.fill(seed.expose_mut());
        let sk = MlKemSeed(seed);
        (sk.public_key(), sk)
    }

    fn encapsulate(pk: &Self::PublicKey, rng: &mut dyn Entropy) -> (Self::Ciphertext, Secret<32>) {
        let mut randomness = [0; 32];
        rng.fill(&mut randomness);
        let pk = libcrux_ml_kem::mlkem1024::MlKem1024PublicKey::from(&**pk);
        // `randomness` determines the shared secret; libcrux takes a copy, so zeroize ours.
        let (ct, mut ss) = libcrux_ml_kem::mlkem1024::encapsulate(&pk, randomness);
        zeroize::Zeroize::zeroize(&mut randomness);
        let mut out = Secret::default();
        out.expose_mut().copy_from_slice(&ss);
        zeroize::Zeroize::zeroize(&mut ss);
        (Box::new(*ct.as_slice()), out)
    }

    fn decapsulate(sk: &Self::SecretKey, ct: &Self::Ciphertext) -> Secret<32> {
        let pair = sk.pair();
        let ct = libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext::from(&**ct);
        let mut ss = libcrux_ml_kem::mlkem1024::decapsulate(pair.private_key(), &ct);
        let mut out = Secret::default();
        out.expose_mut().copy_from_slice(&ss);
        zeroize::Zeroize::zeroize(&mut ss);
        out
    }
}

/// Classic McEliece mceliece6688128: static keys only.
pub struct McEliece6688128;

/// A Classic McEliece secret key, zeroized on drop by classic-mceliece-rust.
pub struct McElieceSecretKey(classic_mceliece_rust::SecretKey<'static>);

impl McElieceSecretKey {
    /// Takes ownership of the key bytes; they are zeroized when this is dropped.
    pub fn from_bytes(bytes: Box<[u8; mceliece6688128::SECRET_KEY_LEN]>) -> Self {
        Self(classic_mceliece_rust::SecretKey::from(bytes))
    }

    /// The key bytes, for writing the key file.
    pub fn expose(&self) -> &[u8; mceliece6688128::SECRET_KEY_LEN] {
        self.0.as_array()
    }
}

impl fmt::Debug for McElieceSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("McElieceSecretKey(redacted)")
    }
}

impl Kem for McEliece6688128 {
    type PublicKey = Box<[u8; mceliece6688128::PUBLIC_KEY_LEN]>;
    type SecretKey = McElieceSecretKey;
    type Ciphertext = [u8; mceliece6688128::CIPHERTEXT_LEN];

    fn generate(rng: &mut dyn Entropy) -> (Self::PublicKey, Self::SecretKey) {
        let (pk, sk) = classic_mceliece_rust::keypair_boxed(&mut Rng(rng));
        let pk = Box::new(*pk.as_array());
        (pk, McElieceSecretKey(sk))
    }

    fn encapsulate(pk: &Self::PublicKey, rng: &mut dyn Entropy) -> (Self::Ciphertext, Secret<32>) {
        // The library zeroizes whatever buffer its key and secret types hold when they drop,
        // borrowed or not, so it gets its own copies and the secret is copied out before then.
        let pk = classic_mceliece_rust::PublicKey::from(pk.clone());
        let (ct, ss) = classic_mceliece_rust::encapsulate_boxed(&pk, &mut Rng(rng));
        let mut out = Secret::default();
        out.expose_mut().copy_from_slice(ss.as_array());
        (*ct.as_array(), out)
    }

    fn decapsulate(sk: &Self::SecretKey, ct: &Self::Ciphertext) -> Secret<32> {
        let ct = classic_mceliece_rust::Ciphertext::from(*ct);
        let ss = classic_mceliece_rust::decapsulate_boxed(&ct, &sk.0);
        let mut out = Secret::default();
        out.expose_mut().copy_from_slice(ss.as_array());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::TestRng;
    use crate::exchange::tests::hosts;

    #[test]
    fn mlkem_round_trips_and_derives_keys_from_the_seed() {
        let mut rng = TestRng(1);
        let (pk, sk) = MlKem1024::generate(&mut rng);
        assert_eq!(
            sk.public_key(),
            pk,
            "the public key is a function of the seed"
        );
        let (ct, ss) = MlKem1024::encapsulate(&pk, &mut rng);
        assert_eq!(MlKem1024::decapsulate(&sk, &ct).expose(), ss.expose());
        let (ct2, ss2) = MlKem1024::encapsulate(&pk, &mut rng);
        assert_ne!(ct, ct2);
        assert_ne!(ss.expose(), ss2.expose());
    }

    #[test]
    fn mlkem_public_keys_with_an_unreduced_coefficient_are_invalid() {
        let (pk, _) = MlKem1024::generate(&mut TestRng(4));
        assert!(MlKem1024::is_valid_public_key(&pk));
        // The first coefficient is the low 12 bits of the first two bytes; q is 3329, 0xd01.
        let with_first = |c: u16| {
            let mut pk = pk.clone();
            let [lo, hi] = c.to_le_bytes();
            pk[0] = lo;
            pk[1] = pk[1] & 0xf0 | hi;
            pk
        };
        assert!(MlKem1024::is_valid_public_key(&with_first(3328)));
        assert!(!MlKem1024::is_valid_public_key(&with_first(3329)));
        assert!(!MlKem1024::is_valid_public_key(&with_first(4095)));
    }

    /// kilotun leaves wiping the expanded private key to libcrux's `Drop`. This catches an upgrade
    /// that removes it, though not one that stops it wiping.
    #[test]
    fn mlkem_expanded_private_key_has_a_destructor() {
        use libcrux_ml_kem::mlkem1024::MlKem1024PrivateKey;
        assert!(std::mem::needs_drop::<MlKem1024PrivateKey>());
    }

    #[test]
    fn mlkem_rejects_a_tampered_ciphertext_implicitly() {
        let mut rng = TestRng(2);
        let (pk, sk) = MlKem1024::generate(&mut rng);
        let (mut ct, ss) = MlKem1024::encapsulate(&pk, &mut rng);
        ct[0] ^= 1;
        assert_ne!(MlKem1024::decapsulate(&sk, &ct).expose(), ss.expose());
    }

    #[test]
    fn mceliece_round_trips_and_rejects_a_tampered_ciphertext() {
        let mut rng = TestRng(3);
        let (public, secret) = &hosts()[0];
        let (mut ct, ss) = McEliece6688128::encapsulate(&public.keys.mceliece, &mut rng);
        assert_eq!(
            McEliece6688128::decapsulate(&secret.mceliece, &ct).expose(),
            ss.expose()
        );
        ct[0] ^= 1;
        assert_ne!(
            McEliece6688128::decapsulate(&secret.mceliece, &ct).expose(),
            ss.expose()
        );
        let other = &hosts()[1].1;
        assert_ne!(
            McEliece6688128::decapsulate(&other.mceliece, &ct).expose(),
            ss.expose()
        );
    }

    #[test]
    fn secret_keys_never_print() {
        let (_, secret) = &hosts()[0];
        let shown = format!("{secret:?}");
        assert!(shown.contains("redacted"));
        let seed = secret.mlkem.0.expose();
        let hex = crate::crypto::tests::hex(&seed[..4]);
        assert!(!shown.to_lowercase().contains(&hex));
        assert!(!shown.contains(&format!("{}, {}, {}", seed[0], seed[1], seed[2])));
    }

    /// NIST's `randombytes`: AES-256 `CTR_DRBG` without a derivation function, as in the
    /// submission package's `rng.c`.
    struct NistDrbg {
        key: [u8; 32],
        v: [u8; 16],
    }

    impl NistDrbg {
        fn new(entropy: &[u8; 48]) -> Self {
            let mut drbg = Self {
                key: [0; 32],
                v: [0; 16],
            };
            drbg.update(Some(entropy));
            drbg
        }

        fn block(&mut self) -> [u8; 16] {
            use aes::cipher::{BlockCipherEncrypt, KeyInit};
            for b in self.v.iter_mut().rev() {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
            let mut block = aes::Block::from(self.v);
            aes::Aes256::new(&self.key.into()).encrypt_block(&mut block);
            block.into()
        }

        fn update(&mut self, provided: Option<&[u8; 48]>) {
            let mut temp = [0; 48];
            for chunk in temp.chunks_mut(16) {
                chunk.copy_from_slice(&self.block());
            }
            if let Some(p) = provided {
                temp.iter_mut().zip(p).for_each(|(t, p)| *t ^= p);
            }
            self.key.copy_from_slice(&temp[..32]);
            self.v.copy_from_slice(&temp[32..]);
        }
    }

    impl Entropy for NistDrbg {
        fn fill(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(16) {
                let block = self.block();
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            self.update(None);
        }
    }

    #[test]
    fn mceliece_passes_nist_known_answer_count_0() {
        // The KAT harness seeds the DRBG with 0..48 and draws each count's seed from it.
        let entropy: [u8; 48] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let mut seed = [0; 48];
        NistDrbg::new(&entropy).fill(&mut seed);
        let want = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7\
                    056a8c266f9ef97ed08541dbd2e1ffa1";
        assert_eq!(
            seed,
            crate::crypto::tests::unhex::<48>(want),
            "the DRBG is NIST's"
        );

        // Count 0 of PQCkemKAT_13932.rsp for mceliece6688128, whose md5 is
        // e7ad02c431ac9019820b7ce96654b240. pk, sk and ct are given by their SHA-256.
        let mut drbg = NistDrbg::new(&seed);
        let (pk, sk) = McEliece6688128::generate(&mut drbg);
        let (ct, ss) = McEliece6688128::encapsulate(&pk, &mut drbg);
        let sha = |b: &[u8]| crate::crypto::hash(&[b]);
        let unhex = crate::crypto::tests::unhex::<32>;
        assert_eq!(
            sha(&*pk),
            unhex("8b2627696124c1ce1e2da633ff9cace84f3229a87c2523f219826fb1b7385895")
        );
        assert_eq!(
            sha(sk.expose()),
            unhex("8a490f226f32c50693a7f225260e731993defd729415cd886bd502c2d2640461")
        );
        assert_eq!(
            sha(&ct),
            unhex("de121de9d7347442413b9f5cb81c197b5d639d0f10d590ac388d61b87a3a2e03")
        );
        assert_eq!(
            *ss.expose(),
            unhex("7b35200a8387a2bb376394a68473e7abe5ce392484dabe6c1ef0ee2cd9f68022")
        );
        assert_eq!(McEliece6688128::decapsulate(&sk, &ct).expose(), ss.expose());
    }
}
