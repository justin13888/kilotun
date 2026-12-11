//! The primitives of `docs/spec/primitives.md` other than the KEMs, over libcrux: `HASH`,
//! `KEYHASH`, `MAC`, `AEAD`, `XAEAD`, X25519, and the chain's `mix` and `key`.
//!
//! Every function takes and returns fixed-size arrays, so a length mistake is a compile error.
//! Inputs that are secret come in as [`Secret`]s and outputs that are secret go out as them;
//! intermediate buffers holding secrets are zeroized before they are freed.

use zeroize::{Zeroize, Zeroizing};

use crate::{Entropy, Secret};

/// An AEAD tag's length.
pub const TAG_LEN: usize = 16;
/// `MAC`'s output length.
pub const MAC_LEN: usize = 16;

/// The AEAD tag didn't verify: the key, nonce, associated data or ciphertext is wrong.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("authentication failed")]
pub struct AeadError;

/// `HASH`: SHA-256 of the concatenation of `parts`.
pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    libcrux_sha2::sha256(&parts.concat())
}

/// `KEYHASH`: unkeyed BLAKE2s with a 32-byte output, of the concatenation of `parts`.
pub fn keyhash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = libcrux_blake2::Blake2sBuilder::new_unkeyed().build_const_digest_len::<32>();
    for part in parts {
        h.update(part).expect("BLAKE2s input under 2^64 bytes");
    }
    let mut out = [0; 32];
    h.finalize(&mut out);
    out
}

/// `MAC`: keyed BLAKE2s with a 16-byte output, as WireGuard's mac1 (a 32-byte key) and mac2
/// (the 16-byte cookie as key).
pub fn mac<const K: usize>(key: &[u8; K], data: &[u8]) -> [u8; MAC_LEN]
where
    libcrux_blake2::Blake2s<libcrux_blake2::LengthBounds>: libcrux_blake2::SupportsKeyLen<K>,
{
    let mut h = libcrux_blake2::Blake2sBuilder::new_keyed_const(key).build_const_digest_len::<16>();
    h.update(data).expect("BLAKE2s input under 2^64 bytes");
    let mut out = [0; MAC_LEN];
    h.finalize(&mut out);
    out
}

/// `mix(ck, label, x)`: `HKDF-Expand(HKDF-Extract(salt = ck, ikm = x), label, 32)`, where `x` is
/// the concatenation of `parts`. Returns the next chaining key.
pub fn mix(ck: &Secret<32>, label: &[u8], parts: &[&[u8]]) -> Secret<32> {
    let ikm = Zeroizing::new(parts.concat());
    let mut prk = Secret::<32>::default();
    libcrux_hkdf::sha2_256::extract_arrayref(prk.expose_mut(), ck.expose(), &ikm)
        .expect("HKDF inputs under 2^32 bytes");
    key(&prk, label)
}

/// `key(ck, label)`: `HKDF-Expand(ck, label, 32)`.
pub fn key(ck: &Secret<32>, label: &[u8]) -> Secret<32> {
    let mut out = Secret::<32>::default();
    libcrux_hkdf::sha2_256::expand_arrayref(out.expose_mut(), ck.expose(), label)
        .expect("32 bytes is a valid HKDF-SHA256 output");
    out
}

/// `AEAD.Seal`: ChaCha20-Poly1305. `out` is `plaintext` followed by the tag.
pub fn seal(key: &Secret<32>, nonce: &[u8; 12], plaintext: &[u8], ad: &[u8], out: &mut [u8]) {
    assert_eq!(out.len(), plaintext.len() + TAG_LEN, "AEAD output length");
    libcrux_chacha20poly1305::encrypt(key.expose(), plaintext, out, ad, nonce)
        .expect("lengths checked");
}

/// `AEAD.Open`: ChaCha20-Poly1305. `sealed` is the ciphertext followed by the tag; `out` is
/// `sealed.len() - TAG_LEN` bytes, and is zeroed if the tag doesn't verify.
pub fn open(
    key: &Secret<32>,
    nonce: &[u8; 12],
    sealed: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<(), AeadError> {
    assert_eq!(out.len() + TAG_LEN, sealed.len(), "AEAD output length");
    if libcrux_chacha20poly1305::decrypt(key.expose(), out, sealed, ad, nonce).is_err() {
        out.zeroize();
        return Err(AeadError);
    }
    Ok(())
}

/// `XAEAD.Seal`: XChaCha20-Poly1305, for the cookie reply.
pub fn xseal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8], ad: &[u8], out: &mut [u8]) {
    assert_eq!(out.len(), plaintext.len() + TAG_LEN, "AEAD output length");
    libcrux_chacha20poly1305::xchacha20_poly1305::encrypt(key, plaintext, out, ad, nonce)
        .expect("lengths checked");
}

/// `XAEAD.Open`: XChaCha20-Poly1305.
pub fn xopen(
    key: &[u8; 32],
    nonce: &[u8; 24],
    sealed: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<(), AeadError> {
    assert_eq!(out.len() + TAG_LEN, sealed.len(), "AEAD output length");
    if libcrux_chacha20poly1305::xchacha20_poly1305::decrypt(key, out, sealed, ad, nonce).is_err() {
        out.zeroize();
        return Err(AeadError);
    }
    Ok(())
}

/// A tag compared in constant time.
pub fn tag_eq(a: &[u8; MAC_LEN], b: &[u8; MAC_LEN]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// X25519 (RFC 7748).
pub mod x25519 {
    use super::{Entropy, Secret};

    /// The shared secret was all zeros: the peer's public key has low order.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
    #[error("X25519 output is all zeros")]
    pub struct LowOrder;

    /// A fresh key pair: the public key and the clamped secret key.
    pub fn generate(rng: &mut dyn Entropy) -> ([u8; 32], Secret<32>) {
        let mut sk = Secret::<32>::default();
        rng.fill(sk.expose_mut());
        libcrux_curve25519::clamp(sk.expose_mut());
        (public(&sk), sk)
    }

    /// The public key of `sk`.
    pub fn public(sk: &Secret<32>) -> [u8; 32] {
        let mut pk = [0; 32];
        libcrux_curve25519::secret_to_public(&mut pk, sk.expose());
        pk
    }

    /// `X25519(sk, pk)`, refused when all zeros (`docs/spec/primitives.md`).
    pub fn dh(sk: &Secret<32>, pk: &[u8; 32]) -> Result<Secret<32>, LowOrder> {
        let mut out = Secret::<32>::default();
        libcrux_curve25519::ecdh(out.expose_mut(), pk, sk.expose()).map_err(|_| LowOrder)?;
        if out.expose().iter().all(|&b| b == 0) {
            return Err(LowOrder);
        }
        Ok(out)
    }
}

/// [`Entropy`] as the `rand_core` 0.6 RNG classic-mceliece-rust takes.
pub(crate) struct Rng<'a>(pub &'a mut dyn Entropy);

impl rand_core::RngCore for Rng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.0.fill(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.0.fill(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.fill(dest);
        Ok(())
    }
}

/// The daemon's [`Entropy`] is the OS's CSPRNG; this one is for whoever fills it.
impl rand_core::CryptoRng for Rng<'_> {}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").expect("a String");
            s
        })
    }

    pub(crate) fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    fn secret(bytes: [u8; 32]) -> Secret<32> {
        let mut s = Secret::default();
        *s.expose_mut() = bytes;
        s
    }

    /// A deterministic `Entropy` for tests: a counter through SHA-256.
    pub(crate) struct TestRng(pub u64);

    impl Entropy for TestRng {
        fn fill(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(32) {
                self.0 += 1;
                let block = hash(&[b"test rng", &self.0.to_le_bytes()]);
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
        }
    }

    #[test]
    fn hash_is_sha256() {
        // FIPS 180-2, "abc".
        let want = unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hash(&[b"a", b"bc"]), want);
    }

    #[test]
    fn keyhash_is_blake2s_256() {
        // RFC 7693, appendix B.
        let want = unhex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
        assert_eq!(keyhash(&[b"ab", b"c"]), want);
    }

    #[test]
    fn key_is_hkdf_expand() {
        // RFC 5869, test case 1: PRK, info, and the first 32 bytes of OKM.
        let prk = secret(unhex(
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        ));
        let info = unhex::<10>("f0f1f2f3f4f5f6f7f8f9");
        let want = unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
        assert_eq!(key(&prk, &info).expose(), &want);
    }

    #[test]
    fn mix_is_extract_then_expand_and_depends_on_every_input() {
        let ck = secret([1; 32]);
        let a = mix(&ck, b"l", &[b"x", b"y"]);
        assert_eq!(a.expose(), mix(&ck, b"l", &[b"xy"]).expose());
        assert_ne!(a.expose(), mix(&ck, b"m", &[b"xy"]).expose());
        assert_ne!(a.expose(), mix(&ck, b"l", &[b"xz"]).expose());
        assert_ne!(a.expose(), mix(&secret([2; 32]), b"l", &[b"xy"]).expose());
    }

    #[test]
    fn aead_is_chacha20_poly1305() {
        // RFC 8439, section 2.8.2: the tag.
        let k = secret(unhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        ));
        let nonce = unhex::<12>("070000004041424344454647");
        let ad = unhex::<12>("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
                   for the future, sunscreen would be it.";
        let mut sealed = vec![0; pt.len() + TAG_LEN];
        seal(&k, &nonce, pt, &ad, &mut sealed);
        assert_eq!(
            sealed[pt.len()..],
            unhex::<16>("1ae10b594f09e26a7e902ecbd0600691")
        );
        let mut out = vec![0; pt.len()];
        open(&k, &nonce, &sealed, &ad, &mut out).unwrap();
        assert_eq!(out, pt);
        sealed[0] ^= 1;
        assert_eq!(open(&k, &nonce, &sealed, &ad, &mut out), Err(AeadError));
        assert!(
            out.iter().all(|&b| b == 0),
            "a failed open leaves no plaintext"
        );
    }

    #[test]
    fn xaead_round_trips_and_binds_its_associated_data() {
        let k = [3; 32];
        let nonce = [4; 24];
        let mut sealed = [0; 32];
        xseal(&k, &nonce, &[5; 16], b"ad", &mut sealed);
        let mut out = [0; 16];
        xopen(&k, &nonce, &sealed, b"ad", &mut out).unwrap();
        assert_eq!(out, [5; 16]);
        assert_eq!(
            xopen(&k, &nonce, &sealed, b"other", &mut out),
            Err(AeadError)
        );
    }

    #[test]
    fn mac_depends_on_key_and_data() {
        assert_ne!(mac(&[0; 32], b"a"), mac(&[1; 32], b"a"));
        assert_ne!(mac(&[0; 16], b"a"), mac(&[0; 16], b"b"));
        assert!(tag_eq(&mac(&[0; 16], b"a"), &mac(&[0; 16], b"a")));
    }

    #[test]
    fn x25519_matches_rfc_7748_and_refuses_low_order_points() {
        // RFC 7748, section 5.2, first vector.
        let sk = secret(unhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        ));
        let u = unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let want = unhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519::dh(&sk, &u).unwrap().expose(), &want);
        assert_eq!(x25519::dh(&sk, &[0; 32]).map(|_| ()), Err(x25519::LowOrder));

        let mut rng = TestRng(0);
        let (pa, a) = x25519::generate(&mut rng);
        let (pb, b) = x25519::generate(&mut rng);
        assert_eq!(
            x25519::dh(&a, &pb).unwrap().expose(),
            x25519::dh(&b, &pa).unwrap().expose()
        );
    }
}
