//! Timings and cross-implementation agreement for the crate review's candidates.
//!
//! Agreement: a key pair from one implementation, encapsulation or Diffie-Hellman with another,
//! and both must derive the same secret. Two independent implementations agreeing on random
//! inputs catches a wrong parameter set or encoding that each one's own round trip would not.

use std::hint::black_box;
use std::time::Instant;

use pqcrypto_traits::kem::{Ciphertext as _, PublicKey as _, SecretKey as _, SharedSecret as _};
use rand::RngCore;
use rand::rngs::OsRng;

/// Median of `runs` timings of `f`, in microseconds.
fn time<T>(runs: usize, mut f: impl FnMut() -> T) -> f64 {
    let mut v: Vec<f64> = (0..runs)
        .map(|_| {
            let t = Instant::now();
            black_box(f());
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    v.sort_by(f64::total_cmp);
    v[runs / 2]
}

fn rand_array<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    OsRng.fill_bytes(&mut a);
    a
}

static ROWS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn row(what: &str, us: f64) {
    ROWS.lock().unwrap().push(format!("| {what} | {us:.1} |"));
}

fn mlkem() {
    use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
    use libcrux_ml_kem::mlkem1024 as lc;

    for _ in 0..100 {
        // libcrux key pair; aws-lc-rs encapsulates; libcrux decapsulates.
        let kp = lc::generate_key_pair(rand_array());
        let ek = EncapsulationKey::new(&ML_KEM_1024, kp.public_key().as_slice()).unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();
        let ct_lc = lc::MlKem1024Ciphertext::from(<[u8; 1568]>::try_from(ct.as_ref()).unwrap());
        assert_eq!(lc::decapsulate(kp.private_key(), &ct_lc).as_slice(), ss.as_ref());

        // aws-lc-rs key pair; libcrux encapsulates; aws-lc-rs decapsulates.
        let dk = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let pk = dk.encapsulation_key().unwrap().key_bytes().unwrap();
        let pk_lc = lc::MlKem1024PublicKey::from(<[u8; 1568]>::try_from(pk.as_ref()).unwrap());
        let (ct, ss) = lc::encapsulate(&pk_lc, rand_array());
        let ss_aws = dk.decapsulate(Ciphertext::from(&ct.as_slice()[..])).unwrap();
        assert_eq!(ss_aws.as_ref(), ss.as_slice());
    }
    println!("ML-KEM-1024: libcrux and aws-lc-rs agree on 200 random encapsulations\n");

    let kp = lc::generate_key_pair(rand_array());
    let (ct, _) = lc::encapsulate(kp.public_key(), rand_array());
    row("ML-KEM-1024 keygen, libcrux", time(2000, || lc::generate_key_pair(rand_array())));
    row("ML-KEM-1024 encaps, libcrux", time(2000, || lc::encapsulate(kp.public_key(), rand_array())));
    row("ML-KEM-1024 decaps, libcrux", time(2000, || lc::decapsulate(kp.private_key(), &ct)));

    let dk = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
    let ek = dk.encapsulation_key().unwrap();
    let (ct, _) = ek.encapsulate().unwrap();
    let ct = ct.as_ref().to_vec();
    row("ML-KEM-1024 keygen, aws-lc-rs", time(2000, || DecapsulationKey::generate(&ML_KEM_1024).unwrap()));
    row("ML-KEM-1024 encaps, aws-lc-rs", time(2000, || ek.encapsulate().unwrap()));
    row("ML-KEM-1024 decaps, aws-lc-rs", time(2000, || dk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap()));
}

fn x25519() {
    // RFC 7748, section 5.2, first vector.
    let k = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let want = hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    let mut out = [0u8; 32];
    assert!(libcrux_curve25519::ecdh(&mut out, &u, &k).is_ok());
    assert_eq!(out, want);
    let dalek = x25519_dalek::StaticSecret::from(k).diffie_hellman(&x25519_dalek::PublicKey::from(u));
    assert_eq!(dalek.as_bytes(), &want);

    for _ in 0..1000 {
        let a: [u8; 32] = rand_array();
        let b = x25519_dalek::StaticSecret::from(rand_array::<32>());
        let mut a_pub = [0u8; 32];
        libcrux_curve25519::secret_to_public(&mut a_pub, &a);
        let mut s1 = [0u8; 32];
        assert!(libcrux_curve25519::ecdh(&mut s1, x25519_dalek::PublicKey::from(&b).as_bytes(), &a).is_ok());
        let s2 = b.diffie_hellman(&x25519_dalek::PublicKey::from(a_pub));
        assert_eq!(&s1, s2.as_bytes());
    }
    println!("X25519: RFC 7748 vector passes in both; libcrux and x25519-dalek agree on 1000 random pairs\n");

    let sk: [u8; 32] = rand_array();
    let mut pk = [0u8; 32];
    libcrux_curve25519::secret_to_public(&mut pk, &rand_array());
    row("X25519, libcrux", time(5000, || {
        let mut o = [0u8; 32];
        assert!(libcrux_curve25519::ecdh(&mut o, &pk, &sk).is_ok());
        o
    }));
    let s = x25519_dalek::StaticSecret::from(sk);
    let p = x25519_dalek::PublicKey::from(pk);
    row("X25519, x25519-dalek", time(5000, || s.diffie_hellman(&p)));
}

fn mceliece() {
    use classic_mceliece_rust as cm;
    use pqcrypto_classicmceliece::mceliece6688128 as pq;

    assert_eq!(cm::CRYPTO_PUBLICKEYBYTES, 1_044_992);
    assert_eq!(cm::CRYPTO_SECRETKEYBYTES, 13_932);
    assert_eq!(cm::CRYPTO_CIPHERTEXTBYTES, 208);

    for _ in 0..3 {
        // classic-mceliece-rust key pair; PQClean encapsulates; classic-mceliece-rust decapsulates.
        let (pk, sk) = cm::keypair_boxed(&mut OsRng);
        let pk_pq = pq::PublicKey::from_bytes(pk.as_array()).unwrap();
        let (ss, ct) = pq::encapsulate(&pk_pq);
        let ct_cm = cm::Ciphertext::from(<[u8; 208]>::try_from(ct.as_bytes()).unwrap());
        assert_eq!(cm::decapsulate_boxed(&ct_cm, &sk).as_array(), ss.as_bytes());

        // PQClean key pair; classic-mceliece-rust encapsulates; PQClean decapsulates.
        let (pk, sk) = pq::keypair();
        let pk_cm = cm::PublicKey::from(Box::new(<[u8; 1_044_992]>::try_from(pk.as_bytes()).unwrap()));
        let (ct, ss) = cm::encapsulate_boxed(&pk_cm, &mut OsRng);
        let ct_pq = pq::Ciphertext::from_bytes(ct.as_array()).unwrap();
        assert_eq!(pq::decapsulate(&ct_pq, &sk).as_bytes(), ss.as_array());
        let _ = sk.as_bytes();
    }
    println!("mceliece6688128: classic-mceliece-rust and PQClean agree on 6 random encapsulations\n");

    let (pk, sk) = cm::keypair_boxed(&mut OsRng);
    let (ct, _) = cm::encapsulate_boxed(&pk, &mut OsRng);
    row("mceliece6688128 keygen, classic-mceliece-rust", time(11, || cm::keypair_boxed(&mut OsRng)));
    row("mceliece6688128 encaps, classic-mceliece-rust", time(201, || cm::encapsulate_boxed(&pk, &mut OsRng)));
    row("mceliece6688128 decaps, classic-mceliece-rust", time(201, || cm::decapsulate_boxed(&ct, &sk)));
    let (pk, sk) = pq::keypair();
    let (_, ct) = pq::encapsulate(&pk);
    row("mceliece6688128 keygen, PQClean", time(11, pq::keypair));
    row("mceliece6688128 encaps, PQClean", time(201, || pq::encapsulate(&pk)));
    row("mceliece6688128 decaps, PQClean", time(201, || pq::decapsulate(&ct, &sk)));
}

fn hex(s: &str) -> [u8; 32] {
    let mut a = [0u8; 32];
    for (i, b) in a.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    a
}

fn main() {
    mlkem();
    x25519();
    mceliece();
    println!("| Operation | Median µs |\n| --- | --- |");
    for r in ROWS.lock().unwrap().iter() {
        println!("{r}");
    }
}
