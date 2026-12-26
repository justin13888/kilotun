//! Key directories on disk (`docs/spec/keys.md`): `kilotun keygen` writes them, the daemon loads
//! them. The byte format is [`kilotun_proto::keys`]'s; this module owns files, modes and checks.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use kilotun_proto::crypto::{self, x25519};
use kilotun_proto::kem::{McElieceSecretKey, MlKem1024, mceliece6688128, mlkem1024};
use kilotun_proto::keys::{
    KeyKind, Peer, StaticPublicKeys, StaticSecretKeys, decode_key_file, encode_key_file, mlkem_seed,
};
use kilotun_proto::machine::Identity;
use kilotun_proto::{Entropy, Secret};
use zeroize::Zeroizing;

use crate::config::ConfigError;
use crate::dataplane::WgPeer;

/// `wireguard.key`.
pub const WIREGUARD_KEY: &str = "wireguard.key";
/// `wireguard.pub`.
pub const WIREGUARD_PUB: &str = "wireguard.pub";

/// A host's keys, loaded and checked.
#[derive(Debug)]
pub struct HostKeys {
    /// Its exchange identity.
    pub identity: Identity,
    /// Its WireGuard private key.
    pub wireguard: Secret<32>,
}

/// A peer's public keys, loaded and checked.
#[derive(Clone, Debug)]
pub struct PeerKeys {
    /// Its exchange keys and peer ID.
    pub peer: Peer,
    /// Its WireGuard public key.
    pub wireguard: WgPeer,
}

fn key_error(path: &Path, reason: impl Into<String>) -> ConfigError {
    ConfigError::KeyFile {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

fn read(path: &Path) -> Result<Vec<u8>, ConfigError> {
    fs::read(path).map_err(|e| key_error(path, e.to_string()))
}

/// Reads a secret file, refusing one any other user could read.
fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    let meta = fs::metadata(path).map_err(|e| key_error(path, e.to_string()))?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(key_error(
            path,
            format!("mode {:o}: must not be readable by others", mode & 0o777),
        ));
    }
    Ok(Zeroizing::new(read(path)?))
}

fn decoded<'a>(path: &Path, file: &'a [u8], kind: KeyKind) -> Result<&'a [u8], ConfigError> {
    decode_key_file(file, kind).map_err(|e| key_error(path, e.to_string()))
}

/// The SHA-256 of a file's bytes, in hex, as `sha256sum` prints it.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&crypto::hash(&[bytes]))
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            write!(s, "{b:02x}").expect("a String");
            s
        })
}

fn public_keys(dir: &Path, pin: Option<&str>) -> Result<StaticPublicKeys, ConfigError> {
    let path = dir.join(KeyKind::MlKemPublic.file_name());
    let file = read(&path)?;
    let mlkem: [u8; mlkem1024::PUBLIC_KEY_LEN] = decoded(&path, &file, KeyKind::MlKemPublic)?
        .try_into()
        .expect("length checked");
    if !MlKem1024::is_valid_public_key(&mlkem) {
        return Err(key_error(&path, "not a valid ML-KEM-1024 public key"));
    }
    let path = dir.join(KeyKind::McEliecePublic.file_name());
    let file = read(&path)?;
    if let Some(pin) = pin
        && !sha256_hex(&file).eq_ignore_ascii_case(pin)
    {
        return Err(ConfigError::PinMismatch { path });
    }
    let key = decoded(&path, &file, KeyKind::McEliecePublic)?;
    let mut mceliece = vec![0; mceliece6688128::PUBLIC_KEY_LEN].into_boxed_slice();
    mceliece.copy_from_slice(key);
    let mceliece = mceliece.try_into().expect("length checked");
    Ok(StaticPublicKeys {
        mlkem: Box::new(mlkem),
        mceliece,
    })
}

/// The WireGuard public key in a key directory, a host's own or a peer's. Reads no secret.
pub fn wireguard_public(dir: &Path) -> Result<[u8; 32], ConfigError> {
    let path = dir.join(WIREGUARD_PUB);
    let text = read(&path)?;
    let key =
        base64_decode_32(&text).ok_or_else(|| key_error(&path, "not a base64 WireGuard key"))?;
    Ok(*key.expose())
}

/// Loads a peer's public key directory.
pub fn load_peer(dir: &Path, mceliece_sha256: Option<&str>) -> Result<PeerKeys, ConfigError> {
    let keys = public_keys(dir, mceliece_sha256)?;
    Ok(PeerKeys {
        peer: Peer::from(keys),
        wireguard: WgPeer(wireguard_public(dir)?),
    })
}

/// Loads this host's key directory, checking that every public key matches its secret key.
pub fn load_host(dir: &Path, rng: &mut dyn Entropy) -> Result<HostKeys, ConfigError> {
    let path = dir.join(KeyKind::MlKemSeed.file_name());
    let file = read_secret(&path)?;
    let mlkem = mlkem_seed(decoded(&path, &file, KeyKind::MlKemSeed)?);

    let path = dir.join(KeyKind::McElieceSecret.file_name());
    let file = read_secret(&path)?;
    let key = decoded(&path, &file, KeyKind::McElieceSecret)?;
    let mut sk = Box::new([0; mceliece6688128::SECRET_KEY_LEN]);
    sk.copy_from_slice(key);
    let mceliece = McElieceSecretKey::from_bytes(sk);
    let secret = StaticSecretKeys { mlkem, mceliece };

    let public = public_keys(dir, None)?;
    if !secret.matches(&public, rng) {
        return Err(key_error(
            dir,
            "the public keys don't match the secret keys",
        ));
    }

    let path = dir.join(WIREGUARD_KEY);
    let text = read_secret(&path)?;
    let wireguard =
        base64_decode_32(&text).ok_or_else(|| key_error(&path, "not a base64 WireGuard key"))?;
    if x25519::public(&wireguard) != wireguard_public(dir)? {
        return Err(key_error(
            &dir.join(WIREGUARD_PUB),
            "doesn't match wireguard.key",
        ));
    }
    Ok(HostKeys {
        identity: Identity {
            public: Peer::from(public),
            secret,
        },
        wireguard,
    })
}

/// Why `keygen` failed.
#[derive(Debug, thiserror::Error)]
#[error("{path}: {source}")]
pub struct KeygenError {
    /// The file or directory.
    pub path: PathBuf,
    /// The error.
    pub source: std::io::Error,
}

fn write_new(path: &Path, mode: u32, bytes: &[u8]) -> Result<(), KeygenError> {
    let err = |source| KeygenError {
        path: path.to_owned(),
        source,
    };
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(err)?;
    f.write_all(bytes).map_err(err)?;
    f.sync_all().map_err(err)
}

/// Generates a host's key pairs into `dir`, which must not exist. Returns its peer ID.
pub fn keygen(dir: &Path, rng: &mut dyn Entropy) -> Result<Peer, KeygenError> {
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|source| KeygenError {
            path: dir.to_owned(),
            source,
        })?;
    let (public, secret) = StaticSecretKeys::generate(rng);
    let file = |kind: KeyKind| dir.join(kind.file_name());
    write_new(
        &file(KeyKind::MlKemSeed),
        0o600,
        &Zeroizing::new(encode_key_file(KeyKind::MlKemSeed, secret.mlkem.0.expose())),
    )?;
    write_new(
        &file(KeyKind::MlKemPublic),
        0o644,
        &encode_key_file(KeyKind::MlKemPublic, &*public.mlkem),
    )?;
    write_new(
        &file(KeyKind::McElieceSecret),
        0o600,
        &Zeroizing::new(encode_key_file(
            KeyKind::McElieceSecret,
            secret.mceliece.expose(),
        )),
    )?;
    write_new(
        &file(KeyKind::McEliecePublic),
        0o644,
        &encode_key_file(KeyKind::McEliecePublic, &*public.mceliece),
    )?;
    let (wg_public, wg_secret) = x25519::generate(rng);
    let mut text = Zeroizing::new(base64_encode(wg_secret.expose()));
    text.push('\n');
    write_new(&dir.join(WIREGUARD_KEY), 0o600, text.as_bytes())?;
    write_new(
        &dir.join(WIREGUARD_PUB),
        0o644,
        format!("{}\n", base64_encode(&wg_public)).as_bytes(),
    )?;
    Ok(Peer::from(public))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648), as `wg` writes keys.
///
/// The string has room for a newline: appending one to a private key's text must not reallocate,
/// which would free the old buffer without wiping it.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4 + 1);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(
                    B64[usize::try_from(n >> (18 - 6 * i) & 63).expect("6 bits")],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A 32-byte key from `wg`'s base64 text, ignoring surrounding whitespace. It may be a private
/// key, so it is decoded straight into a [`Secret`], which is wiped even if decoding fails.
pub fn base64_decode_32(text: &[u8]) -> Option<Secret<32>> {
    let text = text.trim_ascii();
    if text.len() != 44 || text[43] != b'=' {
        return None;
    }
    let mut key = Secret::default();
    let out: &mut [u8; 32] = key.expose_mut();
    let mut acc = 0u32;
    for (i, c) in text[..43].iter().enumerate() {
        let v = u32::try_from(B64.iter().position(|b| b == c)?).ok()?;
        acc = acc << 6 | v;
        if i % 4 == 3 {
            let o = i / 4 * 3;
            out[o..o + 3].copy_from_slice(&acc.to_be_bytes()[1..]);
            acc = 0;
        }
    }
    // 43 symbols: 10 full groups and 3 left, 18 bits for 2 bytes and 2 zero bits.
    if acc & 3 != 0 {
        return None;
    }
    let [_, _, hi, lo] = (acc >> 2).to_be_bytes();
    out[30] = hi;
    out[31] = lo;
    Some(key)
}

#[cfg(test)]
mod tests {
    use kilotun_proto::keys::KEY_FILE_HEADER_LEN;

    use super::*;

    #[test]
    fn base64_matches_rfc_4648_and_round_trips_keys() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        let key: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 7).unwrap());
        let text = base64_encode(&key);
        assert_eq!(text.len(), 44);
        assert!(
            text.capacity() > text.len(),
            "appending a newline must not reallocate a private key's text"
        );
        let decoded = base64_decode_32(format!("{text}\n").as_bytes()).unwrap();
        assert_eq!(*decoded.expose(), key);
        assert!(base64_decode_32(b"short=").is_none());
        let mut bad = text.into_bytes();
        bad[0] = b'*';
        assert!(base64_decode_32(&bad).is_none());
    }

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let mut b = [0; 8];
            crate::entropy::OsEntropy.fill(&mut b);
            let path = std::env::temp_dir().join(format!("kilotun-{name}-{}", hex(&b)));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn keygen_writes_what_load_accepts_and_load_checks_modes_and_pins() {
        let tmp = TempDir::new("keygen");
        let dir = tmp.0.join("host");
        let mut rng = crate::entropy::OsEntropy;
        let peer = keygen(&dir, &mut rng).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(keygen(&dir, &mut rng).is_err(), "never overwrites");

        let host = load_host(&dir, &mut rng).unwrap();
        assert_eq!(host.identity.public.id, peer.id);
        let loaded = load_peer(&dir, None).unwrap();
        assert_eq!(loaded.peer.id, peer.id);
        assert_eq!(loaded.wireguard.0, x25519::public(&host.wireguard));

        assert_eq!(wireguard_public(&dir).unwrap(), loaded.wireguard.0);

        let pin = sha256_hex(&fs::read(dir.join("mceliece.pub")).unwrap());
        assert!(load_peer(&dir, Some(&pin.to_uppercase())).is_ok());
        let wrong = "0".repeat(64);
        assert!(matches!(
            load_peer(&dir, Some(&wrong)),
            Err(ConfigError::PinMismatch { .. })
        ));

        let key = dir.join("mlkem.key");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        let err = load_host(&dir, &mut rng).unwrap_err().to_string();
        assert!(err.contains("mode 640"), "{err}");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        // Another host's public keys next to these secret keys are refused.
        let other = tmp.0.join("other");
        keygen(&other, &mut rng).unwrap();
        fs::copy(other.join("mlkem.pub"), dir.join("mlkem.pub")).unwrap();
        let err = load_host(&dir, &mut rng).unwrap_err().to_string();
        assert!(err.contains("don't match"), "{err}");

        // An ML-KEM public key with a coefficient not reduced modulo q is refused, whoever's it is.
        let path = dir.join("mlkem.pub");
        let mut file = fs::read(&path).unwrap();
        file[KEY_FILE_HEADER_LEN..][..2].fill(0xff);
        fs::write(&path, file).unwrap();
        for err in [
            load_peer(&dir, None).unwrap_err(),
            load_host(&dir, &mut rng).unwrap_err(),
        ] {
            let err = err.to_string();
            assert!(err.contains("mlkem.pub"), "{err}");
            assert!(err.contains("not a valid ML-KEM-1024 public key"), "{err}");
        }
    }
}
