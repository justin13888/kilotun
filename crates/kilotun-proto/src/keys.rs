//! Static keys, peer IDs and the key file format (`docs/spec/keys.md`).
//!
//! The format is parsed and written here, from and to bytes; reading files, their modes and
//! locked memory are the daemon's.

use crate::crypto;
use crate::exchange::label;
use crate::kem::{
    Kem, McEliece6688128, McElieceSecretKey, MlKem1024, MlKemSeed, mceliece6688128, mlkem1024,
};
use crate::{Entropy, PeerId, Secret};

/// One peer's static public keys.
#[derive(Clone, PartialEq, Eq)]
pub struct StaticPublicKeys {
    /// ML-KEM-1024 public key.
    pub mlkem: Box<[u8; mlkem1024::PUBLIC_KEY_LEN]>,
    /// Classic McEliece public key, about 1 MB.
    pub mceliece: Box<[u8; mceliece6688128::PUBLIC_KEY_LEN]>,
}

impl std::fmt::Debug for StaticPublicKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StaticPublicKeys({})", self.peer_id())
    }
}

impl StaticPublicKeys {
    /// `pid = HASH("kilotun v1 peer id" || mpk || cpk)`.
    pub fn peer_id(&self) -> PeerId {
        PeerId(crypto::hash(&[
            label::PEER_ID,
            &*self.mlkem,
            &*self.mceliece,
        ]))
    }
}

/// A host's static secret keys.
#[derive(Debug)]
pub struct StaticSecretKeys {
    /// The ML-KEM-1024 seed.
    pub mlkem: MlKemSeed,
    /// The Classic McEliece secret key.
    pub mceliece: McElieceSecretKey,
}

impl StaticSecretKeys {
    /// Fresh key pairs. Classic McEliece key generation takes about a second.
    pub fn generate(rng: &mut dyn Entropy) -> (StaticPublicKeys, Self) {
        let (mlkem_pk, mlkem) = MlKem1024::generate(rng);
        let (mceliece_pk, mceliece) = McEliece6688128::generate(rng);
        (
            StaticPublicKeys {
                mlkem: mlkem_pk,
                mceliece: mceliece_pk,
            },
            Self { mlkem, mceliece },
        )
    }

    /// Whether `public` is the public half of these keys. ML-KEM's is derived from the seed;
    /// McEliece's can't be, so one encapsulation to it must decapsulate here.
    pub fn matches(&self, public: &StaticPublicKeys, rng: &mut dyn Entropy) -> bool {
        if *self.mlkem.public_key() != *public.mlkem {
            return false;
        }
        let (ct, ss) = McEliece6688128::encapsulate(&public.mceliece, rng);
        let back = McEliece6688128::decapsulate(&self.mceliece, &ct);
        crypto::tag_eq(
            ss.expose()[..16].try_into().expect("16"),
            back.expose()[..16].try_into().expect("16"),
        ) && crypto::tag_eq(
            ss.expose()[16..].try_into().expect("16"),
            back.expose()[16..].try_into().expect("16"),
        )
    }
}

/// A peer as the exchange sees it: its ID and static public keys.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Peer {
    /// `pid`, computed once from `keys`.
    pub id: PeerId,
    /// Its static public keys.
    pub keys: StaticPublicKeys,
}

impl From<StaticPublicKeys> for Peer {
    fn from(keys: StaticPublicKeys) -> Self {
        Self {
            id: keys.peer_id(),
            keys,
        }
    }
}

/// The magic that starts every kilotun key file.
pub const KEY_FILE_MAGIC: &[u8; 8] = b"kilotun1";
/// Magic and kind.
pub const KEY_FILE_HEADER_LEN: usize = 9;

/// What a key file holds: its `kind` byte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum KeyKind {
    /// `mlkem.key`: the 64-byte seed.
    MlKemSeed = 1,
    /// `mlkem.pub`.
    MlKemPublic = 2,
    /// `mceliece.key`.
    McElieceSecret = 3,
    /// `mceliece.pub`.
    McEliecePublic = 4,
}

impl KeyKind {
    /// The key's size in bytes, after the header.
    pub const fn key_len(self) -> usize {
        match self {
            Self::MlKemSeed => mlkem1024::SEED_LEN,
            Self::MlKemPublic => mlkem1024::PUBLIC_KEY_LEN,
            Self::McElieceSecret => mceliece6688128::SECRET_KEY_LEN,
            Self::McEliecePublic => mceliece6688128::PUBLIC_KEY_LEN,
        }
    }

    /// The file name `kilotun keygen` gives it.
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::MlKemSeed => "mlkem.key",
            Self::MlKemPublic => "mlkem.pub",
            Self::McElieceSecret => "mceliece.key",
            Self::McEliecePublic => "mceliece.pub",
        }
    }
}

/// Why a key file was refused. Carries no key bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyFileError {
    /// The file doesn't start with [`KEY_FILE_MAGIC`].
    #[error("not a kilotun key file")]
    BadMagic,
    /// The kind byte isn't the kind this file should hold.
    #[error("key file holds kind {found}, expected {expected:?}")]
    WrongKind {
        /// The kind byte found.
        found: u8,
        /// The kind expected.
        expected: KeyKind,
    },
    /// The key is not exactly the size its kind implies.
    #[error("key file is {found} bytes, expected {expected}")]
    WrongLength {
        /// Bytes found after the header.
        found: usize,
        /// Bytes the kind implies.
        expected: usize,
    },
}

/// A key file's bytes: the header, then `key`.
pub fn encode_key_file(kind: KeyKind, key: &[u8]) -> Vec<u8> {
    assert_eq!(key.len(), kind.key_len(), "key length for its kind");
    let mut out = Vec::with_capacity(KEY_FILE_HEADER_LEN + key.len());
    out.extend_from_slice(KEY_FILE_MAGIC);
    out.push(kind as u8);
    out.extend_from_slice(key);
    out
}

/// The key in a key file of kind `expected`, checked for magic, kind and length.
pub fn decode_key_file(file: &[u8], expected: KeyKind) -> Result<&[u8], KeyFileError> {
    if file.len() < KEY_FILE_HEADER_LEN || &file[..8] != KEY_FILE_MAGIC {
        return Err(KeyFileError::BadMagic);
    }
    if file[8] != expected as u8 {
        return Err(KeyFileError::WrongKind {
            found: file[8],
            expected,
        });
    }
    let key = &file[KEY_FILE_HEADER_LEN..];
    if key.len() != expected.key_len() {
        return Err(KeyFileError::WrongLength {
            found: key.len(),
            expected: expected.key_len(),
        });
    }
    Ok(key)
}

/// An ML-KEM seed from its key file's key bytes.
pub fn mlkem_seed(key: &[u8]) -> MlKemSeed {
    let mut seed = Secret::default();
    seed.expose_mut().copy_from_slice(key);
    MlKemSeed(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_round_trip_and_are_checked() {
        let f = encode_key_file(KeyKind::MlKemSeed, &[7; 64]);
        assert_eq!(f.len(), 73);
        assert_eq!(decode_key_file(&f, KeyKind::MlKemSeed), Ok(&[7; 64][..]));
        assert_eq!(
            decode_key_file(&f, KeyKind::MlKemPublic),
            Err(KeyFileError::WrongKind {
                found: 1,
                expected: KeyKind::MlKemPublic
            })
        );
        assert_eq!(
            decode_key_file(&f[..72], KeyKind::MlKemSeed),
            Err(KeyFileError::WrongLength {
                found: 63,
                expected: 64
            })
        );
        let mut bad = f.clone();
        bad[0] = b'K';
        assert_eq!(
            decode_key_file(&bad, KeyKind::MlKemSeed),
            Err(KeyFileError::BadMagic)
        );
        assert_eq!(
            decode_key_file(b"kilo", KeyKind::MlKemSeed),
            Err(KeyFileError::BadMagic)
        );
    }
}
