//! Static keys, peer IDs and the key file format (`docs/spec/keys.md`).

use crate::kem::{mceliece6688128, mlkem1024};
use crate::{PeerId, Secret};

/// One peer's static public keys, as its config names them.
pub struct StaticPublicKeys {
    /// ML-KEM-1024 public key.
    pub mlkem: Box<[u8; mlkem1024::PUBLIC_KEY_LEN]>,
    /// Classic McEliece public key, about 1 MB.
    pub mceliece: Box<[u8; mceliece6688128::PUBLIC_KEY_LEN]>,
}

/// This host's static secret keys.
pub struct StaticSecretKeys {
    /// The ML-KEM-1024 seed the key pair is derived from.
    pub mlkem_seed: Secret<{ mlkem1024::SEED_LEN }>,
    /// The Classic McEliece secret key.
    pub mceliece: Secret<{ mceliece6688128::SECRET_KEY_LEN }>,
}

/// A peer as the exchange sees it: its ID and static public keys.
pub struct Peer {
    /// `pid`, computed once from `keys`.
    pub id: PeerId,
    /// Its static public keys.
    pub keys: StaticPublicKeys,
}

/// The magic that starts every kilotun key file.
pub const KEY_FILE_MAGIC: &[u8; 8] = b"kilotun1";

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

/// Why a key file was refused. Carries no key bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyFileError {
    /// The file doesn't start with [`KEY_FILE_MAGIC`].
    #[error("not a kilotun key file")]
    BadMagic,
    /// The kind byte is unknown, or not the kind this file should hold.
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
    /// A public key doesn't match the secret key loaded beside it.
    #[error("public key doesn't match its secret key")]
    Mismatch,
}
