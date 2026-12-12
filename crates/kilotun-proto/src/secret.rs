//! Secret bytes: static secret keys, ephemeral keys, shared secrets, chaining keys and PSKs.

use std::fmt;

use zeroize::Zeroize;

/// `N` secret bytes on the heap.
///
/// Zeroized on drop. A move copies only the pointer, so no stale copy is left on the stack. There
/// is no `Clone`, and `Debug` prints only the length; no other formatting trait is implemented,
/// so a secret can't reach a log line or an error message by accident.
pub struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
    /// The bytes, for passing to a primitive. Callers must not copy them out.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// The bytes, writable: how a primitive fills a secret in place.
    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

/// All zeros, to be filled in place.
impl<const N: usize> Default for Secret<N> {
    fn default() -> Self {
        Self(Box::new([0; N]))
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(redacted)")
    }
}

/// A WireGuard preshared key: the output of one exchange (`docs/spec/exchange.md`).
#[derive(Debug)]
pub struct Psk(pub Secret<32>);

impl Psk {
    /// A second copy, for the initiator, which installs the same PSK again after a failed
    /// fallback. The only place a PSK is copied.
    pub(crate) fn duplicate(&self) -> Self {
        let mut s = Secret::default();
        s.expose_mut().copy_from_slice(self.0.expose());
        Self(s)
    }

    /// A random PSK nobody else knows, for going dark.
    pub fn random(rng: &mut dyn crate::Entropy) -> Self {
        let mut s = Secret::default();
        rng.fill(s.expose_mut());
        Self(s)
    }
}
