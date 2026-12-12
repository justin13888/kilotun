//! The OS's random number generator.

use kilotun_proto::Entropy;

/// `getrandom(2)`, blocking until the kernel's pool is initialized.
#[derive(Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, dest: &mut [u8]) {
        let mut filled = 0;
        while filled < dest.len() {
            match rustix::rand::getrandom(
                &mut dest[filled..],
                rustix::rand::GetRandomFlags::empty(),
            ) {
                Ok(n) => filled += n,
                Err(rustix::io::Errno::INTR) => {}
                // getrandom fails only on a bad buffer or an unsupported kernel; without
                // randomness nothing here is safe to do.
                Err(e) => panic!("getrandom: {e}"),
            }
        }
    }
}
