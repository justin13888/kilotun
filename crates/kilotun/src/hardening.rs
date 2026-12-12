//! Process hardening at start, before any key is read (`docs/spec/process.md`).
//!
//! The daemon drops every capability but `CAP_NET_ADMIN`, sets no-new-privileges, turns off core
//! dumps and `ptrace` access, and locks all its memory. Any step failing stops the start.

/// Which hardening step failed. The daemon refuses to start on any of them.
#[derive(Debug, thiserror::Error)]
pub enum HardeningError {
    /// Dropping capabilities or setting no-new-privileges failed.
    #[error("dropping privileges: {0}")]
    Privileges(std::io::Error),
    /// Setting `PR_SET_DUMPABLE` or `RLIMIT_CORE` failed.
    #[error("disabling core dumps: {0}")]
    CoreDumps(std::io::Error),
    /// `mlockall` failed: usually `LimitMEMLOCK` is too small.
    #[error("locking memory (raise LimitMEMLOCK): {0}")]
    LockMemory(std::io::Error),
}

use rustix::io::Errno;
use rustix::thread::CapabilitySet;

/// Hardens the process (`docs/spec/process.md`, Privileges and Memory). Call before reading any
/// key, and before starting threads, since capabilities are per thread.
///
/// With `allow_unlocked_memory`, a failure to lock memory is logged and ignored: see
/// [`crate::cli::Command::Run`].
pub fn harden(allow_unlocked_memory: bool) -> Result<(), HardeningError> {
    disable_core_dumps().map_err(HardeningError::CoreDumps)?;
    drop_privileges().map_err(HardeningError::Privileges)?;
    match rustix::mm::mlockall(
        rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE,
    ) {
        Ok(()) => Ok(()),
        Err(e) if allow_unlocked_memory => {
            crate::log!(Warn, "memory_unlocked error=\"{e}\" secrets may reach swap");
            Ok(())
        }
        Err(e) => Err(HardeningError::LockMemory(e.into())),
    }
}

/// No core dumps and no `ptrace` by other processes of the same user. `keygen` uses this alone.
pub fn disable_core_dumps() -> std::io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}

/// Keeps `CAP_NET_ADMIN`, if the process has it, and nothing else, in every set.
fn drop_privileges() -> std::io::Result<()> {
    use rustix::thread::{
        capabilities, clear_ambient_capability_set, remove_capability_from_bounding_set,
        set_capabilities, set_no_new_privs,
    };
    let keep = CapabilitySet::NET_ADMIN;
    for cap in CapabilitySet::all().iter().filter(|c| *c != keep) {
        match remove_capability_from_bounding_set(cap) {
            // A capability this kernel doesn't know is in no set.
            Ok(()) | Err(Errno::INVAL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    clear_ambient_capability_set()?;
    let mut sets = capabilities(None)?;
    sets.effective &= keep;
    sets.permitted &= keep;
    sets.inheritable = CapabilitySet::empty();
    set_capabilities(None, sets)?;
    set_no_new_privs(true)?;
    Ok(())
}
