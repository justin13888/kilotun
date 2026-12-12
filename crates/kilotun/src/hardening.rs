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
    if allow_unlocked_memory {
        // Not even an attempt: under a limit too small for the whole process, mlockall can
        // succeed while the process is small and leave every later allocation to fail.
        crate::log!(Warn, "memory_unlocked secrets may reach swap");
        return Ok(());
    }
    lock_memory().map_err(HardeningError::LockMemory)
}

/// The least `RLIMIT_MEMLOCK` the daemon starts with. `mlockall` locks everything it maps, and
/// the release binary peaked at 11 MiB in the end-to-end tests; the rest is headroom for NTS
/// lookups' threads and TLS (`docs/spec/process.md`, Memory).
pub const MEMLOCK_NEEDED: u64 = 64 << 20;

/// Locks every current and future page, after checking that `RLIMIT_MEMLOCK` leaves room for
/// all of them: a limit too small would otherwise surface later as an allocation failing.
fn lock_memory() -> std::io::Result<()> {
    use rustix::mm::{MlockAllFlags, mlockall};
    use rustix::process::{Resource, getrlimit};
    if let Some(limit) = getrlimit(Resource::Memlock).current
        && limit < MEMLOCK_NEEDED
    {
        return Err(std::io::Error::other(format!(
            "RLIMIT_MEMLOCK is {} MiB and the daemon needs {} MiB",
            limit >> 20,
            MEMLOCK_NEEDED >> 20
        )));
    }
    mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE)?;
    Ok(())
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
///
/// The bounding set shrinks only with `CAP_SETPCAP`, which the systemd unit doesn't grant; it
/// leaves `CAP_NET_ADMIN` alone in the bounding set already. A capability still in it that can't
/// be dropped is harmless: the bounding set limits only what an `execve` could grant, and with
/// no-new-privileges and no `execve` nothing can be granted. The permitted and effective sets,
/// which are what the process holds, are cut to `CAP_NET_ADMIN` and read back.
fn drop_privileges() -> std::io::Result<()> {
    use rustix::thread::{
        capabilities, capability_is_in_bounding_set, clear_ambient_capability_set,
        remove_capability_from_bounding_set, set_capabilities, set_no_new_privs,
    };
    let keep = CapabilitySet::NET_ADMIN;
    set_no_new_privs(true)?;
    for cap in CapabilitySet::all().iter().filter(|c| *c != keep) {
        match capability_is_in_bounding_set(cap) {
            Ok(true) => {}
            // Not in the set, or a capability this kernel doesn't know.
            Ok(false) | Err(Errno::INVAL) => continue,
            Err(e) => return Err(e.into()),
        }
        match remove_capability_from_bounding_set(cap) {
            Ok(()) | Err(Errno::PERM) => {}
            Err(e) => return Err(e.into()),
        }
    }
    clear_ambient_capability_set()?;
    let mut sets = capabilities(None)?;
    sets.effective &= keep;
    sets.permitted &= keep;
    sets.inheritable = CapabilitySet::empty();
    set_capabilities(None, sets)?;
    let held = capabilities(None)?;
    if !keep.contains(held.permitted | held.effective) || !held.inheritable.is_empty() {
        return Err(std::io::Error::other(
            "capabilities remain after dropping them",
        ));
    }
    Ok(())
}
