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
