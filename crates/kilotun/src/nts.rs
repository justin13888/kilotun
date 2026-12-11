//! The NTS view of wall time (`docs/spec/time.md`).
//!
//! The daemon samples each configured NTS server every `NTS_POLL`, keeps the latest sample per
//! server, and has a view while `quorum` of them agree. The view is used only to report the OS
//! clock's offset; no schedule depends on it.

use std::time::{Duration, Instant};

/// Time between samples of one server, before ±10% jitter.
pub const NTS_POLL: Duration = Duration::from_secs(1024);
/// How far apart samples may be and still agree.
pub const NTS_AGREEMENT: Duration = Duration::from_millis(250);
/// A sample older than this no longer counts.
pub const SAMPLE_MAX_AGE: Duration = Duration::from_secs(3 * 1024);

/// One server's latest measurement of the OS clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// When it was taken, on the monotonic clock.
    pub at: Instant,
    /// The OS clock minus the server's time, in nanoseconds.
    pub offset_ns: i64,
}

/// Why a server gave no sample.
#[derive(Debug, thiserror::Error)]
pub enum NtsError {
    /// Resolving or connecting failed.
    #[error("connecting: {0}")]
    Connect(std::io::Error),
    /// The NTS key exchange failed: TLS, certificate or protocol.
    #[error("key exchange: {0}")]
    KeyExchange(String),
    /// The NTP query failed: timeout, bad authentication or a kiss-of-death.
    #[error("query: {0}")]
    Query(String),
}
