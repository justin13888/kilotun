//! The health socket's document (`docs/spec/health.md`).
//!
//! The daemon serializes a [`Health`] to JSON for each client that connects. Field names and
//! meanings are the spec's; a field may be added within one `version`, never removed or changed.

use std::collections::BTreeMap;

use serde::Serialize;

/// The default health socket.
pub const DEFAULT_SOCKET: &str = "/run/kilotun/health.sock";

/// The document's version: [`Health::version`].
pub const VERSION: u32 = 1;

/// Everything a monitor needs, as of the moment a client connected.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Health {
    /// [`VERSION`].
    pub version: u32,
    /// `"initiator"` or `"responder"`.
    pub role: String,
    /// Seconds since the daemon started.
    pub uptime_s: u64,
    /// One entry per configured peer, in config order.
    pub peers: Vec<PeerHealth>,
    /// Drop counts by reason since start; reasons with a zero count are left out.
    pub drops: BTreeMap<String, u64>,
    /// The NTS view.
    pub nts: NtsHealth,
}

/// One peer's state.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct PeerHealth {
    /// The peer's name from the config.
    pub name: String,
    /// Whether its PSK is a random one, so no session can form.
    pub dark: bool,
    /// Installs since start.
    pub epoch: u64,
    /// The current epoch's ID in hex; null while dark.
    pub epoch_id: Option<String>,
    /// Seconds since the last install; null while dark.
    pub epoch_age_s: Option<u64>,
    /// Seconds since WireGuard's last handshake with the peer; null if none.
    pub last_handshake_age_s: Option<u64>,
    /// Exchanges started.
    pub exchanges: u64,
    /// Exchanges abandoned at the timeout.
    pub exchanges_failed: u64,
    /// Recovery exchanges started.
    pub recoveries: u64,
    /// Why a needed recovery can't complete, or null.
    pub recovery: Option<&'static str>,
}

/// The NTS view's state (`docs/spec/time.md`).
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct NtsHealth {
    /// Whether at least `quorum` servers agree.
    pub quorum: bool,
    /// How many servers' latest samples agree.
    pub agreeing: u32,
    /// The OS clock minus the NTS view, in milliseconds; null without quorum.
    pub os_clock_offset_ms: Option<i64>,
    /// Seconds since the newest sample; null before the first.
    pub last_sample_age_s: Option<u64>,
    /// NTP replies dropped since start, over all servers, because they failed NTS
    /// authentication or validation or answered no request the daemon sent. One that grows
    /// while samples fail suggests something on the path answers NTP itself, not packet loss.
    pub rejected_replies: u64,
}
