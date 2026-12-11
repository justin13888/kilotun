//! mac1, cookies and rate limits: what keeps the responder's port silent and cheap
//! (`docs/spec/open-port.md`).

/// Why a datagram was dropped. The health socket reports a count per reason, named as
/// [`DropReason::name`] gives.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DropReason {
    /// Too short, too long, or malformed header.
    BadLength,
    /// A version this implementation doesn't speak.
    BadVersion,
    /// mac1 missing or wrong.
    BadMac1,
    /// A cookie was required and mac2 was missing or wrong.
    CookieRequired,
    /// Refused by reassembly: inconsistent fragments, or evicted.
    Reassembly,
    /// A rate limit's bucket was empty.
    RateLimited,
    /// An AEAD tag didn't verify: a sealed ID, auth, conf, ack, biscuit or cookie.
    BadAead,
    /// A peer ID no configured peer has.
    UnknownPeer,
    /// A biscuit number already used, or a message for no pending exchange.
    Replay,
}

impl DropReason {
    /// Every reason, in the order the health socket lists them.
    pub const ALL: [Self; 9] = [
        Self::BadLength,
        Self::BadVersion,
        Self::BadMac1,
        Self::CookieRequired,
        Self::Reassembly,
        Self::RateLimited,
        Self::BadAead,
        Self::UnknownPeer,
        Self::Replay,
    ];

    /// The name the health socket and the logs use.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BadLength => "bad_length",
            Self::BadVersion => "bad_version",
            Self::BadMac1 => "bad_mac1",
            Self::CookieRequired => "cookie_required",
            Self::Reassembly => "reassembly",
            Self::RateLimited => "rate_limited",
            Self::BadAead => "bad_aead",
            Self::UnknownPeer => "unknown_peer",
            Self::Replay => "replay",
        }
    }
}

/// Label for mac1 keys: `KEYHASH("kilotun v1 mac1" || pid)`.
pub const MAC1_LABEL: &[u8] = b"kilotun v1 mac1";
/// Label for the key that seals a `CookieReply`: `KEYHASH("kilotun v1 cookie" || pid_R)`.
pub const COOKIE_LABEL: &[u8] = b"kilotun v1 cookie";
