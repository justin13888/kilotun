//! Splitting messages into datagrams and putting them back together
//! (`docs/spec/wire/README.md`, Fragments).

use std::net::SocketAddr;
use std::time::Duration;

/// How long an incomplete message may wait for its other fragments.
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
/// How many messages may be in reassembly at once, from all sources.
pub const REASSEMBLY_SLOTS: usize = 64;

/// What a reassembly slot is keyed by: one message per source, type and `sidi`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ReassemblyKey {
    /// Where the fragments came from.
    pub source: SocketAddr,
    /// The message type.
    pub kind: super::MessageType,
    /// The initiator's session ID.
    pub sidi: crate::SessionId,
}
