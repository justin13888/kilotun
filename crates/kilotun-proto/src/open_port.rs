//! mac1, cookies and rate limits: what keeps the responder's port silent and cheap
//! (`docs/spec/open-port.md`).

use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::machine::Timers;
use crate::wire::{CookieReply, Datagram};
use crate::{Entropy, PeerId, Secret, crypto};

/// Why a datagram was dropped. The health socket reports a count per reason, under the name its
/// [`Display`](fmt::Display) gives.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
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
    /// An AEAD tag didn't verify: a sealed ID, auth, conf, ack, biscuit or cookie. Also counts
    /// an invalid public key: a low-order X25519 key, or an ML-KEM key that fails FIPS 203's
    /// encapsulation key check.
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
}

impl fmt::Display for DropReason {
    /// The name the health socket and the logs use.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadLength => "bad_length",
            Self::BadVersion => "bad_version",
            Self::BadMac1 => "bad_mac1",
            Self::CookieRequired => "cookie_required",
            Self::Reassembly => "reassembly",
            Self::RateLimited => "rate_limited",
            Self::BadAead => "bad_aead",
            Self::UnknownPeer => "unknown_peer",
            Self::Replay => "replay",
        })
    }
}

/// Label for mac1 keys: `KEYHASH("kilotun v1 mac1" || pid)`.
pub const MAC1_LABEL: &[u8] = b"kilotun v1 mac1";
/// Label for the key that seals a `CookieReply`: `KEYHASH("kilotun v1 cookie" || pid_R)`.
pub const COOKIE_LABEL: &[u8] = b"kilotun v1 cookie";

/// A cookie: proof that a sender receives datagrams at its source address.
pub type Cookie = [u8; crate::crypto::MAC_LEN];

/// The key a cookie reply from `pid_r` is sealed with.
pub fn cookie_reply_key(pid_r: &PeerId) -> [u8; 32] {
    crypto::keyhash(&[COOKIE_LABEL, &pid_r.0])
}

/// R's cookie secret: `cookie = MAC(secret, source IP || source port)`.
pub struct CookieSecret(Secret<32>);

impl fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieSecret(redacted)")
    }
}

impl CookieSecret {
    /// A fresh random secret.
    pub fn new(rng: &mut dyn Entropy) -> Self {
        let mut s = Secret::default();
        rng.fill(s.expose_mut());
        Self(s)
    }

    /// The cookie for `source`.
    pub fn cookie(&self, source: SocketAddr) -> Cookie {
        let mut data = Vec::with_capacity(18);
        match source.ip() {
            IpAddr::V4(ip) => data.extend_from_slice(&ip.octets()),
            IpAddr::V6(ip) => data.extend_from_slice(&ip.octets()),
        }
        data.extend_from_slice(&source.port().to_be_bytes());
        crypto::mac(self.0.expose(), &data)
    }

    /// The cookie reply to `d` from `source`, sealed for its sender.
    pub fn reply(
        &self,
        pid_r: &PeerId,
        source: SocketAddr,
        d: &Datagram<'_>,
        rng: &mut dyn Entropy,
    ) -> CookieReply {
        let mut nonce = [0; 24];
        rng.fill(&mut nonce);
        let mut sealed_cookie = [0; 32];
        let key = cookie_reply_key(pid_r);
        crypto::xseal(
            &key,
            &nonce,
            &self.cookie(source),
            &d.mac1(),
            &mut sealed_cookie,
        );
        CookieReply {
            sidi: d.header.sidi,
            nonce,
            sealed_cookie,
        }
    }
}

/// The cookie in a reply to a datagram whose mac1 was `mac1`, if it opens.
pub fn open_cookie_reply(pid_r: &PeerId, reply: &CookieReply, mac1: &[u8; 16]) -> Option<Cookie> {
    let mut cookie = [0; 16];
    let key = cookie_reply_key(pid_r);
    crypto::xopen(&key, &reply.nonce, &reply.sealed_cookie, mac1, &mut cookie).ok()?;
    Some(cookie)
}

/// A token bucket: `rate` tokens a second, holding at most `burst`.
#[derive(Clone, Copy, Debug)]
pub struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    /// A full bucket.
    pub fn full(burst: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(burst),
            at: now,
        }
    }

    /// Takes a token if there is one.
    pub fn take(&mut self, (rate, burst): (u32, u32), now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * f64::from(rate)).min(f64::from(burst));
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// How many source addresses the per-source buckets track.
pub const RATE_SOURCES: usize = 4096;

/// The rate limits of `docs/spec/open-port.md`: per source address and global, on complete
/// `InitHello`s, and on cookie replies.
#[derive(Debug)]
pub struct RateLimits {
    per_source: HashMap<IpAddr, Bucket>,
    global: Bucket,
    cookie_replies: Bucket,
}

impl RateLimits {
    /// Full buckets.
    pub fn new(timers: &Timers, now: Instant) -> Self {
        Self {
            per_source: HashMap::new(),
            global: Bucket::full(timers.rate_global.1, now),
            cookie_replies: Bucket::full(timers.cookie_reply_rate, now),
        }
    }

    /// Takes a token from `source`'s bucket and the global one; both must have one.
    pub fn hello(&mut self, timers: &Timers, source: IpAddr, now: Instant) -> bool {
        if !self.per_source.contains_key(&source) && self.per_source.len() >= RATE_SOURCES {
            // Evict the least recently used.
            let oldest = self
                .per_source
                .iter()
                .min_by_key(|(_, b)| b.at)
                .map(|(ip, _)| *ip);
            self.per_source.remove(&oldest.expect("full, so not empty"));
        }
        let mut bucket = self
            .per_source
            .get(&source)
            .copied()
            .unwrap_or_else(|| Bucket::full(timers.rate_per_source.1, now));
        let mut global = self.global;
        let ok = bucket.take(timers.rate_per_source, now) && global.take(timers.rate_global, now);
        // A refused message costs only the source's own token, never the global one.
        if ok {
            self.global = global;
        }
        self.per_source.insert(source, bucket);
        ok
    }

    /// Takes a token for one cookie reply.
    pub fn cookie_reply(&mut self, timers: &Timers, now: Instant) -> bool {
        self.cookie_replies
            .take((timers.cookie_reply_rate, timers.cookie_reply_rate), now)
    }
}

/// `InitHello` fragments inside the tunnel in the last second, against `LOAD_THRESHOLD`.
#[derive(Debug, Default)]
pub struct Load {
    window: Option<Instant>,
    count: u32,
}

impl Load {
    /// Counts one fragment; returns whether R is now under load.
    pub fn fragment(&mut self, threshold: u32, now: Instant) -> bool {
        match self.window {
            Some(start) if now.saturating_duration_since(start) < Duration::from_secs(1) => {
                self.count += 1;
            }
            _ => {
                self.window = Some(now);
                self.count = 1;
            }
        }
        self.count > threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::TestRng;
    use crate::wire::{InitConf, encode};

    #[test]
    fn cookies_bind_the_source_and_open_only_for_the_right_datagram() {
        let mut rng = TestRng(1);
        let secret = CookieSecret::new(&mut rng);
        let a = SocketAddr::from(([192, 0, 2, 1], 1000));
        let b = SocketAddr::from(([192, 0, 2, 1], 1001));
        assert_ne!(secret.cookie(a), secret.cookie(b));

        let pid = PeerId([5; 32]);
        let conf = InitConf {
            biscuit: [0; 88],
            conf: [0; 16],
        };
        let bytes = encode(&conf, crate::SessionId([1; 4]), &[1; 32], None).remove(0);
        let d = Datagram::parse(&bytes).unwrap();
        let reply = secret.reply(&pid, a, &d, &mut rng);
        assert_eq!(
            open_cookie_reply(&pid, &reply, &d.mac1()),
            Some(secret.cookie(a))
        );
        assert_eq!(open_cookie_reply(&pid, &reply, &[0; 16]), None);
        assert_eq!(open_cookie_reply(&PeerId([6; 32]), &reply, &d.mac1()), None);
    }

    #[test]
    fn buckets_refill_at_their_rate_up_to_their_burst() {
        let now = Instant::now();
        let mut b = Bucket::full(2, now);
        assert!(b.take((1, 2), now));
        assert!(b.take((1, 2), now));
        assert!(!b.take((1, 2), now));
        assert!(b.take((1, 2), now + Duration::from_secs(1)));
        assert!(!b.take((1, 2), now + Duration::from_secs(1)));
        let later = now + Duration::from_secs(100);
        assert!(b.take((1, 2), later) && b.take((1, 2), later) && !b.take((1, 2), later));
    }

    #[test]
    fn one_source_cannot_spend_the_global_budget() {
        let timers = Timers::default();
        let now = Instant::now();
        let mut limits = RateLimits::new(&timers, now);
        let flood = IpAddr::from([192, 0, 2, 9]);
        let taken = (0..100)
            .filter(|_| limits.hello(&timers, flood, now))
            .count();
        assert_eq!(taken, timers.rate_per_source.1 as usize);
        assert!(limits.hello(&timers, IpAddr::from([192, 0, 2, 10]), now));
    }

    #[test]
    fn load_counts_fragments_in_a_one_second_window() {
        let now = Instant::now();
        let mut load = Load::default();
        assert!(!(0..3).any(|_| load.fragment(3, now)));
        assert!(load.fragment(3, now));
        assert!(!load.fragment(3, now + Duration::from_secs(1)));
    }
}
