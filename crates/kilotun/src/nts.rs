//! The NTS view of wall time (`docs/spec/time.md`).
//!
//! The daemon samples each configured NTS server every `NTS_POLL`, keeps the latest sample per
//! server, and has a view while `quorum` of them agree. The view is used only to report the OS
//! clock's offset; no schedule depends on it.

use std::time::{Duration, Instant};

use crate::health::NtsHealth;

mod source;

pub use source::{KE_PORT, KE_TIMEOUT, QUERY_TIMEOUT, Source};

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

/// Splits an `nts.servers` entry into its host and the text of its port, if it has one. An entry
/// with more than one colon is all host.
pub(crate) fn split_host_port(server: &str) -> (&str, Option<&str>) {
    match server.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host, Some(port)),
        _ => (server, None),
    }
}

/// The time until the next sample of one server: `NTS_POLL` ±10%, spread evenly by `random`,
/// which the caller fills from its RNG.
pub fn poll_interval(random: [u8; 4]) -> Duration {
    let r = u128::from(u32::from_le_bytes(random));
    let base = NTS_POLL.as_nanos();
    let ns = base * 9 / 10 + base / 5 * r / u128::from(u32::MAX);
    Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX))
}

/// The latest sample of each configured server, by its index in the config.
#[derive(Clone, Debug, Default)]
pub struct Samples {
    latest: Vec<Option<Sample>>,
    rejected: Vec<u64>,
}

impl Samples {
    /// No samples yet from `servers` servers.
    pub fn new(servers: usize) -> Self {
        Self {
            latest: vec![None; servers],
            rejected: vec![0; servers],
        }
    }

    /// Records how many replies `server` has dropped since start ([`Source::rejected`]).
    ///
    /// # Panics
    ///
    /// If `server` is not below the count given to [`Samples::new`].
    pub fn record_rejected(&mut self, server: usize, total: u64) {
        self.rejected[server] = total;
    }

    /// Records `server`'s newest sample, replacing its last one.
    ///
    /// # Panics
    ///
    /// If `server` is not below the count given to [`Samples::new`].
    pub fn record(&mut self, server: usize, sample: Sample) {
        self.latest[server] = Some(sample);
    }

    /// The view, if `quorum` of the latest samples agree at `now`.
    pub fn view(&self, quorum: u32, now: Instant) -> Option<View> {
        View::compute(self.latest.iter().flatten(), quorum, now)
    }

    /// The `nts` object of the health document at `now`.
    pub fn health(&self, quorum: u32, now: Instant) -> NtsHealth {
        NtsHealth {
            rejected_replies: self
                .rejected
                .iter()
                .fold(0, |sum, &n| sum.saturating_add(n)),
            ..health(self.latest.iter().flatten(), quorum, now)
        }
    }
}

/// The NTS view: what at least `quorum` servers agree the time is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    /// The OS clock minus the view, in nanoseconds: the median of the agreeing samples.
    pub offset_ns: i64,
    /// How many samples agree.
    pub agreeing: u32,
}

impl View {
    /// The view from each server's latest sample, if at least `quorum` of those no older than
    /// `SAMPLE_MAX_AGE` at `now` lie within `NTS_AGREEMENT` of each other.
    ///
    /// The agreeing set is the largest whose offsets fit a window `NTS_AGREEMENT` wide, ends
    /// included. Of equally large sets the tightest wins, then the one with the lowest offsets.
    pub fn compute<'a>(
        samples: impl IntoIterator<Item = &'a Sample>,
        quorum: u32,
        now: Instant,
    ) -> Option<View> {
        let cluster = largest_cluster(samples, now);
        let agreeing = count(&cluster);
        if cluster.is_empty() || agreeing < quorum {
            return None;
        }
        Some(View {
            offset_ns: median(&cluster),
            agreeing,
        })
    }
}

/// The `nts` object of the health document, from each server's latest sample, with no rejected
/// replies.
pub fn health<'a>(
    samples: impl IntoIterator<Item = &'a Sample> + Clone,
    quorum: u32,
    now: Instant,
) -> NtsHealth {
    let cluster = largest_cluster(samples.clone(), now);
    let agreeing = count(&cluster);
    let view = (!cluster.is_empty() && agreeing >= quorum).then(|| median(&cluster));
    NtsHealth {
        quorum: view.is_some(),
        agreeing,
        os_clock_offset_ms: view.map(|ns| (ns.saturating_add(500_000)).div_euclid(1_000_000)),
        last_sample_age_s: samples
            .into_iter()
            .map(|s| now.saturating_duration_since(s.at).as_secs())
            .min(),
        rejected_replies: 0,
    }
}

/// The offsets, sorted, of the largest set of fresh samples that agree; empty if none is fresh.
fn largest_cluster<'a>(samples: impl IntoIterator<Item = &'a Sample>, now: Instant) -> Vec<i64> {
    let mut offsets: Vec<i64> = samples
        .into_iter()
        .filter(|s| now.saturating_duration_since(s.at) <= SAMPLE_MAX_AGE)
        .map(|s| s.offset_ns)
        .collect();
    offsets.sort_unstable();

    let width = i128::try_from(NTS_AGREEMENT.as_nanos()).unwrap_or(i128::MAX);
    // (start, end exclusive, spread) of the best window so far.
    let mut best: Option<(usize, usize, i128)> = None;
    let mut end = 0;
    for start in 0..offsets.len() {
        end = end.max(start);
        while end < offsets.len() && i128::from(offsets[end]) - i128::from(offsets[start]) <= width
        {
            end += 1;
        }
        let spread = i128::from(offsets[end - 1]) - i128::from(offsets[start]);
        let better = best
            .is_none_or(|(s, e, sp)| end - start > e - s || (end - start == e - s && spread < sp));
        if better {
            best = Some((start, end, spread));
        }
    }
    match best {
        Some((start, end, _)) => offsets[start..end].to_vec(),
        None => Vec::new(),
    }
}

fn count(cluster: &[i64]) -> u32 {
    u32::try_from(cluster.len()).unwrap_or(u32::MAX)
}

/// The median of sorted, non-empty `values`; the midpoint of the middle two when even.
fn median(values: &[i64]) -> i64 {
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        values[mid - 1].midpoint(values[mid])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;

    fn at(now: Instant, age_s: u64, offset_ms: i64) -> Sample {
        Sample {
            at: now.checked_sub(Duration::from_secs(age_s)).unwrap(),
            offset_ns: offset_ms * MS,
        }
    }

    #[test]
    fn only_a_lone_colon_starts_a_port() {
        assert_eq!(split_host_port("a.example"), ("a.example", None));
        assert_eq!(split_host_port("a.example:1"), ("a.example", Some("1")));
        assert_eq!(split_host_port("a.example:"), ("a.example", Some("")));
        assert_eq!(split_host_port("fd00::1"), ("fd00::1", None));
    }

    fn now() -> Instant {
        // Far enough from the process start that `at` can subtract `SAMPLE_MAX_AGE` and more.
        Instant::now() + Duration::from_secs(10_000)
    }

    #[test]
    fn three_agreeing_give_their_median() {
        let now = now();
        let s = [at(now, 1, 10), at(now, 2, 30), at(now, 3, 20)];
        let view = View::compute(&s, 3, now).unwrap();
        assert_eq!(
            view,
            View {
                offset_ns: 20 * MS,
                agreeing: 3
            }
        );
    }

    #[test]
    fn even_cluster_takes_the_midpoint() {
        let now = now();
        let s = [at(now, 1, 10), at(now, 1, 20)];
        assert_eq!(View::compute(&s, 2, now).unwrap().offset_ns, 15 * MS);
    }

    #[test]
    fn below_quorum_has_no_view() {
        let now = now();
        let s = [at(now, 1, 0), at(now, 1, 100), at(now, 1, 10_000)];
        assert_eq!(View::compute(&s, 3, now), None);
        assert_eq!(View::compute(&s, 2, now).unwrap().agreeing, 2);
    }

    #[test]
    fn no_samples_has_no_view_even_with_quorum_zero() {
        let now = now();
        assert_eq!(View::compute(&[], 0, now), None);
        assert_eq!(View::compute(&[], 1, now), None);
    }

    #[test]
    fn agreement_window_includes_its_ends() {
        let now = now();
        let s = [at(now, 1, 0), at(now, 1, 250)];
        assert_eq!(View::compute(&s, 2, now).unwrap().agreeing, 2);
        let s = [
            Sample {
                at: now,
                offset_ns: 0,
            },
            Sample {
                at: now,
                offset_ns: 250 * MS + 1,
            },
        ];
        assert_eq!(View::compute(&s, 2, now), None);
    }

    #[test]
    fn largest_cluster_wins_over_an_outlier() {
        let now = now();
        let s = [
            at(now, 1, -5000),
            at(now, 1, 100),
            at(now, 1, 200),
            at(now, 1, 300),
            at(now, 1, 5000),
        ];
        let view = View::compute(&s, 3, now).unwrap();
        assert_eq!(
            view,
            View {
                offset_ns: 200 * MS,
                agreeing: 3
            }
        );
    }

    #[test]
    fn overlapping_windows_pick_the_largest() {
        let now = now();
        // {0, 200} and {200, 400, 450} both fit 250 ms; the second is larger.
        let s = [
            at(now, 1, 0),
            at(now, 1, 200),
            at(now, 1, 400),
            at(now, 1, 450),
        ];
        let view = View::compute(&s, 2, now).unwrap();
        assert_eq!(
            view,
            View {
                offset_ns: 400 * MS,
                agreeing: 3
            }
        );
    }

    #[test]
    fn equal_windows_pick_the_tightest_then_the_lowest() {
        let now = now();
        let s = [
            at(now, 1, 0),
            at(now, 1, 240),
            at(now, 1, 1000),
            at(now, 1, 1100),
        ];
        assert_eq!(View::compute(&s, 2, now).unwrap().offset_ns, 1050 * MS);
        let s = [
            at(now, 1, 0),
            at(now, 1, 100),
            at(now, 1, 1000),
            at(now, 1, 1100),
        ];
        assert_eq!(View::compute(&s, 2, now).unwrap().offset_ns, 50 * MS);
    }

    #[test]
    fn stale_samples_do_not_count() {
        let now = now();
        let max = SAMPLE_MAX_AGE.as_secs();
        let s = [at(now, max, 0), at(now, max + 1, 0), at(now, 1, 0)];
        assert_eq!(View::compute(&s, 2, now).unwrap().agreeing, 2);
        assert_eq!(View::compute(&s, 3, now), None);
    }

    #[test]
    fn samples_from_the_future_count() {
        let now = now();
        let s = [Sample {
            at: now + Duration::from_secs(5),
            offset_ns: 0,
        }];
        assert_eq!(View::compute(&s, 1, now).unwrap().agreeing, 1);
    }

    #[test]
    fn extreme_offsets_do_not_overflow() {
        let now = now();
        let s = [
            Sample {
                at: now,
                offset_ns: i64::MIN,
            },
            Sample {
                at: now,
                offset_ns: i64::MAX,
            },
            Sample {
                at: now,
                offset_ns: i64::MAX - 1,
            },
        ];
        let view = View::compute(&s, 2, now).unwrap();
        assert_eq!(
            view,
            View {
                offset_ns: i64::MAX - 1,
                agreeing: 2
            }
        );
    }

    #[test]
    fn samples_keep_the_latest_per_server() {
        let now = now();
        let mut samples = Samples::new(3);
        samples.record(0, at(now, 5, 1000));
        samples.record(0, at(now, 1, 10));
        samples.record(1, at(now, 2, 20));
        assert_eq!(
            samples.view(2, now),
            Some(View {
                offset_ns: 15 * MS,
                agreeing: 2
            })
        );
        assert_eq!(samples.view(3, now), None);
    }

    #[test]
    fn health_with_quorum() {
        let now = now();
        let s = [at(now, 512, -4), at(now, 600, -3), at(now, 700, -6)];
        let h = health(&s, 3, now);
        assert_eq!(
            h,
            NtsHealth {
                quorum: true,
                agreeing: 3,
                os_clock_offset_ms: Some(-4),
                last_sample_age_s: Some(512),
                rejected_replies: 0,
            }
        );
    }

    #[test]
    fn health_without_quorum_still_counts() {
        let now = now();
        let s = [at(now, 30, 0), at(now, 10_000 - 1, 0)];
        let h = health(&s, 2, now);
        assert_eq!(
            h,
            NtsHealth {
                quorum: false,
                agreeing: 1,
                os_clock_offset_ms: None,
                last_sample_age_s: Some(30),
                rejected_replies: 0,
            }
        );
    }

    #[test]
    fn health_before_any_sample() {
        let h = Samples::new(3).health(2, now());
        assert_eq!(
            h,
            NtsHealth {
                quorum: false,
                agreeing: 0,
                os_clock_offset_ms: None,
                last_sample_age_s: None,
                rejected_replies: 0,
            }
        );
    }

    #[test]
    fn health_sums_each_servers_latest_rejected_total() {
        let mut samples = Samples::new(3);
        samples.record_rejected(0, 2);
        samples.record_rejected(2, 1);
        samples.record_rejected(0, 5);
        assert_eq!(samples.health(2, now()).rejected_replies, 6);
        samples.record_rejected(1, u64::MAX);
        assert_eq!(samples.health(2, now()).rejected_replies, u64::MAX);
    }

    #[test]
    fn health_rounds_to_the_nearest_millisecond() {
        let now = now();
        let one = |ns| {
            health(
                &[Sample {
                    at: now,
                    offset_ns: ns,
                }],
                1,
                now,
            )
            .os_clock_offset_ms
        };
        assert_eq!(one(1_499_999), Some(1));
        assert_eq!(one(1_500_000), Some(2));
        assert_eq!(one(-1_499_999), Some(-1));
        assert_eq!(one(-1_500_001), Some(-2));
    }

    #[test]
    fn poll_interval_spans_ten_percent_either_side() {
        assert_eq!(poll_interval([0; 4]), NTS_POLL * 9 / 10);
        assert_eq!(poll_interval([0xff; 4]), NTS_POLL * 11 / 10);
        let mid = poll_interval(0x8000_0000_u32.to_le_bytes());
        assert!(mid.abs_diff(NTS_POLL) < Duration::from_millis(1));
    }
}
