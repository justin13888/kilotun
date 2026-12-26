//! One NTS server's client.
//!
//! ntp-proto keeps an NTS session's cookies and keys private to itself, so the poll runs through
//! its `NtpSource` state machine: that builds the authenticated request, checks the response
//! (unique identifier, origin timestamp, authentication, kiss codes) and stores fresh cookies.
//! `NtpSource` reports a measurement only through a clock controller, so [`Observer`] is one that
//! steers nothing and hands each measurement back; [`ReadOnlyClock`] refuses every change.

use std::{
    borrow::Cow,
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ntp_proto::{
    KeyExchangeClient, Measurement, NtpClock, NtpDuration, NtpInstant, NtpLeapIndicator, NtpSource,
    NtpSourceAction, NtpTimestamp, NtsClientConfig, ObservableSourceTimedata, PollInterval,
    ProtocolVersion, SourceConfig, SourceController, SourceNtsData, StateUpdate,
    SynchronizationConfig, System, SystemAction, TimeSyncController,
};
use tokio::net::{TcpStream, UdpSocket, lookup_host};

use super::{NtsError, Sample, split_host_port};

/// The NTS key exchange's TCP port (RFC 8915).
pub const KE_PORT: u16 = 4460;
/// How long resolving, connecting and the key exchange may each take.
pub const KE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for the NTP response.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Seconds from the NTP era (1900) to the Unix epoch.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
/// The poll exponent sent to the server: 2^10 s, `NTS_POLL`.
const POLL_EXPONENT: u8 = 10;

/// One NTS server, with the NTS session from its last key exchange.
pub struct Source {
    server: String,
    port: u16,
    client: KeyExchangeClient,
    session: Option<Session>,
    rejected: u64,
}

/// What one key exchange gave: the cookies and keys (inside `ntp`) and where to send queries.
struct Session {
    system: System<(), Observer>,
    ntp: NtpSource<Recorder>,
    socket: UdpSocket,
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Source")
            .field("server", &self.server)
            .field("session", &self.session.is_some())
            .finish_non_exhaustive()
    }
}

impl Source {
    /// A client for the NTS server `server`, a DNS name its certificate must match. Nothing is
    /// sent until [`Source::sample`].
    ///
    /// `server` is a DNS name, with `:port` if the key exchange isn't on [`KE_PORT`].
    pub fn new(server: impl Into<String>) -> Result<Self, NtsError> {
        let client = KeyExchangeClient::new(&NtsClientConfig::default())
            .map_err(|e| NtsError::KeyExchange(e.to_string()))?;
        let server = server.into();
        let (host, port) = split_host_port(&server);
        let port = match port {
            Some(port) => port.parse().map_err(|_| {
                NtsError::Connect(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("bad port in `{server}`"),
                ))
            })?,
            None => KE_PORT,
        };
        Ok(Self {
            server: host.to_owned(),
            port,
            client,
            session: None,
            rejected: 0,
        })
    }

    /// The server's DNS name.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// How many NTP replies this source has dropped since it was made because they failed NTS
    /// authentication or validation, or answered no request it sent.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    /// Measures the OS clock against the server once.
    ///
    /// Runs the NTS key exchange first when there is no session, its cookies have run out, or
    /// the last response was an NTS NAK or failed authentication; then sends one authenticated
    /// `NTPv4` request.
    pub async fn sample(&mut self) -> Result<Sample, NtsError> {
        let mut fresh = false;
        let request = loop {
            if self.session.is_none() {
                self.session = Some(self.key_exchange().await?);
                fresh = true;
            }
            let Some(session) = self.session.as_mut() else {
                unreachable!("set above");
            };
            match session.request() {
                Some(request) => break request,
                // Out of cookies, or unreachable for several polls: a new session.
                None if !fresh => self.session = None,
                None => return Err(NtsError::KeyExchange("no usable cookie".into())),
            }
        };
        let Some(session) = self.session.as_mut() else {
            unreachable!("set above");
        };
        match session.query(&request, &mut self.rejected).await {
            Ok(measurement) => check(&measurement),
            Err(Failure::Retry(e)) => Err(e),
            Err(Failure::Renegotiate(e)) => {
                self.session = None;
                Err(e)
            }
        }
    }

    async fn key_exchange(&self) -> Result<Session, NtsError> {
        let tcp = within(
            KE_TIMEOUT,
            TcpStream::connect((self.server.as_str(), self.port)),
        )
        .await
        .map_err(NtsError::Connect)?;
        let result = tokio::time::timeout(
            KE_TIMEOUT,
            self.client
                .exchange_keys(tcp, self.server.clone(), std::iter::empty::<Cow<'_, str>>()),
        )
        .await
        .map_err(|_| NtsError::KeyExchange("timed out".into()))?
        .map_err(|e| NtsError::KeyExchange(e.to_string()))?;

        let addr = within(
            KE_TIMEOUT,
            lookup_host((result.remote.as_str(), result.port)),
        )
        .await
        .map_err(NtsError::Connect)?
        .next()
        .ok_or_else(|| {
            NtsError::Connect(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} has no address", result.remote),
            ))
        })?;
        let local: SocketAddr = if addr.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local).await.map_err(NtsError::Connect)?;
        socket.connect(addr).await.map_err(NtsError::Connect)?;
        Session::new(socket, addr, result.protocol_version, Some(result.nts))
    }
}

/// Why a query gave no measurement, and whether the session is still good.
enum Failure {
    /// Try the same session next time.
    Retry(NtsError),
    /// Run a new key exchange next time.
    Renegotiate(NtsError),
}

impl Session {
    /// A session querying `addr` over `socket`, already connected to it.
    fn new(
        socket: UdpSocket,
        addr: SocketAddr,
        protocol_version: ProtocolVersion,
        nts: Option<Box<SourceNtsData>>,
    ) -> Result<Self, NtsError> {
        let internal = |e: ReadOnly| NtsError::Query(e.to_string());
        let mut system = System::new(
            ReadOnlyClock,
            SynchronizationConfig::default(),
            (),
            Arc::new([]),
        )
        .map_err(internal)?;
        let (ntp, _) = system
            .create_ntp_source((), SourceConfig::default(), addr, protocol_version, nts)
            .map_err(internal)?;
        Ok(Self {
            system,
            ntp,
            socket,
        })
    }

    /// The next request, or `None` when the session needs replacing.
    fn request(&mut self) -> Option<Vec<u8>> {
        let mut request = None;
        for action in self.ntp.handle_timer() {
            match action {
                NtpSourceAction::Send(packet) => request = Some(packet),
                NtpSourceAction::Reset | NtpSourceAction::Demobilize => return None,
                NtpSourceAction::UpdateSystem(_) | NtpSourceAction::SetTimer(_) => {}
            }
        }
        request
    }

    /// Sends `request` and waits for its measurement, adding each reply it drops to `rejected`.
    async fn query(
        &mut self,
        request: &[u8],
        rejected: &mut u64,
    ) -> Result<Measurement<NtpDuration>, Failure> {
        let retry = |m: String| Failure::Retry(NtsError::Query(m));
        let send_time = ntp_now();
        self.socket
            .send(request)
            .await
            .map_err(|e| retry(format!("sending: {e}")))?;

        let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
        let mut buf = [0u8; 2048];
        // Replies dropped during this query, for the timeout's message.
        let mut dropped = 0u64;
        loop {
            let n = match tokio::time::timeout_at(deadline, self.socket.recv(&mut buf)).await {
                Err(_) => return Err(retry(timed_out(dropped))),
                Ok(Err(e)) => return Err(retry(format!("receiving: {e}"))),
                Ok(Ok(n)) => n,
            };
            let recv_time = ntp_now();
            let response = &buf[..n];

            let mut measurement = None;
            for action in
                self.ntp
                    .handle_incoming(response, NtpInstant::now(), send_time, recv_time)
            {
                match action {
                    NtpSourceAction::UpdateSystem(update) => {
                        let actions = self
                            .system
                            .handle_source_update((), update)
                            .map_err(|e| Failure::Renegotiate(NtsError::Query(e.to_string())))?;
                        for action in actions {
                            if let SystemAction::UpdateSources(u) = action {
                                measurement = Some(u.message);
                            }
                        }
                    }
                    NtpSourceAction::Demobilize => {
                        return Err(Failure::Renegotiate(NtsError::Query(
                            "server denied service".into(),
                        )));
                    }
                    NtpSourceAction::Reset => {
                        return Err(Failure::Renegotiate(NtsError::Query(
                            "session reset".into(),
                        )));
                    }
                    NtpSourceAction::Send(_) | NtpSourceAction::SetTimer(_) => {}
                }
            }
            if let Some(m) = measurement {
                return Ok(m);
            }
            // Rejected. Anything that doesn't echo this request's random transmit timestamp
            // is someone else's packet: keep waiting.
            match rejection(request, response) {
                Rejection::NotOurs => {
                    dropped += 1;
                    *rejected = rejected.saturating_add(1);
                }
                Rejection::Nak => {
                    return Err(Failure::Renegotiate(NtsError::Query(
                        "NTS NAK: cookie refused".into(),
                    )));
                }
                Rejection::Kiss(code) => return Err(retry(format!("kiss-of-death {code}"))),
                Rejection::Invalid => {
                    *rejected = rejected.saturating_add(1);
                    return Err(Failure::Renegotiate(NtsError::Query(format!(
                        "response at stratum {} failed authentication or validation \
                         (NTP intercepted?)",
                        response[1]
                    ))));
                }
            }
        }
    }
}

/// The error of a query that got no measurement before [`QUERY_TIMEOUT`], having dropped
/// `dropped` replies.
fn timed_out(dropped: u64) -> String {
    match dropped {
        0 => format!("no response in {QUERY_TIMEOUT:?}"),
        1 => format!(
            "no valid response in {QUERY_TIMEOUT:?}: 1 reply failed authentication or matched \
             no request (NTP intercepted?)"
        ),
        n => format!(
            "no valid response in {QUERY_TIMEOUT:?}: {n} replies failed authentication or \
             matched no request (NTP intercepted?)"
        ),
    }
}

/// What a response ntp-proto rejected was.
#[derive(Debug, PartialEq, Eq)]
enum Rejection {
    /// Not a response to this request.
    NotOurs,
    /// An NTS NAK: the server can't use the cookie.
    Nak,
    /// Another kiss-of-death, with its code.
    Kiss(String),
    /// A response that failed authentication or another check.
    Invalid,
}

/// Classifies `response` to `NTPv4` `request` from its unauthenticated header alone.
fn rejection(request: &[u8], response: &[u8]) -> Rejection {
    // Header fields: stratum at 1, reference ID 12..16, origin 24..32, transmit 40..48.
    if request.len() < 48 || response.len() < 48 || response[24..32] != request[40..48] {
        return Rejection::NotOurs;
    }
    if response[1] != 0 {
        return Rejection::Invalid;
    }
    let code = &response[12..16];
    if code == b"NTSN" {
        Rejection::Nak
    } else if code.iter().all(u8::is_ascii_alphanumeric) {
        Rejection::Kiss(String::from_utf8_lossy(code).into_owned())
    } else {
        Rejection::Kiss(format!(
            "{:02x}{:02x}{:02x}{:02x}",
            code[0], code[1], code[2], code[3]
        ))
    }
}

/// Turns an accepted measurement into a sample, if the server claims to be synchronized.
fn check(m: &Measurement<NtpDuration>) -> Result<Sample, NtsError> {
    if !(1..=15).contains(&m.stratum) {
        return Err(NtsError::Query(format!("server at stratum {}", m.stratum)));
    }
    if matches!(
        m.leap,
        NtpLeapIndicator::Unknown | NtpLeapIndicator::Unsynchronized
    ) {
        return Err(NtsError::Query("server unsynchronized".into()));
    }
    Ok(Sample {
        at: Instant::now(),
        // ntp-proto's offset is the server minus the local clock.
        offset_ns: -nanos(m.offset),
    })
}

fn nanos(d: NtpDuration) -> i64 {
    let (s, ns) = d.as_seconds_nanos();
    i64::from(s) * 1_000_000_000 + i64::from(ns)
}

/// The OS clock now, as an NTP timestamp.
fn ntp_now() -> NtpTimestamp {
    ntp_timestamp(SystemTime::now())
}

#[expect(clippy::cast_possible_truncation, reason = "NTP eras wrap at 2^32 s")]
fn ntp_timestamp(t: SystemTime) -> NtpTimestamp {
    let (secs, nanos) = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (NTP_UNIX_OFFSET.wrapping_add(d.as_secs()), d.subsec_nanos()),
        Err(e) => {
            // Before 1970: count back from the epoch, borrowing a second for the nanoseconds.
            let d = e.duration();
            let back = NTP_UNIX_OFFSET.wrapping_sub(d.as_secs());
            match d.subsec_nanos() {
                0 => (back, 0),
                n => (back.wrapping_sub(1), 1_000_000_000 - n),
            }
        }
    };
    NtpTimestamp::from_seconds_nanos_since_ntp_era(secs as u32, nanos)
}

/// `fut` with a deadline, its timeout an I/O error.
async fn within<T>(limit: Duration, fut: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(limit, fut)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// The error of every [`ReadOnlyClock`] change.
#[derive(Debug, thiserror::Error)]
#[error("the NTS view never steers the OS clock")]
struct ReadOnly;

/// The OS clock, which only reads.
#[derive(Clone, Copy, Debug)]
struct ReadOnlyClock;

impl NtpClock for ReadOnlyClock {
    type Error = ReadOnly;

    fn now(&self) -> Result<NtpTimestamp, ReadOnly> {
        Ok(ntp_now())
    }

    fn set_frequency(&self, _: f64) -> Result<NtpTimestamp, ReadOnly> {
        Err(ReadOnly)
    }

    fn get_frequency(&self) -> Result<f64, ReadOnly> {
        Err(ReadOnly)
    }

    fn step_clock(&self, _: NtpDuration) -> Result<NtpTimestamp, ReadOnly> {
        Err(ReadOnly)
    }

    fn disable_ntp_algorithm(&self) -> Result<(), ReadOnly> {
        Err(ReadOnly)
    }

    fn error_estimate_update(&self, _: NtpDuration, _: NtpDuration) -> Result<(), ReadOnly> {
        Err(ReadOnly)
    }

    fn status_update(&self, _: NtpLeapIndicator) -> Result<(), ReadOnly> {
        Err(ReadOnly)
    }
}

/// A clock controller that steers nothing and passes each measurement back out.
struct Observer;

impl TimeSyncController for Observer {
    type Clock = ReadOnlyClock;
    type SourceId = ();
    type AlgorithmConfig = ();
    type ControllerMessage = Measurement<NtpDuration>;
    type SourceMessage = Measurement<NtpDuration>;
    type NtpSourceController = Recorder;
    type OneWaySourceController = Unused;

    fn new(_: ReadOnlyClock, _: SynchronizationConfig, (): ()) -> Result<Self, ReadOnly> {
        Ok(Self)
    }

    fn take_control(&mut self) -> Result<(), ReadOnly> {
        Ok(())
    }

    fn add_source(&mut self, (): (), _: SourceConfig) -> Recorder {
        Recorder
    }

    fn add_one_way_source(
        &mut self,
        (): (),
        _: SourceConfig,
        _: f64,
        _: f64,
        _: Option<f64>,
    ) -> Unused {
        Unused
    }

    fn remove_source(&mut self, (): ()) {}

    fn source_update(&mut self, (): (), _: bool) {}

    fn source_message(
        &mut self,
        (): (),
        message: Measurement<NtpDuration>,
    ) -> StateUpdate<(), Measurement<NtpDuration>> {
        StateUpdate {
            source_message: Some(message),
            ..StateUpdate::default()
        }
    }

    fn time_update(&mut self) -> StateUpdate<(), Measurement<NtpDuration>> {
        StateUpdate::default()
    }
}

/// The NTP source's side of [`Observer`].
struct Recorder;

impl SourceController for Recorder {
    type ControllerMessage = Measurement<NtpDuration>;
    type SourceMessage = Measurement<NtpDuration>;
    type MeasurementDelay = NtpDuration;

    fn handle_message(&mut self, _: Measurement<NtpDuration>) {}

    fn handle_measurement(
        &mut self,
        measurement: Measurement<NtpDuration>,
    ) -> Option<Measurement<NtpDuration>> {
        Some(measurement)
    }

    fn desired_poll_interval(&self) -> PollInterval {
        PollInterval::from_byte(POLL_EXPONENT)
    }

    fn observe(&self) -> ObservableSourceTimedata {
        ObservableSourceTimedata::default()
    }
}

/// [`Observer`] never makes a one-way source; the trait needs the type.
struct Unused;

impl SourceController for Unused {
    type ControllerMessage = Measurement<NtpDuration>;
    type SourceMessage = Measurement<NtpDuration>;
    type MeasurementDelay = ();

    fn handle_message(&mut self, _: Measurement<NtpDuration>) {}

    fn handle_measurement(&mut self, _: Measurement<()>) -> Option<Measurement<NtpDuration>> {
        None
    }

    fn desired_poll_interval(&self) -> PollInterval {
        PollInterval::from_byte(POLL_EXPONENT)
    }

    fn observe(&self) -> ObservableSourceTimedata {
        ObservableSourceTimedata::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(origin: [u8; 8], stratum: u8, refid: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0b0010_0100; // NTPv4, server
        p[1] = stratum;
        p[12..16].copy_from_slice(&refid);
        p[24..32].copy_from_slice(&origin);
        p
    }

    fn request(transmit: [u8; 8]) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0b0010_0011; // NTPv4, client
        p[40..48].copy_from_slice(&transmit);
        p
    }

    #[test]
    fn new_reads_the_port_and_refuses_a_bad_one() {
        let named = |server: &str| Source::new(server).map(|s| (s.server, s.port));
        assert_eq!(named("a.example").unwrap(), ("a.example".into(), KE_PORT));
        assert_eq!(named("a.example:123").unwrap(), ("a.example".into(), 123));
        for bad in ["a.example:", "a.example:nts", "a.example:65536"] {
            assert!(matches!(named(bad), Err(NtsError::Connect(_))), "{bad}");
        }
    }

    #[test]
    fn rejection_ignores_other_requests_packets() {
        let req = request([1; 8]);
        assert_eq!(
            rejection(&req, &header([2; 8], 0, *b"NTSN")),
            Rejection::NotOurs
        );
        assert_eq!(rejection(&req, &[0; 20]), Rejection::NotOurs);
    }

    #[test]
    fn rejection_reads_kiss_codes() {
        let req = request([7; 8]);
        assert_eq!(
            rejection(&req, &header([7; 8], 0, *b"NTSN")),
            Rejection::Nak
        );
        assert_eq!(
            rejection(&req, &header([7; 8], 0, *b"RATE")),
            Rejection::Kiss("RATE".into())
        );
        assert_eq!(
            rejection(&req, &header([7; 8], 0, [0, 1, 2, 0xff])),
            Rejection::Kiss("000102ff".into())
        );
        assert_eq!(
            rejection(&req, &header([7; 8], 2, *b"GPS\0")),
            Rejection::Invalid
        );
    }

    /// A session without NTS to a local socket standing in for the server, and the request
    /// that session sends first.
    async fn local_session() -> (Session, UdpSocket, Vec<u8>) {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        socket.connect(addr).await.unwrap();
        let mut session = Session::new(socket, addr, ProtocolVersion::V4, None).unwrap();
        let request = session.request().unwrap();
        (session, server, request)
    }

    /// The transmit timestamp at 40..48 of `request`.
    fn transmit(request: &[u8]) -> [u8; 8] {
        request[40..48].try_into().unwrap()
    }

    #[tokio::test]
    async fn replies_to_no_request_are_counted_until_the_timeout() {
        let (mut session, server, request) = local_session().await;
        let mut other = transmit(&request);
        other[7] ^= 1;
        let reply = header(other, 4, *b"GPS\0");
        let answer = tokio::spawn(async move {
            let mut buf = [0; 2048];
            let (_, from) = server.recv_from(&mut buf).await.unwrap();
            for _ in 0..3 {
                server.send_to(&reply, from).await.unwrap();
            }
            server
        });
        let mut rejected = 2;
        let err = match session.query(&request, &mut rejected).await {
            Err(Failure::Retry(e)) => e,
            Err(Failure::Renegotiate(e)) => panic!("renegotiated: {e}"),
            Ok(m) => panic!("measured {m:?}"),
        };
        answer.await.unwrap();
        assert_eq!(rejected, 5);
        assert!(err.to_string().contains("3 replies failed"), "{err}");
    }

    #[tokio::test]
    async fn an_invalid_reply_to_the_request_is_counted_at_once() {
        let (mut session, server, request) = local_session().await;
        // Echoes the request, but at a stratum ntp-proto refuses.
        let reply = header(transmit(&request), 17, *b"GPS\0");
        let answer = tokio::spawn(async move {
            let mut buf = [0; 2048];
            let (_, from) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&reply, from).await.unwrap();
            server
        });
        let mut rejected = 0;
        let started = Instant::now();
        let err = match session.query(&request, &mut rejected).await {
            Err(Failure::Renegotiate(e)) => e,
            Err(Failure::Retry(e)) => panic!("retried: {e}"),
            Ok(m) => panic!("measured {m:?}"),
        };
        answer.await.unwrap();
        assert!(started.elapsed() < QUERY_TIMEOUT);
        assert_eq!(rejected, 1);
        assert!(err.to_string().contains("stratum 17"), "{err}");
    }

    #[test]
    fn a_timeout_tells_dropped_replies_from_none() {
        assert_eq!(timed_out(0), "no response in 5s");
        assert_eq!(
            timed_out(1),
            "no valid response in 5s: 1 reply failed authentication or matched no request \
             (NTP intercepted?)"
        );
        assert_eq!(
            timed_out(3),
            "no valid response in 5s: 3 replies failed authentication or matched no request \
             (NTP intercepted?)"
        );
    }

    #[test]
    fn ntp_timestamps_count_from_1900() {
        let unix_epoch = NtpTimestamp::from_seconds_nanos_since_ntp_era(2_208_988_800, 0);
        assert_eq!(ntp_timestamp(UNIX_EPOCH), unix_epoch);
        let later = ntp_timestamp(UNIX_EPOCH + Duration::new(1, 500_000_000)) - unix_epoch;
        assert_eq!(later.as_seconds_nanos().0, 1);
        assert!(later.as_seconds_nanos().1.abs_diff(500_000_000) < 2);
        let earlier = ntp_timestamp(UNIX_EPOCH - Duration::new(1, 250_000_000)) - unix_epoch;
        assert!(nanos(earlier).abs_diff(-1_250_000_000) < 2);
        // Era 1 begins in 2036 and wraps to 0.
        let era1 = ntp_timestamp(UNIX_EPOCH + Duration::from_secs((1 << 32) - 2_208_988_800));
        assert_eq!(era1, NtpTimestamp::from_seconds_nanos_since_ntp_era(0, 0));
    }

    #[test]
    fn nanos_handles_negative_durations() {
        assert!(nanos(NtpDuration::from_seconds(-1.5)).abs_diff(-1_500_000_000) < 2);
        assert!(nanos(NtpDuration::from_seconds(0.25)).abs_diff(250_000_000) < 2);
    }

    #[tokio::test]
    async fn unresolvable_server_is_a_connect_error() {
        let mut source = Source::new("kilotun-test.invalid").unwrap();
        let err = source.sample().await.unwrap_err();
        assert!(matches!(err, NtsError::Connect(_)), "{err}");
    }

    /// Talks to a real NTS server: `cargo test -p kilotun -- --ignored nts`. Netnod serves NTP
    /// on port 4123, which gets through networks that drop large NTP packets on port 123.
    #[tokio::test]
    #[ignore = "network"]
    #[expect(
        clippy::disallowed_macros,
        reason = "a manual run reports the offset it measured"
    )]
    async fn samples_a_public_nts_server() {
        const SERVER: &str = "nts.netnod.se";
        let mut source = Source::new(SERVER).unwrap();
        let first = source.sample().await.unwrap();
        // The second reuses the session's cookies.
        let second = source.sample().await.unwrap();
        assert!(source.session.is_some());
        println!(
            "{SERVER}: OS clock minus server {} ns, then {} ns",
            first.offset_ns, second.offset_ns
        );
        assert!(first.offset_ns.abs() < 3_600_000_000_000, "{first:?}");
        assert!(first.offset_ns.abs_diff(second.offset_ns) < 250_000_000);
    }

    #[test]
    fn a_server_may_name_its_key_exchange_port() {
        let s = Source::new("nts.example:4461").unwrap();
        assert_eq!((s.server(), s.port), ("nts.example", 4461));
        let s = Source::new("nts.example").unwrap();
        assert_eq!(s.port, KE_PORT);
        assert!(Source::new("nts.example:x").is_err());
    }
}
