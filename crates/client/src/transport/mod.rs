//! The relay transport port (spec §12; docs/implementation.md §4, §5 `RelayTransport`).
//!
//! A transport carries the core's logical operations over one binding's wire
//! (spec §12.4). It speaks [`LogicalRequest`] and [`RelayEvent`] to the
//! driver and uses `siggy-binding` codecs on the wire, so client and relay
//! share one encoder and decoder (docs/implementation.md §4).
//!
//! - `ws` (feature `ws`): HTTPS + WebSocket (specs/binding-https-ws.md).
//! - `wt` (feature `webtransport`): WebTransport (specs/binding-webtransport.md).
//!
//! Neither transport ever puts request authentication in a URL (spec §3.2).

use core::fmt;

use futures::future::BoxFuture;
use siggy_proto::{ErrorCode, Info, LogicalRequest, Offer, RelayEvent, UnixTime};

pub mod seam;
#[cfg(feature = "ws")]
pub mod ws;
#[cfg(feature = "webtransport")]
pub mod wt;

/// Why a transport operation failed.
///
/// `Display` never includes request authentication or envelope bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// The relay answered with an error code (spec §12.2). `offers` carries
    /// the `AdmissionChallenge` offers where the binding returns them
    /// (spec §12.2, binding-https-ws.md §7), else it is empty.
    Relay {
        /// The error code.
        code: ErrorCode,
        /// Offers of the failed operation, for admission errors.
        offers: Vec<Offer>,
    },
    /// The base URL is unusable (wrong scheme, plain HTTP not allowed, …).
    InvalidUrl(String),
    /// TLS configuration or handshake failure.
    Tls(String),
    /// Network failure.
    Io(String),
    /// The relay's reply violated the binding (spec §12.4).
    Protocol(String),
    /// The request was refused before it was sent, because the binding
    /// forbids it: for example a `bearer` admission credential in the
    /// `siggy.auth.` subprotocol (binding-https-ws.md §2). The relay would
    /// answer `bad_request`, and [`TransportError::code`] says so.
    Refused(&'static str),
    /// The connection is closed.
    Closed,
}

impl TransportError {
    /// A relay error without offers.
    pub fn relay(code: ErrorCode) -> Self {
        TransportError::Relay { code, offers: Vec::new() }
    }

    /// The relay's error code, if the relay produced one, or `bad_request`
    /// for a request refused before sending, which the relay would refuse
    /// with that code.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            TransportError::Relay { code, .. } => Some(*code),
            TransportError::Refused(_) => Some(ErrorCode::BadRequest),
            _ => None,
        }
    }

    /// Whether this is a connection failure (spec §13): a failure to reach
    /// the relay, or to complete the binding's handshake, without an error
    /// code from the relay. After one, a client tries the next hint of the
    /// same deployment; after an error code it does not.
    pub fn is_connection_failure(&self) -> bool {
        self.code().is_none()
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Relay { code, .. } => write!(f, "relay error: {}", code.name()),
            TransportError::InvalidUrl(m) => write!(f, "invalid relay URL: {m}"),
            TransportError::Tls(m) => write!(f, "TLS: {m}"),
            TransportError::Io(m) => write!(f, "network: {m}"),
            TransportError::Protocol(m) => write!(f, "binding violation: {m}"),
            TransportError::Refused(m) => write!(f, "refused before sending: {m}"),
            TransportError::Closed => f.write_str("connection closed"),
        }
    }
}

impl std::error::Error for TransportError {}

/// One relay deployment over one binding (spec §12.1, §12.4).
pub trait RelayTransport: Send + Sync + fmt::Debug {
    /// What this transport declares (specs/transports.md §3, §4). The default
    /// is a binding whose Send needs no Connect of its own.
    fn capabilities(&self) -> seam::Capabilities {
        seam::Capabilities::signaller(false)
    }

    /// Info (spec §12.3). Relays may omit it; they answer `not_found`.
    fn info(&self) -> BoxFuture<'_, Result<Info, TransportError>>;

    /// Connect (spec §12.1): `request` is a Connect request built by
    /// [`crate::request`]. Resolves once the relay accepted the request; the
    /// connection then yields `Subscribed` and `Deliver` events.
    fn connect(&self, request: LogicalRequest) -> BoxFuture<'_, Result<Box<dyn RelayConnection>, TransportError>>;

    /// The relay's clock, where the binding exposes it (spec §9; the HTTPS +
    /// WebSocket binding's `Date` header, binding-https-ws.md §8). A
    /// diagnostic only: nothing may adjust timestamps from it. `None` when
    /// the binding carries no clock (WebTransport) or the relay is
    /// unreachable.
    fn relay_time(&self) -> BoxFuture<'_, Option<UnixTime>> {
        Box::pin(async { None })
    }
}

/// Parses an HTTP date in the IMF-fixdate form every sender generates
/// (RFC 9110 §5.6.7), for example `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn parse_http_date(text: &str) -> Option<UnixTime> {
    let mut parts = text.split_ascii_whitespace();
    let day_name = parts.next()?;
    if day_name.len() != 4 || !day_name.ends_with(',') {
        return None;
    }
    let day: u64 = parse_digits(parts.next()?, 2)?;
    let name = parts.next()?;
    let month =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == name)? as u64 + 1;
    let year: u64 = parse_digits(parts.next()?, 4)?;
    let mut hms = parts.next()?.split(':');
    let (h, m, sec) = (parse_digits(hms.next()?, 2)?, parse_digits(hms.next()?, 2)?, parse_digits(hms.next()?, 2)?);
    if hms.next().is_some() || parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    if !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 || year < 1970 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm), proleptic Gregorian.
    let (y, mo) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * mo + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(days * 86_400 + h * 3_600 + m * 60 + sec)
}

fn parse_digits(s: &str, n: usize) -> Option<u64> {
    if s.len() != n || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// An established Connect (spec §12.1).
pub trait RelayConnection: Send + fmt::Debug {
    /// The next event: `Subscribed` once, then `Deliver`s, then at most one
    /// `Closing` (spec §12.1). `None` when the connection ended without a
    /// code. Cancel-safe.
    fn next_event(&mut self) -> BoxFuture<'_, Option<RelayEvent>>;

    /// Send (spec §12.1): `request` is a Send request built by
    /// [`crate::request`]. Returns the relay's `message_id` (spec §9). The
    /// future does not borrow the connection, so sends run concurrently with
    /// [`RelayConnection::next_event`].
    fn send(&self, request: LogicalRequest) -> BoxFuture<'static, Result<String, TransportError>>;

    /// Closes the connection normally.
    fn close(&mut self) -> BoxFuture<'_, ()>;
}

/// Maps a close code (spec §12.2) to the event ending a connection: `None`
/// for a normal close (1000 on WebSocket, 0 on WebTransport).
pub fn closing_event(close_code: u64) -> Option<RelayEvent> {
    match close_code {
        0 | 1000 => None,
        c => Some(RelayEvent::Closing(ErrorCode::from_close_code(c).unwrap_or(ErrorCode::Internal))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_codes() {
        assert_eq!(closing_event(1000), None);
        assert_eq!(closing_event(0), None);
        assert_eq!(closing_event(4001), Some(RelayEvent::Closing(ErrorCode::SessionExpired)));
        assert_eq!(closing_event(4408), Some(RelayEvent::Closing(ErrorCode::ClockSkew)));
        assert_eq!(closing_event(1006), Some(RelayEvent::Closing(ErrorCode::Internal)));
        for code in ErrorCode::ALL {
            assert_eq!(closing_event(u64::from(code.close_code())), Some(RelayEvent::Closing(code)));
        }
    }

    #[test]
    fn http_dates() {
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 GMT"), Some(1_700_000_000));
        assert_eq!(parse_http_date("Tue, 29 Feb 2028 12:00:00 GMT"), Some(1_835_438_400));
        for bad in [
            "",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Xyz 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:49:37 GMT",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT extra",
            "Sun, 06 Nov 1969 08:49:37 GMT",
        ] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn connection_failures_have_no_code() {
        assert!(TransportError::Io("refused".into()).is_connection_failure());
        assert!(TransportError::Tls("handshake".into()).is_connection_failure());
        assert!(TransportError::Closed.is_connection_failure());
        assert!(!TransportError::relay(ErrorCode::Unauthorized).is_connection_failure());
        assert!(!TransportError::relay(ErrorCode::ClockSkew).is_connection_failure());
    }

    #[test]
    fn errors_display_no_secrets() {
        let e = TransportError::relay(ErrorCode::AdmissionRequired);
        assert_eq!(e.code(), Some(ErrorCode::AdmissionRequired));
        assert_eq!(e.to_string(), "relay error: admission_required");
        assert_eq!(TransportError::Closed.code(), None);
        for e in [
            TransportError::InvalidUrl("x".into()),
            TransportError::Tls("x".into()),
            TransportError::Io("x".into()),
            TransportError::Protocol("x".into()),
            TransportError::Refused("x"),
            TransportError::Closed,
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert_eq!(TransportError::Refused("x").code(), Some(ErrorCode::BadRequest));
    }
}
