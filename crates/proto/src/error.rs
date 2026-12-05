//! Error codes (spec §12.2).

/// Stable protocol error codes, mapped by bindings to HTTP statuses and close codes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ErrorCode {
    /// `bad_request`: a malformed request, envelope or binding framing.
    BadRequest,
    /// `unauthorized`: the room credential or proof failed verification, or the
    /// authorization expired.
    Unauthorized,
    /// `clock_skew`: the request's timestamp is outside the window (spec §9).
    ClockSkew,
    /// `admission_required`: no acceptable admission credential for the
    /// operation (spec §7.3).
    AdmissionRequired,
    /// `admission_rejected`: the admission credential failed verification.
    AdmissionRejected,
    /// `forbidden`: a permission is missing, the envelope's role does not match,
    /// or a ticket scope is refused.
    Forbidden,
    /// `not_found`: an unknown path or room security scheme, or Admit not offered.
    NotFound,
    /// `too_large`: a body, credential or ciphertext over the limit.
    TooLarge,
    /// `plaintext_suspected`: the ciphertext failed the conformance test
    /// (spec §11.6).
    PlaintextSuspected,
    /// `rate_limited`: a host limit was exceeded (spec §16).
    RateLimited,
    /// `internal`: the relay failed.
    Internal,
    /// `admission_unavailable`: a third party Admit needs is unreachable or
    /// failing.
    AdmissionUnavailable,
    /// `unavailable`: the relay is shutting down, overloaded or over its
    /// allowance; the same request may succeed later.
    Unavailable,
    /// `session_expired`: the connection reached its `expires_at` (spec §15).
    SessionExpired,
    /// `slow_consumer`: the client is not reading deliveries.
    SlowConsumer,
}

impl ErrorCode {
    /// Every code, in the order of the table in spec §12.2.
    pub const ALL: [ErrorCode; 15] = [
        ErrorCode::BadRequest,
        ErrorCode::Unauthorized,
        ErrorCode::ClockSkew,
        ErrorCode::AdmissionRequired,
        ErrorCode::AdmissionRejected,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::TooLarge,
        ErrorCode::PlaintextSuspected,
        ErrorCode::RateLimited,
        ErrorCode::Internal,
        ErrorCode::AdmissionUnavailable,
        ErrorCode::Unavailable,
        ErrorCode::SessionExpired,
        ErrorCode::SlowConsumer,
    ];

    /// The code's name on the wire, such as `"bad_request"`.
    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::ClockSkew => "clock_skew",
            ErrorCode::AdmissionRequired => "admission_required",
            ErrorCode::AdmissionRejected => "admission_rejected",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::NotFound => "not_found",
            ErrorCode::TooLarge => "too_large",
            ErrorCode::PlaintextSuspected => "plaintext_suspected",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::Internal => "internal",
            ErrorCode::AdmissionUnavailable => "admission_unavailable",
            ErrorCode::Unavailable => "unavailable",
            ErrorCode::SessionExpired => "session_expired",
            ErrorCode::SlowConsumer => "slow_consumer",
        }
    }

    /// HTTP status, where the code can occur on an HTTP response.
    pub fn http_status(self) -> Option<u16> {
        Some(match self {
            ErrorCode::BadRequest => 400,
            ErrorCode::Unauthorized | ErrorCode::ClockSkew => 401,
            ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected => 402,
            ErrorCode::Forbidden => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::TooLarge => 413,
            ErrorCode::PlaintextSuspected => 422,
            ErrorCode::RateLimited => 429,
            ErrorCode::Internal => 500,
            ErrorCode::AdmissionUnavailable => 502,
            ErrorCode::Unavailable => 503,
            ErrorCode::SessionExpired | ErrorCode::SlowConsumer => return None,
        })
    }

    /// WebSocket close code / WebTransport application error code.
    pub fn close_code(self) -> u16 {
        match self {
            ErrorCode::BadRequest => 4400,
            ErrorCode::Unauthorized => 4401,
            ErrorCode::ClockSkew => 4408,
            ErrorCode::AdmissionRequired => 4402,
            ErrorCode::AdmissionRejected => 4412,
            ErrorCode::Forbidden => 4403,
            ErrorCode::NotFound => 4404,
            ErrorCode::TooLarge => 4413,
            ErrorCode::PlaintextSuspected => 4422,
            ErrorCode::RateLimited => 4429,
            ErrorCode::Internal => 4500,
            ErrorCode::AdmissionUnavailable => 4502,
            ErrorCode::Unavailable => 4503,
            ErrorCode::SessionExpired => 4001,
            ErrorCode::SlowConsumer => 4002,
        }
    }

    /// The code with this close code, if any.
    pub fn from_close_code(code: u64) -> Option<ErrorCode> {
        ErrorCode::ALL.into_iter().find(|c| u64::from(c.close_code()) == code)
    }

    /// The code with this name, if any.
    pub fn from_name(name: &str) -> Option<ErrorCode> {
        ErrorCode::ALL.into_iter().find(|c| c.name() == name)
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_roundtrip() {
        for c in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_close_code(u64::from(c.close_code())), Some(c));
            assert_eq!(ErrorCode::from_name(c.name()), Some(c));
        }
    }
}
