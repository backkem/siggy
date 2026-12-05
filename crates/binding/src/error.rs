//! The error type shared by both binding codecs.

use core::fmt;

use siggy_proto::{DecodeError, ErrorCode};

/// Why a binding codec rejected its input.
///
/// Every variant maps onto a core error code through [`BindingError::code`]
/// (spec §12.2): oversized input is `too_large`, everything else is
/// `bad_request` ("malformed request, envelope or binding framing").
///
/// The `Display` output never contains the rejected input, so it is safe to
/// log (binding-https-ws.md §2: auth values must not be logged).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BindingError {
    /// An auth value, frame or message exceeded its binding size limit
    /// (binding-https-ws.md §9, binding-webtransport.md §6).
    TooLarge,
    /// A value was not strict base64url (spec Conventions).
    Base64,
    /// Canonical CBOR decoding failed, or a structure had the wrong shape (spec §5).
    Cbor(DecodeError),
    /// `Sec-WebSocket-Protocol` did not offer `siggy.v1` (binding-https-ws.md §2).
    MissingSubprotocol,
    /// `RequestAuth` was carried more than once (binding-https-ws.md §2).
    DuplicateAuth,
    /// A connect request carried no `RequestAuth` at all (binding-https-ws.md §2, §5).
    MissingAuth,
    /// A WebSocket text control frame was not one of the defined forms
    /// (binding-https-ws.md §5).
    ControlFrame,
    /// Unidirectional-stream framing was malformed (binding-webtransport.md §1).
    Framing,
    /// A field was outside its allowed range, for example a status code that
    /// does not fit `u16`, or a `SendResponse` whose `message_id` presence
    /// contradicts its `code` (binding-webtransport.md §5, §6).
    Field(&'static str),
}

impl BindingError {
    /// The core error code this failure reports (spec §12.2).
    pub fn code(self) -> ErrorCode {
        match self {
            BindingError::TooLarge => ErrorCode::TooLarge,
            _ => ErrorCode::BadRequest,
        }
    }
}

impl From<DecodeError> for BindingError {
    fn from(e: DecodeError) -> Self {
        BindingError::Cbor(e)
    }
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BindingError::TooLarge => f.write_str("value exceeds the binding size limit"),
            BindingError::Base64 => f.write_str("invalid base64url"),
            BindingError::Cbor(e) => write!(f, "invalid CBOR: {e}"),
            BindingError::MissingSubprotocol => f.write_str("subprotocol siggy.v1 not offered"),
            BindingError::DuplicateAuth => f.write_str("RequestAuth carried more than once"),
            BindingError::MissingAuth => f.write_str("RequestAuth missing"),
            BindingError::ControlFrame => f.write_str("invalid control frame"),
            BindingError::Framing => f.write_str("invalid stream framing"),
            BindingError::Field(what) => write!(f, "invalid field: {what}"),
        }
    }
}

impl std::error::Error for BindingError {}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(BindingError::TooLarge.code(), ErrorCode::TooLarge);
        for e in [
            BindingError::Base64,
            BindingError::Cbor(DecodeError::Truncated),
            BindingError::MissingSubprotocol,
            BindingError::DuplicateAuth,
            BindingError::MissingAuth,
            BindingError::ControlFrame,
            BindingError::Framing,
            BindingError::Field("x"),
        ] {
            assert_eq!(e.code(), ErrorCode::BadRequest);
            assert!(!e.to_string().is_empty());
        }
        assert_eq!(BindingError::from(DecodeError::TrailingBytes), BindingError::Cbor(DecodeError::TrailingBytes));
    }
}
