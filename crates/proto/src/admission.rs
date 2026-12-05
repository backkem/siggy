//! Admission wire types (spec §7).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::cbor::{self, DecodeError, Fields, Value};

/// `Admission = [scheme, credential]` (spec §7.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Admission {
    /// `scheme`: the admission scheme identifier (spec §7.7).
    pub scheme: String,
    /// `credential`: scheme-specific bytes.
    pub credential: Vec<u8>,
}

/// Maximum encoded size of an inline `Admission` (spec §7.3).
pub const MAX_ADMISSION: usize = 8192;

impl Admission {
    /// The CBOR value `[scheme, credential]`.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![Value::text(&self.scheme), Value::bytes(&self.credential)])
    }

    /// Decodes from a CBOR value, checking its shape.
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 2, "Admission")?;
        Ok(Admission { scheme: f.next()?.into_text("Admission.scheme")?, credential: f.next()?.into_bytes("Admission.credential")? })
    }
}

/// `Offer = [scheme, params, max_connection_age]` (spec §7.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Offer {
    /// `scheme`: the admission scheme identifier (spec §7.7).
    pub scheme: String,
    /// `params`: scheme-specific, defined by the scheme's document.
    pub params: Vec<u8>,
    /// `max_connection_age`: seconds; null means the default for the list it is in
    /// (spec §7.2).
    pub max_connection_age: Option<u64>,
}

impl Offer {
    /// The CBOR value `[scheme, params, max_connection_age]`.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![Value::text(&self.scheme), Value::bytes(&self.params), self.max_connection_age.map_or(Value::Null, Value::Uint)])
    }

    /// Decodes from a CBOR value, checking its shape.
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 3, "Offer")?;
        Ok(Offer {
            scheme: scheme_id(f.next()?, "Offer.scheme")?,
            params: f.next()?.into_bytes("Offer.params")?,
            max_connection_age: f.next()?.into_option(|v| v.into_uint("Offer.max_connection_age"))?,
        })
    }
}

pub(crate) fn offers_to_value(offers: &[Offer]) -> Value {
    Value::Array(offers.iter().map(Offer::to_value).collect())
}

/// A text that is a scheme identifier, `[a-z0-9-]{1,16}` (spec §3.1, §7.2).
pub(crate) fn scheme_id(v: Value, what: &'static str) -> Result<String, DecodeError> {
    let s = v.into_text(what)?;
    if crate::request::is_valid_scheme_id(&s) { Ok(s) } else { Err(DecodeError::Shape(what)) }
}

/// A list of offers: each scheme at most once (spec §7.2).
pub(crate) fn offers_from_value(v: Value) -> Result<Vec<Offer>, DecodeError> {
    let offers: Vec<Offer> = v.into_array("offers")?.into_iter().map(Offer::from_value).collect::<Result<_, _>>()?;
    for (i, o) in offers.iter().enumerate() {
        if offers[..i].iter().any(|p| p.scheme == o.scheme) {
            return Err(DecodeError::Shape("offers: a scheme twice"));
        }
    }
    Ok(offers)
}

/// A list of offers whose `max_connection_age` MUST be null (spec §7.2:
/// `send` and `admit`; doorbell-relay.md §5.1: `ring`).
pub(crate) fn ageless_offers_from_value(v: Value, what: &'static str) -> Result<Vec<Offer>, DecodeError> {
    let offers = offers_from_value(v)?;
    if offers.iter().any(|o| o.max_connection_age.is_some()) {
        return Err(DecodeError::Shape(what));
    }
    Ok(offers)
}

/// `AdmissionPolicy` (spec §7.2).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AdmissionPolicy {
    /// `connect`: inline alternatives for Connect; empty means none required.
    pub connect: Vec<Offer>,
    /// `send`: inline alternatives for Send; empty means none required.
    pub send: Vec<Offer>,
    /// `admit`: inline alternatives for the Admit request itself; empty means
    /// none required.
    pub admit: Vec<Offer>,
    /// `grants`: alternatives Admit exchanges for a ticket; empty means Admit is
    /// not offered.
    pub grants: Vec<Offer>,
    /// `ticket_ttl`: seconds; the maximum lifetime of a granted ticket.
    pub ticket_ttl: u64,
}

impl AdmissionPolicy {
    /// The CBOR value, in the field order of the CDDL.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            offers_to_value(&self.connect),
            offers_to_value(&self.send),
            offers_to_value(&self.admit),
            offers_to_value(&self.grants),
            Value::Uint(self.ticket_ttl),
        ])
    }

    /// Decodes from a CBOR value, checking its shape.
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 5, "AdmissionPolicy")?;
        Ok(AdmissionPolicy {
            connect: offers_from_value(f.next()?)?,
            send: ageless_offers_from_value(f.next()?, "AdmissionPolicy.send")?,
            admit: ageless_offers_from_value(f.next()?, "AdmissionPolicy.admit")?,
            grants: offers_from_value(f.next()?)?,
            ticket_ttl: f.next()?.into_uint("AdmissionPolicy.ticket_ttl")?,
        })
    }
}

/// `AdmissionChallenge = [code, offers]` (spec §12.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AdmissionChallenge {
    /// `code`: the close code, 4402 (`admission_required`) or 4412
    /// (`admission_rejected`).
    pub code: u64,
    /// `offers`: the policy list for the failed operation, or the grants list for
    /// Admit.
    pub offers: Vec<Offer>,
}

impl AdmissionChallenge {
    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![Value::Uint(self.code), offers_to_value(&self.offers)]))
    }

    /// Strictly decodes canonical bytes (spec §5).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::new(cbor::decode(bytes)?, 2, "AdmissionChallenge")?;
        Ok(AdmissionChallenge { code: f.next()?.into_uint("AdmissionChallenge.code")?, offers: offers_from_value(f.next()?)? })
    }
}
