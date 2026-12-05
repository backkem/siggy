//! The doorbell's admission policy and info (specs/doorbell-relay.md §5.1, §6).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::admission::{Offer, ageless_offers_from_value, offers_from_value, offers_to_value};
use crate::cbor::{self, DecodeError, Fields, Value};

/// `DoorbellPolicy = [listen, ring]` (specs/doorbell-relay.md §5.1).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DoorbellPolicy {
    /// Inline alternatives for Listen; `max_connection_age` is the Listen age.
    pub listen: Vec<Offer>,
    /// Inline alternatives for Ring; `max_connection_age` is null.
    pub ring: Vec<Offer>,
}

impl DoorbellPolicy {
    /// The CBOR value `[listen, ring]`.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![offers_to_value(&self.listen), offers_to_value(&self.ring)])
    }

    /// Decodes from a CBOR value, checking its shape.
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 2, "DoorbellPolicy")?;
        Ok(DoorbellPolicy { listen: offers_from_value(f.next()?)?, ring: ageless_offers_from_value(f.next()?, "DoorbellPolicy.ring")? })
    }
}

/// The protocol names `DoorbellInfo.protocols` uses (specs/doorbell-relay.md §6).
pub const PROTOCOL_SIGNALLER: &str = "signaller";
/// See [`PROTOCOL_SIGNALLER`].
pub const PROTOCOL_DOORBELL: &str = "doorbell";

/// `DoorbellInfo` (specs/doorbell-relay.md §6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DoorbellInfo {
    /// What the deployment serves: `"signaller"` and/or `"doorbell"`, in
    /// that order. Names a client does not know are kept and ignored.
    pub protocols: Vec<String>,
    /// The default Listen age, seconds (at least 300).
    pub max_listen_age: u64,
    /// Rings per minute per room and sender role; 0 = not enforced.
    pub ring_rate: u64,
    /// The doorbell's admission policy.
    pub policy: DoorbellPolicy,
}

impl DoorbellInfo {
    /// The canonical encoding, with context `"siggy-doorbell-info"` and version 1.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::text("siggy-doorbell-info"),
            Value::Uint(crate::VERSION),
            Value::Array(self.protocols.iter().map(|s| Value::text(s)).collect()),
            Value::Uint(self.max_listen_age),
            Value::Uint(self.ring_rate),
            self.policy.to_value(),
        ]))
    }

    /// Strictly decodes canonical bytes; `protocols` must not be empty.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::versioned(cbor::decode(bytes)?, 6, "siggy-doorbell-info", "DoorbellInfo")?;
        let protocols: Vec<String> = f
            .next()?
            .into_array("DoorbellInfo.protocols")?
            .into_iter()
            .map(|v| v.into_text("DoorbellInfo.protocols"))
            .collect::<Result<_, _>>()?;
        if protocols.is_empty() {
            return Err(DecodeError::Shape("DoorbellInfo.protocols"));
        }
        Ok(DoorbellInfo {
            protocols,
            max_listen_age: f.next()?.into_uint("DoorbellInfo.max_listen_age")?,
            ring_rate: f.next()?.into_uint("DoorbellInfo.ring_rate")?,
            policy: DoorbellPolicy::from_value(f.next()?)?,
        })
    }

    /// Whether the deployment says it serves `protocol`.
    pub fn serves(&self, protocol: &str) -> bool {
        self.protocols.iter().any(|p| p == protocol)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn invalid_policies_are_refused() {
        // doorbell-relay.md §5.1: a ring offer has no age; core §7.2: each
        // scheme once per list, with a valid identifier.
        let pow = |age| Offer { scheme: String::from("pow"), params: vec![0x81, 0x08], max_connection_age: age };
        let info = |policy| DoorbellInfo { protocols: vec![String::from(PROTOCOL_DOORBELL)], max_listen_age: 14_400, ring_rate: 6, policy };
        for policy in [
            DoorbellPolicy { listen: vec![], ring: vec![pow(Some(60))] },
            DoorbellPolicy { listen: vec![pow(Some(3600)), pow(None)], ring: vec![] },
            DoorbellPolicy { listen: vec![Offer { scheme: String::from("POW"), ..pow(None) }], ring: vec![] },
        ] {
            assert!(DoorbellInfo::decode(&info(policy).encode()).is_err());
        }
        let ok = info(DoorbellPolicy { listen: vec![pow(Some(3600))], ring: vec![pow(None)] });
        assert_eq!(DoorbellInfo::decode(&ok.encode()).unwrap(), ok);
    }

    #[test]
    fn roundtrip_and_strictness() {
        let i = DoorbellInfo {
            protocols: vec![String::from(PROTOCOL_SIGNALLER), String::from(PROTOCOL_DOORBELL)],
            max_listen_age: 14_400,
            ring_rate: 6,
            policy: DoorbellPolicy {
                listen: vec![Offer { scheme: String::from("pow"), params: vec![0x81, 0x08], max_connection_age: Some(3600) }],
                ring: vec![],
            },
        };
        let bytes = i.encode();
        assert_eq!(DoorbellInfo::decode(&bytes).unwrap(), i);
        assert!(i.serves("doorbell") && i.serves("signaller") && !i.serves("other"));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(DoorbellInfo::decode(&trailing).is_err());
        let none = DoorbellInfo { protocols: vec![], ..i };
        assert!(DoorbellInfo::decode(&none.encode()).is_err());
    }
}
