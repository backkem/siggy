//! `Info` (spec §12.3).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::admission::AdmissionPolicy;
use crate::cbor::{self, DecodeError, Fields, Value};

/// `Info` (spec §12.3): what a relay offers. It is not signed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Info {
    /// `room_schemes`: the room security schemes offered; never empty.
    pub room_schemes: Vec<String>,
    /// `max_ciphertext`: the largest ciphertext accepted, at most 49 152 bytes.
    pub max_ciphertext: u64,
    /// `max_connection_age`: seconds; the default connection age (spec §15).
    pub max_connection_age: u64,
    /// `admission`: the admission policy (spec §7.2).
    pub admission: AdmissionPolicy,
}

impl Info {
    /// The canonical encoding, with context `"siggy-info"` and version 1.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&Value::Array(vec![
            Value::text("siggy-info"),
            Value::Uint(crate::VERSION),
            Value::Array(self.room_schemes.iter().map(|s| Value::text(s)).collect()),
            Value::Uint(self.max_ciphertext),
            Value::Uint(self.max_connection_age),
            self.admission.to_value(),
        ]))
    }

    /// Strictly decodes canonical bytes, refusing what spec §12.3 calls
    /// invalid: a room scheme identifier outside `[a-z0-9-]{1,16}`, one
    /// listed twice, a list without `"pk"`, a `max_ciphertext` above
    /// 49 152, or an invalid policy (spec §7.2).
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut f = Fields::versioned(cbor::decode(bytes)?, 6, "siggy-info", "Info")?;
        let room_schemes: Vec<String> = f
            .next()?
            .into_array("Info.room_schemes")?
            .into_iter()
            .map(|v| crate::admission::scheme_id(v, "Info.room_schemes"))
            .collect::<Result<_, _>>()?;
        let twice = room_schemes.iter().enumerate().any(|(i, s)| room_schemes[..i].contains(s));
        if twice || !room_schemes.iter().any(|s| s == "pk") {
            return Err(DecodeError::Shape("Info.room_schemes"));
        }
        let max_ciphertext = f.next()?.into_uint("Info.max_ciphertext")?;
        if max_ciphertext > crate::MAX_CIPHERTEXT as u64 {
            return Err(DecodeError::Shape("Info.max_ciphertext"));
        }
        Ok(Info {
            room_schemes,
            max_ciphertext,
            max_connection_age: f.next()?.into_uint("Info.max_connection_age")?,
            admission: AdmissionPolicy::from_value(f.next()?)?,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::admission::Offer;

    #[test]
    fn roundtrip() {
        let i = Info {
            room_schemes: vec![String::from("pk"), String::from("x-test")],
            max_ciphertext: 49152,
            max_connection_age: 60,
            admission: AdmissionPolicy {
                connect: vec![Offer { scheme: String::from("pow"), params: vec![0x81, 0x10], max_connection_age: Some(30) }],
                ..Default::default()
            },
        };
        assert_eq!(Info::decode(&i.encode()).unwrap(), i);
    }

    fn info() -> Info {
        Info {
            room_schemes: vec![String::from("pk")],
            max_ciphertext: 49152,
            max_connection_age: 60,
            admission: AdmissionPolicy::default(),
        }
    }

    fn offer(scheme: &str, age: Option<u64>) -> Offer {
        Offer { scheme: String::from(scheme), params: vec![], max_connection_age: age }
    }

    #[test]
    fn what_the_spec_calls_invalid_is_refused() {
        // spec §12.3 and §7.2: each of these encodes, and none decodes.
        let mut bad = Vec::new();
        for schemes in
            [vec!["pk", "pk"], vec!["x-test"], vec!["pk", "PK"], vec!["pk", ""], vec!["pk", "seventeen-letters"], vec!["pk", "a_b"]]
        {
            bad.push(Info { room_schemes: schemes.into_iter().map(String::from).collect(), ..info() });
        }
        bad.push(Info { max_ciphertext: 49_153, ..info() });
        let policies = [
            AdmissionPolicy { connect: vec![offer("pow", None), offer("pow", Some(30))], ..Default::default() },
            AdmissionPolicy { send: vec![offer("pow", Some(30))], ..Default::default() },
            AdmissionPolicy { admit: vec![offer("pow", Some(30))], ..Default::default() },
            AdmissionPolicy { grants: vec![offer("Pow", None)], ..Default::default() },
            AdmissionPolicy { connect: vec![offer("", None)], ..Default::default() },
        ];
        bad.extend(policies.into_iter().map(|admission| Info { admission, ..info() }));
        for i in bad {
            assert!(Info::decode(&i.encode()).is_err(), "{i:?}");
        }
        // The edges that stay valid.
        for i in [
            Info { room_schemes: vec![String::from("x-test"), String::from("pk")], ..info() },
            Info { room_schemes: vec![String::from("pk"), String::from("sixteen-letters1")], ..info() },
            Info { max_ciphertext: 49_152, ..info() },
            Info {
                admission: AdmissionPolicy {
                    connect: vec![offer("pow", Some(30)), offer("ticket", None)],
                    grants: vec![offer("pow", Some(60))],
                    ..Default::default()
                },
                ..info()
            },
        ] {
            assert_eq!(Info::decode(&i.encode()).unwrap(), i);
        }
    }
}
