//! Room references (spec §3.1).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::cbor::{self, DecodeError, Fields, Value};

/// `RoomRef = [scheme, room_id]`: a room within a room security scheme.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct RoomRef {
    /// `scheme`: the room security scheme identifier.
    pub scheme: String,
    /// `room_id`: the room's identity within the scheme.
    pub room_id: Vec<u8>,
}

impl RoomRef {
    /// A reference to `room_id` within `scheme`.
    pub fn new(scheme: &str, room_id: Vec<u8>) -> Self {
        RoomRef { scheme: String::from(scheme), room_id }
    }

    /// The CBOR value `[scheme, room_id]`.
    pub fn to_value(&self) -> Value {
        Value::Array(vec![Value::text(&self.scheme), Value::bytes(&self.room_id)])
    }

    /// Decodes from a CBOR value, checking its shape.
    pub fn from_value(v: Value) -> Result<Self, DecodeError> {
        let mut f = Fields::new(v, 2, "RoomRef")?;
        Ok(RoomRef { scheme: f.next()?.into_text("RoomRef.scheme")?, room_id: f.next()?.into_bytes("RoomRef.room_id")? })
    }

    /// `canonical(RoomRef)`, as used by channels, message IDs, the key schedule and AAD.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode(&self.to_value())
    }
}
