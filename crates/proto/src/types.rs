//! Small shared types.

use crate::cbor::{DecodeError, Value};

/// Seconds since the Unix epoch.
pub type UnixTime = u64;

/// A peer's role in a room (spec Conventions).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Role {
    /// `initiator` = 0.
    Initiator = 0,
    /// `responder` = 1.
    Responder = 1,
}

impl Role {
    /// The other role.
    pub fn peer(self) -> Role {
        match self {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        }
    }

    /// The role's number on the wire.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// The role numbered `n`, if any.
    pub fn from_u64(n: u64) -> Option<Role> {
        match n {
            0 => Some(Role::Initiator),
            1 => Some(Role::Responder),
            _ => None,
        }
    }

    /// The CBOR value: the role's number.
    pub fn to_value(self) -> Value {
        Value::Uint(self as u64)
    }

    /// Decodes from a CBOR value: 0 or 1.
    pub fn from_value(v: Value) -> Result<Role, DecodeError> {
        Role::from_u64(v.into_uint("role")?).ok_or(DecodeError::Shape("role"))
    }
}

/// Permission bits: bit 0 connect, bit 1 send. Other bits are invalid.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Permissions(u8);

impl Permissions {
    /// Bit 0: may Connect.
    pub const CONNECT: Permissions = Permissions(0b01);
    /// Bit 1: may Send.
    pub const SEND: Permissions = Permissions(0b10);
    /// Both bits.
    pub const ALL: Permissions = Permissions(0b11);
    /// No bits.
    pub const NONE: Permissions = Permissions(0);

    /// The permissions with these bits, or `None` if a bit above bit 1 is set.
    pub fn from_bits(bits: u64) -> Option<Permissions> {
        if bits <= 3 { Some(Permissions(bits as u8)) } else { None }
    }

    /// The bits as a byte.
    pub fn bits(self) -> u8 {
        self.0
    }

    /// Whether every bit of `other` is set.
    pub fn contains(self, other: Permissions) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any bit of `other` is set.
    pub fn intersects(self, other: Permissions) -> bool {
        self.0 & other.0 != 0
    }

    /// The CBOR value: the bits as an unsigned integer.
    pub fn to_value(self) -> Value {
        Value::Uint(u64::from(self.0))
    }

    /// Decodes from a CBOR value: an unsigned integer of at most 3.
    pub fn from_value(v: Value) -> Result<Permissions, DecodeError> {
        Permissions::from_bits(v.into_uint("permissions")?).ok_or(DecodeError::Shape("permissions"))
    }
}
