//! The `pow` admission scheme (specs/admission-pow.md): proof of work bound
//! to one request.
//!
//! A solution is an 8-byte credential such that
//!
//! ```text
//! SHA-256("siggy-pow" ‖ canonical(RequestProof) ‖ credential)
//! ```
//!
//! begins with at least `bits` zero bits, counted from the most significant
//! bit of the first byte (admission-pow.md §3). Checking costs the relay one
//! hash; finding a solution costs the client about `2^bits` hashes
//! (admission-pow.md §4).
//!
//! Only the inline form is implemented. The grant form (admission-pow.md §3,
//! "Grant") belongs to Admit, which this build does not offer.
//!
//! The client-side `solve` is behind the `solver` feature.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use siggy_admission::{AdmissionError, AdmissionScheme, InlineCtx};
use siggy_proto::cbor::{self, Fields, Value};

pub use siggy_proto::DecodeError;

/// Scheme identifier (admission-pow.md, header).
pub const SCHEME: &str = "pow";

/// Length of a credential in bytes (admission-pow.md §2).
pub const CREDENTIAL_LEN: usize = 8;

/// Smallest allowed difficulty (admission-pow.md §1).
pub const MIN_BITS: u8 = 1;

/// Largest allowed difficulty (admission-pow.md §1).
pub const MAX_BITS: u8 = 32;

/// Domain-separation prefix of the inline hash (admission-pow.md §3).
const INLINE_PREFIX: &[u8] = b"siggy-pow";

/// Whether `bits` is a valid difficulty, `1..=32` (admission-pow.md §1).
pub fn is_valid_bits(bits: u8) -> bool {
    (MIN_BITS..=MAX_BITS).contains(&bits)
}

/// `canonical(PowParams)` = `canonical([bits])` (admission-pow.md §1).
pub fn encode_params(bits: u8) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![Value::Uint(u64::from(bits))]))
}

/// Decodes `canonical(PowParams)` strictly, returning the difficulty
/// (admission-pow.md §1). Clients use it to read an offer; the relay always
/// verifies against its own configured difficulty.
pub fn decode_params(params: &[u8]) -> Result<u8, DecodeError> {
    const WHAT: &str = "PowParams.bits";
    let mut f = Fields::new(cbor::decode(params)?, 1, "PowParams")?;
    let bits = f.next()?.into_uint(WHAT)?;
    let bits = u8::try_from(bits).map_err(|_| DecodeError::Shape(WHAT))?;
    if !is_valid_bits(bits) {
        return Err(DecodeError::Shape(WHAT));
    }
    Ok(bits)
}

/// Number of leading zero bits of `hash`, most significant bit first.
pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut n = 0;
    for &b in hash {
        if b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

fn inline_hasher(request_proof: &[u8]) -> Sha256 {
    let mut h = Sha256::new();
    h.update(INLINE_PREFIX);
    h.update(request_proof);
    h
}

/// The inline hash `SHA-256("siggy-pow" ‖ request_proof ‖ credential)`
/// (admission-pow.md §3).
pub fn inline_hash(request_proof: &[u8], credential: &[u8; CREDENTIAL_LEN]) -> [u8; 32] {
    let mut h = inline_hasher(request_proof);
    h.update(credential);
    h.finalize().into()
}

/// Verifies an inline solution (admission-pow.md §3).
///
/// `request_proof` is `canonical(RequestProof)` of the request carrying the
/// credential. Returns `false` for a difficulty outside `1..=32`, so a
/// misconfigured relay fails closed.
pub fn verify(request_proof: &[u8], credential: &[u8; CREDENTIAL_LEN], bits: u8) -> bool {
    is_valid_bits(bits) && leading_zero_bits(&inline_hash(request_proof, credential)) >= u32::from(bits)
}

/// Finds an inline solution for `request_proof` at difficulty `bits`
/// (admission-pow.md §3, §4).
///
/// Tries the credentials `u64be(0)`, `u64be(1)`, … and returns the first
/// that verifies, so the result is deterministic. Expected work is `2^bits`
/// hashes. For a difficulty outside `1..=32`, which no relay accepts, returns
/// the all-zero credential without searching.
#[cfg(any(test, feature = "solver"))]
pub fn solve(request_proof: &[u8], bits: u8) -> [u8; CREDENTIAL_LEN] {
    if !is_valid_bits(bits) {
        return [0; CREDENTIAL_LEN];
    }
    let prefix = inline_hasher(request_proof);
    let need = u32::from(bits);
    let mut counter: u64 = 0;
    loop {
        let credential = counter.to_be_bytes();
        let mut h = prefix.clone();
        h.update(credential);
        let digest: [u8; 32] = h.finalize().into();
        if leading_zero_bits(&digest) >= need {
            return credential;
        }
        // At most 2^64 attempts; any difficulty ≤ 32 succeeds long before.
        counter = counter.wrapping_add(1);
    }
}

/// Relay-side `pow` verifier at a fixed difficulty (admission-pow.md §3, §7).
///
/// The relay verifies against this configured difficulty, never against a
/// value the client supplies (admission-pow.md §1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PowScheme {
    /// Required difficulty, `1..=32`.
    pub bits: u8,
}

impl PowScheme {
    /// A verifier requiring `bits` leading zero bits. `None` outside `1..=32`.
    pub fn new(bits: u8) -> Option<Self> {
        is_valid_bits(bits).then_some(PowScheme { bits })
    }
}

impl AdmissionScheme for PowScheme {
    fn id(&self) -> &'static str {
        SCHEME
    }

    /// `canonical([bits])` (admission-pow.md §1).
    fn params(&self) -> Vec<u8> {
        encode_params(self.bits)
    }

    /// One hash over the request's own proof (admission-pow.md §3).
    fn check_inline(&self, credential: &[u8], ctx: &InlineCtx<'_>) -> Result<(), AdmissionError> {
        if !is_valid_bits(self.bits) {
            return Err(AdmissionError::Misconfigured("pow difficulty outside 1..=32"));
        }
        let credential: &[u8; CREDENTIAL_LEN] =
            credential.try_into().map_err(|_| AdmissionError::Malformed("pow credential must be 8 bytes"))?;
        if verify(ctx.request_proof, credential, self.bits) { Ok(()) } else { Err(AdmissionError::Rejected("insufficient work")) }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
