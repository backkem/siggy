//! Client admission (spec §7, docs/implementation.md §5 "Client admission").
//!
//! A client is configured with one admission strategy and does not negotiate
//! (spec §7.2). The [`AdmissionProvider`] port produces the inline
//! `Admission` of each request (spec §7.3). Built in:
//!
//! - [`NoAdmission`]: never attaches a credential.
//! - [`PowProvider`]: solves `pow` (specs/admission-pow.md).
//!
//! Apps supply other providers (API keys, tickets, payments) by implementing
//! the trait.

use core::fmt;

use siggy_proto::{Admission, Offer, Op};

/// Produces the inline admission credential for one request (spec §7.3).
///
/// Called once per request, after the request proof is built, because a
/// scheme may bind itself to it: a `pow` solution is computed over the
/// canonical `RequestProof` (spec §7.3, admission-pow.md §3).
pub trait AdmissionProvider: Send + Sync + fmt::Debug {
    /// Returns the `Admission` for a request.
    ///
    /// - `op`: the operation (Connect or Send).
    /// - `offers`: the relay's inline offers for `op` from `Info` (spec §7.2).
    ///   `None` when they are unknown (the relay omits `Info`, spec §12.3), in
    ///   which case the provider falls back to its configured parameters.
    ///   `Some(&[])` means the relay requires no admission for `op`.
    /// - `request_proof`: canonical `RequestProof` bytes of this request.
    ///
    /// `None` sends the request without a credential.
    fn admission(&self, op: Op, offers: Option<&[Offer]>, request_proof: &[u8]) -> Option<Admission>;

    /// Whether the driver should read `Info` before each connection to learn
    /// fresh offers (spec §7.2, §12.3: `Info` is never cached). Providers that
    /// never attach a credential return `false` and save the request.
    fn wants_info(&self) -> bool {
        true
    }
}

/// Never attaches an admission credential: for relays whose policy requires
/// none (spec §7.3, empty lists).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAdmission;

impl AdmissionProvider for NoAdmission {
    fn admission(&self, _op: Op, _offers: Option<&[Offer]>, _request_proof: &[u8]) -> Option<Admission> {
        None
    }

    fn wants_info(&self) -> bool {
        false
    }
}

/// Solves inline `pow` admission (specs/admission-pow.md §3).
///
/// Difficulty comes from the relay's `pow` offer for the operation when
/// `Info` provided one; otherwise from the configured fallback for that
/// operation (spec §12.3: clients work without `Info`).
///
/// **Cost.** Solving takes about `2^bits` SHA-256 hashes (admission-pow.md §4)
/// and runs synchronously on the calling thread: roughly 250 000 hashes
/// (18 bits, the suggested Connect difficulty) is tens of milliseconds
/// natively. Async callers with high difficulties may run request building on
/// a blocking thread; the provider itself stays synchronous so it works on
/// every runtime. Offers above [`PowProvider::max_bits`] are refused rather
/// than solved, and the request then fails with `admission_required`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowProvider {
    /// Difficulty for Connect when the relay publishes no offers.
    pub connect_bits: Option<u8>,
    /// Difficulty for Send when the relay publishes no offers.
    pub send_bits: Option<u8>,
    /// The highest difficulty this client agrees to solve.
    pub max_bits: u8,
}

impl PowProvider {
    /// Default ceiling: 24 bits, about 16 million hashes.
    pub const DEFAULT_MAX_BITS: u8 = 24;

    /// A provider that follows the relay's offers and has no fallback.
    pub fn from_offers() -> Self {
        PowProvider { connect_bits: None, send_bits: None, max_bits: Self::DEFAULT_MAX_BITS }
    }

    /// A provider with fallback difficulties for relays without `Info`.
    pub fn with_fallback(connect_bits: Option<u8>, send_bits: Option<u8>) -> Self {
        PowProvider { connect_bits, send_bits, max_bits: Self::DEFAULT_MAX_BITS }
    }

    /// The difficulty to solve for `op`, or `None` to attach nothing.
    pub fn bits_for(&self, op: Op, offers: Option<&[Offer]>) -> Option<u8> {
        let bits = match offers {
            Some(offers) => {
                let offer = offers.iter().find(|o| o.scheme == siggy_admission_pow::SCHEME)?;
                siggy_admission_pow::decode_params(&offer.params).ok()?
            }
            None => match op {
                // Without offers, a Listen falls back like a Connect and a Ring
                // like a Send (specs/doorbell-relay.md §5.1 uses the same schemes).
                Op::Connect | Op::Listen => self.connect_bits?,
                Op::Send | Op::Ring => self.send_bits?,
                Op::Admit => return None,
            },
        };
        (siggy_admission_pow::is_valid_bits(bits) && bits <= self.max_bits).then_some(bits)
    }
}

impl Default for PowProvider {
    fn default() -> Self {
        Self::from_offers()
    }
}

impl AdmissionProvider for PowProvider {
    fn admission(&self, op: Op, offers: Option<&[Offer]>, request_proof: &[u8]) -> Option<Admission> {
        let bits = self.bits_for(op, offers)?;
        let credential = siggy_admission_pow::solve(request_proof, bits);
        Some(Admission { scheme: siggy_admission_pow::SCHEME.into(), credential: credential.to_vec() })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use siggy_proto::RequestProof;

    fn pow_offer(bits: u8) -> Offer {
        Offer { scheme: "pow".into(), params: siggy_admission_pow::encode_params(bits), max_connection_age: None }
    }

    fn proof() -> Vec<u8> {
        RequestProof::new(Op::Connect, "pk", b"cred", 1_700_000_000, [3; 16], b"").encode()
    }

    #[test]
    fn no_admission_attaches_nothing() {
        assert_eq!(NoAdmission.admission(Op::Connect, Some(&[pow_offer(4)]), &proof()), None);
        assert!(!NoAdmission.wants_info());
    }

    #[test]
    fn pow_solution_verifies() {
        let p = PowProvider::from_offers();
        assert!(p.wants_info());
        let proof = proof();
        let a = p.admission(Op::Connect, Some(&[pow_offer(12)]), &proof).unwrap();
        assert_eq!(a.scheme, "pow");
        let cred: [u8; 8] = a.credential.as_slice().try_into().unwrap();
        assert!(siggy_admission_pow::verify(&proof, &cred, 12));
        // Bound to the request: another proof does not verify.
        let other = RequestProof::new(Op::Connect, "pk", b"cred", 1_700_000_001, [3; 16], b"").encode();
        assert!(!siggy_admission_pow::verify(&other, &cred, 12));
    }

    #[test]
    fn pow_difficulty_selection() {
        let p = PowProvider::with_fallback(Some(8), Some(3));
        // Offers win over the fallback.
        assert_eq!(p.bits_for(Op::Connect, Some(&[pow_offer(5)])), Some(5));
        // Unknown offers: the fallback per operation.
        assert_eq!(p.bits_for(Op::Connect, None), Some(8));
        assert_eq!(p.bits_for(Op::Send, None), Some(3));
        assert_eq!(p.bits_for(Op::Admit, None), None);
        // Known and empty: nothing required.
        assert_eq!(p.bits_for(Op::Connect, Some(&[])), None);
        // Offers without pow: this strategy cannot satisfy them.
        let other = Offer { scheme: "bearer".into(), params: vec![], max_connection_age: None };
        assert_eq!(p.bits_for(Op::Connect, Some(std::slice::from_ref(&other))), None);
        assert_eq!(p.bits_for(Op::Connect, Some(&[other, pow_offer(6)])), Some(6));
        // Over the ceiling, invalid or malformed params: refused.
        assert_eq!(p.bits_for(Op::Connect, Some(&[pow_offer(25)])), None);
        let bad = Offer { scheme: "pow".into(), params: vec![0x80], max_connection_age: None };
        assert_eq!(p.bits_for(Op::Connect, Some(&[bad])), None);
        assert_eq!(PowProvider::with_fallback(Some(0), None).bits_for(Op::Connect, None), None);
        assert_eq!(PowProvider::from_offers().bits_for(Op::Connect, None), None);
        assert_eq!(p.admission(Op::Connect, Some(&[]), &proof()), None);
        assert_eq!(PowProvider::default(), PowProvider::from_offers());
    }
}
