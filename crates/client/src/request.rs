//! Building authenticated requests (spec §6, §7.3).
//!
//! A request is a [`LogicalRequest`]: the operation, the room security scheme,
//! a [`RequestAuth`] and the body (docs/implementation.md §4). Its proof is
//! `scheme.prove(canonical(RequestProof))` (spec §6.2); the inline admission
//! credential, which the proof does not cover, comes from the configured
//! [`AdmissionProvider`] (spec §7.3).
//!
//! Every request gets a fresh timestamp and a fresh random 16-byte nonce,
//! including retransmissions of an identical envelope (spec §6.1, §13.3).

use core::fmt;

use siggy_proto::{LogicalRequest, Offer, Op, RequestAuth, RequestProof, UnixTime};
use siggy_room::ClientRoomScheme;

use crate::admission::AdmissionProvider;

/// Why a request could not be built.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RequestError {
    /// The OS random number generator failed.
    Rng,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::Rng => f.write_str("random number generator unavailable"),
        }
    }
}

impl std::error::Error for RequestError {}

/// A fresh random `request_nonce` (spec §6.1).
pub fn random_nonce() -> Result<[u8; 16], RequestError> {
    let mut n = [0u8; 16];
    getrandom::getrandom(&mut n).map_err(|_| RequestError::Rng)?;
    Ok(n)
}

/// Builds a signed request with the given timestamp and nonce (spec §6).
///
/// 1. `RequestProof` over `op`, the scheme's canonical path, the credential
///    hash, `timestamp`, `request_nonce` and the body hash (spec §6.2).
/// 2. `proof = room.prove(canonical(RequestProof))`.
/// 3. `admission = provider.admission(op, offers, canonical(RequestProof))`.
///
/// Deterministic apart from what the provider and scheme do, so tests and
/// vectors can fix every input.
pub fn build(
    room: &dyn ClientRoomScheme,
    admission: &dyn AdmissionProvider,
    offers: Option<&[Offer]>,
    op: Op,
    body: Vec<u8>,
    timestamp: UnixTime,
    request_nonce: [u8; 16],
) -> LogicalRequest {
    let credential = room.credential().to_vec();
    let proof_bytes = RequestProof::new(op, room.id(), &credential, timestamp, request_nonce, &body).encode();
    let proof = room.prove(&proof_bytes);
    let admission = admission.admission(op, offers, &proof_bytes);
    LogicalRequest { op, scheme: room.id().to_owned(), auth: RequestAuth { credential, timestamp, request_nonce, proof, admission }, body }
}

/// A Connect request (empty body, spec §6.2) at `timestamp` with a random nonce.
pub fn connect(
    room: &dyn ClientRoomScheme,
    admission: &dyn AdmissionProvider,
    offers: Option<&[Offer]>,
    timestamp: UnixTime,
) -> Result<LogicalRequest, RequestError> {
    Ok(build(room, admission, offers, Op::Connect, Vec::new(), timestamp, random_nonce()?))
}

/// A Send request carrying `envelope` (spec §6.2, §12.1) at `timestamp` with a
/// random nonce.
pub fn send(
    room: &dyn ClientRoomScheme,
    admission: &dyn AdmissionProvider,
    offers: Option<&[Offer]>,
    envelope: Vec<u8>,
    timestamp: UnixTime,
) -> Result<LogicalRequest, RequestError> {
    Ok(build(room, admission, offers, Op::Send, envelope, timestamp, random_nonce()?))
}

/// A Listen request (empty body, specs/doorbell-relay.md §4.1) at `timestamp`
/// with a random nonce.
pub fn listen(
    room: &dyn ClientRoomScheme,
    admission: &dyn AdmissionProvider,
    offers: Option<&[Offer]>,
    timestamp: UnixTime,
) -> Result<LogicalRequest, RequestError> {
    Ok(build(room, admission, offers, Op::Listen, Vec::new(), timestamp, random_nonce()?))
}

/// A Ring request carrying `ring`, its canonical bytes (specs/doorbell-relay.md
/// §4.3). The request's timestamp is the ring's `created_at`, as the relay
/// requires; `None` when `ring` is not a ring.
pub fn ring(
    room: &dyn ClientRoomScheme,
    admission: &dyn AdmissionProvider,
    offers: Option<&[Offer]>,
    ring: Vec<u8>,
) -> Result<Option<LogicalRequest>, RequestError> {
    let Ok(decoded) = siggy_proto::Ring::decode(&ring) else {
        return Ok(None);
    };
    Ok(Some(build(room, admission, offers, Op::Ring, ring, decoded.created_at, random_nonce()?)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::admission::{NoAdmission, PowProvider};
    use crate::testkit;
    use siggy_proto::Role;
    use siggy_room::RoomScheme;
    use siggy_room_client::Ed25519Client;
    use siggy_room_pk::PkScheme;

    /// Verifies `req` exactly as the relay does (spec §6.3): claim, then the
    /// proof over the proof rebuilt from the logical request.
    fn verify(scheme: &dyn RoomScheme, req: &LogicalRequest) -> Result<siggy_room::RoomAuth, siggy_room::RoomError> {
        let claim = scheme.claim(&req.auth.credential)?;
        scheme.verify(&claim, &req.auth.credential, &req.auth.proof, &req.proof().encode())?;
        Ok(claim)
    }

    #[test]
    fn pk_requests_verify() {
        let (i, r) = testkit::pk_pair();
        for (client, role) in [(&i, Role::Initiator), (&r, Role::Responder)] {
            let c = connect(client, &NoAdmission, None, 1_700_000_000).unwrap();
            assert_eq!(c.op, Op::Connect);
            assert_eq!(c.scheme, "pk");
            assert!(c.body.is_empty());
            assert_eq!(c.auth.admission, None);
            assert_eq!(verify(&PkScheme, &c).unwrap().role, role);
            let s = send(client, &NoAdmission, None, vec![7; 200], 1_700_000_000).unwrap();
            assert_eq!(s.op, Op::Send);
            assert_eq!(s.body, vec![7; 200]);
            verify(&PkScheme, &s).unwrap();
            assert_ne!(c.auth.request_nonce, s.auth.request_nonce);
        }
    }

    #[test]
    fn tampering_breaks_the_proof() {
        let (i, _) = testkit::pk_pair();
        let base = build(&i, &NoAdmission, None, Op::Send, vec![1; 160], 1_700_000_000, [4; 16]);
        verify(&PkScheme, &base).unwrap();
        let mut body = base.clone();
        body.body[0] ^= 1;
        assert!(verify(&PkScheme, &body).is_err());
        let mut ts = base.clone();
        ts.auth.timestamp += 1;
        assert!(verify(&PkScheme, &ts).is_err());
        let mut nonce = base.clone();
        nonce.auth.request_nonce[0] ^= 1;
        assert!(verify(&PkScheme, &nonce).is_err());
        let mut op = base.clone();
        op.op = Op::Connect;
        assert!(verify(&PkScheme, &op).is_err());
        let mut scheme = base;
        scheme.scheme = "x-test".into();
        assert!(verify(&PkScheme, &scheme).is_err());
    }

    #[test]
    fn deterministic_given_inputs() {
        let (i, _) = testkit::pk_pair();
        let a = build(&i, &NoAdmission, None, Op::Connect, vec![], 5, [1; 16]);
        let b = build(&i, &NoAdmission, None, Op::Connect, vec![], 5, [1; 16]);
        assert_eq!(a, b);
        assert_ne!(random_nonce().unwrap(), random_nonce().unwrap());
    }

    #[test]
    fn pow_admission_is_accepted_by_the_verifier() {
        use siggy_admission::AdmissionScheme;
        let (i, _) = testkit::pk_pair();
        let offers =
            [siggy_proto::Offer { scheme: "pow".into(), params: siggy_admission_pow::encode_params(10), max_connection_age: None }];
        let req = build(&i, &PowProvider::from_offers(), Some(&offers), Op::Connect, vec![], 1_700_000_000, [6; 16]);
        let a = req.auth.admission.clone().unwrap();
        let cred: [u8; 8] = a.credential.as_slice().try_into().unwrap();
        // The solution is over this request's own proof (admission-pow.md §3).
        let proof = req.proof().encode();
        assert!(siggy_admission_pow::verify(&proof, &cred, 10));
        verify(&PkScheme, &req).unwrap();
        // And through the relay's admission scheme.
        let scheme = siggy_admission_pow::PowScheme { bits: 10 };
        let claim = PkScheme.claim(&req.auth.credential).unwrap();
        let room = claim.room_ref("pk");
        let ctx = siggy_admission::InlineCtx { op: Op::Connect, request_proof: &proof, room: &room, claim: &claim, now: 1_700_000_000 };
        scheme.check_inline(&a.credential, &ctx).unwrap();
        // A higher difficulty rejects it unless it happens to qualify.
        let strict = siggy_admission_pow::PowScheme { bits: 32 };
        assert!(strict.check_inline(&a.credential, &ctx).is_err());
        // Near misses: every smaller counter failed, by the solver's definition.
        let solution = u64::from_be_bytes(cred);
        if solution > 0 {
            assert!(scheme.check_inline(&(solution - 1).to_be_bytes(), &ctx).is_err());
        }
    }

    #[test]
    fn from_bundle_client_builds_requests() {
        let (ib, _) = siggy_room_client::pk::create_room(2_000_000_000, vec![]);
        let client = Ed25519Client::from_bundle(&ib).unwrap();
        verify(&PkScheme, &connect(&client, &NoAdmission, None, 1_700_000_000).unwrap()).unwrap();
    }
}
