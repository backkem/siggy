//! The short authentication string (spec §10.6): a commit-reveal of two
//! random values over the signaling data channel after handover, and a
//! 40-bit code both users compare.
//!
//! ```text
//! initiator                                   responder
//!   r_i = random(32)
//!   step 0: c = SHA-256(canonical(["siggy-sas-commit", 1, th, r_i]))  ─▶
//!                                             r_r = random(32)
//!                                      ◀─  step 1: r_r
//!   step 2: r_i                            ─▶  check c
//! code = HKDF-Expand(S, "siggy-sas" ‖ th ‖ r_i ‖ r_r, 5)
//! ```

use core::fmt;

use rand_core::{OsRng, RngCore};
use siggy_proto::Role;
use siggy_proto::cbor::{self, Value};
use siggy_proto::hash::sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::keys::SessionSecret;
use crate::message::SignalMessage;

/// Context string of `SasCommitment` (spec §10.6, Appendix A).
pub const SAS_COMMIT_CONTEXT: &str = "siggy-sas-commit";
/// HKDF info prefix of the code (spec §10.6, Appendix A).
const SAS_INFO: &[u8] = b"siggy-sas";
/// Crockford's base32 alphabet (spec §10.6).
pub const SAS_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// `th` and `S` of one session (spec §10.2), taken from the
/// [`Endpoint`](crate::Endpoint) for the short authentication string.
/// `S` zeroizes on drop; not `Clone`; `Debug` is redacted.
pub struct SasKeys {
    th: [u8; 32],
    s: SessionSecret,
}

impl SasKeys {
    pub(crate) fn new(th: [u8; 32], s: SessionSecret) -> Self {
        SasKeys { th, s }
    }

    /// Keys from explicit values, for test vectors only.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn from_parts(th: [u8; 32], s: SessionSecret) -> Self {
        SasKeys { th, s }
    }

    /// The session's transcript hash.
    pub fn th(&self) -> &[u8; 32] {
        &self.th
    }

    /// `code = HKDF-Expand(PRK = S, info = "siggy-sas" ‖ th ‖ r_i ‖ r_r, L = 5)`.
    pub fn code(&self, r_i: &[u8; 32], r_r: &[u8; 32]) -> SasCode {
        let mut code = [0u8; 5];
        self.s.expand(&[SAS_INFO, &self.th, r_i, r_r], &mut code);
        SasCode(code)
    }
}

impl fmt::Debug for SasKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SasKeys(<redacted>)")
    }
}

/// `canonical(SasCommitment)` with `SasCommitment = ["siggy-sas-commit", 1,
/// th, r_i]` (spec §10.6).
pub fn sas_commitment_encoding(th: &[u8; 32], r_i: &[u8; 32]) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::text(SAS_COMMIT_CONTEXT),
        Value::Uint(siggy_proto::VERSION),
        Value::bytes(th),
        Value::bytes(r_i),
    ]))
}

/// The commitment `c = SHA-256(canonical(SasCommitment))` (spec §10.6).
pub fn sas_commitment(th: &[u8; 32], r_i: &[u8; 32]) -> [u8; 32] {
    sha256(&sas_commitment_encoding(th, r_i))
}

/// The 5-byte short authentication string (spec §10.6). Not secret.
///
/// `Display` renders it as 8 Crockford base32 characters in two groups of
/// four, for example `04HM ASW9`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SasCode(pub [u8; 5]);

impl SasCode {
    /// The code's bytes.
    pub fn bytes(&self) -> [u8; 5] {
        self.0
    }

    /// The 8 characters, without the space.
    pub fn characters(&self) -> [u8; 8] {
        let v = self.0.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        let mut out = [0u8; 8];
        for (i, c) in out.iter_mut().enumerate() {
            *c = SAS_ALPHABET[((v >> (35 - 5 * i)) & 0x1f) as usize];
        }
        out
    }

    /// Parses a code a user typed, as Crockford's base32 decodes it: case,
    /// spaces and hyphens are ignored, `O` reads as `0`, and `I` and `L` as
    /// `1` (spec §10.6). Anything else, or a length other than 8 characters,
    /// is `None`.
    pub fn parse(text: &str) -> Option<SasCode> {
        let mut v = 0u64;
        let mut n = 0;
        for c in text.chars() {
            let c = match c.to_ascii_uppercase() {
                ' ' | '-' => continue,
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let d = SAS_ALPHABET.iter().position(|&a| char::from(a) == c)?;
            v = (v << 5) | d as u64;
            n += 1;
            if n > 8 {
                return None;
            }
        }
        if n != 8 {
            return None;
        }
        let b = v.to_be_bytes();
        Some(SasCode([b[3], b[4], b[5], b[6], b[7]]))
    }
}

impl fmt::Display for SasCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = self.characters();
        // The alphabet is ASCII.
        let s: String = c.iter().map(|&b| char::from(b)).collect();
        write!(f, "{} {}", &s[..4], &s[4..])
    }
}

/// Why a session's short authentication string failed (spec §10.6).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum SasFailure {
    /// A step arrived out of order: before the step it follows, or before
    /// the responder had both sent and received `handover`.
    OutOfOrder,
    /// A step from the wrong role: step 1 at the responder, step 0 or 2 at
    /// the initiator.
    WrongRole,
    /// A step repeated with a different value.
    Conflict,
    /// Step 2 does not match the commitment of step 0.
    CommitmentMismatch,
    /// The exchange did not complete in time (an SDK's own limit).
    Timeout,
    /// Responder: step 0 did not arrive in time after both handovers, with
    /// the exchange enabled (spec §10.6). No code will appear.
    NotStarted,
    /// The session's `S` was not available.
    NoKeys,
}

impl fmt::Display for SasFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SasFailure::OutOfOrder => "a step arrived out of order",
            SasFailure::WrongRole => "a step came from the wrong role",
            SasFailure::Conflict => "a step repeated with a different value",
            SasFailure::CommitmentMismatch => "the reveal does not match the commitment",
            SasFailure::Timeout => "the exchange did not complete in time",
            SasFailure::NotStarted => "the other peer did not start the exchange",
            SasFailure::NoKeys => "the session keys are not available",
        })
    }
}

impl std::error::Error for SasFailure {}

/// What [`Sas::receive`] did with a step.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SasOutcome {
    /// A repeated step with the same value, or a step after the SAS failed.
    Ignored,
    /// Send this `sas` message on the data channel (the responder's step 1).
    Send(SignalMessage),
    /// Send this `sas` message (the initiator's step 2); the code is known.
    SendAndComplete(SignalMessage, SasCode),
    /// The commitment matched; the code is known (the responder).
    Complete(SasCode),
    /// The SAS failed for this session; show no code.
    Failed(SasFailure),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Initiator: not started. Responder: waiting for step 0.
    Idle,
    /// Initiator: step 0 sent. Responder: step 1 sent.
    Waiting,
    Complete(SasCode),
    Failed(SasFailure),
}

/// One peer's short-authentication-string exchange for one session
/// (spec §10.6).
///
/// Each step happens at most once, in order. The own random value comes from
/// the OS RNG. `S` and the random values are erased as soon as the exchange
/// completes or fails (spec §10.1); only digests of the values seen are kept,
/// to tell a repeated step from a conflicting one. `Debug` is redacted.
pub struct Sas {
    role: Role,
    keys: Option<SasKeys>,
    own: Option<Zeroizing<[u8; 32]>>,
    state: State,
    /// Initiator: `c`. Responder: `c` received.
    commitment: Option<[u8; 32]>,
    /// SHA-256 of the value of each step seen, for repeats.
    seen: [Option<[u8; 32]>; 3],
}

impl fmt::Debug for Sas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sas").field("role", &self.role).field("state", &self.state).finish_non_exhaustive()
    }
}

fn draw() -> Zeroizing<[u8; 32]> {
    let mut r = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *r);
    r
}

impl Sas {
    /// The exchange of `role` for the session of `keys`, with a fresh random
    /// value from the OS RNG (spec §10.6).
    ///
    /// Panics only if the OS RNG is unavailable, as `rand_core::OsRng` does.
    pub fn new(role: Role, keys: SasKeys) -> Self {
        Self::with(role, Some(keys), draw())
    }

    /// An exchange without keys: every step fails it with
    /// [`SasFailure::NoKeys`].
    pub fn unavailable(role: Role) -> Self {
        Self::with(role, None, Zeroizing::new([0; 32]))
    }

    /// Like [`Sas::new`] with a fixed random value, for test vectors only.
    #[cfg(any(test, feature = "insecure-test-vectors"))]
    pub fn with_random(role: Role, keys: SasKeys, random: [u8; 32]) -> Self {
        Self::with(role, Some(keys), Zeroizing::new(random))
    }

    fn with(role: Role, keys: Option<SasKeys>, own: Zeroizing<[u8; 32]>) -> Self {
        Sas { role, keys, own: Some(own), state: State::Idle, commitment: None, seen: [None; 3] }
    }

    /// The code, once the exchange completed.
    pub fn code(&self) -> Option<SasCode> {
        match self.state {
            State::Complete(c) => Some(c),
            _ => None,
        }
    }

    /// The failure, once the exchange failed.
    pub fn failure(&self) -> Option<SasFailure> {
        match self.state {
            State::Failed(f) => Some(f),
            _ => None,
        }
    }

    /// Whether the exchange completed or failed.
    pub fn is_finished(&self) -> bool {
        matches!(self.state, State::Complete(_) | State::Failed(_))
    }

    /// Whether the exchange has started: the initiator sent step 0, or the
    /// responder received it.
    pub fn is_started(&self) -> bool {
        self.state != State::Idle
    }

    /// Initiator: commits to its random value `r_i` and returns step 0
    /// (spec §10.6 step 1). Fails on a responder, a second call, or a
    /// finished exchange.
    pub fn start(&mut self) -> Result<SignalMessage, SasFailure> {
        if let State::Failed(f) = self.state {
            return Err(f);
        }
        if self.role != Role::Initiator {
            return Err(SasFailure::WrongRole);
        }
        if self.state != State::Idle {
            return Err(SasFailure::OutOfOrder);
        }
        let (Some(keys), Some(r_i)) = (&self.keys, &self.own) else {
            return Err(self.fail(SasFailure::NoKeys));
        };
        let c = sas_commitment(keys.th(), r_i);
        self.commitment = Some(c);
        self.seen[0] = Some(sha256(&c));
        self.state = State::Waiting;
        Ok(SignalMessage::Sas { step: 0, value: c })
    }

    /// Fails the exchange, for example after an SDK's timeout, and erases `S`
    /// and the random value. A finished exchange stays as it is.
    pub fn fail(&mut self, reason: SasFailure) -> SasFailure {
        if !self.is_finished() {
            self.state = State::Failed(reason);
            self.erase();
        }
        reason
    }

    fn erase(&mut self) {
        self.keys = None;
        self.own = None;
    }

    fn failed(&mut self, reason: SasFailure) -> SasOutcome {
        self.state = State::Failed(reason);
        self.erase();
        SasOutcome::Failed(reason)
    }

    /// Handles a received `sas` step (spec §10.6).
    ///
    /// A step repeated with the same value is ignored; one with a different
    /// value, a step out of order, from the wrong role, or a reveal that does
    /// not match the commitment fails the exchange. After a failure every
    /// step is ignored.
    pub fn receive(&mut self, step: u8, value: &[u8; 32]) -> SasOutcome {
        if matches!(self.state, State::Failed(_)) {
            return SasOutcome::Ignored;
        }
        let from_initiator = step != 1;
        if from_initiator != (self.role == Role::Responder) || step > 2 {
            return self.failed(SasFailure::WrongRole);
        }
        let digest = sha256(value);
        if let Some(seen) = self.seen[step as usize] {
            return if bool::from(seen.ct_eq(&digest)) { SasOutcome::Ignored } else { self.failed(SasFailure::Conflict) };
        }
        match (self.role, step, self.state) {
            // Responder, step 0: answer with r_r.
            (Role::Responder, 0, State::Idle) => {
                if self.keys.is_none() {
                    return self.failed(SasFailure::NoKeys);
                }
                let Some(r_r) = &self.own else {
                    return self.failed(SasFailure::NoKeys);
                };
                let reply = SignalMessage::Sas { step: 1, value: **r_r };
                self.commitment = Some(*value);
                self.seen[0] = Some(digest);
                self.seen[1] = Some(sha256(&**r_r));
                self.state = State::Waiting;
                SasOutcome::Send(reply)
            }
            // Responder, step 2: check the reveal against the commitment.
            (Role::Responder, 2, State::Waiting) => {
                let (Some(keys), Some(r_r), Some(c)) = (&self.keys, &self.own, self.commitment) else {
                    return self.failed(SasFailure::NoKeys);
                };
                if !bool::from(sas_commitment(keys.th(), value).ct_eq(&c)) {
                    return self.failed(SasFailure::CommitmentMismatch);
                }
                let code = keys.code(value, r_r);
                self.seen[2] = Some(digest);
                self.state = State::Complete(code);
                self.erase();
                SasOutcome::Complete(code)
            }
            // Initiator, step 1: reveal r_i.
            (Role::Initiator, 1, State::Waiting) => {
                let (Some(keys), Some(r_i)) = (&self.keys, &self.own) else {
                    return self.failed(SasFailure::NoKeys);
                };
                let code = keys.code(r_i, value);
                let reveal = SignalMessage::Sas { step: 2, value: **r_i };
                self.seen[1] = Some(digest);
                self.seen[2] = Some(sha256(&**r_i));
                self.state = State::Complete(code);
                self.erase();
                SasOutcome::SendAndComplete(reveal, code)
            }
            _ => self.failed(SasFailure::OutOfOrder),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::KeySchedule;
    use crate::SignalingSecret;
    use siggy_proto::RoomRef;

    fn keys() -> (SasKeys, SasKeys) {
        let ks = KeySchedule::new(&RoomRef::new("pk", vec![1; 32]), &SignalingSecret::from_bytes([2; 32]));
        (SasKeys::new([3; 32], ks.session_secret(&[4; 32])), SasKeys::new([3; 32], ks.session_secret(&[4; 32])))
    }

    fn value(m: &SignalMessage) -> (u8, [u8; 32]) {
        match m {
            SignalMessage::Sas { step, value } => (*step, *value),
            other => panic!("not sas: {other:?}"),
        }
    }

    fn pair() -> (Sas, Sas) {
        let (a, b) = keys();
        (Sas::new(Role::Initiator, a), Sas::new(Role::Responder, b))
    }

    #[test]
    fn rendering_matches_the_spec_example() {
        let c = SasCode([0x01, 0x23, 0x45, 0x67, 0x89]);
        assert_eq!(c.to_string(), "04HM ASW9");
        assert_eq!(&c.characters(), b"04HMASW9");
        assert_eq!(SasCode([0; 5]).to_string(), "0000 0000");
        assert_eq!(SasCode([0xff; 5]).to_string(), "ZZZZ ZZZZ");
        for text in ["04HM ASW9", "04hmasw9", "04HM-ASW9", " 0 4 h m a s w 9 ", "O4HM ASW9"] {
            assert_eq!(SasCode::parse(text), Some(c), "{text}");
        }
        assert_eq!(SasCode::parse("1111 1111"), SasCode::parse("ilIL iLlI"));
        for bad in ["04HM ASW", "04HM ASW99", "04HM ASWU", "04HM_ASW9", ""] {
            assert_eq!(SasCode::parse(bad), None, "{bad}");
        }
        for i in 0..=255u8 {
            let c = SasCode([i, i.wrapping_mul(7), i ^ 0x5a, 255 - i, i.rotate_left(3)]);
            assert_eq!(SasCode::parse(&c.to_string()), Some(c));
        }
    }

    #[test]
    fn exchange_gives_both_peers_the_same_code() {
        let (mut i, mut r) = pair();
        assert!(!i.is_started() && !r.is_started());
        let s0 = i.start().unwrap();
        assert!(i.is_started());
        let (step, c) = value(&s0);
        assert_eq!(step, 0);
        let SasOutcome::Send(s1) = r.receive(0, &c) else { panic!("step 1") };
        let (step, r_r) = value(&s1);
        assert_eq!(step, 1);
        let SasOutcome::SendAndComplete(s2, code_i) = i.receive(1, &r_r) else { panic!("step 2") };
        let (step, r_i) = value(&s2);
        assert_eq!(step, 2);
        let SasOutcome::Complete(code_r) = r.receive(2, &r_i) else { panic!("complete") };
        assert_eq!(code_i, code_r);
        assert_eq!(i.code(), Some(code_i));
        assert_eq!(r.code(), Some(code_r));
        assert!(i.is_finished() && r.is_finished());
        // The commitment is SHA-256 of the canonical SasCommitment.
        assert_eq!(c, sas_commitment(&[3; 32], &r_i));
        // S and the random values are gone.
        assert!(i.keys.is_none() && i.own.is_none() && r.keys.is_none() && r.own.is_none());
        // Repeats with the same value are ignored, also after completion.
        assert_eq!(r.receive(0, &c), SasOutcome::Ignored);
        assert_eq!(r.receive(2, &r_i), SasOutcome::Ignored);
        assert_eq!(i.receive(1, &r_r), SasOutcome::Ignored);
        assert_eq!(r.code(), Some(code_r));
        // Fresh random values give a different code.
        let (mut i2, mut r2) = pair();
        let (_, c2) = value(&i2.start().unwrap());
        let SasOutcome::Send(s1) = r2.receive(0, &c2) else { panic!() };
        let SasOutcome::SendAndComplete(_, code2) = i2.receive(1, &value(&s1).1) else { panic!() };
        assert_ne!(code2, code_i);
    }

    #[test]
    fn a_wrong_reveal_fails() {
        let (mut i, mut r) = pair();
        let (_, c) = value(&i.start().unwrap());
        r.receive(0, &c);
        assert_eq!(r.receive(2, &[9; 32]), SasOutcome::Failed(SasFailure::CommitmentMismatch));
        assert_eq!(r.code(), None);
        assert_eq!(r.failure(), Some(SasFailure::CommitmentMismatch));
        // Everything later is ignored; no code is ever shown.
        assert_eq!(r.receive(2, &[9; 32]), SasOutcome::Ignored);
        assert_eq!(r.code(), None);
    }

    #[test]
    fn a_step_repeated_with_another_value_fails() {
        // Responder: step 0 twice.
        let (mut i, mut r) = pair();
        let (_, c) = value(&i.start().unwrap());
        assert!(matches!(r.receive(0, &c), SasOutcome::Send(_)));
        assert_eq!(r.receive(0, &c), SasOutcome::Ignored);
        assert_eq!(r.receive(0, &[1; 32]), SasOutcome::Failed(SasFailure::Conflict));
        // Initiator: step 1 twice, after completion.
        let (mut i, mut r) = pair();
        let (_, c) = value(&i.start().unwrap());
        let SasOutcome::Send(s1) = r.receive(0, &c) else { panic!() };
        let (_, r_r) = value(&s1);
        assert!(matches!(i.receive(1, &r_r), SasOutcome::SendAndComplete(..)));
        assert_eq!(i.receive(1, &[1; 32]), SasOutcome::Failed(SasFailure::Conflict));
        assert_eq!(i.code(), None, "a failed SAS shows no code");
        // Responder: step 2 twice with different values after completion.
        let (mut i, mut r) = pair();
        let (_, c) = value(&i.start().unwrap());
        let SasOutcome::Send(s1) = r.receive(0, &c) else { panic!() };
        let SasOutcome::SendAndComplete(s2, _) = i.receive(1, &value(&s1).1) else { panic!() };
        assert!(matches!(r.receive(2, &value(&s2).1), SasOutcome::Complete(_)));
        assert_eq!(r.receive(2, &[7; 32]), SasOutcome::Failed(SasFailure::Conflict));
    }

    #[test]
    fn out_of_order_steps_fail() {
        // Responder receives step 2 before step 0.
        let (_, mut r) = pair();
        assert_eq!(r.receive(2, &[1; 32]), SasOutcome::Failed(SasFailure::OutOfOrder));
        // Initiator receives step 1 before it sent step 0.
        let (mut i, _) = pair();
        assert_eq!(i.receive(1, &[1; 32]), SasOutcome::Failed(SasFailure::OutOfOrder));
        assert!(i.start().is_err(), "a failed exchange cannot start");
        // A second start is out of order.
        let (mut i, _) = pair();
        i.start().unwrap();
        assert_eq!(i.start(), Err(SasFailure::OutOfOrder));
    }

    #[test]
    fn steps_from_the_wrong_role_fail() {
        let (mut i, mut r) = pair();
        assert_eq!(r.receive(1, &[1; 32]), SasOutcome::Failed(SasFailure::WrongRole));
        i.start().unwrap();
        assert_eq!(i.receive(0, &[1; 32]), SasOutcome::Failed(SasFailure::WrongRole));
        let (mut i, _) = pair();
        i.start().unwrap();
        assert_eq!(i.receive(2, &[1; 32]), SasOutcome::Failed(SasFailure::WrongRole));
        let (_, mut r) = pair();
        assert_eq!(r.start(), Err(SasFailure::WrongRole));
        assert_eq!(r.receive(3, &[1; 32]), SasOutcome::Failed(SasFailure::WrongRole));
    }

    #[test]
    fn timeout_and_missing_keys() {
        let (mut i, _) = pair();
        i.start().unwrap();
        assert_eq!(i.fail(SasFailure::Timeout), SasFailure::Timeout);
        assert_eq!(i.failure(), Some(SasFailure::Timeout));
        assert!(i.keys.is_none());
        let mut u = Sas::unavailable(Role::Initiator);
        assert_eq!(u.start(), Err(SasFailure::NoKeys));
        let mut u = Sas::unavailable(Role::Responder);
        assert_eq!(u.receive(0, &[1; 32]), SasOutcome::Failed(SasFailure::NoKeys));
        // A completed exchange is not failed by a late timeout.
        let (mut i, mut r) = pair();
        let (_, c) = value(&i.start().unwrap());
        let SasOutcome::Send(s1) = r.receive(0, &c) else { panic!() };
        i.receive(1, &value(&s1).1);
        i.fail(SasFailure::Timeout);
        assert!(i.code().is_some());
        assert!(!format!("{i:?}").contains("keys"));
        assert_eq!(format!("{:?}", keys().0), "SasKeys(<redacted>)");
    }

    #[test]
    fn commitment_and_code_by_hand() {
        let th = [0x11; 32];
        let r_i = [0x22; 32];
        let enc = sas_commitment_encoding(&th, &r_i);
        let v = cbor::decode(&enc).unwrap().into_array("c").unwrap();
        assert_eq!(v, vec![Value::text("siggy-sas-commit"), Value::Uint(1), Value::bytes(&th), Value::bytes(&r_i)]);
        assert_eq!(sas_commitment(&th, &r_i), sha256(&enc));
        // code = HKDF-Expand(S, "siggy-sas" ‖ th ‖ r_i ‖ r_r, 5) = HMAC(S, info ‖ 0x01)[..5].
        use hmac::{Hmac, Mac};
        let ks = KeySchedule::new(&RoomRef::new("pk", vec![1; 32]), &SignalingSecret::from_bytes([2; 32]));
        let s = ks.session_secret(&[4; 32]);
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(s.as_bytes()).unwrap();
        m.update(b"siggy-sas");
        m.update(&th);
        m.update(&r_i);
        m.update(&[0x33; 32]);
        m.update(&[1]);
        let expect: [u8; 32] = m.finalize().into_bytes().into();
        let code = SasKeys::new(th, s).code(&r_i, &[0x33; 32]);
        assert_eq!(code.bytes(), expect[..5]);
    }
}
