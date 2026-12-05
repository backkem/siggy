//! Admission schemes and inline policy evaluation (spec §7).
//!
//! Admission decides whether a relay spends resources on an authenticated
//! request (spec §7.1). It is operator policy, independent of room security
//! (spec §2.2): a credential can only add a requirement, never replace room
//! authentication.
//!
//! This crate holds the [`AdmissionScheme`] trait, which concrete schemes
//! (for example `pow` in `siggy-admission-pow`) implement, and the [`Policy`]
//! that relay-core evaluates for every Connect, Send and Admit request.
//!
//! Only the inline form (spec §7.3) is implemented. Grants, Admit and tickets
//! (spec §7.4, §7.5) are not built: [`Policy::to_wire`]
//! always publishes an empty `grants` list.
//!
//! Inline verification is local and synchronous by construction:
//! [`AdmissionScheme::check_inline`] has no way to express I/O (spec §7.1,
//! docs/implementation.md §5).
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use siggy_proto::admission::MAX_ADMISSION;
use siggy_proto::request::is_valid_scheme_id;
use siggy_proto::{Admission, AdmissionPolicy, ErrorCode, Offer, Op, RoomRef, UnixTime};
use siggy_room::RoomAuth;

/// The shortest connection age any offer may confer, in seconds (spec §15).
pub const MIN_CONNECTION_AGE: u64 = 30;

/// The shortest Listen age a relay may grant, in seconds
/// (specs/doorbell-relay.md §5.2).
pub const MIN_LISTEN_AGE: u64 = 300;

/// Which inline list of the policy applies (spec §7.2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum List {
    /// Inline alternatives for Connect.
    Connect,
    /// Inline alternatives for Send.
    Send,
    /// Inline alternatives for the Admit request itself.
    Admit,
    /// Inline alternatives for the doorbell's Listen (specs/doorbell-relay.md §5.1).
    Listen,
    /// Inline alternatives for the doorbell's Ring (specs/doorbell-relay.md §5.1).
    Ring,
}

impl List {
    /// The list that governs `op` (spec §7.2).
    pub fn for_op(op: Op) -> List {
        match op {
            Op::Connect => List::Connect,
            Op::Send => List::Send,
            Op::Admit => List::Admit,
            Op::Listen => List::Listen,
            Op::Ring => List::Ring,
        }
    }

    /// Lower-case name, as in the `AdmissionPolicy` CDDL (spec §7.2).
    pub fn name(self) -> &'static str {
        match self {
            List::Connect => "connect",
            List::Send => "send",
            List::Admit => "admit",
            List::Listen => "listen",
            List::Ring => "ring",
        }
    }
}

impl From<Op> for List {
    fn from(op: Op) -> Self {
        List::for_op(op)
    }
}

/// What an inline scheme may look at when it verifies a credential
/// (spec §7.3).
///
/// Inline admission runs after the room claim but before `scheme.verify`
/// (spec §6.3), so `claim` is not yet cryptographically confirmed. A scheme
/// may bind to it (as tickets do, spec §7.5) because the request is rejected
/// later unless `verify` confirms it.
#[derive(Clone, Copy, Debug)]
pub struct InlineCtx<'a> {
    /// The operation being admitted.
    pub op: Op,
    /// `canonical(RequestProof)` of this request (spec §6.2). `pow` hashes it
    /// (admission-pow.md §3).
    pub request_proof: &'a [u8],
    /// The room the request claims, `[scheme, claim.room_id]` (spec §3.1).
    pub room: &'a RoomRef,
    /// The room authorization the credential claims (spec §3.1).
    pub claim: &'a RoomAuth,
    /// The relay's current time.
    pub now: UnixTime,
}

/// Why an inline admission credential was not accepted.
///
/// Relay-core maps [`AdmissionError::Misconfigured`] to `internal` and every
/// other variant to `admission_rejected` (spec §7.3, §12.2). The variants
/// never carry credential bytes (spec §7.6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum AdmissionError {
    /// The credential is not in the scheme's format.
    Malformed(&'static str),
    /// The credential is well-formed but does not satisfy the scheme.
    Rejected(&'static str),
    /// The scheme cannot be used inline (spec §7.7).
    NotInline,
    /// The relay's own configuration of the scheme is invalid. Fails closed.
    Misconfigured(&'static str),
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdmissionError::Malformed(w) => write!(f, "malformed admission credential: {w}"),
            AdmissionError::Rejected(w) => write!(f, "admission credential rejected: {w}"),
            AdmissionError::NotInline => f.write_str("admission scheme is not usable inline"),
            AdmissionError::Misconfigured(w) => write!(f, "admission scheme misconfigured: {w}"),
        }
    }
}

impl core::error::Error for AdmissionError {}

/// An admission scheme, relay side (spec §7.1, §7.6).
///
/// Implementations MUST NOT log or store credentials, and MUST NOT perform
/// network I/O or call third parties from [`check_inline`](Self::check_inline)
/// (spec §7.3, §7.6).
pub trait AdmissionScheme: Send + Sync + fmt::Debug {
    /// Scheme identifier, `[a-z0-9-]{1,16}` (spec §7.7).
    fn id(&self) -> &'static str;

    /// `Offer.params`: the scheme-specific offer parameters (spec §7.2).
    fn params(&self) -> Vec<u8>;

    /// Verifies an inline credential locally (spec §7.3).
    fn check_inline(&self, credential: &[u8], ctx: &InlineCtx<'_>) -> Result<(), AdmissionError>;
}

/// One offer in a policy list: a scheme and the connection age it confers
/// (spec §7.2).
#[derive(Clone, Debug)]
pub struct PolicyEntry {
    /// The scheme that verifies credentials for this offer.
    pub scheme: Arc<dyn AdmissionScheme>,
    /// `Offer.max_connection_age`. Only meaningful in the `connect` list;
    /// `None` means `Info.max_connection_age` (spec §7.2, §15).
    pub max_connection_age: Option<u64>,
}

impl PolicyEntry {
    /// An entry with no connection age of its own.
    pub fn new(scheme: Arc<dyn AdmissionScheme>) -> Self {
        PolicyEntry { scheme, max_connection_age: None }
    }

    /// Sets the connection age this offer confers (spec §7.2; `connect` only).
    pub fn with_max_connection_age(mut self, age: u64) -> Self {
        self.max_connection_age = Some(age);
        self
    }
}

/// Why a [`Policy`] is not valid under spec §7.2 and §15.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PolicyError {
    /// A scheme identifier is not `[a-z0-9-]{1,16}` (spec §7.7).
    InvalidSchemeId(&'static str),
    /// A scheme appears more than once in one list (spec §7.2).
    DuplicateScheme {
        /// The list with the duplicate.
        list: List,
        /// The duplicated scheme.
        scheme: &'static str,
    },
    /// `max_connection_age` is set in the `send` or `admit` list, where it
    /// MUST be null (spec §7.2).
    AgeNotAllowed {
        /// The offending list.
        list: List,
    },
    /// A connection age below [`MIN_CONNECTION_AGE`] (spec §15), or a Listen
    /// age below [`MIN_LISTEN_AGE`] (specs/doorbell-relay.md §5.2).
    AgeTooShort {
        /// The configured age.
        age: u64,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::InvalidSchemeId(id) => write!(f, "invalid admission scheme identifier {id:?}"),
            PolicyError::DuplicateScheme { list, scheme } => {
                write!(f, "scheme {scheme:?} appears twice in the {} list", list.name())
            }
            PolicyError::AgeNotAllowed { list } => {
                write!(f, "max_connection_age must be null in the {} list", list.name())
            }
            PolicyError::AgeTooShort { age } => write!(f, "connection age {age} s is below the minimum"),
        }
    }
}

impl core::error::Error for PolicyError {}

/// A relay's admission policy (spec §7.2): operator configuration.
///
/// The default policy has empty lists: no admission is required for any
/// operation.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// Inline alternatives for Connect, in order of preference.
    pub connect: Vec<PolicyEntry>,
    /// Inline alternatives for Send, in order of preference.
    pub send: Vec<PolicyEntry>,
    /// Inline alternatives for the Admit request itself.
    pub admit: Vec<PolicyEntry>,
    /// `AdmissionPolicy.ticket_ttl`, in seconds (spec §7.2).
    pub ticket_ttl: u64,
}

impl Policy {
    /// The entries of `list`.
    pub fn list(&self, list: List) -> &[PolicyEntry] {
        match list {
            List::Connect => &self.connect,
            List::Send => &self.send,
            List::Admit => &self.admit,
            // The doorbell's lists live in [`DoorbellPolicy`].
            List::Listen | List::Ring => &[],
        }
    }

    /// Checks the policy against spec §7.2 and §15: valid identifiers, each
    /// scheme at most once per list, ages only in `connect`, and no age below
    /// [`MIN_CONNECTION_AGE`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        for list in [List::Connect, List::Send, List::Admit] {
            let entries = self.list(list);
            for (i, e) in entries.iter().enumerate() {
                let id = e.scheme.id();
                if !is_valid_scheme_id(id) {
                    return Err(PolicyError::InvalidSchemeId(id));
                }
                if entries[..i].iter().any(|o| o.scheme.id() == id) {
                    return Err(PolicyError::DuplicateScheme { list, scheme: id });
                }
                match (list, e.max_connection_age) {
                    (_, None) => {}
                    (List::Connect, Some(age)) if age < MIN_CONNECTION_AGE => {
                        return Err(PolicyError::AgeTooShort { age });
                    }
                    (List::Connect, Some(_)) => {}
                    (_, Some(_)) => return Err(PolicyError::AgeNotAllowed { list }),
                }
            }
        }
        Ok(())
    }

    /// Evaluates inline admission for one request (spec §7.3).
    ///
    /// - An encoded `Admission` over 8192 bytes fails with `too_large`.
    /// - An empty list admits, ignoring any credential.
    /// - A missing credential, or one whose scheme is not in the list, fails
    ///   with `admission_required`.
    /// - A credential that fails verification fails with `admission_rejected`
    ///   (`internal` if the scheme reports it is misconfigured).
    ///
    /// `Ok(age)` carries the admitting offer's `max_connection_age`; `None`
    /// means "use the `Info` default" (spec §15). Only the `connect` list
    /// confers an age.
    pub fn evaluate(&self, list: List, admission: Option<&Admission>, ctx: &InlineCtx<'_>) -> Result<Option<u64>, ErrorCode> {
        evaluate_entries(list, self.list(list), admission, ctx)
    }

    /// The offers of `list`, as published in `Info` and in an
    /// `AdmissionChallenge` (spec §7.2, §12.2). `max_connection_age` is null
    /// outside the `connect` list.
    pub fn offers(&self, list: List) -> Vec<Offer> {
        offers_of(list, self.list(list))
    }

    /// The wire `AdmissionPolicy` (spec §7.2). `grants` is empty: this build
    /// does not offer Admit.
    pub fn to_wire(&self) -> AdmissionPolicy {
        AdmissionPolicy {
            connect: self.offers(List::Connect),
            send: self.offers(List::Send),
            admit: self.offers(List::Admit),
            grants: Vec::new(),
            ticket_ttl: self.ticket_ttl,
        }
    }
}

fn entry_age(list: List, entry: &PolicyEntry) -> Option<u64> {
    match list {
        List::Connect | List::Listen => entry.max_connection_age,
        List::Send | List::Admit | List::Ring => None,
    }
}

/// Inline admission against `entries`, the offers of `list` (spec §7.3).
fn evaluate_entries(
    list: List,
    entries: &[PolicyEntry],
    admission: Option<&Admission>,
    ctx: &InlineCtx<'_>,
) -> Result<Option<u64>, ErrorCode> {
    if let Some(a) = admission
        && encoded_admission_len(a) > MAX_ADMISSION
    {
        return Err(ErrorCode::TooLarge);
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let admission = admission.ok_or(ErrorCode::AdmissionRequired)?;
    let entry = entries.iter().find(|e| e.scheme.id() == admission.scheme).ok_or(ErrorCode::AdmissionRequired)?;
    match entry.scheme.check_inline(&admission.credential, ctx) {
        Ok(()) => Ok(entry_age(list, entry)),
        Err(AdmissionError::Misconfigured(_)) => Err(ErrorCode::Internal),
        Err(_) => Err(ErrorCode::AdmissionRejected),
    }
}

fn offers_of(list: List, entries: &[PolicyEntry]) -> Vec<Offer> {
    entries
        .iter()
        .map(|e| Offer { scheme: e.scheme.id().into(), params: e.scheme.params(), max_connection_age: entry_age(list, e) })
        .collect()
}

/// The doorbell's admission policy (specs/doorbell-relay.md §5.1): separate
/// from the core's, so that an operator can admit a Listen for hours under
/// the same cheap scheme that admits a Connect for a minute.
#[derive(Clone, Debug, Default)]
pub struct DoorbellPolicy {
    /// Inline alternatives for Listen. An entry's `max_connection_age` is
    /// the Listen age it confers (at least [`MIN_LISTEN_AGE`]).
    pub listen: Vec<PolicyEntry>,
    /// Inline alternatives for Ring; no age.
    pub ring: Vec<PolicyEntry>,
}

impl DoorbellPolicy {
    /// The entries of `list` ([`List::Listen`] or [`List::Ring`]; empty otherwise).
    pub fn list(&self, list: List) -> &[PolicyEntry] {
        match list {
            List::Listen => &self.listen,
            List::Ring => &self.ring,
            _ => &[],
        }
    }

    /// Checks the policy (specs/doorbell-relay.md §5.1, §5.2): valid
    /// identifiers, each scheme once per list, ages only in `listen`, none
    /// below [`MIN_LISTEN_AGE`].
    pub fn validate(&self) -> Result<(), PolicyError> {
        for list in [List::Listen, List::Ring] {
            let entries = self.list(list);
            for (i, e) in entries.iter().enumerate() {
                let id = e.scheme.id();
                if !is_valid_scheme_id(id) {
                    return Err(PolicyError::InvalidSchemeId(id));
                }
                if entries[..i].iter().any(|o| o.scheme.id() == id) {
                    return Err(PolicyError::DuplicateScheme { list, scheme: id });
                }
                match (list, e.max_connection_age) {
                    (_, None) => {}
                    (List::Listen, Some(age)) if age < MIN_LISTEN_AGE => return Err(PolicyError::AgeTooShort { age }),
                    (List::Listen, Some(_)) => {}
                    (_, Some(_)) => return Err(PolicyError::AgeNotAllowed { list }),
                }
            }
        }
        Ok(())
    }

    /// Evaluates inline admission for a Listen or a Ring, as
    /// [`Policy::evaluate`] does for the core's operations.
    pub fn evaluate(&self, list: List, admission: Option<&Admission>, ctx: &InlineCtx<'_>) -> Result<Option<u64>, ErrorCode> {
        evaluate_entries(list, self.list(list), admission, ctx)
    }

    /// The offers of `list`.
    pub fn offers(&self, list: List) -> Vec<Offer> {
        offers_of(list, self.list(list))
    }

    /// The wire `DoorbellPolicy` (specs/doorbell-relay.md §5.1).
    pub fn to_wire(&self) -> siggy_proto::DoorbellPolicy {
        siggy_proto::DoorbellPolicy { listen: self.offers(List::Listen), ring: self.offers(List::Ring) }
    }
}

/// Length of a canonical CBOR head for argument `n`.
fn head_len(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// `|canonical(Admission)|`, computed without encoding.
pub fn encoded_admission_len(a: &Admission) -> usize {
    head_len(2)
        .saturating_add(head_len(a.scheme.len()))
        .saturating_add(a.scheme.len())
        .saturating_add(head_len(a.credential.len()))
        .saturating_add(a.credential.len())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use siggy_proto::{Permissions, Role, cbor};

    /// Accepts exactly the credential `b"good"`.
    #[derive(Debug)]
    struct Fixed {
        id: &'static str,
    }

    impl AdmissionScheme for Fixed {
        fn id(&self) -> &'static str {
            self.id
        }
        fn params(&self) -> Vec<u8> {
            self.id.as_bytes().to_vec()
        }
        fn check_inline(&self, credential: &[u8], _ctx: &InlineCtx<'_>) -> Result<(), AdmissionError> {
            match credential {
                b"good" => Ok(()),
                b"misconfigured" => Err(AdmissionError::Misconfigured("test")),
                _ => Err(AdmissionError::Rejected("test")),
            }
        }
    }

    /// Checks it sees the context it was given.
    #[derive(Debug)]
    struct CtxProbe;

    impl AdmissionScheme for CtxProbe {
        fn id(&self) -> &'static str {
            "probe"
        }
        fn params(&self) -> Vec<u8> {
            Vec::new()
        }
        fn check_inline(&self, credential: &[u8], ctx: &InlineCtx<'_>) -> Result<(), AdmissionError> {
            let ok = ctx.op == Op::Send
                && ctx.request_proof == b"proof"
                && ctx.room.room_id == ctx.claim.room_id
                && ctx.now == 77
                && credential == b"c";
            if ok { Ok(()) } else { Err(AdmissionError::Rejected("ctx")) }
        }
    }

    fn entry(id: &'static str) -> PolicyEntry {
        PolicyEntry::new(Arc::new(Fixed { id }))
    }

    fn claim() -> RoomAuth {
        RoomAuth { room_id: vec![1; 32], peer_id: vec![2; 32], role: Role::Initiator, permissions: Permissions::ALL, expiry: 1000 }
    }

    fn with_ctx<R>(f: impl FnOnce(&InlineCtx<'_>) -> R) -> R {
        let claim = claim();
        let room = claim.room_ref("pk");
        let ctx = InlineCtx { op: Op::Send, request_proof: b"proof", room: &room, claim: &claim, now: 77 };
        f(&ctx)
    }

    fn adm(scheme: &str, credential: &[u8]) -> Admission {
        Admission { scheme: String::from(scheme), credential: credential.to_vec() }
    }

    #[test]
    fn empty_list_admits_and_ignores_credentials() {
        let p = Policy::default();
        with_ctx(|ctx| {
            assert_eq!(p.evaluate(List::Connect, None, ctx), Ok(None));
            assert_eq!(p.evaluate(List::Send, Some(&adm("nope", b"bad")), ctx), Ok(None));
            assert_eq!(p.evaluate(List::Admit, Some(&adm("x", b"")), ctx), Ok(None));
        });
    }

    #[test]
    fn missing_or_unlisted_credential_requires_admission() {
        let p = Policy { connect: vec![entry("a"), entry("b")], ..Default::default() };
        with_ctx(|ctx| {
            assert_eq!(p.evaluate(List::Connect, None, ctx), Err(ErrorCode::AdmissionRequired));
            assert_eq!(p.evaluate(List::Connect, Some(&adm("c", b"good")), ctx), Err(ErrorCode::AdmissionRequired));
            // Lists are independent: a send-list scheme does not satisfy connect.
            let p2 = Policy { send: vec![entry("a")], connect: vec![entry("b")], ..Default::default() };
            assert_eq!(p2.evaluate(List::Connect, Some(&adm("a", b"good")), ctx), Err(ErrorCode::AdmissionRequired));
        });
    }

    #[test]
    fn failed_verification_is_rejected() {
        let p = Policy { send: vec![entry("a")], ..Default::default() };
        with_ctx(|ctx| {
            assert_eq!(p.evaluate(List::Send, Some(&adm("a", b"bad")), ctx), Err(ErrorCode::AdmissionRejected));
            assert_eq!(p.evaluate(List::Send, Some(&adm("a", b"misconfigured")), ctx), Err(ErrorCode::Internal));
            assert_eq!(p.evaluate(List::Send, Some(&adm("a", b"good")), ctx), Ok(None));
        });
    }

    #[test]
    fn any_listed_alternative_admits_with_its_age() {
        let p = Policy {
            connect: vec![entry("a").with_max_connection_age(30), entry("b").with_max_connection_age(600), entry("c")],
            ..Default::default()
        };
        with_ctx(|ctx| {
            assert_eq!(p.evaluate(List::Connect, Some(&adm("a", b"good")), ctx), Ok(Some(30)));
            assert_eq!(p.evaluate(List::Connect, Some(&adm("b", b"good")), ctx), Ok(Some(600)));
            assert_eq!(p.evaluate(List::Connect, Some(&adm("c", b"good")), ctx), Ok(None));
        });
    }

    #[test]
    fn only_connect_confers_an_age() {
        // Invalid policy (validate rejects it), but evaluate and offers stay spec-conformant.
        let p = Policy { send: vec![entry("a").with_max_connection_age(90)], ..Default::default() };
        with_ctx(|ctx| assert_eq!(p.evaluate(List::Send, Some(&adm("a", b"good")), ctx), Ok(None)));
        assert_eq!(p.offers(List::Send)[0].max_connection_age, None);
    }

    #[test]
    fn oversized_admission_is_too_large() {
        let p = Policy { connect: vec![entry("a")], ..Default::default() };
        // [ "a", bstr(n) ]: 1 + 2 + 3 + n bytes.
        let at_limit = adm("a", &vec![0; MAX_ADMISSION - 6]);
        let over = adm("a", &vec![0; MAX_ADMISSION - 5]);
        assert_eq!(cbor::encode(&at_limit.to_value()).len(), MAX_ADMISSION);
        assert_eq!(encoded_admission_len(&over), MAX_ADMISSION + 1);
        with_ctx(|ctx| {
            assert_eq!(p.evaluate(List::Connect, Some(&at_limit), ctx), Err(ErrorCode::AdmissionRejected));
            assert_eq!(p.evaluate(List::Connect, Some(&over), ctx), Err(ErrorCode::TooLarge));
            // Even when no admission is required: the limit is a stateless limit (spec §16).
            assert_eq!(Policy::default().evaluate(List::Connect, Some(&over), ctx), Err(ErrorCode::TooLarge));
        });
    }

    #[test]
    fn encoded_len_matches_encoder() {
        for (s, n) in [("", 0usize), ("pow", 8), ("ticket", 23), ("x", 24), ("y", 255), ("z", 256), ("w", 70_000)] {
            let a = adm(s, &vec![7; n]);
            assert_eq!(encoded_admission_len(&a), cbor::encode(&a.to_value()).len(), "{s} {n}");
        }
    }

    #[test]
    fn scheme_sees_context() {
        let p = Policy { send: vec![PolicyEntry::new(Arc::new(CtxProbe))], ..Default::default() };
        with_ctx(|ctx| {
            assert_eq!(p.evaluate(List::Send, Some(&adm("probe", b"c")), ctx), Ok(None));
            assert_eq!(p.evaluate(List::Send, Some(&adm("probe", b"d")), ctx), Err(ErrorCode::AdmissionRejected));
        });
    }

    #[test]
    fn wire_form() {
        let p = Policy {
            connect: vec![entry("a").with_max_connection_age(45), entry("b")],
            send: vec![entry("c")],
            admit: vec![entry("d")],
            ticket_ttl: 600,
        };
        let w = p.to_wire();
        assert_eq!(w.connect.len(), 2);
        assert_eq!(w.connect[0], Offer { scheme: "a".into(), params: b"a".to_vec(), max_connection_age: Some(45) });
        assert_eq!(w.connect[1].max_connection_age, None);
        assert_eq!(w.send[0].scheme, "c");
        assert_eq!(w.admit[0].scheme, "d");
        assert!(w.grants.is_empty());
        assert_eq!(w.ticket_ttl, 600);
        assert_eq!(p.offers(List::for_op(Op::Send)), w.send);
        assert_eq!(Policy::default().to_wire(), AdmissionPolicy::default());
    }

    #[test]
    fn validation() {
        assert_eq!(Policy::default().validate(), Ok(()));
        let ok = Policy { connect: vec![entry("a").with_max_connection_age(30), entry("b")], send: vec![entry("a")], ..Default::default() };
        assert_eq!(ok.validate(), Ok(()));
        let dup = Policy { send: vec![entry("a"), entry("a")], ..Default::default() };
        assert_eq!(dup.validate(), Err(PolicyError::DuplicateScheme { list: List::Send, scheme: "a" }));
        let short = Policy { connect: vec![entry("a").with_max_connection_age(29)], ..Default::default() };
        assert_eq!(short.validate(), Err(PolicyError::AgeTooShort { age: 29 }));
        let age_in_send = Policy { send: vec![entry("a").with_max_connection_age(60)], ..Default::default() };
        assert_eq!(age_in_send.validate(), Err(PolicyError::AgeNotAllowed { list: List::Send }));
        let age_in_admit = Policy { admit: vec![entry("a").with_max_connection_age(60)], ..Default::default() };
        assert_eq!(age_in_admit.validate(), Err(PolicyError::AgeNotAllowed { list: List::Admit }));
        let bad_id = Policy { admit: vec![entry("Bad")], ..Default::default() };
        assert_eq!(bad_id.validate(), Err(PolicyError::InvalidSchemeId("Bad")));
    }

    #[test]
    fn list_mapping() {
        assert_eq!(List::from(Op::Connect), List::Connect);
        assert_eq!(List::for_op(Op::Send), List::Send);
        assert_eq!(List::for_op(Op::Admit), List::Admit);
        assert_eq!(List::Admit.name(), "admit");
    }
}
