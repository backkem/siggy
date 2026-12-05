//! Inline `pow` admission (spec §7.3, specs/admission-pow.md) over both
//! bindings.

use std::time::Duration;

use siggy_client::{ClientError, FailReason, FakePeerPair, NoAdmission, TransportError};
use siggy_proto::{Admission, ErrorCode, Op, Permissions, Role};

use crate::common::*;

const BITS: u8 = 12;

fn pow(r: &siggy_proto::LogicalRequest, bits: u8) -> Option<Admission> {
    let credential = siggy_admission_pow::solve(&r.proof().encode(), bits);
    Some(Admission { scheme: "pow".into(), credential: credential.to_vec() })
}

#[tokio::test]
async fn connect_admission_is_enforced() {
    let server = start(|c| c.pow_bits = BITS).await;
    let room = pk_room();
    let peer = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
    for b in BINDINGS {
        let t = transport(&server, b);
        let check = |r: Result<Listener, TransportError>, code: ErrorCode| match r {
            Err(TransportError::Relay { code: got, offers }) => {
                assert_eq!(got, code, "{b:?}");
                // HTTPS answers with the policy's offers (binding-https-ws.md §7).
                if b == B::Ws {
                    assert_eq!(offers.len(), 1);
                    assert_eq!(offers[0].scheme, "pow");
                    assert_eq!(offers[0].max_connection_age, Some(30));
                }
            }
            other => panic!("{b:?}: expected {code:?}, got {other:?}"),
        };
        // Missing, or another scheme: admission_required.
        check(listen_with(&t, req(&peer, Op::Connect, vec![])).await, ErrorCode::AdmissionRequired);
        let bearer = with_admission(req(&peer, Op::Connect, vec![]), Some(Admission { scheme: "bearer".into(), credential: vec![1; 16] }));
        check(listen_with(&t, bearer).await, ErrorCode::AdmissionRequired);
        // A wrong solution, a solution for another request, a short credential,
        // an easier difficulty: admission_rejected.
        let r = req(&peer, Op::Connect, vec![]);
        let good = pow(&r, BITS).unwrap();
        let n = u64::from_be_bytes(good.credential.clone().try_into().unwrap());
        let mut wrong = good.clone();
        wrong.credential = n.wrapping_sub(1).to_be_bytes().to_vec();
        check(listen_with(&t, with_admission(r.clone(), Some(wrong))).await, ErrorCode::AdmissionRejected);
        let other = req(&peer, Op::Connect, vec![]);
        check(listen_with(&t, with_admission(other, Some(good.clone()))).await, ErrorCode::AdmissionRejected);
        let mut short = good.clone();
        short.credential.pop();
        check(listen_with(&t, with_admission(r.clone(), Some(short))).await, ErrorCode::AdmissionRejected);
        let easy = req(&peer, Op::Connect, vec![]);
        let easy_pow = pow(&easy, 1).unwrap();
        if !siggy_admission_pow::verify(&easy.proof().encode(), &easy_pow.credential.clone().try_into().unwrap(), BITS) {
            check(listen_with(&t, with_admission(easy, Some(easy_pow))).await, ErrorCode::AdmissionRejected);
        }
        // The right solution is admitted, with the offer's connection age.
        let l = listen_with(&t, with_admission(r, Some(good))).await.unwrap();
        assert!(l.expires_at <= now() + 30);
    }
}

/// Sends need no admission here (the send list is empty), so a pow
/// credential on a send is ignored (spec §7.3).
#[tokio::test]
async fn empty_send_list_ignores_credentials() {
    let server = start(|c| c.pow_bits = BITS).await;
    let room = pk_room();
    for b in BINDINGS {
        let t = transport(&server, b);
        let sender = room.peer(Role::Initiator, Permissions::ALL, now() + 3600);
        let receiver = room.peer(Role::Responder, Permissions::ALL, now() + 3600);
        let admit = |r: siggy_proto::LogicalRequest| {
            let a = pow(&r, BITS);
            with_admission(r, a)
        };
        let sending = listen_with(&t, admit(req(&sender, Op::Connect, vec![]))).await.unwrap();
        let mut receiving = listen_with(&t, admit(req(&receiver, Op::Connect, vec![]))).await.unwrap();
        let env = envelope(Role::Initiator);
        let junk = with_admission(req(&sender, Op::Send, env.clone()), Some(Admission { scheme: "pow".into(), credential: vec![0; 8] }));
        sending.send(junk).await.unwrap();
        assert_eq!(receiving.next_deliver(T).await.unwrap(), env);
    }
}

#[tokio::test]
async fn sdk_without_a_matching_strategy_fails_clearly() {
    let server = start(|c| c.pow_bits = BITS).await;
    let room = pk_room();
    for b in BINDINGS {
        let (pa, _pb) = FakePeerPair::new();
        let c = client(room.bundle(Role::Initiator), transport(&server, b), cont(), NoAdmission);
        let err = tokio::time::timeout(Duration::from_secs(15), c.run(pa)).await.unwrap().unwrap_err();
        assert_eq!(err, ClientError::Failed(FailReason::Relay(ErrorCode::AdmissionRequired)), "{b:?}");
    }
    assert_idle(&server).await;
}
