//! The `pow` admission policy over the wire (spec §7.3, §12.2; docs/implementation.md §8
//! public-good recipe).

use siggy_admission_pow::{encode_params, verify};
use siggy_binding::wspost;
use siggy_proto::{Admission, AdmissionChallenge, ErrorCode, Info, LogicalRequest, Offer, Op};

use crate::common::*;

const BITS: u8 = 8;

fn pow_offer() -> Offer {
    Offer { scheme: "pow".into(), params: encode_params(BITS), max_connection_age: Some(30) }
}

/// A Connect auth whose `pow` credential does not verify.
fn bad_pow(peer: &Peer) -> siggy_proto::RequestAuth {
    let mut auth = peer.auth(Op::Connect, b"");
    let proof = LogicalRequest { op: Op::Connect, scheme: "pk".into(), auth: auth.clone(), body: Vec::new() }.proof().encode();
    let credential = (0u64..).map(u64::to_be_bytes).find(|c| !verify(&proof, c, BITS)).unwrap();
    auth.admission = Some(Admission { scheme: "pow".into(), credential: credential.to_vec() });
    auth
}

#[tokio::test]
async fn policy_published_in_info() {
    let server = start(|c| c.pow_bits = BITS).await;
    let r = http(&server).get(format!("{}/v1/info", ws_base(&server))).send().await.unwrap();
    let info = Info::decode(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(info.admission.connect, vec![pow_offer()]);
    assert!(info.admission.send.is_empty() && info.admission.admit.is_empty() && info.admission.grants.is_empty());
}

#[tokio::test]
async fn websocket_connect_requires_pow() {
    let server = start(|c| c.pow_bits = BITS).await;
    let (i, r) = room();

    let (status, body) = refused(ws_connect_with(&server, &i.auth(Op::Connect, b""), Carrier::Header).await);
    assert_eq!(status, 402);
    let challenge = AdmissionChallenge::decode(&body).unwrap();
    assert_eq!(challenge.code, u64::from(ErrorCode::AdmissionRequired.close_code()));
    assert_eq!(challenge.offers, vec![pow_offer()]);

    let (status, body) = refused(ws_connect_with(&server, &bad_pow(&i), Carrier::Header).await);
    assert_eq!(status, 402);
    assert_eq!(AdmissionChallenge::decode(&body).unwrap().code, u64::from(ErrorCode::AdmissionRejected.close_code()));

    // Solved: admitted, with the offer's 30 s connection age.
    let (mut ws_i, _) = ws_connect_with(&server, &i.auth_pow(Op::Connect, b"", BITS), Carrier::Subprotocol).await.unwrap();
    let expires_at = ws_subscribed(&mut ws_i).await;
    let t = now();
    assert!(expires_at <= t + 30 && expires_at + 2 >= t + 30, "expires_at {expires_at}, now {t}");

    // Send needs no admission.
    let (mut ws_r, _) = ws_connect_with(&server, &r.auth_pow(Op::Connect, b"", BITS), Carrier::Header).await.unwrap();
    ws_subscribed(&mut ws_r).await;
    let env = i.envelope(200);
    let resp = post_send(&http(&server), &server, &i, &env).await;
    assert_eq!(resp.status(), 202);
    assert_eq!(ws_next_binary(&mut ws_r, T).await.unwrap(), env);
}

#[tokio::test]
async fn admission_challenge_is_cbor() {
    let server = start(|c| c.pow_bits = BITS).await;
    let (i, _) = room();
    let req = ws_request(&server, "/v1/r/pk/connect", &i.auth(Op::Connect, b""), Carrier::Header);
    match ws_open(&server, req).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.headers()["content-type"], wspost::CONTENT_TYPE_CBOR);
        }
        other => panic!("expected 402, got {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn webtransport_connect_requires_pow() {
    let server = start(|c| c.pow_bits = BITS).await;
    let (i, r) = room();
    match wt_subscribe_auth(&server, &i.auth(Op::Connect, b"")).await {
        Err((code, _conn)) => assert_eq!(code, ErrorCode::AdmissionRequired.close_code()),
        Ok(_) => panic!("admitted without pow"),
    }
    match wt_subscribe_auth(&server, &bad_pow(&i)).await {
        Err((code, _conn)) => assert_eq!(code, ErrorCode::AdmissionRejected.close_code()),
        Ok(_) => panic!("admitted with bad pow"),
    }
    let sub_i = wt_subscribe_auth(&server, &i.auth_pow(Op::Connect, b"", BITS)).await.map_err(|(c, _)| c).unwrap();
    assert!(sub_i.expires_at <= now() + 30);
    let mut sub_r = wt_subscribe_auth(&server, &r.auth_pow(Op::Connect, b"", BITS)).await.map_err(|(c, _)| c).unwrap();
    let env = i.envelope(200);
    assert_eq!(sub_i.send(&i, &env).await.code, 0);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);
}

/// Low-bit `pow` on Send (the `--public` recipe, admission-pow.md §5), over
/// both bindings, with the session's verified credential on WebTransport.
#[tokio::test]
async fn send_pow_is_enforced() {
    const SEND_BITS: u8 = 4;
    let server = start(|c| c.send_pow_bits = SEND_BITS).await;
    let r_info = http(&server).get(format!("{}/v1/info", ws_base(&server))).send().await.unwrap();
    let info = Info::decode(&r_info.bytes().await.unwrap()).unwrap();
    assert!(info.admission.connect.is_empty());
    assert_eq!(info.admission.send, vec![Offer { scheme: "pow".into(), params: encode_params(SEND_BITS), max_connection_age: None }]);

    let (i, r) = room();
    let mut sub_r = wt_subscribe(&server, &r).await;
    let client = http(&server);
    let env = i.envelope(200);
    let resp = post_send(&client, &server, &i, &env).await;
    assert_eq!(resp.status(), 402);
    let resp = post_send_auth(&client, &server, &i.auth_pow(Op::Send, &env, SEND_BITS), &env).await;
    assert_eq!(resp.status(), 202);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);

    let sub_i = wt_subscribe(&server, &i).await;
    let env = i.envelope(300);
    assert_eq!(sub_i.send(&i, &env).await.code, ErrorCode::AdmissionRequired.close_code());
    let auth = i.auth_pow(Op::Send, &env, SEND_BITS);
    let resp = sub_i.send_request(&siggy_binding::wt::SendRequest::from_auth(&auth, env.clone()).encode()).await;
    assert_eq!(resp.code, 0);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);
}
