//! Repeated requests (spec §9; host-standalone.md §5): the relay remembers
//! each request that succeeds, over both bindings, and refuses an exact
//! repeat with `unauthorized`.

use std::time::Duration;

use siggy_binding::wt::SendRequest;
use siggy_proto::{Admission, ErrorCode, LogicalRequest, Op, RequestAuth};

use crate::common::*;

/// Attaches a `pow` solution to `auth` without changing anything else, as a
/// client retrying after `admission_required` does.
fn solved(auth: &RequestAuth, op: Op, body: &[u8], bits: u8) -> RequestAuth {
    let proof = LogicalRequest { op, scheme: "pk".into(), auth: auth.clone(), body: body.to_vec() }.proof().encode();
    let mut out = auth.clone();
    out.admission = Some(Admission { scheme: "pow".into(), credential: siggy_admission_pow::solve(&proof, bits).to_vec() });
    out
}

#[tokio::test]
async fn a_replayed_send_is_refused_on_both_bindings() {
    let server = start(|_| {}).await;
    let client = http(&server);
    let (i, r) = room();
    let mut sub_r = wt_subscribe(&server, &r).await;

    // HTTPS: the same request twice.
    let env = i.envelope(200);
    let auth = i.auth(Op::Send, &env);
    assert_eq!(post_send_auth(&client, &server, &auth, &env).await.status(), 202);
    let again = post_send_auth(&client, &server, &auth, &env).await;
    assert_eq!(again.status(), 401);
    assert_eq!(again.text().await.unwrap(), "unauthorized");
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env);

    // The cache spans the bindings: accepted over HTTPS, refused over
    // WebTransport, and the other way round.
    let sub_i = wt_subscribe(&server, &i).await;
    let code = sub_i.send_request(&SendRequest::from_auth(&auth, env.clone()).encode()).await.code;
    assert_eq!(code, ErrorCode::Unauthorized.close_code());
    let env2 = i.envelope(210);
    let auth2 = i.auth(Op::Send, &env2);
    let bytes = SendRequest::from_auth(&auth2, env2.clone()).encode();
    assert_eq!(sub_i.send_request(&bytes).await.code, 0);
    assert_eq!(sub_i.send_request(&bytes).await.code, ErrorCode::Unauthorized.close_code());
    assert_eq!(post_send_auth(&client, &server, &auth2, &env2).await.status(), 401);
    assert_eq!(sub_r.next_deliver(T).await.unwrap(), env2);
    assert!(sub_r.next_deliver(Duration::from_millis(300)).await.is_none(), "each envelope delivered once");
}

#[tokio::test]
async fn a_replayed_connect_is_refused_on_both_bindings() {
    let server = start(|_| {}).await;
    let (i, _) = room();
    let auth = i.auth(Op::Connect, b"");
    let (mut ws, _) = ws_connect_with(&server, &auth, Carrier::Header).await.unwrap();
    ws_subscribed(&mut ws).await;
    let (status, body) = refused(ws_connect_with(&server, &auth, Carrier::Subprotocol).await);
    assert_eq!((status, body.as_slice()), (401, &b"unauthorized"[..]));
    match wt_subscribe_auth(&server, &auth).await {
        Err((code, _)) => assert_eq!(code, ErrorCode::Unauthorized.close_code()),
        Ok(_) => panic!("replayed Connect accepted over WebTransport"),
    }

    let auth = i.auth(Op::Connect, b"");
    let _sub = wt_subscribe_auth(&server, &auth).await.map_err(|(c, _)| c).unwrap();
    match wt_subscribe_auth(&server, &auth).await {
        Err((code, _)) => assert_eq!(code, ErrorCode::Unauthorized.close_code()),
        Ok(_) => panic!("replayed Connect accepted over WebTransport"),
    }
    assert_eq!(refused(ws_connect_with(&server, &auth, Carrier::Header).await).0, 401);
    assert_eq!(server.stats().replay_entries, 2);
}

#[tokio::test]
async fn a_request_refused_with_402_can_be_retried() {
    const BITS: u8 = 4;
    let server = start(|c| {
        c.pow_bits = BITS;
        c.send_pow_bits = BITS;
    })
    .await;
    let client = http(&server);
    let (i, _) = room();

    // Send: 402, then the same request with a solution.
    let env = i.envelope(200);
    let auth = i.auth(Op::Send, &env);
    assert_eq!(post_send_auth(&client, &server, &auth, &env).await.status(), 402);
    assert_eq!(server.stats().replay_entries, 0, "a refused request is not recorded");
    let retry = solved(&auth, Op::Send, &env, BITS);
    assert_eq!((retry.request_nonce, retry.timestamp), (auth.request_nonce, auth.timestamp));
    assert_eq!(post_send_auth(&client, &server, &retry, &env).await.status(), 202);
    assert_eq!(post_send_auth(&client, &server, &retry, &env).await.status(), 401);

    // Connect, over each binding.
    let auth = i.auth(Op::Connect, b"");
    assert_eq!(refused(ws_connect_with(&server, &auth, Carrier::Header).await).0, 402);
    let (mut ws, _) = ws_connect_with(&server, &solved(&auth, Op::Connect, b"", BITS), Carrier::Header).await.unwrap();
    ws_subscribed(&mut ws).await;
    let auth = i.auth(Op::Connect, b"");
    match wt_subscribe_auth(&server, &auth).await {
        Err((code, _)) => assert_eq!(code, ErrorCode::AdmissionRequired.close_code()),
        Ok(_) => panic!("admitted without pow"),
    }
    let _sub = wt_subscribe_auth(&server, &solved(&auth, Op::Connect, b"", BITS)).await.map_err(|(c, _)| c).unwrap();
    assert_eq!(server.stats().replay_entries, 3);
}

#[tokio::test]
async fn the_cache_capacity_is_a_limit() {
    let server = start(|c| c.limits.replay_entries = 2).await;
    let client = http(&server);
    let (i, _) = room();
    for _ in 0..2 {
        assert_eq!(post_send(&client, &server, &i, &i.envelope(200)).await.status(), 202);
    }
    let resp = post_send(&client, &server, &i, &i.envelope(200)).await;
    assert_eq!(resp.status(), 429);
    assert_eq!(resp.text().await.unwrap(), "rate_limited");
    assert_eq!(server.stats().replay_entries, 2);
}
