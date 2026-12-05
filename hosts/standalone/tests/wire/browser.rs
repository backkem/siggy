//! Browser-facing rules of the HTTPS + WebSocket binding (binding-https-ws.md
//! §2, §8): `Date` on every response and exposed through CORS, cookies
//! ignored, no Private Network Access, and no `bearer` token in the auth
//! subprotocol.

use siggy_binding::wspost::{self, cors};
use siggy_proto::{Admission, Op};
use tokio_tungstenite::tungstenite;

use crate::common::*;

fn exposed(headers: &reqwest::header::HeaderMap) -> Vec<String> {
    headers[cors::EXPOSE_HEADERS_HEADER].to_str().unwrap().split(',').map(|h| h.trim().to_ascii_lowercase()).collect()
}

/// A `Date` header in the IMF-fixdate form of RFC 9110 §5.6.7.
fn assert_date(headers: &reqwest::header::HeaderMap) {
    let date = headers.get("date").expect("Date header").to_str().unwrap();
    assert!(date.ends_with(" GMT") && date.len() == 29, "{date}");
}

#[tokio::test]
async fn every_response_carries_date_and_exposes_it() {
    let server = start(|c| c.pow_bits = 8).await;
    let client = http(&server);
    let base = ws_base(&server);
    let (i, _) = room();
    let env = i.envelope(200);

    let info = client.get(format!("{base}/v1/info")).send().await.unwrap();
    let send = post_send(&client, &server, &i, &env).await;
    let not_found = client.get(format!("{base}/nowhere")).send().await.unwrap();
    let skew = post_send_auth(&client, &server, &i.auth_at(Op::Send, &env, now() - 120, None), &env).await;
    let preflight = client
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/r/pk/send"))
        .header("origin", "https://app.example")
        .header("access-control-request-method", "POST")
        .send()
        .await
        .unwrap();
    for (what, r) in [("info", &info), ("send", &send), ("not found", &not_found), ("clock skew", &skew), ("preflight", &preflight)] {
        assert_date(r.headers());
        let e = exposed(r.headers());
        assert!(e.contains(&"date".to_owned()) && e.contains(&"siggy-message-id".to_owned()), "{what}: {e:?}");
    }
    let statuses = [&info, &send, &not_found, &skew].map(|r| r.status().as_u16());
    assert_eq!(statuses, [200, 202, 404, 401]);

    // A refused WebSocket handshake carries it too (binding-https-ws.md §5):
    // a browser client can read it from Info after a failed Connect.
    match ws_connect_with(&server, &i.auth(Op::Connect, b""), Carrier::Header).await {
        Err(tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), 402);
            assert!(resp.headers().get("date").is_some());
        }
        other => panic!("expected 402, got {:?}", other.map(|_| ())),
    }
    // And the upgrade itself.
    let (_ws, resp) = ws_connect_with(&server, &i.auth_pow(Op::Connect, b"", 8), Carrier::Header).await.unwrap();
    assert!(resp.headers().get("date").is_some());
}

#[tokio::test]
async fn no_private_network_opt_in() {
    let server = start(|_| {}).await;
    let r = http(&server)
        .request(reqwest::Method::OPTIONS, format!("{}/v1/r/pk/connect", ws_base(&server)))
        .header("origin", "https://public.example")
        .header("access-control-request-method", "GET")
        .header("access-control-request-private-network", "true")
        .header("access-control-request-local-network", "true")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    for (name, _) in r.headers() {
        let name = name.as_str();
        assert!(!name.contains("private-network") && !name.contains("local-network"), "{name}");
    }
    assert!(r.headers().get("access-control-allow-credentials").is_none());
}

#[tokio::test]
async fn cookies_are_ignored() {
    let server = start(|_| {}).await;
    let client = http(&server);
    let (i, r) = room();
    // Browsers send the relay host's cookies on the WebSocket handshake.
    let mut req = ws_request(&server, "/v1/r/pk/connect", &r.auth(Op::Connect, b""), Carrier::Subprotocol);
    req.headers_mut().insert("cookie", "session=secret; other=1".parse().unwrap());
    let (mut ws, resp) = ws_open(&server, req).await.unwrap();
    assert!(resp.headers().get("set-cookie").is_none());
    ws_subscribed(&mut ws).await;
    let env = i.envelope(200);
    let sent = client
        .post(format!("{}/v1/r/pk/send", ws_base(&server)))
        .header(wspost::AUTH_HEADER, wspost::encode_auth(&i.auth(Op::Send, &env)))
        .header("cookie", "session=secret")
        .body(env.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(sent.status(), 202);
    assert!(sent.headers().get("set-cookie").is_none());
    assert_eq!(ws_next_binary(&mut ws, T).await.unwrap(), env);
}

#[tokio::test]
async fn bearer_token_in_the_subprotocol_is_refused() {
    let server = start(|_| {}).await;
    let (i, _) = room();
    let mut auth = i.auth(Op::Connect, b"");
    auth.admission = Some(Admission { scheme: "bearer".into(), credential: b"static-api-key".to_vec() });
    // In the subprotocol: bad_request, before any authentication.
    let (status, body) = refused(ws_connect_with(&server, &auth, Carrier::Subprotocol).await);
    assert_eq!((status, body.as_slice()), (400, &b"bad_request"[..]));
    // The same request in the Siggy-Auth header is an ordinary request; this
    // relay's policy is empty, so it is admitted.
    let (mut ws, _) = ws_connect_with(&server, &auth, Carrier::Header).await.unwrap();
    ws_subscribed(&mut ws).await;
    // Other schemes may use the subprotocol.
    let mut other = i.auth(Op::Connect, b"");
    other.admission = Some(Admission { scheme: "ticket".into(), credential: vec![1; 40] });
    let (mut ws, _) = ws_connect_with(&server, &other, Carrier::Subprotocol).await.unwrap();
    ws_subscribed(&mut ws).await;
}
