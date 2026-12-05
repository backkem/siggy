//! `binding.json`: wire encodings of both bindings
//! (specs/binding-https-ws.md, specs/binding-webtransport.md).
//!
//! Case kinds (field `"kind"`):
//! - `siggy_auth`: a signed `pk` `RequestAuth` (fields, `encoding` =
//!   canonical CBOR) → `header` (the `Siggy-Auth` value, base64url),
//!   `subprotocol` (the `siggy.auth.` token) and `protocol_header` (what a
//!   browser offers in `Sec-WebSocket-Protocol`) (https-ws §2).
//! - `control_frame`: a WebSocket text frame → its exact `json` (https-ws §5).
//! - `status`: an error code `code` → `http_status` and `close_code`
//!   (core §12.2, https-ws §7).
//! - `error_body`: an error response `body` for `code` (an
//!   `AdmissionChallenge` with `offers`, or the code name) (https-ws §7).
//! - `varint`: `value` (a decimal string, values reach 2⁶² − 1) → minimal
//!   QUIC `encoding` (RFC 9000 §16, webtransport §1).
//! - `varint_read`: an `encoding`, possibly non-minimal → `value` and
//!   `length` consumed.
//! - `wt_frame`: `frame_type` and `value` → the frame `encoding`
//!   (`type ‖ length ‖ value`, webtransport §1, §3, §5). `meaning` names it;
//!   `expires_at`, `code` or `envelope` give the value's source.
//! - `wt_frame_header`: for a long value, only `type ‖ length` (`header`)
//!   for `value_len` bytes.
//! - `connect_reply`, `send_response`: `code` (and `message_id`) → canonical
//!   `encoding` (webtransport §5, §6).
//! - `send_request`: a Send `RequestAuth` and `envelope` → `encoding` of the
//!   `SendRequest`, which drops the credential (webtransport §6).
//! - `info_invalid`: an `Info` `encoding` that is canonical CBOR but not a
//!   valid `Info` (core §12.3, §7.2); decoders refuse it.

use ed25519_dalek::{Signer, SigningKey};
use siggy_binding::wspost::{self, ControlFrame};
use siggy_binding::wt::{self, ConnectReply, SendRequest, SendResponse};
use siggy_proto::{Admission, AdmissionPolicy, Envelope, ErrorCode, Info, Offer, Op, RequestAuth, RequestProof, Role, hash};

use crate::VectorFile;
use crate::fixtures::{self, TIMESTAMP, arr, pattern, pk_capability, pk_room, room_json};
use crate::json::{J, h, obj};

/// A `pk` request of `role` signed by its fixed peer key.
fn signed(role: Role, op: Op, body: &[u8], admission: Option<Admission>) -> RequestAuth {
    let credential = pk_capability(role);
    let nonce = arr(fixtures::REQUEST_NONCE);
    let proof = RequestProof::new(op, "pk", &credential, TIMESTAMP, nonce, body).encode();
    let seed = arr(match role {
        Role::Initiator => fixtures::INITIATOR_SEED,
        Role::Responder => fixtures::RESPONDER_SEED,
    });
    let signature = SigningKey::from_bytes(&seed).sign(&proof).to_bytes().to_vec();
    RequestAuth { credential, timestamp: TIMESTAMP, request_nonce: nonce, proof: signature, admission }
}

fn admission_json(a: &Option<Admission>) -> J {
    match a {
        None => J::Null,
        Some(a) => obj([("scheme", a.scheme.as_str().into()), ("credential", h(&a.credential))]),
    }
}

fn auth_fields(auth: &RequestAuth) -> Vec<(String, J)> {
    vec![
        ("credential".into(), h(&auth.credential)),
        ("timestamp".into(), auth.timestamp.into()),
        ("request_nonce".into(), h(auth.request_nonce)),
        ("proof".into(), h(&auth.proof)),
        ("admission".into(), admission_json(&auth.admission)),
    ]
}

fn with_fields(mut j: J, fields: Vec<(String, J)>) -> J {
    if let J::Obj(pairs) = &mut j {
        pairs.extend(fields);
    }
    j
}

fn auth_case(name: &str, op: Op, auth: &RequestAuth) -> J {
    let header = wspost::encode_auth(auth);
    assert_eq!(&wspost::decode_auth(&header).unwrap(), auth);
    let [v1, token] = wspost::client_subprotocols(auth);
    let protocol_header = format!("{v1}, {token}");
    assert_eq!(wspost::connect_auth(None, Some(&protocol_header)).unwrap().auth, *auth);
    let base = obj([("name", name.into()), ("kind", "siggy_auth".into()), ("op", op.segment().into())]);
    with_fields(base, auth_fields(auth))
        .with("encoding", h(auth.encode()))
        .with("header", header)
        .with("subprotocol", token)
        .with("protocol_header", protocol_header)
}

fn frame_case(name: &str, meaning: &str, frame_type: u64, value: &[u8], encoding: Vec<u8>, extra: Vec<(String, J)>) -> J {
    assert_eq!(encoding, wt::encode_frame(frame_type, value));
    let mut reader = wt::FrameReader::default();
    reader.push(&encoding);
    assert_eq!(reader.next_frame().unwrap().unwrap(), (frame_type, value.to_vec()));
    let base = obj([("name", name.into()), ("kind", "wt_frame".into()), ("meaning", meaning.into()), ("frame_type", frame_type.into())]);
    with_fields(base, extra).with("value", h(value)).with("encoding", h(encoding))
}

fn offer_json(o: &Offer) -> J {
    obj([("scheme", o.scheme.as_str().into()), ("params", h(&o.params)), ("max_connection_age", o.max_connection_age.into())])
}

pub fn file() -> VectorFile {
    let mut cases = Vec::new();

    // Siggy-Auth and subprotocol carriers.
    let envelope = Envelope {
        sender_role: Role::Responder,
        sender_ephemeral: fixtures::ephemeral_public(Role::Responder),
        receiver_ephemeral: Some(fixtures::ephemeral_public(Role::Initiator)),
        sequence: 3,
        ciphertext: pattern(0x3c, 160),
    }
    .encode();
    let connect = signed(Role::Initiator, Op::Connect, b"", None);
    cases.push(auth_case("auth connect initiator", Op::Connect, &connect));
    let pow = Admission { scheme: "pow".into(), credential: pattern(0x07, 8) };
    let connect_pow = signed(Role::Responder, Op::Connect, b"", Some(pow.clone()));
    cases.push(auth_case("auth connect responder with pow", Op::Connect, &connect_pow));
    let send = signed(Role::Responder, Op::Send, &envelope, None);
    cases.push(auth_case("auth send responder", Op::Send, &send));

    // WebSocket control frames.
    for (name, frame) in [
        ("control subscribed", ControlFrame::Subscribed { expires_at: TIMESTAMP + 60 }),
        ("control subscribed zero", ControlFrame::Subscribed { expires_at: 0 }),
        ("control ping", ControlFrame::Ping),
    ] {
        let json = frame.to_json();
        assert_eq!(ControlFrame::from_json(&json).unwrap(), frame);
        let mut c = obj([("name", name.into()), ("kind", "control_frame".into())]);
        if let ControlFrame::Subscribed { expires_at } = frame {
            c = c.with("type", "subscribed").with("expires_at", expires_at);
        } else {
            c = c.with("type", "ping");
        }
        cases.push(c.with("json", json));
    }

    // Error codes and bodies.
    for code in ErrorCode::ALL {
        cases.push(obj([
            ("name", format!("status {}", code.name()).into()),
            ("kind", "status".into()),
            ("code", code.name().into()),
            ("http_status", J::from(code.http_status().map(u64::from))),
            ("binding_status", u64::from(wspost::status(code)).into()),
            ("close_code", u64::from(code.close_code()).into()),
        ]));
    }
    let offers = vec![Offer { scheme: "pow".into(), params: siggy_admission_pow::encode_params(18), max_connection_age: Some(30) }];
    for (code, offers) in [
        (ErrorCode::AdmissionRequired, offers.clone()),
        (ErrorCode::AdmissionRejected, offers),
        (ErrorCode::ClockSkew, vec![]),
        (ErrorCode::NotFound, vec![]),
    ] {
        let r = wspost::error_response(code, &offers);
        cases.push(obj([
            ("name", format!("error body {}", code.name()).into()),
            ("kind", "error_body".into()),
            ("code", code.name().into()),
            ("offers", J::Arr(offers.iter().map(offer_json).collect())),
            ("http_status", u64::from(r.status).into()),
            ("content_type", r.content_type.into()),
            ("body", h(&r.body)),
        ]));
    }

    // QUIC varints.
    for v in [0u64, 1, 37, 63, 64, 15_293, 16_383, 16_384, 494_878_333, (1 << 30) - 1, 1 << 30, 151_288_809_941_952_652, wt::VARINT_MAX] {
        let mut enc = Vec::new();
        wt::write_varint(&mut enc, v);
        assert_eq!(wt::read_varint(&enc), Some((v, enc.len())));
        cases.push(obj([
            ("name", format!("varint {v}").into()),
            ("kind", "varint".into()),
            ("value", v.to_string().into()),
            ("encoding", h(enc)),
        ]));
    }
    for (name, enc, value) in [
        ("varint read 2-byte one", vec![0x40, 0x01], 1u64),
        ("varint read 4-byte one", vec![0x80, 0, 0, 1], 1),
        ("varint read 8-byte 37", vec![0xc0, 0, 0, 0, 0, 0, 0, 37], 37),
        ("varint read with trailing bytes", vec![0x25, 0xff, 0xff], 37),
    ] {
        let (v, n) = wt::read_varint(&enc).unwrap();
        assert_eq!(v, value);
        cases.push(obj([
            ("name", name.into()),
            ("kind", "varint_read".into()),
            ("encoding", h(&enc)),
            ("value", v.to_string().into()),
            ("length", n.into()),
        ]));
    }

    // WebTransport delivery and Info frames.
    let expires_at = TIMESTAMP + 30;
    cases.push(frame_case(
        "frame subscribed",
        "subscribed",
        wt::FRAME_SUBSCRIBED,
        &wt::encode_subscribed(expires_at),
        wt::subscribed_frame(expires_at),
        vec![("expires_at".into(), expires_at.into())],
    ));
    cases.push(frame_case(
        "frame deliver",
        "deliver",
        wt::FRAME_DELIVER,
        &envelope,
        wt::deliver_frame(&envelope),
        vec![("envelope".into(), h(&envelope))],
    ));
    let big = Envelope {
        sender_role: Role::Initiator,
        sender_ephemeral: fixtures::ephemeral_public(Role::Initiator),
        receiver_ephemeral: None,
        sequence: 0,
        ciphertext: pattern(0x11, 20_000),
    }
    .encode();
    // A value long enough for a 4-byte length: only the header is listed.
    let frame = wt::deliver_frame(&big);
    assert_eq!(&frame[frame.len() - big.len()..], &big[..]);
    cases.push(obj([
        ("name", "frame header deliver large".into()),
        ("kind", "wt_frame_header".into()),
        ("frame_type", wt::FRAME_DELIVER.into()),
        ("value_len", big.len().into()),
        ("header", h(&frame[..frame.len() - big.len()])),
    ]));
    for code in [ErrorCode::SessionExpired, ErrorCode::Unavailable, ErrorCode::SlowConsumer] {
        let c = code.close_code();
        cases.push(frame_case(
            &format!("frame closing {}", code.name()),
            "closing",
            wt::FRAME_CLOSING,
            &wt::encode_closing(c),
            wt::closing_frame(c),
            vec![("code".into(), u64::from(c).into())],
        ));
    }
    let info = Info {
        room_schemes: vec!["pk".into(), "x-test".into()],
        max_ciphertext: 49_152,
        max_connection_age: 60,
        admission: AdmissionPolicy {
            connect: vec![Offer { scheme: "pow".into(), params: siggy_admission_pow::encode_params(18), max_connection_age: Some(30) }],
            send: vec![],
            admit: vec![],
            grants: vec![],
            ticket_ttl: 0,
        },
    };
    cases.push(frame_case("frame info", "info", wt::FRAME_INFO, &info.encode(), wt::info_frame(&info), vec![]));

    // Info that encodes but is invalid (core §12.3, §7.2): decoders refuse it.
    let pow_offer =
        |age: Option<u64>| Offer { scheme: "pow".into(), params: siggy_admission_pow::encode_params(18), max_connection_age: age };
    let schemes = |s: &[&str]| s.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
    let invalid = [
        ("info invalid: a room scheme twice", Info { room_schemes: schemes(&["pk", "pk"]), ..info.clone() }),
        ("info invalid: no pk", Info { room_schemes: schemes(&["x-test"]), ..info.clone() }),
        ("info invalid: an uppercase scheme", Info { room_schemes: schemes(&["pk", "Pk"]), ..info.clone() }),
        ("info invalid: a scheme of 17 characters", Info { room_schemes: schemes(&["pk", "abcdefghijklmnopq"]), ..info.clone() }),
        ("info invalid: max_ciphertext 49153", Info { max_ciphertext: 49_153, ..info.clone() }),
        (
            "info invalid: an offer twice in connect",
            Info {
                admission: AdmissionPolicy { connect: vec![pow_offer(Some(30)), pow_offer(None)], ..info.admission.clone() },
                ..info.clone()
            },
        ),
        (
            "info invalid: an age on a send offer",
            Info { admission: AdmissionPolicy { send: vec![pow_offer(Some(30))], ..info.admission.clone() }, ..info.clone() },
        ),
        (
            "info invalid: an age on an admit offer",
            Info { admission: AdmissionPolicy { admit: vec![pow_offer(Some(30))], ..info.admission.clone() }, ..info.clone() },
        ),
        (
            "info invalid: an empty offer scheme",
            Info {
                admission: AdmissionPolicy {
                    grants: vec![Offer { scheme: String::new(), params: vec![], max_connection_age: None }],
                    ..info.admission.clone()
                },
                ..info.clone()
            },
        ),
    ];
    for (name, bad) in invalid {
        let encoding = bad.encode();
        assert!(Info::decode(&encoding).is_err(), "{name}");
        cases.push(obj([("name", name.into()), ("kind", "info_invalid".into()), ("encoding", h(encoding))]));
    }

    // WebTransport bidirectional messages.
    for code in [None, Some(ErrorCode::Unauthorized), Some(ErrorCode::AdmissionRequired), Some(ErrorCode::ClockSkew)] {
        let reply = code.map_or(ConnectReply::ok(), ConnectReply::error);
        let enc = reply.encode();
        assert_eq!(ConnectReply::decode(&enc).unwrap(), reply);
        cases.push(obj([
            ("name", format!("connect reply {}", code.map_or("ok", ErrorCode::name)).into()),
            ("kind", "connect_reply".into()),
            ("code", u64::from(reply.code).into()),
            ("encoding", h(enc)),
        ]));
    }
    for (name, auth) in [
        ("send request", signed(Role::Responder, Op::Send, &envelope, None)),
        ("send request with pow", signed(Role::Responder, Op::Send, &envelope, Some(pow))),
    ] {
        let req = SendRequest::from_auth(&auth, envelope.clone());
        let enc = req.encode();
        let back = SendRequest::decode(&enc).unwrap().into_logical("pk", &auth.credential);
        assert_eq!(back.auth, auth);
        let fields: Vec<(String, J)> = auth_fields(&auth).into_iter().filter(|(k, _)| k != "credential").collect();
        let base = obj([("name", name.into()), ("kind", "send_request".into()), ("session_credential", h(&auth.credential))]);
        cases.push(with_fields(base, fields).with("envelope", h(&envelope)).with("encoding", h(enc)));
    }
    let room = pk_room();
    let message_id = hash::message_id(&room, &envelope);
    for resp in
        [SendResponse::accepted(message_id), SendResponse::error(ErrorCode::Forbidden), SendResponse::error(ErrorCode::PlaintextSuspected)]
    {
        let enc = resp.encode();
        assert_eq!(SendResponse::decode(&enc).unwrap(), resp);
        let name = match &resp.message_id {
            Some(_) => "send response accepted".to_owned(),
            None => format!("send response {}", resp.code),
        };
        let mut c = obj([
            ("name", name.into()),
            ("kind", "send_response".into()),
            ("code", u64::from(resp.code).into()),
            ("message_id", resp.message_id.clone().into()),
        ]);
        if resp.message_id.is_some() {
            c = c.with("room", room_json(&room)).with("envelope", h(&envelope));
        }
        cases.push(c.with("encoding", h(enc)));
    }
    VectorFile { name: "binding.json", cases }
}
