//! The ciphertext conformance test in the send pipeline (spec §11.6,
//! Appendix B; docs/implementation.md §9).

use super::*;
use crate::{GuardMode, GuardModel};
use siggy_proto::ErrorCode;

fn plaintext_sdp() -> Vec<u8> {
    let sdp = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
               a=msid-semantic: WMS\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
               a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdefghijklmn\r\na=fingerprint:sha-256 AB:CD:EF\r\n";
    sdp.as_bytes().to_vec()
}

fn base64_text() -> Vec<u8> {
    b64::encode(&random_bytes("b64", 300)).into_bytes()
}

fn zeros() -> Vec<u8> {
    vec![0; 200]
}

/// Encrypted-looking CBOR SignalMessage with zero padding, unencrypted.
fn padded_cbor() -> Vec<u8> {
    let mut m = vec![0x83, 0x00, 0xf6, 0x58, 0x80];
    m.extend_from_slice(&[0; 128]);
    m.extend_from_slice(&[0; 16]);
    m
}

/// Unencrypted ciphertext stand-ins, with the model expected to flag them where
/// it is unambiguous (text often scores highest under `sparse` too).
fn suspicious() -> [(Vec<u8>, Option<GuardModel>); 4] {
    [(plaintext_sdp(), None), (base64_text(), None), (zeros(), Some(GuardModel::Sparse)), (padded_cbor(), Some(GuardModel::Sparse))]
}

fn envelope_ciphertext(body: &[u8]) -> Vec<u8> {
    Envelope::decode(body, siggy_proto::MAX_CIPHERTEXT).unwrap().ciphertext
}

#[test]
fn enforce_rejects_plaintext() {
    let h = harness();
    assert_eq!(h.relay.config().guard, GuardMode::Enforce);
    let (a, _) = pk_pair("room-guard");
    for (ct, _) in suspicious() {
        assert!(ct.len() >= 144);
        let r = req(&a, Op::Send, &envelope_with(Role::Initiator, ct));
        assert_eq!(h.send(&r).unwrap_err(), ErrorCode::PlaintextSuspected);
    }
    assert!(h.published().is_empty(), "rejected envelopes are never published");
}

#[test]
fn observe_publishes_and_reports() {
    let h = harness_with(Config { guard: GuardMode::Observe, ..Config::default() }, Policy::default(), KEY);
    let (a, _) = pk_pair("room-observe");
    for (ct, model) in suspicious() {
        let len = ct.len();
        let body = envelope_with(Role::Initiator, ct);
        let receipt = h.send(&req(&a, Op::Send, &body)).unwrap();
        let finding = receipt.guard.unwrap();
        let siggy_guard::Verdict::Reject { model: expected, score } = siggy_guard::check(&envelope_ciphertext(&body)) else {
            panic!("passed")
        };
        assert_eq!((finding.model, finding.score), (expected, score));
        if let Some(model) = model {
            assert_eq!(finding.model, model);
        }
        assert_eq!(finding.len, len);
        assert!(finding.score >= siggy_guard::THRESHOLD);
        assert_eq!(h.published().last().unwrap().envelope, body);
    }
    assert_eq!(h.published().len(), 4);
    // Random ciphertext: no finding.
    assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 300))).unwrap().guard, None);
}

#[test]
fn off_skips_the_test() {
    let h = harness_with(Config { guard: GuardMode::Off, ..Config::default() }, Policy::default(), KEY);
    let (a, _) = pk_pair("room-off");
    for (ct, _) in suspicious() {
        let body = envelope_with(Role::Initiator, ct);
        assert_eq!(h.send(&req(&a, Op::Send, &body)).unwrap().guard, None);
        assert_eq!(h.published().last().unwrap().envelope, body);
    }
    assert_eq!(h.published().len(), 4);
}

#[test]
fn structural_checks_apply_in_every_mode() {
    for guard in [GuardMode::Enforce, GuardMode::Observe, GuardMode::Off] {
        let h = harness_with(Config { guard, ..Config::default() }, Policy::default(), KEY);
        let (a, _) = pk_pair("room-modes");
        assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Initiator, 143))).unwrap_err(), ErrorCode::BadRequest);
        assert_eq!(h.send(&req(&a, Op::Send, &envelope(Role::Responder, 300))).unwrap_err(), ErrorCode::Forbidden);
    }
}

#[test]
fn random_ciphertext_is_accepted() {
    let h = harness();
    let (a, _) = pk_pair("room-random");
    for n in [144, 145, 200, 1000, 4096, 49_152] {
        let body = envelope(Role::Initiator, n);
        let receipt = h.send(&req(&a, Op::Send, &body)).unwrap();
        assert_eq!(receipt.guard, None);
    }
    assert_eq!(h.published().len(), 6);
}
