//! `guard.json`: ciphertext conformance scores (spec §11.6, Appendix B).
//!
//! Case: `input` (hex) → `scores` (`text`, `base64`, `sparse`, in bits,
//! six decimals), `max_model`, `max_score_floor` (the maximum rounded down)
//! and `verdict` (`"pass"` or `"reject"`, threshold 132). Implementations
//! computing in IEEE double precision should match each score to within
//! 1e-6 and the verdict exactly; inputs are chosen away from the threshold
//! except the documented boundary cases (spec Appendix B).

use siggy_guard::{Model, THRESHOLD, Verdict};
use siggy_proto::Role;

use crate::VectorFile;
use crate::fixtures::stream;
use crate::json::{J, h, obj};

fn model_name(m: Model) -> &'static str {
    match m {
        Model::Text => "text",
        Model::Base64 => "base64",
        Model::Sparse => "sparse",
    }
}

/// Rounds to six decimals so tiny libm differences cannot change the file.
fn six(x: f64) -> J {
    J::Float((x * 1e6).round() / 1e6)
}

fn case(name: &str, input: &[u8]) -> J {
    let s = siggy_guard::scores(input);
    let (model, max) = s.max();
    let verdict = siggy_guard::check(input);
    let reject = matches!(verdict, Verdict::Reject { .. });
    assert_eq!(reject, max.floor() >= THRESHOLD);
    obj([
        ("name", name.into()),
        ("input", h(input)),
        ("length", input.len().into()),
        ("scores", obj([("text", six(s.text)), ("base64", six(s.base64)), ("sparse", six(s.sparse))])),
        ("max_model", model_name(model).into()),
        ("max_score_floor", J::Float(max.floor())),
        ("verdict", if reject { "reject" } else { "pass" }.into()),
    ])
}

pub fn file() -> VectorFile {
    let sdp = b"v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:Qx4b\r\na=ice-pwd:9sYF0+ZqXk1bW3vQ7mYhP2aL\r\n";
    let mut padded = b"candidate:1 1 udp 2122260223 4f5e3a1b.local 54321 typ host".to_vec();
    padded.resize(144, 0);
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let b64: Vec<u8> = stream("base64", 300).iter().map(|b| A[(b & 63) as usize]).collect();
    let hello = siggy_e2e::SignalMessage::Hello { sent_at: crate::fixtures::TIMESTAMP }.encode();
    let mut unencrypted_hello = hello.clone();
    unencrypted_hello.extend_from_slice(&[0; 16]);
    // A real ciphertext: the sealed hello of e2e.json.
    let room = crate::fixtures::pk_room();
    let secret = siggy_e2e::SignalingSecret::from_bytes(crate::fixtures::arr(crate::fixtures::SECRET));
    let env = siggy_e2e::Endpoint::with_key_pair(&room, &secret, Role::Initiator, crate::fixtures::ephemeral(Role::Initiator))
        .seal_hello(crate::fixtures::TIMESTAMP)
        .unwrap();
    let ct = siggy_proto::Envelope::decode(&env, siggy_proto::MAX_CIPHERTEXT).unwrap().ciphertext;

    let cases = vec![
        case("pseudo-random 144 bytes", &stream("random-144", 144)),
        case("pseudo-random 1024 bytes", &stream("random-1024", 1024)),
        case("pseudo-random 4096 bytes", &stream("random-4096", 4096)),
        case("AES-GCM ciphertext of a hello", &ct),
        case("all zero 144 bytes", &[0; 144]),
        case("all zero 22 bytes (sparse boundary)", &[0; 22]),
        case("all zero 21 bytes (below sparse boundary)", &[0; 21]),
        case("97 text bytes (text boundary)", &[b'a'; 97]),
        case("96 text bytes (below text boundary)", &[b'a'; 96]),
        case("SDP plaintext", sdp),
        case("candidate plus zero padding", &padded),
        case("base64url text 300 bytes", &b64),
        case("unencrypted padded hello with zero tag", &unencrypted_hello),
        case("single byte", b"a"),
    ];
    VectorFile { name: "guard.json", cases }
}
