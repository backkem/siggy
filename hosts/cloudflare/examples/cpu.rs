//! What the Worker's relay pipeline costs in processor time per request
//! (host-cloudflare.md §5; the Workers Free plan allows 10 ms per request).
//!
//! It runs relay-core as the Worker does ([`siggy_host_cloudflare::relay`])
//! over requests signed beforehand, and prints the time per request of each
//! operation. Natively:
//!
//! ```sh
//! cargo run --release -p siggy-host-cloudflare --example cpu
//! ```
//!
//! and as WebAssembly in V8, the engine of Workers (with Node):
//!
//! ```sh
//! cargo build --release -p siggy-host-cloudflare --example cpu --target wasm32-wasip1
//! node hosts/cloudflare/cpu-wasi.mjs target/wasm32-wasip1/release/examples/cpu.wasm
//! ```
//!
//! It measures the pipeline only: not the JavaScript glue, the request's
//! parsing by the runtime, or the call to the channel object.
#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The Worker's own target has no clock or randomness for this; build it
/// natively or for wasm32-wasip1.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn main() {}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn main() {
    measure::run();
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod measure {
    use std::time::Instant;

    use ed25519_dalek::{Signer as _, SigningKey};
    use rand_core::{OsRng, RngCore};
    use siggy_host_cloudflare::config::HostConfig;
    use siggy_host_cloudflare::relay::{self, Outbox};
    use siggy_proto::{Admission, Envelope, LogicalRequest, Op, Permissions, RequestAuth, Ring, Role, UnixTime};
    use siggy_relay_core::{Clock, Source};
    use siggy_room_pk::{RoomCapability, SignedCapability};

    const NOW: UnixTime = 1_800_000_000;
    const N: usize = 200;
    /// `pow` verification is one SHA-256 whatever the difficulty; a low one
    /// keeps solving the requests beforehand quick.
    const POW_BITS: u8 = 8;

    struct Fixed;
    impl Clock for Fixed {
        fn now(&self) -> UnixTime {
            NOW
        }
    }

    struct Peer {
        key: SigningKey,
        credential: Vec<u8>,
        role: Role,
    }

    fn room() -> (Peer, Peer) {
        let room_key = SigningKey::generate(&mut OsRng);
        let peer = |role| {
            let key = SigningKey::generate(&mut OsRng);
            let mut capability_nonce = [0u8; 16];
            OsRng.fill_bytes(&mut capability_nonce);
            let capability = RoomCapability {
                room_pk: room_key.verifying_key().to_bytes(),
                peer_pk: key.verifying_key().to_bytes(),
                role,
                permissions: Permissions::ALL,
                expiry: NOW + 3600,
                capability_nonce,
            }
            .encode();
            let signature = room_key.sign(&capability).to_bytes();
            Peer { key, credential: SignedCapability { capability, signature }.encode(), role }
        };
        (peer(Role::Initiator), peer(Role::Responder))
    }

    fn request(p: &Peer, op: Op, body: Vec<u8>, pow: bool) -> LogicalRequest {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let mut req = LogicalRequest {
            op,
            scheme: "pk".into(),
            auth: RequestAuth {
                credential: p.credential.clone(),
                timestamp: NOW,
                request_nonce: nonce,
                proof: Vec::new(),
                admission: None,
            },
            body,
        };
        if pow {
            let credential = siggy_admission_pow::solve(&req.proof().encode(), POW_BITS);
            req.auth.admission = Some(Admission { scheme: "pow".into(), credential: credential.to_vec() });
        }
        req.auth.proof = p.key.sign(&req.proof().encode()).to_bytes().to_vec();
        req
    }

    fn envelope(p: &Peer, n: usize) -> Vec<u8> {
        let mut ciphertext = vec![0u8; n];
        OsRng.fill_bytes(&mut ciphertext);
        Envelope { sender_role: p.role, sender_ephemeral: [9; 32], receiver_ephemeral: Some([7; 32]), sequence: 1, ciphertext }.encode()
    }

    /// Microseconds per call of `f` over `reqs`, after one call to warm up.
    fn time(name: &str, reqs: &[LogicalRequest], mut f: impl FnMut(&LogicalRequest)) {
        f(&reqs[0]);
        let start = Instant::now();
        for r in reqs {
            f(r);
        }
        let us = start.elapsed().as_secs_f64() * 1e6 / reqs.len() as f64;
        println!("{name:<44} {us:>9.1} µs");
    }

    pub fn run() {
        let src = Source::default();
        let (i, r) = room();
        let open = relay::build(&HostConfig { pow_bits: 0, send_pow_bits: 0, ..HostConfig::default() }, [9; 32], Fixed, Outbox::default())
            .unwrap();
        let pow = relay::build(&HostConfig { pow_bits: POW_BITS, ..HostConfig::default() }, [9; 32], Fixed, Outbox::default()).unwrap();

        let reqs: Vec<_> = (0..N).map(|_| request(&r, Op::Connect, Vec::new(), false)).collect();
        time("Connect, pk", &reqs, |q| assert!(open.connect(q, &src).is_ok()));
        let reqs: Vec<_> = (0..N).map(|_| request(&r, Op::Connect, Vec::new(), true)).collect();
        time("Connect, pk and pow", &reqs, |q| assert!(pow.connect(q, &src).is_ok()));
        for size in [144, 1024, 16 * 1024, 48 * 1024] {
            let reqs: Vec<_> = (0..N).map(|_| request(&i, Op::Send, envelope(&i, size), false)).collect();
            time(&format!("Send, pk, {size} B ciphertext, conformance test"), &reqs, |q| assert!(open.send(q, &src).is_ok()));
        }
        let reqs: Vec<_> = (0..N).map(|_| request(&r, Op::Listen, Vec::new(), false)).collect();
        time("Listen, pk", &reqs, |q| assert!(open.listen(q, &src).is_ok()));
        let reqs: Vec<_> = (0..N).map(|_| request(&r, Op::Listen, Vec::new(), true)).collect();
        time("Listen, pk and pow", &reqs, |q| assert!(pow.listen(q, &src).is_ok()));
        let reqs: Vec<_> =
            (0..N).map(|_| request(&i, Op::Ring, Ring { sender_role: i.role, created_at: NOW, tag: [7; 16] }.encode(), false)).collect();
        time("Ring, pk", &reqs, |q| assert!(open.ring(q, &src).is_ok()));
        let mut bad = request(&r, Op::Connect, Vec::new(), false);
        bad.auth.proof[0] ^= 1;
        time("Connect refused: a bad request signature", &vec![bad; N], |q| assert!(open.connect(q, &src).is_err()));
    }
}
