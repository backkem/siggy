//! B.3, verification costs (TM-F-03, TM-F-05): the relay-side verifiers
//! called directly, as the reviewer measured them, on whatever core this
//! runs on (`taskset -c 0` pins it to one). Prints the median cost per call
//! of the `pk` claim and verify, valid and forged, and of the proof check
//! alone (a credential cached per WebTransport session). The `webauthn`
//! scheme the reviewers also measured was removed in 2026-12.
//!
//! ```sh
//! cargo build --release -p siggy-experiments
//! taskset -c 0 target/release/verify-costs
//! ```

use std::hint::black_box;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use siggy_proto::{Op, Permissions, RequestProof, Role};
use siggy_room::RoomScheme;
use siggy_room_client::SessionKey;
use siggy_room_client::pk::RoomAuthority;
use siggy_room_pk::PkScheme;

/// Median cost of one call of `f`, in microseconds, over 9 batches of `n`.
fn cost(n: u32, mut f: impl FnMut()) -> f64 {
    let mut batches: Vec<f64> = (0..9)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..n {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / f64::from(n)
        })
        .collect();
    batches.sort_by(f64::total_cmp);
    batches[4]
}

/// Keeps a result from being optimized away.
fn keep<T>(t: T) {
    let _ = black_box(t);
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs()
}

/// A request proof for a Send of `body` with `credential`, and its proof by `key`.
fn signed(scheme: &str, credential: &[u8], key: &SessionKey) -> (Vec<u8>, Vec<u8>) {
    let rp = RequestProof::new(Op::Send, scheme, credential, now(), [7; 16], b"body").encode();
    let proof = key.sign(&rp).to_vec();
    (rp, proof)
}

fn report(name: &str, us: f64) {
    println!("| {name} | {us:.1} µs |");
}

fn main() {
    println!("| Operation | Median per call |\n|---|---|");

    // pk.
    let pk = PkScheme;
    let authority = RoomAuthority::generate();
    let peer = SessionKey::generate();
    let cap = authority.issue(peer.public(), Role::Initiator, Permissions::ALL, now() + 3600);
    let (rp, proof) = signed("pk", &cap, &peer);
    let claim = pk.claim(&cap).expect("pk claim");
    pk.verify(&claim, &cap, &proof, &rp).expect("pk verify");
    report("`pk` claim", cost(20_000, || keep(black_box(pk.claim(black_box(&cap))))));
    report("`pk` verify, valid", cost(2_000, || keep(black_box(pk.verify(&claim, black_box(&cap), &proof, &rp)))));
    let mut forged = cap.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let forged_claim = pk.claim(&forged).expect("a forged signature still claims");
    assert!(pk.verify(&forged_claim, &forged, &proof, &rp).is_err(), "the forged capability is refused");
    report(
        "`pk` verify, bad capability signature",
        cost(2_000, || keep(black_box(pk.verify(&forged_claim, black_box(&forged), &proof, &rp)))),
    );
    report(
        "`pk` verify_proof only (cached credential)",
        cost(2_000, || keep(black_box(pk.verify_proof(&claim, black_box(&cap), &proof, &rp)))),
    );
}
