//! How long a client takes to solve inline `pow` natively
//! (admission-pow.md §4): a measure, not a check. Solves `N` request proofs
//! (default 64) at `BITS` (default 16) and prints the median, the range and
//! the hash rate:
//!
//! ```sh
//! cargo run --release -p siggy-admission-pow --features solver --example solve -- 16 64
//! ```
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

fn main() {
    let mut args = std::env::args().skip(1);
    let bits: u8 = args.next().map_or(16, |a| a.parse().expect("bits"));
    let n: u32 = args.next().map_or(64, |a| a.parse().expect("count"));
    let mut times = Vec::new();
    let mut hashes: u64 = 0;
    for k in 0..n {
        // Distinct proofs of a request proof's size (about 160 bytes).
        let seed = Sha256::digest(k.to_be_bytes());
        let proof: Vec<u8> = seed.iter().cycle().take(160).copied().collect();
        let start = Instant::now();
        let credential = siggy_admission_pow::solve(&proof, bits);
        times.push(start.elapsed());
        assert!(siggy_admission_pow::verify(&proof, &credential, bits));
        hashes += u64::from_be_bytes(credential) + 1;
    }
    times.sort();
    let total: Duration = times.iter().sum();
    let rate = hashes as f64 / total.as_secs_f64() / 1000.0;
    println!(
        "pow natively: {bits} bits, {n} solves, median {:?}, {:?} to {:?}; {rate:.0} hashes per ms, so {:.1} ms for the expected 2^{bits}",
        times[times.len() / 2],
        times[0],
        times[times.len() - 1],
        2f64.powi(i32::from(bits)) / rate
    );
}
