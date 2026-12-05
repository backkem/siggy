//! Reference ciphertext conformance test (spec Appendix B).
//!
//! Three fixed probability models score how many bits they save over the
//! uniform distribution. A ciphertext is rejected when any score reaches
//! [`THRESHOLD`] bits. For uniformly random input the false-positive
//! probability is below 2⁻¹²⁸, so a rejection shows the sender did not
//! encrypt as spec §10 requires.
//!
//! The test only computes a byte histogram. It never decodes or alters the
//! ciphertext.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Rejection threshold τ in bits: 128 + log2(3), plus a 2-bit numeric margin.
pub const THRESHOLD: f64 = 132.0;

/// The model that produced a score.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Model {
    /// Printable ASCII plus TAB, LF, CR.
    Text,
    /// The base64 / base64url alphabet plus `=`.
    Base64,
    /// Adaptive order-0 Dirichlet(1/16) predictor: skewed byte distributions.
    Sparse,
}

/// Scores of the three models, in bits saved over uniform.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Scores {
    /// Bits the text model saves.
    pub text: f64,
    /// Bits the base64 model saves.
    pub base64: f64,
    /// Bits the sparse model saves.
    pub sparse: f64,
}

impl Scores {
    /// The highest-scoring model and its score.
    pub fn max(&self) -> (Model, f64) {
        let mut best = (Model::Text, self.text);
        if self.base64 > best.1 {
            best = (Model::Base64, self.base64);
        }
        if self.sparse > best.1 {
            best = (Model::Sparse, self.sparse);
        }
        best
    }
}

/// Outcome of the test.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Verdict {
    /// Indistinguishable from random at the 2⁻¹²⁸ level.
    Pass,
    /// Distinguishable: the named model saved `score` bits.
    Reject {
        /// The model with the highest score.
        model: Model,
        /// Its score, in bits saved over uniform.
        score: f64,
    },
}

const EPS: f64 = 1.0 / 64.0;

fn is_text(b: u8) -> bool {
    matches!(b, 0x09 | 0x0a | 0x0d | 0x20..=0x7e)
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

fn log2(x: f64) -> f64 {
    libm::log2(x)
}

/// log2 Γ(x), for x > 0.
fn lg2(x: f64) -> f64 {
    libm::lgamma(x) / core::f64::consts::LN_2
}

/// Computes all three model scores for `c`.
pub fn scores(c: &[u8]) -> Scores {
    let mut h = [0u64; 256];
    for &b in c {
        h[b as usize] += 1;
    }
    let n = c.len() as f64;

    let text_in: u64 = (0..=255u8).filter(|&b| is_text(b)).map(|b| h[b as usize]).sum();
    let b64_in: u64 = (0..=255u8).filter(|&b| is_base64(b)).map(|b| h[b as usize]).sum();

    // Fixed i.i.d. models: savings per in-set byte, cost per out-of-set byte.
    let fixed = |inside: u64, set: f64| {
        let save = 8.0 - log2(set / (1.0 - EPS));
        let cost = log2((256.0 - set) / EPS) - 8.0;
        let t = inside as f64;
        t * save - (n - t) * cost
    };
    let text = fixed(text_in, 98.0);
    let base64 = fixed(b64_in, 67.0);

    // Dirichlet(α = 1/16) over 256 symbols: Kα = 16.
    const ALPHA: f64 = 1.0 / 16.0;
    let mut log2_m = lg2(16.0) - lg2(n + 16.0);
    let lg_alpha = lg2(ALPHA);
    for &count in &h {
        if count > 0 {
            log2_m += lg2(count as f64 + ALPHA) - lg_alpha;
        }
    }
    let sparse = 8.0 * n + log2_m;

    Scores { text, base64, sparse }
}

/// Runs the test.
pub fn check(ciphertext: &[u8]) -> Verdict {
    let (model, score) = scores(ciphertext).max();
    // Round down so numeric error never raises a score (spec Appendix B).
    if libm::floor(score) >= THRESHOLD { Verdict::Reject { model, score } } else { Verdict::Pass }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn prng(seed: u64, n: usize) -> Vec<u8> {
        // xorshift64*: deterministic stand-in for ciphertext.
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect()
    }

    #[test]
    fn model_probabilities_are_normalized() {
        // The false-positive bound rests on Σ P(b) ≤ 1 for each fixed model.
        for (set, pred) in [(98.0, is_text as fn(u8) -> bool), (67.0, is_base64)] {
            let count = (0..=255u8).filter(|&b| pred(b)).count() as f64;
            assert_eq!(count, set);
            let total = count * (1.0 - EPS) / set + (256.0 - count) * EPS / (256.0 - set);
            assert!((total - 1.0).abs() < 1e-12);
        }
    }

    #[test]
    fn constants_match_spec() {
        let s = scores(b"a");
        // 1 text byte: +1.362570 text; the base64 model also accepts 'a'.
        assert!((s.text - 1.362570).abs() < 1e-5);
        assert!((s.base64 - 1.911191).abs() < 1e-5);
    }

    #[test]
    fn random_passes() {
        for (i, len) in [144usize, 145, 200, 512, 4096, 49152].into_iter().enumerate() {
            for seed in 0..50u64 {
                assert_eq!(check(&prng(seed * 97 + i as u64, len)), Verdict::Pass, "len {len} seed {seed}");
            }
        }
    }

    #[test]
    fn plaintext_is_rejected() {
        let sdp = b"v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:Qx4b\r\na=ice-pwd:9sYF0+ZqXk1bW3vQ7mYhP2aL\r\n";
        assert!(matches!(check(sdp), Verdict::Reject { model: Model::Text | Model::Sparse, .. }));
        let mut padded = b"candidate:1 1 udp 2122260223 4f5e3a1b.local 54321 typ host".to_vec();
        padded.resize(144, 0);
        assert!(matches!(check(&padded), Verdict::Reject { .. }));
        assert!(matches!(check(&[0u8; 144]), Verdict::Reject { model: Model::Sparse, .. }));
    }

    #[test]
    fn base64_encoded_ciphertext_is_rejected() {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let b64: Vec<u8> = prng(5, 300).iter().map(|b| A[(b & 63) as usize]).collect();
        assert!(matches!(check(&b64), Verdict::Reject { .. }));
    }

    #[test]
    fn thresholds_match_appendix_b() {
        // text flags from 97 text bytes; all-zero from 22 bytes.
        assert!(scores(&[b'a'; 97]).text >= THRESHOLD);
        assert!(scores(&[b'a'; 96]).text < THRESHOLD);
        assert!(scores(&[0u8; 22]).sparse >= THRESHOLD);
        assert!(scores(&[0u8; 21]).sparse < THRESHOLD);
    }
}
