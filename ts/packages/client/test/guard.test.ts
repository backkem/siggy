import { gcm } from "@noble/ciphers/aes.js";
import { describe, expect, it } from "vitest";

import { THRESHOLD, guardCheck, guardScores } from "../src/guard/index.js";
import { lgamma } from "../src/guard/lgamma.js";
import { randomBytes } from "../src/util/random.js";

function xorshift(seed: number, n: number): Uint8Array {
  let x = BigInt(seed) | 1n;
  const mask = (1n << 64n) - 1n;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    x ^= x >> 12n;
    x ^= (x << 25n) & mask;
    x ^= x >> 27n;
    out[i] = Number(((x * 0x2545f4914f6cdd1dn) & mask) >> 56n);
  }
  return out;
}

describe("lgamma", () => {
  it("matches known values", () => {
    const cases: [number, number][] = [
      [1, 0],
      [2, 0],
      [0.5, Math.log(Math.sqrt(Math.PI))],
      [3, Math.log(2)],
      [10, Math.log(362880)],
      [1 / 16, 2.739631621946204],
      [16, Math.log(1307674368000)],
      [100.0625, 359.42173511049475],
      [1e-30, 69.07755278982137],
    ];
    for (const [x, want] of cases) expect(Math.abs(lgamma(x) - want)).toBeLessThan(1e-12 * Math.max(1, Math.abs(want)));
  });

  it("satisfies the recurrence lgamma(x+1) = lgamma(x) + ln x", () => {
    for (let x = 0.07; x < 300; x *= 1.37) {
      expect(Math.abs(lgamma(x + 1) - lgamma(x) - Math.log(x))).toBeLessThan(1e-10 * Math.max(1, lgamma(x + 1)));
    }
  });

  it("rejects non-positive input", () => {
    expect(() => lgamma(0)).toThrow(RangeError);
    expect(() => lgamma(-1)).toThrow(RangeError);
    expect(() => lgamma(Number.NaN)).toThrow(RangeError);
  });
});

describe("guard (spec App. B)", () => {
  it("passes random bytes of every size", () => {
    for (const len of [144, 145, 200, 512, 4096, 49152]) {
      for (let seed = 0; seed < 20; seed++) expect(guardCheck(xorshift(seed * 97 + len, len)).pass).toBe(true);
      expect(guardCheck(randomBytes(len)).pass).toBe(true);
    }
  });

  it("passes real AES-GCM ciphertexts of plaintext and zeros", () => {
    const key = randomBytes(32);
    for (let i = 0; i < 20; i++) {
      const pt = new Uint8Array(128 + i * 50); // all zero plaintext
      expect(guardCheck(gcm(key, randomBytes(12)).encrypt(pt)).pass).toBe(true);
    }
  });

  it("rejects plaintext SDP, zero padding and base64", () => {
    const sdp = new TextEncoder().encode(
      "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:Qx4b\r\na=ice-pwd:9sYF0+ZqXk1bW3vQ7mYhP2aL\r\n",
    );
    const v = guardCheck(sdp);
    expect(v.pass).toBe(false);
    const padded = new Uint8Array(144);
    padded.set(new TextEncoder().encode("candidate:1 1 udp 2122260223 4f5e3a1b.local 54321 typ host"));
    expect(guardCheck(padded).pass).toBe(false);
    const zeros = guardCheck(new Uint8Array(144));
    expect(zeros.pass).toBe(false);
    if (!zeros.pass) expect(zeros.model).toBe("sparse");
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const b64 = new TextEncoder().encode([...xorshift(5, 300)].map((b) => A[b & 63]).join(""));
    expect(guardCheck(b64).pass).toBe(false);
  });

  it("has the documented thresholds and constants", () => {
    expect(guardScores(new Uint8Array(97).fill(0x61)).text).toBeGreaterThanOrEqual(THRESHOLD);
    expect(guardScores(new Uint8Array(96).fill(0x61)).text).toBeLessThan(THRESHOLD);
    expect(guardScores(new Uint8Array(22)).sparse).toBeGreaterThanOrEqual(THRESHOLD);
    expect(guardScores(new Uint8Array(21)).sparse).toBeLessThan(THRESHOLD);
    const s = guardScores(Uint8Array.from([0x61]));
    expect(Math.abs(s.text - 1.36257)).toBeLessThan(1e-5);
    expect(Math.abs(s.base64 - 1.911191)).toBeLessThan(1e-5);
  });
});
