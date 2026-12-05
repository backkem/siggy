import { gcm } from "@noble/ciphers/aes.js";
import { describe, expect, it, vi } from "vitest";

import { CredentialBundle, RelayHint } from "../src/e2e/bundle.js";
import {
  FAILED_KEYS,
  HELLO_FRESHNESS,
  MAX_FRAGMENT_SETS,
  NEW_KEY_AGREEMENTS_PER_SECOND,
  OpenError,
  RETIRED_KEYS,
  ReplayWindow,
  SealError,
  SignalingCrypto,
  isCanonicalKey,
  type Opened,
  type Pinning,
  type SignalingCryptoOptions,
  type SignalingPath,
} from "../src/e2e/crypto.js";
import { EphemeralKeyPair, isAllZero, x25519Shared } from "../src/e2e/ephemeral.js";
import { KeySchedule, SignalingSecret, aadFor, nonceFor, sasCode, sessionKeys, sessionTranscript, transcriptHash, type DirectionKeys } from "../src/e2e/keys.js";
import {
  MIN_PLAINTEXT,
  PADDING_BUCKETS,
  bucketFor,
  bucketPaddingLength,
  decodeSignalMessage,
  encodePadded,
  encodeSignalMessage,
  encodeSignalMessageWithPadding,
  paddingLength,
  type SignalMessage,
} from "../src/e2e/message.js";
import { CROCKFORD_ALPHABET, parseSasCode, renderSasCode, sasCommitment } from "../src/e2e/sas.js";
import * as api from "../src/index.js";
import { DecodeError, encode as cborEncode } from "../src/proto/cbor.js";
import { sha256 } from "../src/proto/hash.js";
import { Envelope, MAX_CIPHERTEXT, MAX_ENVELOPE, MIN_CIPHERTEXT } from "../src/proto/envelope.js";
import { RoomRef } from "../src/proto/room.js";
import type { Role } from "../src/proto/types.js";
import { unsafeEphemeralKeyPair, unsafeSignalingCrypto } from "../src/testing.js";
import { bytesEqual, fromHex, toHex } from "../src/util/bytes.js";
import { randomBytes } from "../src/util/random.js";

const room = RoomRef.of("pk", new Uint8Array(32).fill(0x5a));
const secret = SignalingSecret.fromBytes(new Uint8Array(32).fill(0x33));
const NOW = 1_700_000_000;
/** Small-order X25519 u-coordinates (RFC 7748 §6.1): all give an all-zero dh. */
const SMALL_ORDER = [new Uint8Array(32), Uint8Array.from([1, ...new Array<number>(31).fill(0)])];

const offer: SignalMessage = { type: "offer", sdp: "v=0\r\n" };
const hello = (sentAt = NOW): SignalMessage => ({ type: "hello", sentAt });

function peers(): { a: SignalingCrypto; b: SignalingCrypto } {
  return { a: new SignalingCrypto(room, secret, 0), b: new SignalingCrypto(room, secret, 1) };
}

/** A pinned pair: B accepted A's hello, A accepted B's hello. */
function pinnedPeers(): { a: SignalingCrypto; b: SignalingCrypto } {
  const { a, b } = peers();
  b.open(a.sealHello(NOW), NOW);
  a.open(b.sealHello(NOW), NOW);
  return { a, b };
}

/** Opens as a peer that is not negotiating unless `pinning` says otherwise; returns the error kind or "ok". */
function openErr(c: SignalingCrypto, e: Uint8Array, now = NOW, path: SignalingPath = "relay", pinning: Pinning = "hello-or-offer"): string {
  try {
    c.open(e, now, path, pinning);
  } catch (err) {
    if (err instanceof OpenError) return err.kind;
    throw err;
  }
  return "ok";
}

function openStep(c: SignalingCrypto, e: Uint8Array, now = NOW, path: SignalingPath = "relay", pinning: Pinning = "hello-or-offer"): number | "ok" {
  try {
    c.open(e, now, path, pinning);
  } catch (err) {
    if (err instanceof OpenError) return err.step;
    throw err;
  }
  return "ok";
}

type MutableEnvelope = { -readonly [K in keyof Envelope]: Envelope[K] };

function tamper(e: Uint8Array, f: (env: MutableEnvelope) => void): Uint8Array {
  const env: MutableEnvelope = { ...Envelope.decode(e) };
  env.ciphertext = env.ciphertext.slice();
  env.senderEphemeral = env.senderEphemeral.slice();
  f(env);
  return Envelope.encode(env);
}

/** Seals `plaintext` under chosen keys and header fields, bypassing every rule (for negative tests). */
function rawSeal(keys: DirectionKeys, role: Role, sender: Uint8Array, receiver: Uint8Array | null, sequence: number, plaintext: Uint8Array): Uint8Array {
  const aad = aadFor(room, role, sender, receiver, sequence);
  const ciphertext = gcm(keys.key, nonceFor(keys.noncePrefix, sequence), aad).encrypt(plaintext);
  return Envelope.encode({ senderRole: role, senderEphemeral: sender, receiverEphemeral: receiver, sequence, ciphertext });
}

/** Session keys a holder of `signaling_secret` with key pair `own` derives towards `peer`, in `role`'s sending direction. */
function crafted(own: EphemeralKeyPair, peer: Uint8Array, role: Role): DirectionKeys {
  const ks = new KeySchedule(room, secret);
  const s = ks.sessionSecret(own.dh(peer)!);
  const th = role === 0 ? transcriptHash(room, own.publicKey, peer) : transcriptHash(room, peer, own.publicKey);
  return sessionKeys(s, role, th);
}

// ---------------------------------------------------------------------------

describe("messages and padding (spec §11.3, §11.4)", () => {
  const all: SignalMessage[] = [
    hello(),
    offer,
    { type: "answer", sdp: "a" },
    { type: "candidates", candidates: [{ candidate: "candidate:1", sdpMid: "0", sdpMLineIndex: 0, usernameFragment: "u" }, { candidate: "", sdpMid: null, sdpMLineIndex: null, usernameFragment: null }] },
    { type: "application", data: new Uint8Array(1000).fill(1) },
    { type: "handover" },
    { type: "close", code: 0, reason: "" },
    { type: "fragment", id: 7, index: 1, count: 3, data: new Uint8Array(40) },
    { type: "sas", step: 1, value: new Uint8Array(32).fill(9) },
  ];

  it("round-trips every type with at least 128 bytes", () => {
    for (const m of all) {
      const e = encodeSignalMessage(m);
      expect(e.length).toBeGreaterThanOrEqual(MIN_PLAINTEXT);
      expect(decodeSignalMessage(e)).toEqual(m);
    }
    expect(encodeSignalMessage(hello())).toHaveLength(128);
  });

  it("encodes hello as [0, sent_at, padding] and sas as [8, [step, value], padding]", () => {
    expect(encodeSignalMessageWithPadding(hello(5), 0)).toEqual(cborEncode([0, 5, new Uint8Array(0)]));
    const v = new Uint8Array(32).fill(1);
    expect(encodeSignalMessageWithPadding({ type: "sas", step: 2, value: v }, 0)).toEqual(cborEncode([8, [2, v], new Uint8Array(0)]));
  });

  it("uses the smallest padding at the head-size boundaries", () => {
    for (let n = 90; n < 130; n++) {
      const m: SignalMessage = { type: "application", data: new Uint8Array(n) };
      const e = encodeSignalMessage(m);
      const unpadded = encodeSignalMessage(m, 0);
      expect(e.length).toBeGreaterThanOrEqual(128);
      if (unpadded.length < 128) expect([128, 129]).toContain(e.length);
      else expect(e).toEqual(unpadded);
    }
    expect(paddingLength(104)).toBe(24);
  });

  it("pads to the smallest bucket, or one byte less where the length prefix forbids it (spec §11.4)", () => {
    expect(PADDING_BUCKETS).toEqual([256, 1024, 4096, 16_384, 49_136]);
    expect(encodePadded(hello())).toHaveLength(256);
    expect(encodePadded({ type: "application", data: new Uint8Array(300) })).toHaveLength(1024);
    expect(encodePadded({ type: "application", data: new Uint8Array(20_000) })).toHaveLength(49_136);
    // Every size from the minimum to above the second bucket lands on its bucket or one below.
    for (let n = 0; n < 1100; n++) {
      const m: SignalMessage = { type: "application", data: new Uint8Array(n) };
      const minimal = encodeSignalMessage(m).length;
      const target = bucketFor(minimal);
      const e = encodePadded(m);
      expect([target, target - 1]).toContain(e.length);
      expect(e.length).toBeGreaterThanOrEqual(minimal);
      expect(decodeSignalMessage(e)).toEqual(m);
    }
    // From 232 bytes, 24 bytes of padding would take a 2-byte head (257): it pads to 255, one byte less.
    expect(bucketPaddingLength(232, 256)).toBe(23);
    expect(bucketPaddingLength(231, 256)).toBe(24);
    expect(bucketPaddingLength(300, 256)).toBeUndefined();
    // No buckets: the 128-byte minimum only.
    expect(encodePadded(hello(), [])).toHaveLength(128);
    // A lower deployment limit caps the bucket.
    expect(encodePadded({ type: "application", data: new Uint8Array(5000) }, PADDING_BUCKETS, 8000).length).toBeGreaterThanOrEqual(7999);
  });

  it("ignores padding content and rejects malformed messages", () => {
    const withJunk = cborEncode([0, 7, new Uint8Array(125).fill(0xaa)]);
    expect(decodeSignalMessage(withJunk)).toEqual(hello(7));
    const bad = (v: Parameters<typeof cborEncode>[0]): void => expect(() => decodeSignalMessage(cborEncode(v))).toThrow(DecodeError);
    bad([9, null, new Uint8Array(124)]);
    bad([0, null, new Uint8Array(124)]); // hello without sent_at
    bad([0, "1", new Uint8Array(124)]);
    bad([1, new Uint8Array(3), new Uint8Array(124)]);
    bad([0, 1, "pad"]);
    bad([0, 1]);
    bad([3, [["", null, null]], new Uint8Array(124)]);
    bad([7, [0, 0, 1, new Uint8Array(1)], new Uint8Array(124)]);
    bad([7, [0, 0, 17, new Uint8Array(1)], new Uint8Array(124)]);
    bad([6, [0], new Uint8Array(124)]);
    bad([8, [3, new Uint8Array(32)], new Uint8Array(124)]);
    bad([8, [0, new Uint8Array(31)], new Uint8Array(124)]);
    bad([8, [0], new Uint8Array(124)]);
  });
});

describe("ephemeral keys (spec §10.1)", () => {
  it("generates fresh X25519 key pairs and refuses small-order peers", () => {
    const k1 = EphemeralKeyPair.generate();
    const k2 = EphemeralKeyPair.generate();
    expect(bytesEqual(k1.publicKey, k2.publicKey)).toBe(false);
    const d1 = k1.dh(k2.publicKey)!;
    expect(d1).toEqual(k2.dh(k1.publicKey));
    for (const p of SMALL_ORDER) expect(k1.dh(p)).toBeUndefined();
    expect(x25519Shared(new Uint8Array(32).fill(7), new Uint8Array(31))).toBeUndefined();
    expect(isAllZero(new Uint8Array(4))).toBe(true);
    expect(String(k1)).toBe("EphemeralKeyPair(<redacted>)");
    k1.destroy();
    expect(k1.usable).toBe(false);
    expect(k1.dh(k2.publicKey)).toBeUndefined();
  });

  it("matches RFC 7748 §6.1", () => {
    const alice = unsafeEphemeralKeyPair(fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
    const bob = unsafeEphemeralKeyPair(fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
    expect(toHex(alice.publicKey)).toBe("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    expect(toHex(bob.publicKey)).toBe("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    expect(toHex(alice.dh(bob.publicKey)!)).toBe("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
  });
});

describe("key schedule (spec §10.2)", () => {
  it("separates hello keys by direction, sender key, room and secret", () => {
    const ks = new KeySchedule(room, secret);
    const e = new Uint8Array(32).fill(1);
    const a = ks.helloKeys(0, e);
    expect(a.key).toHaveLength(32);
    expect(a.noncePrefix).toHaveLength(4);
    expect(bytesEqual(a.key, ks.helloKeys(1, e).key)).toBe(false);
    expect(bytesEqual(a.key, ks.helloKeys(0, new Uint8Array(32).fill(2)).key)).toBe(false);
    expect(bytesEqual(a.key, new KeySchedule(RoomRef.of("x-test", room.roomId), secret).helloKeys(0, e).key)).toBe(false);
    expect(bytesEqual(a.key, new KeySchedule(room, SignalingSecret.generate()).helloKeys(0, e).key)).toBe(false);
    expect(() => ks.helloKeys(0, new Uint8Array(31))).toThrow(RangeError);
    const phase = ks.presencePhase();
    expect(phase).toBeGreaterThanOrEqual(0);
    expect(phase).toBeLessThan(1920);
  });

  it("both peers derive the same th and S; the label separates directions", () => {
    const ki = EphemeralKeyPair.generate();
    const kr = EphemeralKeyPair.generate();
    const ks = new KeySchedule(room, secret);
    const th = transcriptHash(room, ki.publicKey, kr.publicKey);
    expect(sessionTranscript(room, ki.publicKey, kr.publicKey)).toEqual(cborEncode(["siggy-session", 1, ["pk", room.roomId], ki.publicKey, kr.publicKey]));
    const si = ks.sessionSecret(ki.dh(kr.publicKey)!);
    const sr = ks.sessionSecret(kr.dh(ki.publicKey)!);
    expect(si).toEqual(sr);
    const i2r = sessionKeys(si, 0, th);
    expect(sessionKeys(sr, 0, th)).toEqual(i2r);
    expect(bytesEqual(i2r.key, sessionKeys(si, 1, th).key)).toBe(false);
    // th is ordered: initiator first.
    expect(bytesEqual(th, transcriptHash(room, kr.publicKey, ki.publicKey))).toBe(false);
    expect(sasCode(si, th, new Uint8Array(32), new Uint8Array(32))).toHaveLength(5);
  });

  it("secrets are redacted", () => {
    expect(String(secret)).toBe("SignalingSecret(<redacted>)");
    expect(JSON.stringify(secret)).toBe('"SignalingSecret(<redacted>)"');
    expect(String(new SignalingCrypto(room, secret, 0))).toBe("SignalingCrypto(<redacted>)");
    expect(() => SignalingSecret.fromBytes(new Uint8Array(31))).toThrow(RangeError);
  });
});

describe("sealing (spec §10.3, §10.5)", () => {
  it("seals hello under hello keys with a null receiver, and the rest to the pinned key", () => {
    const { a, b } = peers();
    const h = Envelope.decode(a.sealHello(NOW));
    expect(h.receiverEphemeral).toBeNull();
    expect(h.senderEphemeral).toEqual(a.publicKey);
    expect(h.sequence).toBe(0);
    expect(h.ciphertext.length).toBe(256 + 16); // the first bucket
    // Nothing but hello before a key is pinned.
    expect(() => a.seal(offer)).toThrow(SealError);
    expect(a.nextSequence).toBe(1);
    a.open(b.sealHello(NOW), NOW);
    const o = Envelope.decode(a.seal(offer));
    expect(o.receiverEphemeral).toEqual(b.publicKey);
    expect(o.sequence).toBe(1); // one counter across both kinds of key
  });

  it("gives identical messages distinct ciphertexts", () => {
    const { a } = peers();
    const x = Envelope.decode(a.sealHello(NOW)).ciphertext;
    const y = Envelope.decode(a.sealHello(NOW)).ciphertext;
    expect(bytesEqual(x, y)).toBe(false);
  });

  it("uses a fresh key pair and sequence 0 for every session, and applications cannot choose them (#25)", () => {
    const x = new SignalingCrypto(room, secret, 0);
    const y = new SignalingCrypto(room, secret, 0);
    expect(bytesEqual(x.publicKey, y.publicKey)).toBe(false);
    const before = x.publicKey;
    x.sealHello(NOW);
    x.newSession();
    expect(bytesEqual(x.publicKey, before)).toBe(false);
    expect(x.nextSequence).toBe(0);
    // Options carry no key, salt or sequence.
    const opts = { salt: new Uint8Array(16), ephemeral: new Uint8Array(32), sequence: 5 } as unknown as SignalingCryptoOptions;
    const z = new SignalingCrypto(room, secret, 0, opts);
    expect(z.nextSequence).toBe(0);
    // The package entry point exports no test hook and no salted sealer.
    for (const name of ["Sealer", "Opener", "unsafeSignalingCrypto", "unsafeFix", "unsafeEphemeralKeyPair", "fixSignalingCryptoForTesting", "ephemeralKeyPairFromSecretForTesting", "peekOwnEnvelope", "sessionCrypto"]) {
      expect(name in api, name).toBe(false);
    }
  });

  it("refuses to wrap the sequence and checks sizes", () => {
    const { a, b } = pinnedPeers();
    const big: SignalMessage = { type: "application", data: new Uint8Array(MAX_CIPHERTEXT - 16 - 6) };
    expect(Envelope.decode(a.seal(big)).ciphertext.length).toBe(MAX_CIPHERTEXT);
    expect(() => a.seal({ type: "application", data: new Uint8Array(MAX_CIPHERTEXT - 16 - 5) })).toThrow(SealError);
    expect(() => new SignalingCrypto(room, secret, 0, { maxCiphertext: 100 })).toThrow(RangeError);
    expect(() => new SignalingCrypto(room, secret, 0, { paddingBuckets: [64] })).toThrow(RangeError);
    const nearEnd = unsafeSignalingCrypto(room, secret, 0, { sequence: Number.MAX_SAFE_INTEGER - 1 });
    nearEnd.sealHello(NOW);
    const last = nearEnd.sealHello(NOW);
    expect(Envelope.decode(last).sequence).toBe(Number.MAX_SAFE_INTEGER); // 2^53 − 1, the last one (spec §10.3)
    expect(() => nearEnd.sealHello(NOW)).toThrow(SealError);
    expect(openErr(new SignalingCrypto(room, secret, 1), last)).toBe("ok");
    expect(b.open(a.seal({ type: "application", data: new Uint8Array(1) }), NOW)).not.toBeNull();
    const env = a.seal(big);
    expect(env.length).toBeLessThanOrEqual(MAX_ENVELOPE);
    expect(MAX_ENVELOPE).toBe(49_235);
  });

  it("pads to the configured buckets", () => {
    const c = new SignalingCrypto(room, secret, 0, { paddingBuckets: [1024] });
    expect(Envelope.decode(c.sealHello(NOW)).ciphertext.length).toBe(1024 + 16);
    const m = new SignalingCrypto(room, secret, 0, { paddingBuckets: [] });
    expect(Envelope.decode(m.sealHello(NOW)).ciphertext.length).toBe(MIN_CIPHERTEXT);
  });
});

describe("receive steps in order (spec §10.5)", () => {
  it("round-trips hello and session envelopes, pinning the peer's key", () => {
    const { a, b } = peers();
    const h = b.open(a.sealHello(NOW), NOW) as Opened;
    expect(h.message).toEqual(hello());
    expect(h.pinned).toBe("first");
    expect(b.pinnedKey).toEqual(a.publicKey);
    expect(b.referenceTime).toBe(NOW);
    const r = a.open(b.sealHello(NOW), NOW) as Opened;
    expect(r.pinned).toBe("first");
    for (let i = 0; i < 5; i++) {
      const o = b.open(a.seal(offer), NOW) as Opened;
      expect(o.message).toEqual(offer);
      expect(o.pinned).toBe("unchanged");
    }
  });

  it("the responder pins the initiator's key from the offer's header when its hello was lost", () => {
    const { a, b } = peers();
    a.sealHello(NOW); // lost
    a.open(b.sealHello(NOW), NOW);
    const o = b.open(a.seal(offer), NOW, "relay", "hello-or-offer") as Opened;
    expect(o.pinned).toBe("first");
    expect(b.pinnedKey).toEqual(a.publicKey);
    expect(b.referenceTime).toBeUndefined(); // no hello, no reference
    expect(a.open(b.seal({ type: "answer", sdp: "x" }), NOW)?.message.type).toBe("answer");
  });

  it("step 1: rejects malformed envelopes and the wrong sender role, before anything else", () => {
    const { a } = peers();
    const b = new SignalingCrypto(room, secret, 1);
    const e = a.sealHello(NOW);
    expect(openErr(b, Uint8Array.from([...e, 0]))).toBe("Malformed");
    expect(openErr(b, e.subarray(0, e.length - 1))).toBe("Malformed");
    expect(openErr(b, new Uint8Array())).toBe("Malformed");
    expect(openErr(b, cborEncode([2, 0, a.publicKey, null, 0, new Uint8Array(200)]))).toBe("Malformed");
    expect(openErr(b, cborEncode([1, 0, a.publicKey, null, 0, new Uint8Array(143)]))).toBe("Malformed");
    expect(openErr(b, cborEncode([1, 0, a.publicKey.subarray(1), null, 0, new Uint8Array(200)]))).toBe("Malformed");
    expect(openErr(b, cborEncode([1, 0, a.publicKey, new Uint8Array(31), 0, new Uint8Array(200)]))).toBe("Malformed");
    // A hello reflected back to its sender would open under its own hello keys without the role check.
    expect(openErr(a, e)).toBe("WrongRole");
    expect(openStep(a, tamper(e, (x) => (x.sequence = 99)))).toBe(1);
  });

  it("step 2: rejects envelopes sealed to another key, before any other work", () => {
    const { a, b } = pinnedPeers();
    const toOld = a.seal(offer);
    b.newSession(); // B's previous session ends
    expect(openErr(b, toOld)).toBe("WrongReceiver");
    // Sealed to another holder of B's role.
    const other = new SignalingCrypto(room, secret, 1);
    const toOther = tamper(a.seal(offer), (x) => (x.receiverEphemeral = other.publicKey));
    expect(openErr(b, toOther)).toBe("WrongReceiver");
    // Step 2 comes before the replay and retirement checks.
    expect(openErr(b, toOld)).toBe("WrongReceiver");
  });

  it("step 2 on the data channel: only session envelopes under the pinned key", () => {
    const { a, b } = pinnedPeers();
    expect(openErr(b, a.seal(offer), NOW, "data-channel")).toBe("ok");
    expect(openErr(b, a.sealHello(NOW), NOW, "data-channel")).toBe("WrongReceiver");
    // A new key never changes the pin through the data channel (spec §10.1).
    a.newSession();
    const restarted = a.sealHello(NOW);
    expect(openErr(b, restarted, NOW, "data-channel")).toBe("WrongReceiver");
    b.open(restarted, NOW); // via the relay: pinned
    const a2 = unsafeSignalingCrypto(room, secret, 0, { pinned: b.publicKey });
    expect(openErr(b, a2.seal(offer), NOW, "data-channel")).toBe("NotPinned");
    expect(b.pinnedKey).toEqual(a.publicKey);
  });

  it("step 3: rejects retired keys and replays before decrypting", () => {
    const { a, b } = pinnedPeers();
    const e1 = a.seal(offer);
    expect(openErr(b, e1)).toBe("ok");
    expect(openErr(b, e1)).toBe("Replay");
    // A tampered replay is still a replay: the check precedes decryption.
    expect(openErr(b, tamper(e1, (x) => (x.ciphertext[0]! ^= 1)))).toBe("Replay");
    const stale = a.seal(offer);
    a.newSession();
    expect(b.open(a.sealHello(NOW), NOW)?.pinned).toBe("replaced");
    expect(openErr(b, stale)).toBe("RetiredKey");
    expect(openStep(b, stale)).toBe(3);
  });

  it("step 3: marks a sequence seen only once the envelope is accepted (spec §9)", () => {
    const { a, b } = pinnedPeers();
    const e = a.seal(offer);
    expect(openErr(b, tamper(e, (x) => (x.ciphertext[3]! ^= 0x80)))).toBe("Decrypt");
    expect(openErr(b, e)).toBe("ok");
    const stale = a.sealHello(NOW - HELLO_FRESHNESS - 1);
    expect(openErr(b, stale)).toBe("Stale");
    // The stale hello's sequence was not consumed: a later one with a fresh time is accepted.
    expect(openErr(b, a.sealHello(NOW))).toBe("ok");
  });

  it("step 3: one replay window per key, covering 64 sequence numbers", () => {
    const { a, b } = pinnedPeers();
    const envs = Array.from({ length: 100 }, () => a.seal({ type: "application", data: new Uint8Array(1) }));
    expect(openErr(b, envs[5]!)).toBe("ok");
    expect(openErr(b, envs[2]!)).toBe("ok"); // older, inside the window
    expect(openErr(b, envs[2]!)).toBe("Replay");
    expect(openErr(b, envs[90]!)).toBe("ok");
    expect(openErr(b, envs[27]!)).toBe("ok"); // sequence 28, 63 below the highest (91): inside
    expect(openErr(b, envs[26]!)).toBe("Replay"); // 64 below: outside
    // A restarted peer starts at sequence 0 again under a new key and window.
    a.newSession();
    expect(openErr(b, a.sealHello(NOW))).toBe("ok");
  });

  it("step 4: refuses small-order sender keys before decrypting", () => {
    const b = new SignalingCrypto(room, secret, 1);
    for (const p of SMALL_ORDER) {
      const env = Envelope.encode({ senderRole: 0, senderEphemeral: p, receiverEphemeral: b.publicKey, sequence: 0, ciphertext: randomBytes(300) });
      expect(openErr(b, env)).toBe("SmallOrder");
      expect(openStep(b, env)).toBe(4);
      // A negotiating responder does not even look at the key (spec §10.5 "New keys").
      expect(openErr(b, env, NOW, "relay", "hello-only")).toBe("CannotPin");
    }
  });

  it("step 5: rejects tampering with any header field, the room or the secret", () => {
    const { a, b } = pinnedPeers();
    const e = a.seal(offer);
    const b2 = (): SignalingCrypto => unsafeSignalingCrypto(room, secret, 1, {}); // unpinned, different key
    expect(openErr(b, tamper(e, (x) => (x.ciphertext[0]! ^= 1)))).toBe("Decrypt");
    expect(openErr(b, tamper(e, (x) => (x.ciphertext[x.ciphertext.length - 1]! ^= 1)))).toBe("Decrypt");
    expect(openErr(b, tamper(e, (x) => (x.sequence = 9)))).toBe("Decrypt");
    // Another valid sender key: derives other session keys, which do not authenticate.
    expect(openErr(b, tamper(e, (x) => (x.senderEphemeral = EphemeralKeyPair.generate().publicKey)))).toBe("Decrypt");
    const h = a.sealHello(NOW);
    expect(openErr(b2(), tamper(h, (x) => (x.senderEphemeral[0]! ^= 1)))).toBe("Decrypt");
    const other = new SignalingCrypto(RoomRef.of("pk", new Uint8Array(32)), secret, 1);
    expect(openErr(other, a.sealHello(NOW))).toBe("Decrypt");
    expect(openErr(new SignalingCrypto(room, SignalingSecret.generate(), 1), a.sealHello(NOW))).toBe("Decrypt");
    // A relabelled role reaches step 5 at a peer of the other role, and fails there.
    const init = new SignalingCrypto(room, secret, 0);
    expect(openErr(init, tamper(a.sealHello(NOW), (x) => (x.senderRole = 1)))).toBe("Decrypt");
    expect(openErr(b, e)).toBe("ok");
  });

  it("step 6: rejects invalid plaintexts and the wrong kind of key", () => {
    const b = new SignalingCrypto(room, secret, 1);
    const own = EphemeralKeyPair.generate();
    const ks = new KeySchedule(room, secret);
    const hk = ks.helloKeys(0, own.publicKey);
    const pad = (m: SignalMessage): Uint8Array => encodeSignalMessage(m);
    // An offer under hello keys.
    expect(openErr(b, rawSeal(hk, 0, own.publicKey, null, 0, pad(offer)))).toBe("WrongKind");
    // Not a SignalMessage.
    expect(openErr(b, rawSeal(hk, 0, own.publicKey, null, 1, cborEncode([99, null, new Uint8Array(140)])))).toBe("BadPlaintext");
    expect(openErr(b, rawSeal(hk, 0, own.publicKey, null, 2, new Uint8Array(140)))).toBe("BadPlaintext");
    // A hello under session keys.
    const sk = crafted(own, b.publicKey, 0);
    expect(openErr(b, rawSeal(sk, 0, own.publicKey, b.publicKey, 3, pad(hello())))).toBe("WrongKind");
    expect(openStep(b, rawSeal(sk, 0, own.publicKey, b.publicKey, 4, pad(hello())))).toBe(6);
    // None of these pinned anything.
    expect(b.pinnedKey).toBeUndefined();
    expect(openErr(b, rawSeal(sk, 0, own.publicKey, b.publicKey, 5, pad(offer)))).toBe("ok");
  });

  it("step 7: discards a hello more than 600 s from this clock (spec §10.1)", () => {
    const { a } = peers();
    const b = (): SignalingCrypto => new SignalingCrypto(room, secret, 1);
    expect(openErr(b(), a.sealHello(NOW - 601))).toBe("Stale");
    expect(openErr(b(), a.sealHello(NOW + 601))).toBe("Stale");
    expect(openStep(b(), a.sealHello(NOW + 601))).toBe(7);
    expect(openErr(b(), a.sealHello(NOW - 600))).toBe("ok");
    expect(openErr(b(), a.sealHello(NOW + 600))).toBe("ok");
  });

  it("step 7: discards a hello under a new key older than the pinned key's reference time", () => {
    const b = new SignalingCrypto(room, secret, 1);
    const a1 = new SignalingCrypto(room, secret, 0);
    b.open(a1.sealHello(NOW), NOW);
    expect(b.referenceTime).toBe(NOW);
    // A later hello under the same key does not move the reference.
    b.open(a1.sealHello(NOW + 5), NOW + 5);
    expect(b.referenceTime).toBe(NOW);
    // A recording of an older session of the initiator.
    const old = new SignalingCrypto(room, secret, 0).sealHello(NOW - 1);
    expect(openErr(b, old, NOW + 5)).toBe("BeforeReference");
    expect(b.pinnedKey).toEqual(a1.publicKey);
    // A real restart comes later on the device's clock.
    const a2 = new SignalingCrypto(room, secret, 0);
    expect(b.open(a2.sealHello(NOW), NOW + 5)?.pinned).toBe("replaced");
    expect(b.referenceTime).toBe(NOW);
    // A new session of the receiver starts without a reference.
    b.newSession();
    expect(b.referenceTime).toBeUndefined();
    expect(openErr(b, new SignalingCrypto(room, secret, 0).sealHello(NOW - 10), NOW + 5)).toBe("ok");
  });

  it("step 8: refuses to pin a small-order key from a hello", () => {
    const b = new SignalingCrypto(room, secret, 1);
    const ks = new KeySchedule(room, secret);
    for (const p of SMALL_ORDER) {
      // A holder of signaling_secret can seal a hello under any key: hello keys need no dh.
      const env = rawSeal(ks.helloKeys(0, p), 0, p, null, 0, encodeSignalMessage(hello()));
      expect(openErr(b, env)).toBe("SmallOrder");
      expect(openStep(b, env)).toBe(8);
      expect(b.pinnedKey).toBeUndefined();
    }
  });

  it("pins, retires the last 64 keys, and reports restarts (spec §9, §10.1)", () => {
    const b = new SignalingCrypto(room, secret, 1);
    const sessions = Array.from({ length: RETIRED_KEYS + 2 }, () => new SignalingCrypto(room, secret, 0));
    for (const [i, s] of sessions.entries()) {
      expect(b.open(s.sealHello(NOW), NOW)?.pinned).toBe(i === 0 ? "first" : "replaced");
    }
    expect(b.retiredKeyCount).toBe(RETIRED_KEYS);
    expect(openErr(b, sessions[1]!.sealHello(NOW))).toBe("RetiredKey");
    expect(openErr(b, sessions[RETIRED_KEYS]!.sealHello(NOW))).toBe("RetiredKey");
    // The oldest key fell out of the list: it would authenticate again as a restart.
    expect(b.open(sessions[0]!.sealHello(NOW), NOW)?.pinned).toBe("replaced");
  });

  it("a peer's own restart keeps its receiving state (spec §10.1)", () => {
    const { a, b } = pinnedPeers();
    const pinned = b.pinnedKey;
    const dup = a.seal(offer);
    b.open(dup, NOW);
    b.newSession();
    expect(b.pinnedKey).toEqual(pinned);
    // The replay window carried over.
    expect(openErr(b, dup)).toBe("WrongReceiver"); // sealed to B's old key: step 2 first
    const h = a.sealHello(NOW);
    expect(openErr(b, h)).toBe("ok");
    expect(openErr(b, h)).toBe("Replay");
    // A learns B's new key from any authenticated envelope.
    expect(a.open(b.sealHello(NOW), NOW)?.pinned).toBe("replaced");
    expect(b.open(a.seal(offer), NOW)?.message).toEqual(offer);
  });
});

describe("new keys (spec §10.5 \"New keys\", \"Cost of new keys\")", () => {
  /** An initiator session whose hello reached the responder but whose later envelopes the relay recorded, and a live one. */
  function recordedAndLive(b: SignalingCrypto): { old: SignalingCrypto; live: SignalingCrypto } {
    const h = b.sealHello(NOW);
    const old = new SignalingCrypto(room, secret, 0);
    old.open(h, NOW);
    const live = new SignalingCrypto(room, secret, 0);
    b.open(live.sealHello(NOW), NOW);
    live.open(b.sealHello(NOW), NOW);
    return { old, live };
  }

  it("only a hello, or an offer at a responder that is not negotiating, pins a new key", () => {
    const b = new SignalingCrypto(room, secret, 1);
    const { old, live } = recordedAndLive(b);
    const close = old.seal({ type: "close", code: 0, reason: "bye" });
    const candidates = old.seal({ type: "candidates", candidates: [{ candidate: "" }] });
    const recordedOffer = old.seal(offer);
    for (const e of [close, candidates]) {
      expect(openErr(b, e)).toBe("CannotPin"); // after decryption
      expect(openStep(b, e)).toBe(6);
      expect(openErr(b, e, NOW, "relay", "hello-only")).toBe("CannotPin"); // before the key agreement
      expect(openStep(b, e, NOW, "relay", "hello-only")).toBe(4);
    }
    // Nothing was pinned or marked: the same envelope is discarded the same way again.
    expect(openErr(b, close)).toBe("CannotPin");
    expect(b.pinnedKey).toEqual(live.publicKey);
    expect(b.retiredKeyCount).toBe(0);
    // A negotiating responder takes no key from an offer; a greeting one does.
    expect(openErr(b, recordedOffer, NOW, "relay", "hello-only")).toBe("CannotPin");
    expect(b.pinnedKey).toEqual(live.publicKey);
    expect(b.open(recordedOffer, NOW, "relay", "hello-or-offer")?.pinned).toBe("replaced");
  });

  it("the initiator never pins from a session envelope", () => {
    const { a, b } = pinnedPeers();
    const b2 = new SignalingCrypto(room, secret, 1);
    b2.open(a.sealHello(NOW), NOW);
    for (const m of [{ type: "answer", sdp: "a" } as SignalMessage, offer, { type: "close", code: 0, reason: "" } as SignalMessage]) {
      const e = b2.seal(m);
      expect(openErr(a, e, NOW, "relay", "hello-or-offer")).toBe("CannotPin");
      expect(openStep(a, e, NOW, "relay", "hello-or-offer")).toBe(4);
    }
    expect(a.pinnedKey).toEqual(b.publicKey);
    expect(a.open(b2.sealHello(NOW), NOW)?.pinned).toBe("replaced");
  });

  it("bounds key agreements with new keys to 16 per second and skips keys that failed", () => {
    const b = new SignalingCrypto(room, secret, 1);
    const forged = (n: number): Uint8Array =>
      Envelope.encode({
        senderRole: 0,
        senderEphemeral: unsafeEphemeralKeyPair(new Uint8Array(32).fill(n + 1)).publicKey,
        receiverEphemeral: b.publicKey,
        sequence: 0,
        ciphertext: new Uint8Array(272).fill(0x5a),
      });
    expect(NEW_KEY_AGREEMENTS_PER_SECOND).toBe(16);
    expect(FAILED_KEYS).toBe(8);
    for (let n = 0; n < 32; n++) expect(openErr(b, forged(n)), `${n}`).toBe(n < 16 ? "Decrypt" : "Throttled");
    expect(openStep(b, forged(31))).toBe(4);
    // A new second: the last 8 failures are skipped, older ones and untried ones are tried again.
    expect(openErr(b, forged(15), NOW + 1)).toBe("Throttled");
    expect(openErr(b, forged(8), NOW + 1)).toBe("Throttled");
    expect(openErr(b, forged(3), NOW + 1)).toBe("Decrypt");
    expect(openErr(b, forged(31), NOW + 1)).toBe("Decrypt");
    // A genuine offer from a new key pins within the budget; hellos are not bounded.
    const a = new SignalingCrypto(room, secret, 0);
    a.open(b.sealHello(NOW), NOW);
    expect(b.open(a.seal(offer), NOW + 2, "relay", "hello-or-offer")?.pinned).toBe("first");
    for (let i = 0; i < 40; i++) expect(openErr(b, new SignalingCrypto(room, secret, 0).sealHello(NOW + 3), NOW + 3)).toBe("ok");
  });

  it("derives the pinned key's session keys once per own session, not per envelope (spec §10.5)", () => {
    const { a, b } = pinnedPeers();
    const agreements = vi.spyOn(EphemeralKeyPair.prototype, "dh");
    try {
      // B starts a new session of its own; A learns B's new key from its hello.
      b.newSession();
      expect(agreements).toHaveBeenCalledTimes(1); // the pinned key's, for B's new key pair
      expect(a.open(b.sealHello(NOW), NOW)?.pinned).toBe("replaced");
      agreements.mockClear();
      // Envelopes under the pinned key A, sealed to B's new key: forged ones, which fail to decrypt, then genuine ones.
      const forged = (sequence: number): Uint8Array =>
        Envelope.encode({ senderRole: 0, senderEphemeral: a.publicKey, receiverEphemeral: b.publicKey, sequence, ciphertext: new Uint8Array(272).fill(0x5a) });
      for (let i = 0; i < 20; i++) expect(openErr(b, forged(1000 + i))).toBe("Decrypt");
      for (let i = 0; i < 5; i++) expect(openErr(b, a.seal({ type: "candidates", candidates: [{ candidate: "" }] }))).toBe("ok");
      b.seal({ type: "candidates", candidates: [] });
      expect(agreements).not.toHaveBeenCalled();
    } finally {
      agreements.mockRestore();
    }
  });

  it("holds fragments under a new key until an offer set completes and pins it", () => {
    const { a, b } = pinnedPeers();
    const a2 = new SignalingCrypto(room, secret, 0);
    a2.open(b.sealHello(NOW), NOW);
    const big: SignalMessage = { type: "offer", sdp: "a=".repeat(40_000) };
    const envs = a2.sealAll(big);
    expect(envs).toHaveLength(2);
    expect(openErr(b, envs[0]!)).toBe("Held");
    expect(openStep(b, envs[0]!)).toBe(6);
    expect(b.pinnedKey).toEqual(a.publicKey);
    expect(openErr(b, envs[0]!)).toBe("Held"); // a duplicate is held again
    const done = b.open(envs[1]!, NOW, "relay", "hello-or-offer") as Opened;
    expect(done.pinned).toBe("replaced");
    expect(done.message).toEqual(big);
    for (const e of envs) expect(openErr(b, e)).toBe("Replay"); // every fragment's sequence is marked
    // A reassembled non-offer under a new key is discarded; a negotiating responder holds nothing.
    const a3 = new SignalingCrypto(room, secret, 0);
    a3.open(b.sealHello(NOW), NOW);
    const app = a3.sealAll({ type: "application", data: new Uint8Array(60_000) });
    expect(openErr(b, app[0]!, NOW, "relay", "hello-only")).toBe("CannotPin");
    expect(openErr(b, app[0]!)).toBe("Held");
    expect(openErr(b, app[1]!)).toBe("CannotPin");
    expect(b.pinnedKey).toEqual(a2.publicKey);
  });

  it("rejects key fields that are not canonical X25519 encodings (spec §10.1)", () => {
    const pb = unsafeEphemeralKeyPair(new Uint8Array(32).fill(0x22)).publicKey;
    const hi = pb.slice();
    hi[31]! |= 0x80;
    expect(isCanonicalKey(pb)).toBe(true);
    expect(isCanonicalKey(hi)).toBe(false);
    const p = fromHex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    expect(isCanonicalKey(p)).toBe(false);
    const below = p.slice();
    below[0] = 0xec;
    expect(isCanonicalKey(below)).toBe(true);
    // The same dh, a different key: pinned, it would retire the live key.
    const other = unsafeEphemeralKeyPair(new Uint8Array(32).fill(0x11));
    expect(other.dh(hi)).toEqual(other.dh(pb));
    const b = new SignalingCrypto(room, secret, 1);
    const live = unsafeSignalingCrypto(room, secret, 0, { ephemeralSecret: new Uint8Array(32).fill(0x22) });
    expect(b.open(live.sealHello(NOW), NOW)?.pinned).toBe("first");
    const ks = new KeySchedule(room, secret);
    for (const key of [hi, p]) {
      const forged = rawSeal(ks.helloKeys(0, key), 0, key, null, 0, encodeSignalMessage(hello()));
      expect(openErr(b, forged)).toBe("Malformed");
      expect(openStep(b, forged)).toBe(1);
    }
    expect(b.pinnedKey).toEqual(pb);
    live.open(b.sealHello(NOW), NOW);
    const o = live.seal(offer);
    const ownHi = b.publicKey;
    ownHi[31]! |= 0x80;
    expect(openErr(b, tamper(o, (x) => (x.receiverEphemeral = ownHi)))).toBe("Malformed");
    expect(openErr(b, o)).toBe("ok");
  });

  it("accepts data-channel envelopes up to 49 152 bytes whatever its own limit (spec §11.5)", () => {
    const { a, b } = pinnedPeers();
    const low = new SignalingCrypto(room, secret, 1, { maxCiphertext: 1_000 });
    low.open(a.sealHello(NOW), NOW);
    a.open(low.sealHello(NOW), NOW);
    const big: SignalMessage = { type: "application", data: new Uint8Array(40_000) };
    const env = a.seal(big);
    expect(Envelope.decode(env).ciphertext.length).toBeGreaterThan(16_384);
    expect(low.open(env, NOW, "data-channel")?.message).toEqual(big);
    // Its own envelopes respect its limit; setMaxCiphertext lowers it further.
    const small: SignalMessage = { type: "application", data: new Uint8Array(5_000) };
    const pieces = low.sealAll(small);
    expect(pieces.length).toBeGreaterThan(5);
    expect(pieces.every((e) => Envelope.decode(e).ciphertext.length <= 1_000)).toBe(true);
    low.setMaxCiphertext(500);
    expect(low.maxCiphertext).toBe(500);
    expect(b.maxCiphertext).toBe(MAX_CIPHERTEXT);
  });
});

describe("fragmentation (spec §11.5)", () => {
  const big = (n: number): SignalMessage => ({ type: "application", data: Uint8Array.from({ length: n }, (_, i) => i % 251) });

  it("splits and reassembles, in any order, ignoring duplicates", () => {
    const { a, b } = pinnedPeers();
    const envs = a.sealAll(big(150_000));
    expect(envs.length).toBe(4);
    const frags = envs.map((e) => Envelope.decode(e));
    expect(frags.map((f) => f.sequence)).toEqual([1, 2, 3, 4]);
    for (const f of frags) expect(f.ciphertext.length).toBe(49_136 + 16); // padded to the last bucket
    expect(b.open(envs[2]!, NOW)).toBeNull();
    expect(b.open(envs[0]!, NOW)).toBeNull();
    expect(openErr(b, envs[0]!)).toBe("Replay");
    expect(b.open(envs[3]!, NOW)).toBeNull();
    const done = b.open(envs[1]!, NOW) as Opened;
    expect(done.message).toEqual(big(150_000));
    expect(done.sequence).toBe(1); // fragment_id
  });

  it("uses a single envelope when the message fits, and never fragments hello", () => {
    const { a } = pinnedPeers();
    expect(a.sealAll(offer)).toHaveLength(1);
    expect(a.sealAll(hello())).toHaveLength(1);
  });

  it("refuses more than 16 fragments without consuming sequence numbers", () => {
    const { a } = pinnedPeers();
    const next = a.nextSequence;
    expect(() => a.sealAll(big(16 * 49_200))).toThrow(SealError);
    expect(() => a.checkSize(big(16 * 49_200))).toThrow(SealError);
    expect(a.nextSequence).toBe(next);
    expect(() => a.sealAll({ type: "fragment", id: 0, index: 0, count: 2, data: new Uint8Array(MAX_CIPHERTEXT) })).toThrow(SealError);
    expect(() => new SignalingCrypto(room, secret, 0).sealAll(big(60_000))).toThrow(SealError); // not pinned
  });

  it("discards incomplete sets after 30 s and bounds concurrent sets", () => {
    const { a, b } = pinnedPeers();
    const envs = a.sealAll(big(60_000));
    expect(b.open(envs[0]!, NOW)).toBeNull();
    expect(b.open(envs[1]!, NOW + 30)).toBeNull(); // the set expired: a new, incomplete one
    const other = a.sealAll(big(60_000));
    expect(b.open(other[0]!, NOW + 30)).toBeNull();
    expect((b.open(other[1]!, NOW + 31) as Opened).message).toEqual(big(60_000));
    expect(MAX_FRAGMENT_SETS).toBe(8);
  });

  it("keys sets by (sender_ephemeral, fragment_id) and drops them when the key is retired", () => {
    const { a, b } = pinnedPeers();
    const first = a.sealAll(big(60_000));
    const id = Envelope.decode(first[0]!).sequence;
    expect(b.open(first[0]!, NOW)).toBeNull();
    // The initiator restarts; its new session reaches the same fragment_id.
    a.newSession();
    b.open(a.sealHello(NOW), NOW);
    a.open(b.sealHello(NOW), NOW);
    while (a.nextSequence < id) a.sealHello(NOW);
    const second = a.sealAll(big(70_000));
    expect(Envelope.decode(second[0]!).sequence).toBe(id);
    expect(b.open(second[1]!, NOW)).toBeNull();
    const done = b.open(second[0]!, NOW) as Opened;
    expect(done.message).toEqual(big(70_000)); // not mixed with the retired key's part
  });

  it("rejects index ≥ count, count changes and reassembled hello or handover", () => {
    const { a, b } = pinnedPeers();
    expect(openErr(b, a.seal({ type: "fragment", id: 0, index: 2, count: 2, data: new Uint8Array(60) }))).toBe("Fragment");
    b.open(a.seal({ type: "fragment", id: 1, index: 0, count: 2, data: new Uint8Array(60) }), NOW);
    expect(openErr(b, a.seal({ type: "fragment", id: 1, index: 1, count: 3, data: new Uint8Array(60) }))).toBe("Fragment");
    for (const inner of [hello(), { type: "handover" } as SignalMessage]) {
      const enc = encodeSignalMessage(inner);
      const id = a.nextSequence;
      b.open(a.seal({ type: "fragment", id, index: 0, count: 2, data: enc.subarray(0, 64) }), NOW);
      expect(openErr(b, a.seal({ type: "fragment", id, index: 1, count: 2, data: enc.subarray(64) }))).toBe("Fragment");
    }
    const id = a.nextSequence;
    b.open(a.seal({ type: "fragment", id, index: 0, count: 2, data: Uint8Array.of(0x83) }), NOW);
    expect(openErr(b, a.seal({ type: "fragment", id, index: 1, count: 2, data: Uint8Array.of(0x01) }))).toBe("BadPlaintext");
  });
});

describe("short authentication string primitives (spec §10.6)", () => {
  it("renders in Crockford base32, two groups of four", () => {
    expect(renderSasCode(fromHex("0123456789"))).toBe("04HM ASW9");
    expect(renderSasCode(new Uint8Array(5))).toBe("0000 0000");
    expect(renderSasCode(new Uint8Array(5).fill(0xff))).toBe("ZZZZ ZZZZ");
    expect(CROCKFORD_ALPHABET).toHaveLength(32);
    expect(() => renderSasCode(new Uint8Array(4))).toThrow(RangeError);
  });

  it("parses typed codes leniently", () => {
    expect(parseSasCode("04HM ASW9")).toEqual(fromHex("0123456789"));
    expect(parseSasCode("o4hm-asw9")).toEqual(fromHex("0123456789"));
    expect(parseSasCode("IIII LLLL")).toEqual(parseSasCode("1111 1111"));
    expect(parseSasCode("04HM ASWU")).toBeUndefined();
    expect(parseSasCode("04HM ASW")).toBeUndefined();
    for (let i = 0; i < 50; i++) {
      const c = randomBytes(5);
      expect(parseSasCode(renderSasCode(c))).toEqual(c);
    }
  });

  it("commits to r_i and the session, and both peers compute the same code", () => {
    const { a, b } = pinnedPeers();
    const th = a.transcriptHash()!;
    expect(b.transcriptHash()).toEqual(th);
    const ri = randomBytes(32);
    const rr = randomBytes(32);
    expect(a.sasCommitment(ri)).toEqual(sasCommitment(th, ri));
    expect(sasCommitment(th, ri)).toEqual(new Uint8Array(sha256(cborEncode(["siggy-sas-commit", 1, th, ri]))));
    expect(b.sasCommitment(ri)).toEqual(a.sasCommitment(ri));
    expect(a.sasCode(ri, rr)).toEqual(b.sasCode(ri, rr));
    expect(bytesEqual(a.sasCode(ri, rr), a.sasCode(rr, ri))).toBe(false);
    // Another session of the same peers has another transcript.
    a.newSession();
    b.open(a.sealHello(NOW), NOW);
    expect(bytesEqual(a.transcriptHash()!, th)).toBe(false);
  });
});

describe("erasure (spec §10.1)", () => {
  it("erases the ephemeral secret after handover but keeps the session keys", () => {
    const { a, b } = pinnedPeers();
    a.eraseEphemeralSecret();
    expect(a.hasEphemeralSecret).toBe(false);
    expect(() => a.sealHello(NOW)).toThrow(SealError);
    expect(b.open(a.seal(offer), NOW)?.message).toEqual(offer);
    expect(a.open(b.seal(offer), NOW, "data-channel")?.message).toEqual(offer);
    // No new session keys can be derived any more.
    b.eraseEphemeralSecret();
    expect(openErr(b, unsafeSignalingCrypto(room, secret, 0, { pinned: b.publicKey }).seal(offer))).toBe("NoSecret");
  });

  it("erases S once the SAS is done, and everything on destroy", () => {
    const { a, b } = pinnedPeers();
    expect(a.hasSessionSecret).toBe(true);
    a.eraseSessionSecret();
    expect(a.hasSessionSecret).toBe(false);
    expect(() => a.sasCode(new Uint8Array(32), new Uint8Array(32))).toThrow(SealError);
    expect(b.open(a.seal(offer), NOW)?.message).toEqual(offer); // K and P stay
    a.destroy();
    expect(() => a.seal(offer)).toThrow(SealError);
    expect(() => a.open(b.seal(offer), NOW)).toThrow(SealError);
  });

  it("wipes session keys of a retired key and of an ended own session", () => {
    const { a, b } = pinnedPeers();
    const th = b.transcriptHash()!;
    a.newSession();
    b.open(a.sealHello(NOW), NOW);
    expect(bytesEqual(b.transcriptHash()!, th)).toBe(false);
  });
});

describe("test-only hooks (#25)", () => {
  it("reproduce envelopes from fixed secrets", () => {
    const ei = fromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const er = fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const r = unsafeEphemeralKeyPair(er).publicKey;
    const mk = (): SignalingCrypto => unsafeSignalingCrypto(room, secret, 0, { ephemeralSecret: ei, sequence: 7, pinned: r });
    const x = mk().seal(offer);
    expect(mk().seal(offer)).toEqual(x);
    expect(Envelope.decode(x).sequence).toBe(7);
    const b = unsafeSignalingCrypto(room, secret, 1, { ephemeralSecret: er });
    expect(b.open(x, NOW, "relay", "hello-or-offer")?.message).toEqual(offer);
  });
});

describe("replay window", () => {
  it("covers 64 sequence numbers", () => {
    const w = new ReplayWindow();
    expect(w.check(0)).toBe(true);
    w.commit(0);
    expect(w.check(0)).toBe(false);
    w.commit(200);
    expect(w.check(137)).toBe(true);
    expect(w.check(136)).toBe(false);
    w.commit(137);
    expect(w.check(137)).toBe(false);
    expect(w.highest).toBe(200);
  });
});

describe("credential bundles (spec §4.1)", () => {
  const b: CredentialBundle = {
    roomScheme: "pk",
    clientCredential: new Uint8Array(20).fill(1),
    signalingSecret: secret,
    relays: [
      { binding: 0, baseUrl: "https://relay.example" },
      { binding: 1, baseUrl: "https://relay.example:4433" },
    ],
  };

  it("round-trips in binary and text form", () => {
    const back = CredentialBundle.decode(CredentialBundle.encode(b));
    expect(CredentialBundle.encode(back)).toEqual(CredentialBundle.encode(b));
    expect(back.relays).toEqual(b.relays);
    const text = CredentialBundle.toText(b);
    expect(text).not.toMatch(/[=+/ ]/);
    expect(CredentialBundle.encode(CredentialBundle.fromText(text))).toEqual(CredentialBundle.encode(b));
    expect(() => CredentialBundle.fromText(text + "=")).toThrow(DecodeError);
    expect(() => CredentialBundle.fromText(text.slice(0, 5) + " " + text.slice(5))).toThrow(DecodeError);
  });

  it("checks tickets structurally", () => {
    expect(() => RelayHint.fromValue([0, "https://r", new Uint8Array(1)])).toThrow(DecodeError);
    const body = cborEncode(["siggy-ticket", 1, 0, ["pk", new Uint8Array(32)], null, 3, 2000000000, null, "pow", null]);
    const ticket = cborEncode([body, new Uint8Array(32)]);
    expect(RelayHint.fromValue([0, "https://r", ticket]).ticket).toEqual(ticket);
    const badOps = cborEncode([cborEncode(["siggy-ticket", 1, 0, ["pk", new Uint8Array(32)], null, 4, 2000000000, null, "pow", null]), new Uint8Array(32)]);
    expect(() => RelayHint.fromValue([0, "https://r", badOps])).toThrow(DecodeError);
  });
});
