import { describe, expect, it } from "vitest";

import { decode as b64decode, encode as b64encode } from "../src/proto/b64url.js";
import { Admission, AdmissionChallenge, AdmissionPolicy, Offer } from "../src/proto/admission.js";
import { DecodeError, Fields, MAX_DEPTH, decode, encode, type Value } from "../src/proto/cbor.js";
import { Envelope, EnvelopeError, MAX_CIPHERTEXT } from "../src/proto/envelope.js";
import { ErrorCode, SiggyError } from "../src/proto/errors.js";
import { channelInput, messageId } from "../src/proto/hash.js";
import { Info } from "../src/proto/info.js";
import { Op, RequestAuth, RequestProof } from "../src/proto/request.js";
import { RoomRef } from "../src/proto/room.js";
import { Permissions, Role, isValidSchemeId } from "../src/proto/types.js";
import { fromHex, toHex } from "../src/util/bytes.js";

function decodeError(bytes: number[] | Uint8Array): string {
  try {
    decode(Uint8Array.from(bytes));
  } catch (e) {
    if (e instanceof DecodeError) return e.kind;
    throw e;
  }
  return "ok";
}

describe("cbor", () => {
  const roundtrip = (v: Value): void => {
    expect(decode(encode(v))).toEqual(v);
  };

  it("round-trips every kind of value", () => {
    for (const n of [0, 23, 24, 255, 256, 65535, 65536, 0xffff_ffff, 0x1_0000_0000, Number.MAX_SAFE_INTEGER]) roundtrip(n);
    roundtrip(0xffff_ffff_ffff_ffffn);
    roundtrip(BigInt(Number.MAX_SAFE_INTEGER) + 1n);
    roundtrip(new Uint8Array());
    roundtrip(new Uint8Array(300).fill(7));
    roundtrip("héllo");
    roundtrip("﻿bom kept");
    roundtrip(null);
    roundtrip([1, null, []]);
  });

  it("produces the known canonical encodings", () => {
    expect([...encode(23)]).toEqual([0x17]);
    expect([...encode(24)]).toEqual([0x18, 24]);
    expect([...encode(1000)]).toEqual([0x19, 0x03, 0xe8]);
    expect([...encode(null)]).toEqual([0xf6]);
    expect([...encode("a")]).toEqual([0x61, 0x61]);
    expect(toHex(encode(0xffff_ffff_ffff_ffffn))).toBe("1bffffffffffffffff");
    expect(toHex(encode(2 ** 32))).toBe("1b0000000100000000");
  });

  it("bigint and number encode identically", () => {
    expect(encode(5n)).toEqual(encode(5));
    expect(decode(encode(5n))).toBe(5);
  });

  it("rejects non-canonical heads", () => {
    expect(decodeError([0x18, 5])).toBe("NonCanonical");
    expect(decodeError([0x19, 0x00, 0xff])).toBe("NonCanonical");
    expect(decodeError([0x1a, 0, 0, 0xff, 0xff])).toBe("NonCanonical");
    expect(decodeError([0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff])).toBe("NonCanonical");
    expect(decodeError([0x58, 1, 0])).toBe("NonCanonical");
    expect(decodeError([0x98, 0])).toBe("NonCanonical");
  });

  it("rejects types outside the subset", () => {
    expect(decodeError([0x20])).toBe("UnsupportedType"); // -1
    expect(decodeError([0xa0])).toBe("UnsupportedType"); // {}
    expect(decodeError([0xc0, 0x00])).toBe("UnsupportedType"); // tag
    expect(decodeError([0xf5])).toBe("UnsupportedType"); // true
    expect(decodeError([0xf4])).toBe("UnsupportedType"); // false
    expect(decodeError([0xf7])).toBe("UnsupportedType"); // undefined
    expect(decodeError([0xf9, 0, 0])).toBe("UnsupportedType"); // half float
    expect(decodeError([0xfb, 0, 0, 0, 0, 0, 0, 0, 0])).toBe("UnsupportedType");
    expect(decodeError([0xff])).toBe("UnsupportedType"); // break
    expect(decodeError([0x9f, 0xff])).toBe("Indefinite");
    expect(decodeError([0x5f, 0xff])).toBe("Indefinite");
    expect(decodeError([0x7f, 0xff])).toBe("Indefinite");
    expect(decodeError([0x1c])).toBe("Indefinite");
    expect(decodeError([0x3f])).toBe("Indefinite"); // indefinite negative: head error first
  });

  it("rejects trailing, truncated, invalid UTF-8 and deep input", () => {
    expect(decodeError([0x00, 0x00])).toBe("TrailingBytes");
    expect(decodeError([])).toBe("Truncated");
    expect(decodeError([0x42, 1])).toBe("Truncated");
    expect(decodeError([0x18])).toBe("Truncated");
    expect(decodeError([0x82, 0x01])).toBe("Truncated");
    expect(decodeError([0x62, 0xff, 0xfe])).toBe("InvalidUtf8");
    expect(decodeError([0x62, 0xc0, 0xaf])).toBe("InvalidUtf8"); // overlong
    expect(decodeError([0x63, 0xed, 0xa0, 0x80])).toBe("InvalidUtf8"); // surrogate
    expect(decodeError([0x9a, 0xff, 0xff, 0xff, 0xff])).toBe("Truncated");
    expect(decodeError([0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])).toBe("Truncated");
    const deep = new Array<number>(MAX_DEPTH + 2).fill(0x81);
    deep.push(0x00);
    expect(decodeError(deep)).toBe("TooDeep");
    const ok = new Array<number>(MAX_DEPTH).fill(0x81);
    ok.push(0x00);
    expect(decodeError(ok)).toBe("ok");
  });

  it("decode then encode is the identity on accepted input (fuzz)", () => {
    let x = 0x2545f491;
    const rnd = (): number => {
      x ^= x << 13;
      x ^= x >>> 17;
      x ^= x << 5;
      return (x >>> 0) & 0xff;
    };
    let accepted = 0;
    for (let i = 0; i < 20_000; i++) {
      const len = rnd() % 12;
      const bytes = new Uint8Array(len);
      for (let j = 0; j < len; j++) bytes[j] = rnd();
      let v: Value;
      try {
        v = decode(bytes);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
        continue;
      }
      accepted++;
      expect(encode(v)).toEqual(bytes);
    }
    expect(accepted).toBeGreaterThan(100);
  });

  it("refuses to encode values outside the subset", () => {
    expect(() => encode(-1)).toThrow(TypeError);
    expect(() => encode(1.5)).toThrow(TypeError);
    expect(() => encode(2 ** 64 as unknown as number)).toThrow(TypeError);
    expect(() => encode(1n << 64n)).toThrow(TypeError);
    expect(() => encode("\uD800")).toThrow(TypeError);
    expect(() => encode(true as unknown as Value)).toThrow(TypeError);
  });

  it("Fields checks shape, context and version", () => {
    expect(() => Fields.of([1, 2], 3, "x")).toThrow(DecodeError);
    expect(() => Fields.of(5, 1, "x")).toThrow(DecodeError);
    expect(() => Fields.versioned(["ctx", 2, 0], 3, "ctx", "x")).toThrow(DecodeError);
    expect(() => Fields.versioned(["other", 1, 0], 3, "ctx", "x")).toThrow(DecodeError);
    const f = Fields.versioned(["ctx", 1, 7], 3, "ctx", "x");
    expect(f.uint("n")).toBe(7);
    expect(() => f.next()).toThrow(DecodeError);
    expect(() => Fields.of([2n ** 60n], 1, "x").uint("big")).toThrow(DecodeError);
  });
});

describe("base64url", () => {
  it("is strict", () => {
    expect(b64decode("AQID")).toEqual(Uint8Array.from([1, 2, 3]));
    expect(b64decode("AQI=")).toBeUndefined(); // padding
    expect(b64decode("AQ I")).toBeUndefined(); // whitespace
    expect(b64decode("AR")).toBeUndefined(); // non-zero trailing bits
    expect(b64decode("AQJ")).toBeUndefined(); // non-zero trailing bits (3 chars)
    expect(b64decode("AQ+/")).toBeUndefined(); // standard alphabet
    expect(b64decode("A")).toBeUndefined(); // impossible length
    expect(b64decode("é")).toBeUndefined();
    expect(b64decode("")).toEqual(new Uint8Array());
    expect(b64encode(Uint8Array.from([0xfb, 0xff]))).toBe("-_8");
  });

  it("round-trips all lengths", () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n) & 0xff);
      const s = b64encode(b);
      expect(s).not.toMatch(/[=+/]/);
      expect(b64decode(s)).toEqual(b);
      expect(s).toBe(Buffer.from(b).toString("base64url"));
    }
  });
});

describe("types", () => {
  it("roles and permissions", () => {
    expect(Role.peer(Role.Initiator)).toBe(Role.Responder);
    expect(Role.peer(Role.Responder)).toBe(Role.Initiator);
    expect(() => Role.fromValue(2)).toThrow(DecodeError);
    expect(() => Role.fromValue("0")).toThrow(DecodeError);
    expect(Permissions.fromBits(4)).toBeUndefined();
    expect(Permissions.contains(Permissions.ALL, Permissions.SEND)).toBe(true);
    expect(Permissions.contains(Permissions.CONNECT, Permissions.SEND)).toBe(false);
    expect(() => Permissions.fromValue(4)).toThrow(DecodeError);
  });

  it("scheme identifiers", () => {
    expect(isValidSchemeId("pk")).toBe(true);
    expect(isValidSchemeId("x-test")).toBe(true);
    expect(isValidSchemeId("PK")).toBe(false);
    expect(isValidSchemeId("")).toBe(false);
    expect(isValidSchemeId("a/b")).toBe(false);
    expect(isValidSchemeId("a".repeat(17))).toBe(false);
  });
});

describe("request structures", () => {
  it("paths name the scheme only", () => {
    expect(Op.canonicalPath("connect", "pk")).toBe("/v1/r/pk/connect");
    expect(Op.method("send")).toBe("POST");
    expect(Op.method("connect")).toBe("GET");
    expect(Op.method("admit")).toBe("POST");
    expect(Op.fromSegment("info")).toBeUndefined();
  });

  it("RequestAuth round-trips with and without admission", () => {
    const a: RequestAuth = { credential: Uint8Array.from([1, 2]), timestamp: 1_700_000_000, requestNonce: new Uint8Array(16).fill(9), proof: new Uint8Array(64).fill(3) };
    expect(RequestAuth.decode(RequestAuth.encode(a))).toEqual(a);
    const b = { ...a, admission: { scheme: "pow", credential: new Uint8Array(8) } };
    expect(RequestAuth.decode(RequestAuth.encode(b))).toEqual(b);
    expect(() => RequestAuth.encode({ ...a, requestNonce: new Uint8Array(15) })).toThrow(RangeError);
    const bad = encode([new Uint8Array(1), 1, new Uint8Array(15), new Uint8Array(64), null]);
    expect(() => RequestAuth.decode(bad)).toThrow(DecodeError);
    const extra = encode([new Uint8Array(1), 1, new Uint8Array(16), new Uint8Array(64), null, null]);
    expect(() => RequestAuth.decode(extra)).toThrow(DecodeError);
  });

  it("the proof binds every field", () => {
    const enc = (op: Op, scheme: string, cred: string, ts: number, nonce: number, body: string): string =>
      toHex(RequestProof.encode(RequestProof.of(op, scheme, new TextEncoder().encode(cred), ts, new Uint8Array(16).fill(nonce), new TextEncoder().encode(body))));
    const base = enc("send", "pk", "cred", 10, 1, "body");
    expect(base).not.toBe(enc("connect", "pk", "cred", 10, 1, "body"));
    expect(base).not.toBe(enc("send", "x-test", "cred", 10, 1, "body"));
    expect(base).not.toBe(enc("send", "pk", "cred2", 10, 1, "body"));
    expect(base).not.toBe(enc("send", "pk", "cred", 11, 1, "body"));
    expect(base).not.toBe(enc("send", "pk", "cred", 10, 2, "body"));
    expect(base).not.toBe(enc("send", "pk", "cred", 10, 1, "body2"));
    const p = RequestProof.decode(fromHex(base));
    expect(p.method).toBe("POST");
    expect(p.canonicalPath).toBe("/v1/r/pk/send");
  });
});

describe("envelope", () => {
  const env = (ct: number, receiver: Uint8Array | null = new Uint8Array(32).fill(8)): Envelope => ({
    senderRole: 1,
    senderEphemeral: new Uint8Array(32).fill(7),
    receiverEphemeral: receiver,
    sequence: 3,
    ciphertext: new Uint8Array(ct).fill(0xab),
  });
  const kind = (f: () => unknown): string => {
    try {
      f();
    } catch (e) {
      if (e instanceof EnvelopeError) return e.kind;
      throw e;
    }
    return "ok";
  };

  it("round-trips and enforces ciphertext bounds", () => {
    expect(Envelope.decode(Envelope.encode(env(200)))).toEqual(env(200));
    expect(Envelope.decode(Envelope.encode(env(200, null)))).toEqual(env(200, null));
    expect(Envelope.encode(env(200))).toEqual(encode([1, 1, new Uint8Array(32).fill(7), new Uint8Array(32).fill(8), 3, new Uint8Array(200).fill(0xab)]));
    // The largest envelope: both keys and a 9-byte sequence (spec §11.1).
    expect(Envelope.encode({ ...env(MAX_CIPHERTEXT), sequence: Number.MAX_SAFE_INTEGER }).length).toBe(49_235);
    expect(() => Envelope.encode({ ...env(200), senderEphemeral: new Uint8Array(31) })).toThrow(RangeError);
    expect(() => Envelope.encode(env(200, new Uint8Array(33)))).toThrow(RangeError);
    expect(kind(() => Envelope.decode(Envelope.encode(env(143))))).toBe("CiphertextTooShort");
    expect(kind(() => Envelope.decode(Envelope.encode(env(1000)), 999))).toBe("CiphertextTooLong");
    expect(kind(() => Envelope.decode(Envelope.encode(env(MAX_CIPHERTEXT + 1))))).toBe("CiphertextTooLong");
    expect(kind(() => Envelope.decode(Envelope.encode(env(MAX_CIPHERTEXT))))).toBe("ok");
  });

  it("rejects a sequence above 2^53 − 1, as the Rust SDK and the relay do (spec §10.3, §11.1)", () => {
    // [1, 1, h'07..', null, 2^53, h'ab..'] with a 9-byte uint head.
    const head = [0x86, 0x01, 0x01, 0x58, 0x20, ...new Array<number>(32).fill(7), 0xf6, 0x1b, 0x00, 0x20, 0, 0, 0, 0, 0, 0];
    const bytes = new Uint8Array([...head, 0x58, 144, ...new Array<number>(144).fill(0xab)]);
    expect(kind(() => Envelope.decode(bytes))).toBe("Decode");
    // The same bytes with 2^53 − 1 decode.
    const ok = new Uint8Array(bytes);
    ok.set([0x1b, 0x00, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 38);
    expect(Envelope.decode(ok).sequence).toBe(Number.MAX_SAFE_INTEGER);
  });

  it("rejects extra fields, trailing bytes, wrong version, role, key sizes and ciphertext type", () => {
    const fields = (): Value[] => [...(decode(Envelope.encode(env(200))) as Value[])];
    const withField = (i: number, v: Value): Uint8Array => {
      const f = fields();
      f[i] = v;
      return encode(f);
    };
    expect(kind(() => Envelope.decode(encode([...fields(), new TextEncoder().encode("smuggled")])))).toBe("Decode");
    const trailing = Uint8Array.from([...Envelope.encode(env(200)), 0]);
    expect(kind(() => Envelope.decode(trailing))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(0, 2)))).toBe("Version");
    expect(kind(() => Envelope.decode(withField(0, 2n ** 60n)))).toBe("Version");
    expect(kind(() => Envelope.decode(withField(1, 2)))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(2, new Uint8Array(31))))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(2, null)))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(3, new Uint8Array(33))))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(3, 0)))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(4, "3")))).toBe("Decode");
    expect(kind(() => Envelope.decode(withField(5, "plaintext")))).toBe("Decode");
    expect(kind(() => Envelope.decode(encode(fields().slice(0, 5))))).toBe("Decode");
  });
});

describe("admission, info, errors", () => {
  const policy: AdmissionPolicy = {
    connect: [{ scheme: "pow", params: Uint8Array.from([0x81, 0x10]), maxConnectionAge: 30 }],
    send: [{ scheme: "pow", params: Uint8Array.from([0x81, 0x0a]) }],
    admit: [],
    grants: [{ scheme: "bearer", params: new Uint8Array() }],
    ticketTtl: 3600,
  };

  it("Info round-trips and requires a room scheme", () => {
    const i: Info = { roomSchemes: ["pk", "x-test"], maxCiphertext: 49152, maxConnectionAge: 60, admission: policy };
    expect(Info.decode(Info.encode(i))).toEqual(i);
    const noSchemes = encode(["siggy-info", 1, [], 49152, 60, AdmissionPolicy.toValue(policy)]);
    expect(() => Info.decode(noSchemes)).toThrow(DecodeError);
    const wrongCtx = encode(["siggy-inf", 1, ["pk"], 49152, 60, AdmissionPolicy.toValue(policy)]);
    expect(() => Info.decode(wrongCtx)).toThrow(DecodeError);
  });

  it("refuses what spec §12.3 and §7.2 call invalid, as the Rust decoder does", () => {
    const info = (over: Partial<Info>): Uint8Array => Info.encode({ roomSchemes: ["pk"], maxCiphertext: 49152, maxConnectionAge: 60, admission: AdmissionPolicy.empty(), ...over });
    const pow = (maxConnectionAge?: number): Offer => (maxConnectionAge === undefined ? { scheme: "pow", params: new Uint8Array() } : { scheme: "pow", params: new Uint8Array(), maxConnectionAge });
    const empty = AdmissionPolicy.empty();
    for (const bad of [
      info({ roomSchemes: ["pk", "pk"] }),
      info({ roomSchemes: ["x-test"] }),
      info({ roomSchemes: ["pk", "PK"] }),
      info({ roomSchemes: ["pk", ""] }),
      info({ roomSchemes: ["pk", "seventeen-letters"] }),
      info({ maxCiphertext: 49153 }),
      info({ admission: { ...empty, connect: [pow(), pow(30)] } }),
      info({ admission: { ...empty, send: [pow(30)] } }),
      info({ admission: { ...empty, admit: [pow(30)] } }),
      info({ admission: { ...empty, grants: [{ scheme: "Pow", params: new Uint8Array() }] } }),
    ]) {
      expect(() => Info.decode(bad)).toThrow(DecodeError);
    }
    for (const ok of [info({ roomSchemes: ["x-test", "pk"] }), info({ roomSchemes: ["pk", "sixteen-letters1"] }), info({ admission: { ...empty, connect: [pow(30), { scheme: "ticket", params: new Uint8Array() }], grants: [pow(60)] } })]) {
      expect(Info.encode(Info.decode(ok))).toEqual(ok);
    }
  });

  it("policy, offers, admission and challenge round-trip", () => {
    expect(AdmissionPolicy.decode(AdmissionPolicy.encode(policy))).toEqual(policy);
    expect(AdmissionPolicy.decode(AdmissionPolicy.encode(AdmissionPolicy.empty()))).toEqual(AdmissionPolicy.empty());
    const a: Admission = { scheme: "ticket", credential: new Uint8Array(40).fill(1) };
    expect(Admission.decode(Admission.encode(a))).toEqual(a);
    const c: AdmissionChallenge = { code: 4402, offers: policy.connect };
    expect(AdmissionChallenge.decode(AdmissionChallenge.encode(c))).toEqual(c);
    expect(() => Offer.fromValue(["pow", new Uint8Array(), "30"])).toThrow(DecodeError);
    expect(() => Offer.fromValue(["pow", new Uint8Array()])).toThrow(DecodeError);
  });

  it("error codes map to HTTP statuses and close codes (spec §12.2)", () => {
    const table: [ErrorCode, number | undefined, number][] = [
      ["bad_request", 400, 4400],
      ["unauthorized", 401, 4401],
      ["clock_skew", 401, 4408],
      ["admission_required", 402, 4402],
      ["admission_rejected", 402, 4412],
      ["forbidden", 403, 4403],
      ["not_found", 404, 4404],
      ["too_large", 413, 4413],
      ["plaintext_suspected", 422, 4422],
      ["rate_limited", 429, 4429],
      ["internal", 500, 4500],
      ["admission_unavailable", 502, 4502],
      ["unavailable", 503, 4503],
      ["session_expired", undefined, 4001],
      ["slow_consumer", undefined, 4002],
    ];
    expect(ErrorCode.ALL).toEqual(table.map((t) => t[0]));
    for (const [code, http, close] of table) {
      expect(ErrorCode.httpStatus(code)).toBe(http);
      expect(ErrorCode.closeCode(code)).toBe(close);
      expect(ErrorCode.fromCloseCode(close)).toBe(code);
      expect(ErrorCode.fromName(code)).toBe(code);
    }
    expect(ErrorCode.fromCloseCode(1000)).toBeUndefined();
    expect(ErrorCode.fromName("constructor")).toBeUndefined();
    expect(new SiggyError("clock_skew").code).toBe("clock_skew");
  });
});

describe("hashes", () => {
  it("message ids are 22 characters and depend on room and bytes", () => {
    const room = RoomRef.of("pk", new Uint8Array(32).fill(1));
    const id = messageId(room, Uint8Array.from([1, 2, 3]));
    expect(id).toHaveLength(22);
    expect(messageId(room, Uint8Array.from([1, 2, 3]))).toBe(id);
    expect(messageId(room, Uint8Array.from([1, 2, 4]))).not.toBe(id);
    expect(messageId(RoomRef.of("x-test", new Uint8Array(32).fill(1)), Uint8Array.from([1, 2, 3]))).not.toBe(id);
  });

  it("channel inputs differ by receiver role and scheme", () => {
    const room = RoomRef.of("pk", new Uint8Array(32));
    expect(toHex(channelInput(room, 0))).not.toBe(toHex(channelInput(room, 1)));
    expect(toHex(channelInput(room, 0)).startsWith(toHex(new TextEncoder().encode("webrtc-signal-v1")))).toBe(true);
  });

  it("RoomRef round-trips and rejects wrong shapes", () => {
    const r = RoomRef.of("pk", new Uint8Array(32).fill(5));
    expect(RoomRef.decode(RoomRef.encode(r))).toEqual(r);
    expect(() => RoomRef.decode(encode([new Uint8Array(2), new Uint8Array(32)]))).toThrow(DecodeError);
    expect(() => RoomRef.decode(encode(["pk", "id"]))).toThrow(DecodeError);
  });
});
