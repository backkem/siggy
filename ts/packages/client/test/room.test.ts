import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";

import { CredentialBundle } from "../src/e2e/bundle.js";
import { encode as cborEncode } from "../src/proto/cbor.js";
import { RequestProof } from "../src/proto/request.js";
import { RoomRef } from "../src/proto/room.js";
import { Permissions, Role } from "../src/proto/types.js";
import { SessionKey, isStrictPublicKey, verifyStrict } from "../src/room/ed25519.js";
import {
  PkClientCredential,
  RoomAuthority,
  RoomCapability,
  SignedCapability,
  claimPk,
  createPkRoom,
  verifyPkRequest,
} from "../src/room/pk.js";
import { CredentialError, RoomVerifyError } from "../src/room/scheme.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { concatBytes } from "../src/util/bytes.js";

const EXPIRY = 2_000_000_000;
const L = ed25519.Point.Fn.ORDER;

function addLtoS(sig: Uint8Array): Uint8Array {
  const out = sig.slice();
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(out[i] as number);
  s += L;
  for (let i = 32; i < 64; i++) {
    out[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  return out;
}

function rp(credential: Uint8Array, body = new Uint8Array()): Uint8Array {
  return RequestProof.encode(RequestProof.of("send", "pk", credential, 1_700_000_000, new Uint8Array(16).fill(1), body));
}

function verifyError(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    if (e instanceof RoomVerifyError) return `${e.step}:${e.kind}`;
    throw e;
  }
  return "ok";
}

describe("ed25519 strict verification (room-pk.md §8)", () => {
  const key = SessionKey.generate();
  const msg = new TextEncoder().encode("request-proof");
  const sig = key.sign(msg);

  it("accepts valid signatures, agreeing with noble", () => {
    expect(verifyStrict(key.publicKey, msg, sig)).toBe(true);
    expect(ed25519.verify(sig, msg, key.publicKey, { zip215: false })).toBe(true);
  });

  it("rejects S ≥ L, other messages, other keys and bad lengths", () => {
    expect(verifyStrict(key.publicKey, msg, addLtoS(sig))).toBe(false);
    expect(verifyStrict(key.publicKey, new TextEncoder().encode("other"), sig)).toBe(false);
    expect(verifyStrict(SessionKey.generate().publicKey, msg, sig)).toBe(false);
    expect(verifyStrict(key.publicKey, msg, sig.subarray(0, 63))).toBe(false);
    expect(verifyStrict(key.publicKey.subarray(0, 31), msg, sig)).toBe(false);
  });

  it("rejects small-order and non-canonical keys", () => {
    const identity = new Uint8Array(32);
    identity[0] = 1;
    expect(isStrictPublicKey(identity)).toBe(false);
    const nonCanonical = new Uint8Array(32).fill(0xff);
    nonCanonical[0] = 0xee;
    nonCanonical[31] = 0x7f; // y = p + 1
    expect(isStrictPublicKey(nonCanonical)).toBe(false);
    expect(isStrictPublicKey(key.publicKey)).toBe(true);
    // A small-order R with S = 0 against the identity would pass a naive check.
    const sigSmallR = concatBytes(identity, new Uint8Array(32));
    expect(verifyStrict(key.publicKey, msg, sigSmallR)).toBe(false);
  });

  it("keys are redacted when printed", () => {
    expect(String(key)).toBe("SessionKey(<redacted>)");
    expect(JSON.stringify({ key })).toBe('{"key":"SessionKey(<redacted>)"}');
    expect(() => SessionKey.fromSeed(new Uint8Array(31))).toThrow(RangeError);
    const k = SessionKey.fromSeed(key.seed());
    expect(k.publicKey).toEqual(key.publicKey);
  });
});

describe("pk (room-pk.md)", () => {
  it("issues capabilities that verify with noble and the relay rules", () => {
    const authority = RoomAuthority.generate();
    const peer = SessionKey.generate();
    const signed = authority.issue(peer.publicKey, Role.Responder, EXPIRY, { permissions: Permissions.CONNECT });
    const s = SignedCapability.decode(signed);
    expect(ed25519.verify(s.signature, s.capability, authority.roomPk)).toBe(true);
    const cap = RoomCapability.decode(s.capability);
    expect(cap).toMatchObject({ role: 1, permissions: 1, expiry: EXPIRY });
    expect(cap.roomPk).toEqual(authority.roomPk);
    expect(cap.peerPk).toEqual(peer.publicKey);
    const proofBytes = rp(signed);
    const claim = verifyPkRequest(signed, proofBytes, peer.sign(proofBytes));
    expect(claim.roomId).toEqual(authority.roomPk);
    expect(ed25519.verify(peer.sign(proofBytes), proofBytes, peer.publicKey)).toBe(true);
  });

  it("rejects forged capabilities, wrong signers, S + L and malformed credentials", () => {
    const authority = RoomAuthority.generate();
    const peer = SessionKey.generate();
    const signed = authority.issue(peer.publicKey, Role.Initiator, EXPIRY);
    const proofBytes = rp(signed);
    const good = peer.sign(proofBytes);
    expect(verifyError(() => verifyPkRequest(signed, proofBytes, good))).toBe("ok");
    // Capability for the room, signed by someone else.
    const s = SignedCapability.decode(signed);
    const forged = SignedCapability.encode({ capability: s.capability, signature: SessionKey.generate().sign(s.capability) });
    expect(verifyError(() => verifyPkRequest(forged, rp(forged), peer.sign(rp(forged))))).toBe("verify:bad_signature");
    // Request signed by the room key instead of the peer key.
    expect(verifyError(() => verifyPkRequest(signed, proofBytes, SessionKey.fromSeed(authority.seed()).sign(proofBytes)))).toBe("verify:bad_signature");
    expect(verifyError(() => verifyPkRequest(signed, proofBytes, addLtoS(good)))).toBe("verify:bad_signature");
    expect(verifyError(() => verifyPkRequest(signed, proofBytes, good.subarray(0, 63)))).toBe("verify:malformed");
    expect(verifyError(() => verifyPkRequest(concatBytes(signed, Uint8Array.of(0)), proofBytes, good))).toBe("claim:malformed");
    expect(verifyError(() => claimPk(cborEncode([new TextEncoder().encode("junk"), new Uint8Array(64)])))).toBe("claim:malformed");
    const identity = new Uint8Array(32);
    identity[0] = 1;
    const smallCap = RoomCapability.encode({ ...RoomCapability.decode(s.capability), roomPk: identity });
    const small = SignedCapability.encode({ capability: smallCap, signature: new Uint8Array(64) });
    expect(verifyError(() => claimPk(small))).toBe("claim:weak_key");
  });

  it("validates client credentials (room-pk.md §5)", () => {
    const authority = RoomAuthority.generate();
    const peer = SessionKey.generate();
    const capability = authority.issue(peer.publicKey, Role.Initiator, EXPIRY);
    const cred: PkClientCredential = { peerSk: peer, capability };
    const back = PkClientCredential.decode(PkClientCredential.encode(cred));
    expect(PkClientCredential.validate(back, { verifySignature: true }).role).toBe(0);
    const wrong: PkClientCredential = { peerSk: SessionKey.generate(), capability };
    expect(() => PkClientCredential.validate(wrong)).toThrow(CredentialError);
    const s = SignedCapability.decode(capability);
    const badSig = SignedCapability.encode({ capability: s.capability, signature: new Uint8Array(64).fill(1) });
    expect(() => PkClientCredential.validate({ peerSk: peer, capability: badSig }, { verifySignature: true })).toThrow(CredentialError);
    expect(() => PkClientCredential.validate({ peerSk: peer, capability: Uint8Array.of(0x80) })).toThrow(CredentialError);
    expect(() => PkClientCredential.decode(cborEncode([new Uint8Array(31), capability]))).toThrow();
  });

  it("creates a room offline with two usable bundles (room-pk.md §4)", () => {
    const created = createPkRoom({ expiry: EXPIRY, relays: [{ binding: 0, baseUrl: "https://relay.example" }] });
    const init = CredentialBundle.fromText(CredentialBundle.toText(created.initiator));
    const resp = CredentialBundle.fromText("#" + CredentialBundle.toText(created.responder));
    expect(init.signalingSecret.bytes()).toEqual(resp.signalingSecret.bytes());
    const a = Ed25519Client.fromBundle(init);
    const b = Ed25519Client.fromBundle(resp);
    expect(a.role).toBe(0);
    expect(b.role).toBe(1);
    expect(RoomRef.encode(a.room)).toEqual(RoomRef.encode(created.room));
    expect(RoomRef.encode(b.room)).toEqual(RoomRef.encode(created.room));
    expect(a.permissions).toBe(3);
    expect(a.expiry).toBe(EXPIRY);
    const proofBytes = rp(a.credential);
    expect(verifyError(() => verifyPkRequest(a.credential, proofBytes, a.prove(proofBytes)))).toBe("ok");
    expect(init.relays).toEqual([{ binding: 0, baseUrl: "https://relay.example" }]);
    expect(String(a)).toBe("Ed25519Client(pk, initiator)");
  });

  it("rejects bundles of unknown schemes and broken credentials", () => {
    const created = createPkRoom({ expiry: EXPIRY });
    expect(() => Ed25519Client.fromBundle({ ...created.initiator, roomScheme: "nope" })).toThrow(CredentialError);
    expect(() => Ed25519Client.fromBundle({ ...created.initiator, clientCredential: Uint8Array.of(1) })).toThrow(CredentialError);
    expect(() => Ed25519Client.fromBundle({ ...created.initiator, roomScheme: "x-test" })).toThrow(CredentialError);
  });
});

