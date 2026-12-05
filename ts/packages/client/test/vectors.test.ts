/**
 * Reproduces every case of the shared vectors in `vectors/v1/` (spec App. C).
 * The "vector files" test at the end fails if any listed file is missing.
 */

import { gcm } from "@noble/ciphers/aes.js";
import { expand as hkdfExpand, extract as hkdfExtract, hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import { decodePowParams, encodePowParams, leadingZeroBits, powInlineHash, solvePow, verifyPow } from "../src/admission/pow.js";
import * as wspost from "../src/binding/wspost.js";
import * as wt from "../src/binding/wt.js";
import { RingKeys, checkRing, tagInput } from "../src/doorbell/keys.js";
import { CredentialBundle } from "../src/e2e/bundle.js";
import { OpenError, SignalingCrypto, isCanonicalKey, type Opened, type Pinning, type SignalingPath } from "../src/e2e/crypto.js";
import { x25519Shared } from "../src/e2e/ephemeral.js";
import {
  KeySchedule,
  SignalingSecret,
  aadFor,
  directionLabel,
  nonceFor,
  sasCode,
  sessionKeys,
  sessionTranscript,
  transcriptHash,
  type DirectionKeys,
} from "../src/e2e/keys.js";
import { PADDING_BUCKETS, decodeSignalMessage, encodePadded, encodeSignalMessage, type Candidate, type SignalMessage } from "../src/e2e/message.js";
import { parseSasCode, renderSasCode, sasCommitment, type SasKeys } from "../src/e2e/sas.js";
import { guardCheck, guardScores, maxScore } from "../src/guard/index.js";
import { encode as b64encode } from "../src/proto/b64url.js";
import { AdmissionChallenge } from "../src/proto/admission.js";
import { DecodeError, decode, encode, type Value } from "../src/proto/cbor.js";
import { ErrorCode } from "../src/proto/errors.js";
import { Info } from "../src/proto/info.js";
import { Envelope } from "../src/proto/envelope.js";
import { channelInput, doorbellChannelInput, messageId, sha256 } from "../src/proto/hash.js";
import { Ring, RingError, decodeRingWide } from "../src/proto/ring.js";
import { RequestAuth, RequestProof, type Op } from "../src/proto/request.js";
import { RoomRef } from "../src/proto/room.js";
import { Role } from "../src/proto/types.js";
import { SessionKey } from "../src/room/ed25519.js";
import { PkClientCredential, RoomAuthority, RoomCapability, SignedCapability, claimPk, verifyPkRequest } from "../src/room/pk.js";
import { RoomVerifyError } from "../src/room/scheme.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { firstSlot, presencePhase } from "../src/session/schedule.js";
import { peekOwnEnvelope, unsafeEphemeralKeyPair, unsafeSasExchange, unsafeSignalingCrypto } from "../src/testing.js";
import { concatBytes, toHex } from "../src/util/bytes.js";
import { VECTOR_FILES, hx, loadVectors, type Case } from "./helpers/vectors.js";

const NOW = 1_700_000_000;

function snake(kind: string): string {
  return kind.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
}

function valueFromJson(j: Case): Value {
  if ("uint" in j) {
    const n = BigInt(j.uint as string);
    return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
  }
  if ("bytes" in j) return hx(j.bytes as string);
  if ("text" in j) return j.text as string;
  if ("array" in j) return (j.array as Case[]).map(valueFromJson);
  if ("null" in j) return null;
  throw new Error("unknown value tag");
}

function roomFromJson(j: Case): RoomRef {
  return RoomRef.of(j.scheme as string, hx(j.room_id as string));
}

function messageFromJson(j: Case): SignalMessage {
  switch (j.type) {
    case "hello":
      return { type: "hello", sentAt: j.sent_at as number };
    case "handover":
      return { type: "handover" };
    case "offer":
    case "answer":
      return { type: j.type, sdp: j.sdp as string };
    case "candidates":
      return {
        type: "candidates",
        candidates: (j.candidates as Case[]).map(
          (c): Candidate => ({
            candidate: c.candidate as string,
            sdpMid: (c.sdp_mid as string | null) ?? null,
            sdpMLineIndex: (c.sdp_mline_index as number | null) ?? null,
            usernameFragment: (c.username_fragment as string | null) ?? null,
          }),
        ),
      };
    case "application":
      return { type: "application", data: hx(j.data as string) };
    case "close":
      return { type: "close", code: j.code as number, reason: j.reason as string };
    case "fragment":
      return { type: "fragment", id: j.fragment_id as number, index: j.index as number, count: j.count as number, data: hx(j.data as string) };
    case "sas":
      return { type: "sas", step: j.step as 0 | 1 | 2, value: hx(j.value as string) };
    default:
      throw new Error(`unknown message type ${String(j.type)}`);
  }
}

function secretOf(hex: string): SignalingSecret {
  return SignalingSecret.fromBytes(hx(hex));
}

function roomErrorOf(f: () => unknown): { step: string; error: string } | "ok" {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof RoomVerifyError) return { step: e.step, error: e.kind };
    throw e;
  }
}

const cases = (file: string): Case[] => loadVectors(file) ?? [];
const has = (file: string): boolean => loadVectors(file) !== undefined;
const kinds = (file: string, kind: string): Case[] => cases(file).filter((c) => c.kind === kind);

// ---------------------------------------------------------------------------

describe.skipIf(!has("cbor.json"))("cbor.json", () => {
  for (const c of cases("cbor.json")) {
    it(c.name as string, () => {
      const enc = hx(c.encoding as string);
      if ("error" in c) {
        let err: unknown;
        try {
          decode(enc);
        } catch (e) {
          err = e;
        }
        expect(err).toBeInstanceOf(DecodeError);
        expect(snake((err as DecodeError).kind)).toBe(c.error);
      } else {
        const v = valueFromJson(c.value as Case);
        expect(toHex(encode(v))).toBe(c.encoding);
        expect(decode(enc)).toEqual(v);
      }
    });
  }
});

describe.skipIf(!has("request.json"))("request.json", () => {
  for (const c of kinds("request.json", "request_proof")) {
    it(c.name as string, () => {
      const p = RequestProof.of(c.op as Op, c.scheme as string, hx(c.credential as string), c.timestamp as number, hx(c.request_nonce as string), hx(c.body as string));
      expect(p.method).toBe(c.method);
      expect(p.canonicalPath).toBe(c.canonical_path);
      expect(toHex(p.bodyHash)).toBe(c.body_hash);
      expect(toHex(p.credentialHash)).toBe(c.credential_hash);
      expect(toHex(RequestProof.encode(p))).toBe(c.encoding);
      expect(RequestProof.decode(hx(c.encoding as string))).toEqual(p);
    });
  }
  for (const c of kinds("request.json", "request_auth")) {
    it(c.name as string, () => {
      const adm = c.admission as Case | null;
      const auth: RequestAuth = {
        credential: hx(c.credential as string),
        timestamp: c.timestamp as number,
        requestNonce: hx(c.request_nonce as string),
        proof: hx(c.proof as string),
        ...(adm === null ? {} : { admission: { scheme: adm.scheme as string, credential: hx(adm.credential as string) } }),
      };
      expect(toHex(RequestAuth.encode(auth))).toBe(c.encoding);
      expect(RequestAuth.decode(hx(c.encoding as string))).toEqual(auth);
    });
  }
  for (const c of kinds("request.json", "pk_proof")) {
    it(c.name as string, () => {
      const key = SessionKey.fromSeed(hx(c.signer_seed as string));
      expect(toHex(key.publicKey)).toBe(c.signer_public_key);
      const credential = hx(c.credential as string);
      const rp = RequestProof.encode(RequestProof.of(c.op as Op, "pk", credential, NOW, hx("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"), hx(c.body as string)));
      expect(toHex(rp)).toBe(c.request_proof);
      const sig = key.sign(rp);
      expect(toHex(sig)).toBe(c.signature);
      const auth: RequestAuth = { credential, timestamp: NOW, requestNonce: hx("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"), proof: sig };
      expect(toHex(RequestAuth.encode(auth))).toBe(c.request_auth);
      expect(roomErrorOf(() => verifyPkRequest(credential, rp, sig)) === "ok").toBe(c.valid);
    });
  }
});

describe.skipIf(!has("room-pk.json"))("room-pk.json", () => {
  for (const c of kinds("room-pk.json", "capability")) {
    it(c.name as string, () => {
      const authority = RoomAuthority.fromSeed(hx(c.room_seed as string));
      expect(toHex(authority.roomPk)).toBe(c.room_pk);
      const peer = SessionKey.fromSeed(hx(c.peer_seed as string));
      expect(toHex(peer.publicKey)).toBe(c.peer_pk);
      const cap: RoomCapability = {
        roomPk: authority.roomPk,
        peerPk: peer.publicKey,
        role: c.role as Role,
        permissions: c.permissions as 0 | 1 | 2 | 3,
        expiry: c.expiry as number,
        capabilityNonce: hx(c.capability_nonce as string),
      };
      expect(toHex(RoomCapability.encode(cap))).toBe(c.capability);
      expect(RoomCapability.decode(hx(c.capability as string))).toEqual(cap);
      const signed = authority.issue(peer.publicKey, cap.role, cap.expiry, { permissions: cap.permissions, capabilityNonce: cap.capabilityNonce });
      expect(toHex(signed)).toBe(c.signed_capability);
      expect(toHex(SignedCapability.decode(signed).signature)).toBe(c.cap_signature);
      expect(toHex(RoomRef.encode(authority.roomRef))).toBe(c.room_ref);
      const claim = claimPk(signed);
      expect(toHex(claim.roomId)).toBe(c.claim.room_id);
      expect(toHex(claim.peerId)).toBe(c.claim.peer_id);
      expect(claim.role).toBe(c.claim.role);
      expect(claim.permissions).toBe(c.claim.permissions);
      expect(claim.expiry).toBe(c.claim.expiry);
    });
  }
  for (const c of kinds("room-pk.json", "client_credential")) {
    it(c.name as string, () => {
      const cred: PkClientCredential = { peerSk: SessionKey.fromSeed(hx(c.peer_seed as string)), capability: hx(c.capability as string) };
      expect(toHex(PkClientCredential.encode(cred))).toBe(c.encoding);
      const back = PkClientCredential.decode(hx(c.encoding as string));
      expect(toHex(back.peerSk.seed())).toBe(c.peer_seed);
      PkClientCredential.validate(back, { verifySignature: true });
      const client = Ed25519Client.fromPk(back);
      expect(client.id).toBe("pk");
    });
  }
  for (const c of kinds("room-pk.json", "verify")) {
    it(c.name as string, () => {
      const r = roomErrorOf(() => verifyPkRequest(hx(c.credential as string), hx(c.request_proof as string), hx(c.proof as string)));
      expect(r).toEqual(c.result === "ok" ? "ok" : { step: c.step, error: c.error });
    });
  }
});

describe.skipIf(!has("e2e.json"))("e2e.json", () => {
  const path = (p: string): SignalingPath => (p === "data_channel" ? "data-channel" : "relay");
  const opt = (h: string | null): Uint8Array | null => (h === null ? null : hx(h));
  const publicOf = (secretHex: string): Uint8Array => unsafeEphemeralKeyPair(hx(secretHex)).publicKey;
  const paddingOf = (c: Case): { paddingBuckets?: readonly number[] } => (c.padding === "minimum" ? { paddingBuckets: [] } : {});
  const paddingBytes = (enc: Uint8Array): number => ((decode(enc) as Value[])[2] as Uint8Array).length;

  for (const c of kinds("e2e.json", "x25519")) {
    it(c.name as string, () => {
      expect(toHex(publicOf(c.secret as string))).toBe(c.public);
      const shared = x25519Shared(hx(c.secret as string), hx(c.peer_public as string));
      if (c.all_zero === true) expect(shared).toBeUndefined();
      else expect(toHex(shared!)).toBe(c.shared);
    });
  }
  for (const c of kinds("e2e.json", "key_schedule")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      expect(toHex(RoomRef.encode(room))).toBe(c.room_ref);
      const master = hkdfExpand(nobleSha256, hkdfExtract(nobleSha256, hx(c.secret as string), RoomRef.encode(room)), new TextEncoder().encode("webrtc-signaling-v1"), 32);
      expect(toHex(master)).toBe(c.master);
      // KeySchedule expands from the same master.
      const info = new TextEncoder().encode("rendezvous phase");
      expect(toHex(new KeySchedule(room, secretOf(c.secret as string)).expand(info, 8))).toBe(toHex(hkdfExpand(nobleSha256, master, info, 8)));
    });
  }
  for (const c of kinds("e2e.json", "hello_keys")) {
    it(c.name as string, () => {
      const role = c.sender_role as Role;
      const e = hx(c.sender_ephemeral as string);
      const label = directionLabel(role);
      expect(toHex(concatBytes(new TextEncoder().encode(`${label} hello key`), e))).toBe(c.key_info);
      expect(toHex(concatBytes(new TextEncoder().encode(`${label} hello nonce`), e))).toBe(c.nonce_info);
      const keys = new KeySchedule(roomFromJson(c.room as Case), secretOf(c.secret as string)).helloKeys(role, e);
      expect(toHex(keys.key)).toBe(c.key);
      expect(toHex(keys.noncePrefix)).toBe(c.nonce_prefix);
    });
  }
  for (const c of kinds("e2e.json", "session_transcript")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      const ei = hx(c.initiator_ephemeral as string);
      const er = hx(c.responder_ephemeral as string);
      expect(toHex(sessionTranscript(room, ei, er))).toBe(c.encoding);
      expect(toHex(transcriptHash(room, ei, er))).toBe(c.th);
    });
  }
  for (const c of kinds("e2e.json", "session_keys")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      expect(toHex(publicOf(c.initiator_secret as string))).toBe(c.initiator_ephemeral);
      expect(toHex(publicOf(c.responder_secret as string))).toBe(c.responder_ephemeral);
      const dh = x25519Shared(hx(c.initiator_secret as string), hx(c.responder_ephemeral as string))!;
      expect(toHex(dh)).toBe(c.dh);
      expect(toHex(x25519Shared(hx(c.responder_secret as string), hx(c.initiator_ephemeral as string))!)).toBe(c.dh);
      const th = transcriptHash(room, hx(c.initiator_ephemeral as string), hx(c.responder_ephemeral as string));
      expect(toHex(th)).toBe(c.th);
      const s = new KeySchedule(room, secretOf(c.secret as string)).sessionSecret(dh);
      expect(toHex(s)).toBe(c.s);
      for (const d of c.directions as Case[]) {
        const role = d.sender_role as Role;
        expect(toHex(concatBytes(new TextEncoder().encode(`${directionLabel(role)} key`), th))).toBe(d.key_info);
        const keys = sessionKeys(s, role, th);
        expect(toHex(keys.key)).toBe(d.key);
        expect(toHex(keys.noncePrefix)).toBe(d.nonce_prefix);
      }
    });
  }
  for (const c of kinds("e2e.json", "nonce")) {
    it(c.name as string, () => {
      expect(toHex(nonceFor(hx(c.nonce_prefix as string), c.sequence as number))).toBe(c.nonce);
    });
  }
  for (const c of kinds("e2e.json", "aad")) {
    it(c.name as string, () => {
      const aad = aadFor(roomFromJson(c.room as Case), c.sender_role as Role, hx(c.sender_ephemeral as string), opt(c.receiver_ephemeral as string | null), c.sequence as number);
      expect(toHex(aad)).toBe(c.aad);
    });
  }
  for (const c of kinds("e2e.json", "padding_buckets")) {
    it(c.name as string, () => {
      expect([...PADDING_BUCKETS]).toEqual(c.sizes);
    });
  }
  for (const c of kinds("e2e.json", "signal_message")) {
    it(c.name as string, () => {
      const m = messageFromJson(c.message as Case);
      const enc = c.padding === "minimum" ? encodeSignalMessage(m, c.min_length as number) : encodePadded(m);
      expect(toHex(enc)).toBe(c.encoding);
      expect(enc.length).toBe(c.length);
      expect(paddingBytes(enc)).toBe(c.padding_length);
      expect(decodeSignalMessage(enc)).toEqual(m);
    });
  }
  for (const c of kinds("e2e.json", "signal_message_invalid")) {
    it(c.name as string, () => {
      let err: unknown;
      try {
        decodeSignalMessage(hx(c.encoding as string));
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(DecodeError);
      expect(snake((err as DecodeError).kind)).toBe(c.error);
    });
  }
  for (const c of kinds("e2e.json", "sealed")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      const secret = secretOf(c.secret as string);
      const role = c.sender_role as Role;
      const sender = hx(c.sender_ephemeral as string);
      const receiver = opt(c.receiver_ephemeral as string | null);
      const seq = c.sequence as number;
      const m = messageFromJson(c.message as Case);
      expect(toHex(publicOf(c.sender_secret as string))).toBe(c.sender_ephemeral);
      const plaintext = c.padding === "minimum" ? encodeSignalMessage(m) : encodePadded(m);
      expect(toHex(plaintext)).toBe(c.plaintext);
      let keys: DirectionKeys;
      if (receiver === null) keys = new KeySchedule(room, secret).helloKeys(role, sender);
      else {
        const dh = x25519Shared(hx(c.sender_secret as string), receiver)!;
        const th = role === 0 ? transcriptHash(room, sender, receiver) : transcriptHash(room, receiver, sender);
        keys = sessionKeys(new KeySchedule(room, secret).sessionSecret(dh), role, th);
      }
      expect(toHex(keys.key)).toBe(c.key);
      expect(toHex(nonceFor(keys.noncePrefix, seq))).toBe(c.nonce);
      const aad = aadFor(room, role, sender, receiver, seq);
      expect(toHex(aad)).toBe(c.aad);
      expect(toHex(gcm(keys.key, nonceFor(keys.noncePrefix, seq), aad).encrypt(plaintext))).toBe(c.ciphertext);
      // The SDK seals the identical envelope from the same key pair, pin and sequence.
      const sealer = unsafeSignalingCrypto(room, secret, role, { ephemeralSecret: hx(c.sender_secret as string), sequence: seq, ...(receiver === null ? {} : { pinned: receiver }) }, paddingOf(c));
      const env = sealer.seal(m);
      expect(toHex(env)).toBe(c.envelope);
      expect(messageId(room, env)).toBe(c.message_id);
      // And the receiver opens it: a fresh one for a hello, one that pinned the sender for any other type (spec §10.5 "New keys").
      const peer = Role.peer(role);
      const opener =
        c.receiver_secret === null
          ? new SignalingCrypto(room, secret, peer)
          : unsafeSignalingCrypto(room, secret, peer, { ephemeralSecret: hx(c.receiver_secret as string), pinned: sender });
      const now = m.type === "hello" ? m.sentAt : NOW;
      const opened = opener.open(env, now);
      expect(opened?.message).toEqual(m);
      expect(opened?.sequence).toBe(seq);
    });
  }
  const pinningOf = (c: Case): Pinning => {
    if (c.pinning === "hello_only") return "hello-only";
    if (c.pinning === "hello_or_offer") return "hello-or-offer";
    throw new Error(`unknown pinning ${String(c.pinning)}`);
  };
  const receiverFor = (c: Case): SignalingCrypto => {
    const r = unsafeSignalingCrypto(roomFromJson(c.room as Case), secretOf(c.secret as string), c.receiver_role as Role, { ephemeralSecret: hx(c.receiver_secret as string) });
    expect(toHex(r.publicKey)).toBe(c.receiver_ephemeral);
    for (const e of c.accepted_first as string[]) r.open(hx(e), c.now as number, "relay", "hello-or-offer");
    for (const e of c.held_first as string[]) expect(() => r.open(hx(e), c.now as number, "relay", "hello-or-offer")).toThrow(/held until its set completes/);
    return r;
  };
  for (const c of kinds("e2e.json", "open_invalid")) {
    it(c.name as string, () => {
      const r = receiverFor(c);
      let err: unknown;
      try {
        r.open(hx(c.envelope as string), c.now as number, path(c.path as string), pinningOf(c));
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(OpenError);
      expect(snake((err as OpenError).kind)).toBe(c.error);
    });
  }
  for (const c of kinds("e2e.json", "open_accept")) {
    it(c.name as string, () => {
      const r = receiverFor(c);
      const opened = r.open(hx(c.envelope as string), c.now as number, path(c.path as string), pinningOf(c));
      expect(opened?.message).toEqual(messageFromJson(c.message as Case));
      expect(opened?.pinned).toBe(c.pin);
      expect(toHex(opened!.senderEphemeral)).toBe(c.sender_ephemeral);
      expect(toHex(r.pinnedKey!)).toBe(c.sender_ephemeral);
    });
  }
  for (const c of kinds("e2e.json", "canonical_key")) {
    it(c.name as string, () => {
      expect(isCanonicalKey(hx(c.key as string))).toBe(c.canonical);
    });
  }
  it("covers each pinning rule of spec §10.5", () => {
    const invalid = kinds("e2e.json", "open_invalid");
    for (const rule of ["hello_only", "hello_or_offer"]) expect(invalid.some((c) => c.pinning === rule && c.error === "cannot_pin"), rule).toBe(true);
    expect(invalid.some((c) => c.error === "held")).toBe(true);
    expect(kinds("e2e.json", "open_accept").some((c) => (c.held_first as string[]).length > 0)).toBe(true);
  });
  for (const c of kinds("e2e.json", "fragmented")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      const secret = secretOf(c.secret as string);
      const role = c.sender_role as Role;
      const len = c.message.data_length as number;
      const data = new Uint8Array(len);
      for (let i = 0; i < len; i++) data[i] = i % 251;
      const m: SignalMessage = { type: "application", data };
      const whole = encodeSignalMessage(m);
      expect(whole.length).toBe(c.message_length);
      expect(toHex(sha256(whole))).toBe(c.message_sha256);
      const receiver = unsafeSignalingCrypto(room, secret, Role.peer(role), {
        ephemeralSecret: hx(c.receiver_secret as string),
        pinned: publicOf(c.sender_secret as string),
      });
      const sender = unsafeSignalingCrypto(room, secret, role, { ephemeralSecret: hx(c.sender_secret as string), sequence: c.first_sequence as number, pinned: receiver.publicKey });
      const envs = sender.sealAll(m);
      const frags = c.fragments as Case[];
      expect(envs.length).toBe(frags.length);
      let done: Opened | null = null;
      envs.forEach((e, i) => {
        const f = frags[i] as Case;
        const env = Envelope.decode(e);
        expect(env.sequence).toBe(f.sequence);
        const frag = peekOwnEnvelope(sender, e);
        expect(frag?.type).toBe("fragment");
        if (frag?.type !== "fragment") return;
        expect([frag.id, frag.index, frag.count, frag.data.length]).toEqual([f.fragment_id, f.index, f.count, f.data_length]);
        const plaintext = encodePadded(frag);
        expect(plaintext.length).toBe(f.plaintext_length);
        expect(toHex(sha256(plaintext))).toBe(f.plaintext_sha256);
        expect(e.length).toBe(f.envelope_length);
        expect(toHex(sha256(e))).toBe(f.envelope_sha256);
        done = receiver.open(e, NOW);
      });
      expect((done as Opened | null)?.message).toEqual(m);
    });
  }
  const fixture = kinds("e2e.json", "sas")[0];
  const fixtureKeys = (): SasKeys => {
    const th = hx(fixture!.th as string);
    const s = hx(fixture!.s as string);
    return { th, code: (ri, rr) => sasCode(s, th, ri, rr) };
  };
  for (const c of kinds("e2e.json", "sas")) {
    it(c.name as string, () => {
      const th = hx(c.th as string);
      const ri = hx(c.r_i as string);
      const rr = hx(c.r_r as string);
      expect(toHex(encode(["siggy-sas-commit", 1, th, ri]))).toBe(c.commitment_encoding);
      expect(toHex(sasCommitment(th, ri))).toBe(c.commitment);
      expect(toHex(concatBytes(new TextEncoder().encode("siggy-sas"), th, ri, rr))).toBe(c.code_info);
      expect(toHex(sasCode(hx(c.s as string), th, ri, rr))).toBe(c.code);
      expect(renderSasCode(hx(c.code as string))).toBe(c.code_text);
      for (const st of c.steps as Case[]) {
        expect(toHex(encodePadded({ type: "sas", step: st.step as 0 | 1 | 2, value: hx(st.value as string) }))).toBe(st.plaintext);
      }
      // The fixture session derives the same th and code.
      const room = roomFromJson(c.room as Case);
      const responder = publicOf(c.responder_secret as string);
      const init = unsafeSignalingCrypto(room, secretOf(c.secret as string), 0, { ephemeralSecret: hx(c.initiator_secret as string), pinned: responder });
      expect(toHex(init.transcriptHash()!)).toBe(c.th);
      expect(toHex(init.sasCode(ri, rr))).toBe(c.code);
      // The exchange with the fixture's random values.
      const i = unsafeSasExchange(0, fixtureKeys(), ri);
      const r = unsafeSasExchange(1, fixtureKeys(), rr);
      const s0 = i.start();
      expect(s0.kind === "send" && toHex(s0.message.value)).toBe((c.steps as Case[])[0]!.value);
      const s1 = s0.kind === "send" ? r.receive(0, s0.message.value) : undefined;
      expect(s1?.kind === "send" && toHex(s1.message.value)).toBe((c.steps as Case[])[1]!.value);
      const s2 = s1?.kind === "send" ? i.receive(1, s1.message.value) : undefined;
      expect(s2?.kind === "send_and_complete" && toHex(s2.message.value)).toBe((c.steps as Case[])[2]!.value);
      const done = s2?.kind === "send_and_complete" ? r.receive(2, s2.message.value) : undefined;
      expect(done?.kind === "complete" && toHex(done.code)).toBe(c.code);
      expect(toHex(i.code!)).toBe(c.code);
    });
  }
  for (const c of kinds("e2e.json", "sas_code")) {
    it(c.name as string, () => {
      expect(renderSasCode(hx(c.code as string))).toBe(c.text);
    });
  }
  for (const c of kinds("e2e.json", "sas_parse")) {
    it(c.name as string, () => {
      const got = parseSasCode(c.text as string);
      expect(got === undefined ? null : toHex(got)).toBe(c.code);
    });
  }
  for (const c of kinds("e2e.json", "sas_rules")) {
    it(c.name as string, () => {
      const role = c.role as Role;
      const ex = unsafeSasExchange(role, fixtureKeys(), hx((role === 0 ? fixture!.r_i : fixture!.r_r) as string));
      if (c.start === true) expect(ex.start().kind).toBe("send");
      const outcomes = (c.received as Case[]).map((rcv) => {
        const o = ex.receive(rcv.step as 0 | 1 | 2, hx(rcv.value as string));
        switch (o.kind) {
          case "send_and_complete":
          case "complete":
            return "complete";
          case "failed":
            return `failed:${o.reason}`;
          default:
            return o.kind;
        }
      });
      expect(outcomes).toEqual(c.outcomes);
    });
  }
});

describe.skipIf(!has("bundle.json"))("bundle.json", () => {
  for (const c of cases("bundle.json")) {
    it(c.name as string, () => {
      if (c.kind === "bundle_invalid") {
        if ("encoding" in c) expect(() => CredentialBundle.decode(hx(c.encoding as string))).toThrow();
        if ("text" in c) expect(() => CredentialBundle.fromText(c.text as string)).toThrow();
        return;
      }
      const b: CredentialBundle = {
        roomScheme: c.room_scheme as string,
        clientCredential: hx(c.client_credential as string),
        signalingSecret: secretOf(c.signaling_secret as string),
        relays: (c.relays as Case[]).map((r) => ({
          binding: r.binding as number,
          baseUrl: r.base_url as string,
          ...(r.ticket === null ? {} : { ticket: hx(r.ticket as string) }),
        })),
      };
      expect(toHex(CredentialBundle.encode(b))).toBe(c.encoding);
      expect(CredentialBundle.toText(b)).toBe(c.text);
      const back = CredentialBundle.fromText(c.text as string);
      expect(toHex(CredentialBundle.encode(back))).toBe(c.encoding);
      expect(toHex(back.signalingSecret.bytes())).toBe(c.signaling_secret);
      if (b.roomScheme === "pk") {
        const client = Ed25519Client.fromBundle(back);
        expect(client.room.scheme).toBe("pk");
      }
    });
  }
});

describe.skipIf(!has("message-id.json"))("message-id.json", () => {
  for (const c of cases("message-id.json")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      if (c.kind === "message_id") {
        expect(toHex(RoomRef.encode(room))).toBe(c.room_ref);
        expect(messageId(room, hx(c.envelope as string))).toBe(c.message_id);
      } else {
        const input = channelInput(room, c.receiver_role as Role);
        expect(toHex(input)).toBe(c.channel_input);
        const id = hmac(nobleSha256, hx(c.k_channel as string), input);
        expect(toHex(id)).toBe(c.channel_id);
        expect(b64encode(id)).toBe(c.channel_name);
      }
    });
  }
});

describe.skipIf(!has("guard.json"))("guard.json", () => {
  for (const c of cases("guard.json")) {
    it(c.name as string, () => {
      const input = hx(c.input as string);
      expect(input.length).toBe(c.length);
      const s = guardScores(input);
      expect(Math.abs(s.text - (c.scores.text as number))).toBeLessThan(1e-6);
      expect(Math.abs(s.base64 - (c.scores.base64 as number))).toBeLessThan(1e-6);
      expect(Math.abs(s.sparse - (c.scores.sparse as number))).toBeLessThan(1e-6);
      const max = maxScore(s);
      expect(max.model).toBe(c.max_model);
      expect(Math.floor(max.score)).toBe(c.max_score_floor);
      expect(guardCheck(input).pass ? "pass" : "reject").toBe(c.verdict);
    });
  }
});

describe.skipIf(!has("schedule.json"))("schedule.json", () => {
  for (const c of cases("schedule.json")) {
    it(c.name as string, () => {
      const room = roomFromJson(c.room as Case);
      const secret = secretOf(c.secret as string);
      const ks = new KeySchedule(room, secret);
      expect(toHex(ks.expand(new TextEncoder().encode("rendezvous phase"), 8))).toBe(c.phase_bytes);
      expect(ks.presencePhase()).toBe(c.phase);
      expect(presencePhase(room, secret)).toBe(c.phase);
      for (const s of c.first_slots as Case[]) {
        expect(firstSlot(c.phase as number, s.level as number, c.reference_time as number)).toBe(s.slot);
      }
    });
  }
});

describe.skipIf(!has("pow.json"))("pow.json", () => {
  for (const c of cases("pow.json")) {
    it(c.name as string, () => {
      switch (c.kind) {
        case "params":
          expect(toHex(encodePowParams(c.bits as number))).toBe(c.encoding);
          expect(decodePowParams(hx(c.encoding as string))).toBe(c.bits);
          return;
        case "params_invalid":
          expect(() => decodePowParams(hx(c.encoding as string))).toThrow(DecodeError);
          return;
        case "solution":
        case "near_miss": {
          const rp = hx(c.request_proof as string);
          const cred = hx(c.credential as string);
          const hash = powInlineHash(rp, cred);
          expect(toHex(hash)).toBe(c.hash);
          expect(leadingZeroBits(hash)).toBe(c.leading_zero_bits);
          expect(verifyPow(rp, cred, c.bits as number)).toBe(c.valid);
          // The deterministic solver finds exactly the vector's solution.
          if (c.kind === "solution") expect(toHex(solvePow(rp, c.bits as number))).toBe(c.credential);
          return;
        }
        case "difficulty_invalid":
          expect(verifyPow(hx(c.request_proof as string), hx(c.credential as string), c.bits as number)).toBe(false);
          return;
        default:
          throw new Error(`unknown kind ${String(c.kind)}`);
      }
    });
  }
});

function authFromCase(c: Case, credential: Uint8Array): RequestAuth {
  const adm = c.admission as Case | null;
  return {
    credential,
    timestamp: c.timestamp as number,
    requestNonce: hx(c.request_nonce as string),
    proof: hx(c.proof as string),
    ...(adm === null ? {} : { admission: { scheme: adm.scheme as string, credential: hx(adm.credential as string) } }),
  };
}

describe.skipIf(!has("binding.json"))("binding.json", () => {
  for (const c of cases("binding.json")) {
    it(c.name as string, () => {
      switch (c.kind) {
        case "siggy_auth": {
          const auth = authFromCase(c, hx(c.credential as string));
          expect(toHex(RequestAuth.encode(auth))).toBe(c.encoding);
          expect(wspost.encodeAuth(auth)).toBe(c.header);
          expect(wspost.decodeAuth(c.header as string)).toEqual(auth);
          expect(wspost.authSubprotocol(auth)).toBe(c.subprotocol);
          expect(wspost.connectSubprotocols(auth).join(", ")).toBe(c.protocol_header);
          expect(wspost.parseSubprotocols(c.protocol_header as string)).toEqual(auth);
          return;
        }
        case "control_frame": {
          const f: wspost.ControlFrame = c.type === "ping" ? { type: "ping" } : { type: "subscribed", expiresAt: c.expires_at as number };
          expect(wspost.ControlFrame.toJson(f)).toBe(c.json);
          expect(wspost.ControlFrame.fromJson(c.json as string)).toEqual(f);
          return;
        }
        case "status":
          expect(ErrorCode.httpStatus(c.code as ErrorCode) ?? null).toBe(c.http_status);
          expect(wspost.status(c.code as ErrorCode)).toBe(c.binding_status);
          expect(ErrorCode.closeCode(c.code as ErrorCode)).toBe(c.close_code);
          return;
        case "error_body": {
          const code = c.code as ErrorCode;
          expect(ErrorCode.httpStatus(code)).toBe(c.http_status);
          const body = hx(c.body as string);
          if (c.content_type === "application/cbor") {
            const offers = (c.offers as Case[]).map((o) => ({
              scheme: o.scheme as string,
              params: hx(o.params as string),
              ...(o.max_connection_age === null ? {} : { maxConnectionAge: o.max_connection_age as number }),
            }));
            expect(toHex(AdmissionChallenge.encode({ code: ErrorCode.closeCode(code), offers }))).toBe(c.body);
          } else {
            expect(new TextDecoder().decode(body)).toBe(code);
          }
          return;
        }
        case "varint":
          expect(toHex(wt.encodeVarint(BigInt(c.value as string)))).toBe(c.encoding);
          expect(BigInt(wt.readVarint(hx(c.encoding as string))![0])).toBe(BigInt(c.value as string));
          return;
        case "varint_read": {
          const r = wt.readVarint(hx(c.encoding as string));
          expect(BigInt(r![0])).toBe(BigInt(c.value as string));
          expect(r![1]).toBe(c.length);
          return;
        }
        case "wt_frame": {
          const value = hx(c.value as string);
          expect(toHex(wt.encodeFrame(c.frame_type as number, value))).toBe(c.encoding);
          if (c.meaning === "subscribed") expect(toHex(wt.encodeSubscribed(c.expires_at as number))).toBe(c.value);
          if (c.meaning === "closing") {
            expect(toHex(wt.encodeClosing(c.code as number))).toBe(c.value);
            expect(wt.decodeClosing(value)).toBe(c.code);
          }
          if (c.meaning === "deliver") expect(c.value).toBe(c.envelope);
          if (c.meaning === "info") expect(toHex(Info.encode(Info.decode(value)))).toBe(c.value);
          const r = new wt.FrameReader();
          r.push(hx(c.encoding as string));
          const f = r.next();
          expect(f?.type).toBe(c.frame_type);
          expect(toHex(f!.value)).toBe(c.value);
          return;
        }
        case "wt_frame_header": {
          const frame = wt.encodeFrame(c.frame_type as number, new Uint8Array(c.value_len as number));
          const header = hx(c.header as string);
          expect(toHex(frame.subarray(0, header.length))).toBe(c.header);
          expect(frame.length).toBe(header.length + (c.value_len as number));
          return;
        }
        case "connect_reply":
          expect(toHex(wt.ConnectReply.encode({ code: c.code as number }))).toBe(c.encoding);
          expect(wt.ConnectReply.decode(hx(c.encoding as string))).toEqual({ code: c.code });
          return;
        case "send_request": {
          const auth = authFromCase(c, hx(c.session_credential as string));
          const req: wt.SendRequest = {
            timestamp: auth.timestamp,
            requestNonce: auth.requestNonce,
            proof: auth.proof,
            admission: auth.admission,
            envelope: hx(c.envelope as string),
          };
          expect(toHex(wt.SendRequest.encode(req))).toBe(c.encoding);
          const back = wt.SendRequest.decode(hx(c.encoding as string));
          expect(back.envelope).toEqual(req.envelope);
          expect(back.proof).toEqual(req.proof);
          return;
        }
        case "info_invalid":
          // Canonical CBOR, not a valid Info (core §12.3, §7.2).
          expect(() => Info.decode(hx(c.encoding as string))).toThrow(DecodeError);
          return;
        case "send_response": {
          const res: wt.SendResponse = c.message_id === null ? { code: c.code as number } : { code: c.code as number, messageId: c.message_id as string };
          expect(toHex(wt.SendResponse.encode(res))).toBe(c.encoding);
          expect(wt.SendResponse.decode(hx(c.encoding as string))).toEqual(res);
          if ("room" in c) expect(messageId(roomFromJson(c.room as Case), hx(c.envelope as string))).toBe(c.message_id);
          return;
        }
        default:
          throw new Error(`unknown kind ${String(c.kind)}`);
      }
    });
  }
});

describe.skipIf(!has("doorbell.json"))("doorbell.json", () => {
  const ringKeysOf = (c: Case): RingKeys => RingKeys.fromKeySchedule(new KeySchedule(roomFromJson(c.room as Case), secretOf(c.secret as string)));
  /** `master` as the key schedule derives it (core §10.2), for the cases that give only the room and secret. */
  const masterOf = (c: Case): Uint8Array =>
    hkdf(nobleSha256, hx(c.secret as string), RoomRef.encode(roomFromJson(c.room as Case)), new TextEncoder().encode("webrtc-signaling-v1"), 32);

  for (const c of kinds("doorbell.json", "keys")) {
    it(c.name as string, () => {
      const master = hx(c.master as string);
      expect(toHex(masterOf(c))).toBe(c.master);
      for (const keys of [RingKeys.fromMaster(master), ringKeysOf(c)]) {
        expect(toHex(keys.key(0))).toBe(c.ring_key_initiator);
        expect(toHex(keys.key(1))).toBe(c.ring_key_responder);
      }
      // rank_key and epoch_offset belong to the Nostr mapping (specs/doorbell-nostr.md): not built yet.
    });
  }
  for (const c of kinds("doorbell.json", "ring")) {
    it(c.name as string, () => {
      const keys = ringKeysOf(c);
      const role = c.sender_role as Role;
      const t = c.created_at as number;
      expect(toHex(keys.key(role))).toBe(c.ring_key);
      expect(toHex(tagInput(role, t))).toBe(c.tag_input);
      expect(toHex(keys.tag(role, t))).toBe(c.tag);
      const bytes = Ring.encode(keys.ring(role, t));
      expect(toHex(bytes)).toBe(c.ring);
      expect(bytes.length).toBe(c.ring_size);
      const decoded = Ring.decode(bytes);
      expect([decoded.senderRole, decoded.createdAt, toHex(decoded.tag)]).toEqual([role, t, c.tag]);
      expect(keys.verify(decoded)).toBe(true);
    });
  }
  for (const c of kinds("doorbell.json", "ring_invalid")) {
    it(c.name as string, () => {
      const bytes = hx(c.ring as string);
      expect(() => Ring.decode(bytes)).toThrow(RingError);
      expect(() => decodeRingWide(bytes)).toThrow(RingError);
      const master = masterOf(kinds("doorbell.json", "ring")[0]!);
      expect(checkRing(master, 1, 1_700_000_000, bytes)).toBe("malformed");
    });
  }
  for (const c of kinds("doorbell.json", "ring_check")) {
    it(c.name as string, () => {
      expect(checkRing(masterOf(c), c.receiver_role as Role, c.now as number, hx(c.ring as string))).toBe(c.result);
    });
  }
  for (const c of kinds("doorbell.json", "channel")) {
    it(c.name as string, () => {
      const input = doorbellChannelInput(roomFromJson(c.room as Case), c.receiver_role as Role);
      expect(toHex(input)).toBe(c.channel_input);
      const id = hmac(nobleSha256, hx(c.k_channel as string), input);
      expect(toHex(id)).toBe(c.channel_id);
      expect(b64encode(id)).toBe(c.channel_name);
    });
  }
  // The Nostr mapping's derivations (specs/doorbell-nostr.md: epochs, the
  // ranking of a pool, per-transport seeds) come with the Nostr transport,
  // not built yet; the browser side does not implement them.
  for (const kind of ["epoch", "rank", "transport_seed"]) {
    it.skip(`${kind}: the Nostr mapping, not implemented yet`, () => undefined);
  }
  it("holds every kind the browser side checks or names as skipped", () => {
    const known = new Set(["keys", "ring", "ring_invalid", "ring_check", "channel", "epoch", "rank", "transport_seed"]);
    expect(cases("doorbell.json").filter((c) => !known.has(c.kind as string))).toEqual([]);
  });
});

describe("vector files", () => {
  it("are all present: a missing file must fail, not skip its cases", () => {
    expect(VECTOR_FILES.filter((f) => !has(f))).toEqual([]);
  });
});
