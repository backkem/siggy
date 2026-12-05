import { describe, expect, it } from "vitest";

import { CredentialBundle } from "../src/e2e/bundle.js";
import { RequestProof } from "../src/proto/request.js";
import { RoomRef } from "../src/proto/room.js";
import { Role } from "../src/proto/types.js";
import {
  MAX_LABEL,
  PRF_INPUT,
  PasskeyError,
  PasskeyLabelError,
  PasskeyRoot,
  homeLabel,
  pairRoom,
  passkeyInfoEncodings,
  passkeyRoot,
  registerPasskey,
  type PasskeyCredentials,
} from "../src/room/passkey.js";
import { verifyPkRequest } from "../src/room/pk.js";
import { Ed25519Client } from "../src/room/session-key.js";
import { toHex } from "../src/util/bytes.js";
import { hx, loadVectors, type Case } from "./helpers/vectors.js";

const ROOT = new Uint8Array(32).fill(7);

function labelError(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    if (e instanceof PasskeyLabelError) return e.kind;
    throw e;
  }
  return "ok";
}

describe("passkey-keys.json (specs/passkey-keys.md §8)", () => {
  const cases = loadVectors("passkey-keys.json") ?? [];
  it("is present", () => expect(cases.length).toBeGreaterThan(20));
  for (const c of cases) {
    it(c.name as string, () => {
      switch (c.kind) {
        case "derive": {
          const root = PasskeyRoot.fromBytes(hx(c.root as string));
          expect(toHex(root.prk())).toBe(c.prk);
          for (const [purpose, bytes] of passkeyInfoEncodings(c.label as string, c.generation as number)) {
            expect(toHex(bytes)).toBe(c[`info_${purpose}`]);
          }
          const room = root.room(c.label as string, c.generation as number);
          expect(toHex(room.roomSeed())).toBe(c.room_seed);
          expect(toHex(room.roomPk)).toBe(c.room_pk);
          expect(toHex(room.peerKey(Role.Initiator).seed())).toBe(c.initiator_seed);
          expect(toHex(room.peerPk(Role.Initiator))).toBe(c.initiator_pk);
          expect(toHex(room.peerKey(Role.Responder).seed())).toBe(c.responder_seed);
          expect(toHex(room.peerPk(Role.Responder))).toBe(c.responder_pk);
          expect(toHex(room.signalingSecret().bytes())).toBe(c.signaling_secret);
          return;
        }
        case "bundle": {
          const room = PasskeyRoot.fromBytes(hx(c.root as string)).room(c.label as string, c.generation as number);
          const role = c.role === "initiator" ? Role.Initiator : Role.Responder;
          const bundle = room.bundle(role, c.expiry as number, { capabilityNonce: hx(c.capability_nonce as string) });
          expect(toHex(CredentialBundle.encode(bundle))).toBe(c.bundle);
          return;
        }
        case "pair": {
          const pair = pairRoom(c.app as string, c.own as string, c.other as string);
          expect(pair.label).toBe(c.label);
          expect(pair.role).toBe(c.role === "initiator" ? Role.Initiator : Role.Responder);
          return;
        }
        case "home":
          expect(homeLabel(c.app as string, c.device as string)).toBe(c.label);
          return;
        case "invalid": {
          const run = (x: Case): unknown => {
            switch (x.of) {
              case "pair":
                return pairRoom(x.app as string, x.own as string, x.other as string);
              case "home":
                return homeLabel(x.app as string, x.device as string);
              default:
                return PasskeyRoot.fromBytes(new Uint8Array(32).fill(1)).room(x.label as string, Number(x.generation));
            }
          };
          expect(labelError(() => run(c))).toBe(c.error);
          return;
        }
        case "fingerprint": {
          const fp = PasskeyRoot.fromBytes(hx(c.root as string)).fingerprint(c.app as string);
          expect(toHex(fp.bytes)).toBe(c.fingerprint);
          expect(fp.text).toBe(c.text);
          return;
        }
        default:
          throw new Error(`unknown kind ${String(c.kind)}`);
      }
    });
  }
});

describe("passkey-derived rooms (specs/passkey-keys.md §2 to §4)", () => {
  it("a minted bundle is a pk bundle the relay accepts, for either role", () => {
    const pair = pairRoom("com.example.notes", "laptop", "phone");
    const room = PasskeyRoot.fromBytes(ROOT).room(pair.label);
    for (const role of [Role.Initiator, Role.Responder]) {
      const bundle = room.bundle(role, 1_900_000_000);
      expect(bundle.roomScheme).toBe("pk");
      const client = Ed25519Client.fromBundle(bundle);
      expect(RoomRef.encode(client.room)).toEqual(RoomRef.encode(room.roomRef));
      expect(client.role).toBe(role);
      expect(client.expiry).toBe(1_900_000_000);
      const proof = RequestProof.encode(RequestProof.of("connect", "pk", client.credential, 1_800_000_000, new Uint8Array(16), new Uint8Array()));
      expect(verifyPkRequest(client.credential, proof, client.prove(proof)).roomId).toEqual(room.roomPk);
    }
  });

  it("two devices compute one pair room in opposite roles; bytewise order, not JavaScript's", () => {
    const a = pairRoom("app", "laptop", "phone");
    const b = pairRoom("app", "phone", "laptop");
    expect([a.label, b.label]).toEqual(["app/pair/laptop/phone", "app/pair/laptop/phone"]);
    expect([a.role, b.role]).toEqual([Role.Initiator, Role.Responder]);
    // U+FF21 (EF BC A1) sorts after U+1F600 (F0 9F 98 80) in JavaScript's UTF-16 order, before it bytewise.
    expect(pairRoom("app", "Ａ", "\u{1f600}").role).toBe(Role.Initiator);
    expect("Ａ" < "\u{1f600}").toBe(false);
  });

  it("refuses names and labels that derive nothing", () => {
    const root = PasskeyRoot.fromBytes(ROOT);
    expect(labelError(() => root.room(""))).toBe("empty");
    expect(labelError(() => root.room("x".repeat(MAX_LABEL)))).toBe("ok");
    expect(labelError(() => root.room("x".repeat(MAX_LABEL + 1)))).toBe("too_long");
    expect(labelError(() => root.room("é".repeat(128)))).toBe("ok");
    expect(labelError(() => root.room("é".repeat(129)))).toBe("too_long");
    expect(labelError(() => root.room("a", Number.MAX_SAFE_INTEGER))).toBe("ok");
    expect(labelError(() => root.room("a", -1))).toBe("generation");
    expect(labelError(() => root.room("a", 1.5))).toBe("generation");
    expect(labelError(() => pairRoom("app", "x", "x"))).toBe("same_device");
    expect(labelError(() => pairRoom("a/b", "x", "y"))).toBe("slash");
    expect(labelError(() => homeLabel("app", ""))).toBe("empty");
    expect(labelError(() => root.fingerprint("a/b"))).toBe("slash");
  });

  it("each input changes the room; the same inputs give the same room", () => {
    const r = PasskeyRoot.fromBytes(ROOT);
    const base = toHex(r.room("app/home/box").roomPk);
    expect(toHex(PasskeyRoot.fromBytes(ROOT).room("app/home/box").roomPk)).toBe(base);
    expect(toHex(r.room("app/home/box", 1).roomPk)).not.toBe(base);
    expect(toHex(r.room("app/home/boy").roomPk)).not.toBe(base);
    expect(toHex(PasskeyRoot.fromBytes(new Uint8Array(32).fill(8)).room("app/home/box").roomPk)).not.toBe(base);
  });

  it("secrets stay out of strings and JSON", () => {
    const root = PasskeyRoot.fromBytes(new Uint8Array(32).fill(0xab));
    const room = root.room("app/home/box");
    expect(String(root)).toBe("PasskeyRoot(<redacted>)");
    expect(JSON.stringify({ root, room })).not.toContain("ab");
    expect(String(room)).toBe("PasskeyRoom(<redacted>)");
  });
});

describe("the passkey ceremony (specs/passkey-keys.md §1)", () => {
  /** A fake `navigator.credentials` that records the options and answers as told. */
  function fake(answer: { flags?: number; first?: Uint8Array | undefined; enabled?: boolean; none?: boolean }) {
    const calls: { create?: unknown; get?: unknown } = {};
    const credentials: PasskeyCredentials = {
      create(options) {
        calls.create = options;
        return Promise.resolve({
          id: "x",
          type: "public-key",
          rawId: Uint8Array.of(1, 2, 3).buffer,
          response: {},
          getClientExtensionResults: () => ({ prf: { enabled: answer.enabled ?? true } }),
        } as unknown as Credential);
      },
      get(options) {
        calls.get = options;
        if (answer.none === true) return Promise.resolve(null);
        const ad = new Uint8Array(37);
        ad[32] = answer.flags ?? 0x05;
        const results = answer.first === undefined ? {} : { first: answer.first.slice().buffer };
        return Promise.resolve({
          id: "x",
          type: "public-key",
          rawId: new ArrayBuffer(3),
          response: { authenticatorData: ad.buffer },
          getClientExtensionResults: () => ({ prf: { results } }),
        } as unknown as Credential);
      },
    };
    return { credentials, calls };
  }

  it("registers a discoverable passkey with PRF and user verification, and checks prf.enabled", async () => {
    const { credentials, calls } = fake({});
    const reg = await registerPasskey({ rpName: "siggy", userName: "siggy devices", credentials });
    expect(Array.from(reg.credentialId)).toEqual([1, 2, 3]);
    const pk = (calls.create as { publicKey: Record<string, unknown> }).publicKey;
    expect(pk["authenticatorSelection"]).toMatchObject({ residentKey: "required", userVerification: "required" });
    expect(pk["extensions"]).toEqual({ prf: {} });
    expect((pk["user"] as { id: Uint8Array }).id).toHaveLength(16);
    await expect(registerPasskey({ rpName: "siggy", userName: "u", credentials: fake({ enabled: false }).credentials })).rejects.toMatchObject({
      reason: "prf_unsupported",
    });
  });

  it("evaluates with the fixed input, no credential ID and UV required, and returns the root", async () => {
    const { credentials, calls } = fake({ first: ROOT });
    const root = await passkeyRoot({ credentials, rpId: "app.example" });
    expect(root.fingerprint("app").text).toBe(PasskeyRoot.fromBytes(ROOT).fingerprint("app").text);
    const pk = (calls.get as { publicKey: Record<string, unknown> }).publicKey;
    expect(pk["allowCredentials"]).toEqual([]);
    expect(pk["userVerification"]).toBe("required");
    expect(pk["rpId"]).toBe("app.example");
    expect(new TextDecoder().decode((pk["extensions"] as { prf: { eval: { first: Uint8Array } } }).prf.eval.first)).toBe(PRF_INPUT);
  });

  it("refuses an assertion without UV, a missing or short result, and no credential", async () => {
    const reason = async (answer: Parameters<typeof fake>[0]): Promise<string> => {
      try {
        await passkeyRoot({ credentials: fake(answer).credentials });
        return "ok";
      } catch (e) {
        if (e instanceof PasskeyError) return e.reason;
        throw e;
      }
    };
    expect(await reason({ flags: 0x01, first: ROOT })).toBe("user_not_verified");
    expect(await reason({ first: undefined })).toBe("no_result");
    expect(await reason({ first: new Uint8Array(31) })).toBe("no_result");
    expect(await reason({ none: true })).toBe("no_credential");
    expect(await reason({ first: ROOT })).toBe("ok");
  });
});
