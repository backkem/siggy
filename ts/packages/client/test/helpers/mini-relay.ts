/**
 * A tiny in-process relay speaking the HTTPS + WebSocket binding over plain
 * HTTP, for end-to-end tests of the transports and the driver. It
 * authenticates with the `pk` rules, applies an optional `pow` policy on
 * Connect, checks envelopes and routes by role. Test-only; not a reference
 * relay.
 */

import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { Duplex } from "node:stream";

import { encodePowParams, verifyPow } from "../../src/admission/pow.js";
import { parseSubprotocols, decodeAuth } from "../../src/binding/wspost.js";
import { guardCheck } from "../../src/guard/index.js";
import { AdmissionChallenge, type Offer } from "../../src/proto/admission.js";
import { Envelope } from "../../src/proto/envelope.js";
import { ErrorCode } from "../../src/proto/errors.js";
import { messageId } from "../../src/proto/hash.js";
import { Info } from "../../src/proto/info.js";
import { RequestProof, type Op, type RequestAuth } from "../../src/proto/request.js";
import { RoomRef } from "../../src/proto/room.js";
import type { RoomAuthClaim } from "../../src/room/scheme.js";
import { verifyPkRequest } from "../../src/room/pk.js";
import { toHex } from "../../src/util/bytes.js";

interface Sub {
  socket: Duplex;
  channel: string;
  timer: ReturnType<typeof setTimeout>;
}

export interface MiniRelayOptions {
  /** Require `pow` with this many bits on Connect. */
  readonly connectPowBits?: number;
  readonly maxConnectionAge?: number;
  /** Seconds; default 30. */
  readonly window?: number;
  readonly now?: () => number;
}

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function frame(opcode: number, payload: Uint8Array): Buffer {
  const len = payload.length;
  const head = len < 126 ? Buffer.from([0x80 | opcode, len]) : len < 65536 ? Buffer.from([0x80 | opcode, 126, len >> 8, len & 0xff]) : (() => {
    const b = Buffer.alloc(10);
    b[0] = 0x80 | opcode;
    b[1] = 127;
    b.writeBigUInt64BE(BigInt(len), 2);
    return b;
  })();
  return Buffer.concat([head, Buffer.from(payload)]);
}

export class MiniRelay {
  readonly server: Server;
  readonly subs = new Set<Sub>();
  readonly log: string[] = [];
  published = 0;
  rejectedSends = 0;
  connects = 0;
  readonly #o: MiniRelayOptions;

  constructor(options: MiniRelayOptions = {}) {
    this.#o = options;
    this.server = createServer((req, res) => void this.#http(req, res));
    this.server.on("upgrade", (req, socket) => this.#upgrade(req, socket));
  }

  get url(): string {
    const a = this.server.address();
    if (a === null || typeof a === "string") throw new Error("not listening");
    return `http://127.0.0.1:${a.port}`;
  }

  listen(): Promise<void> {
    return new Promise((resolve) => this.server.listen(0, "127.0.0.1", () => resolve()));
  }

  close(): Promise<void> {
    for (const s of this.subs) {
      clearTimeout(s.timer);
      s.socket.destroy();
    }
    this.server.closeAllConnections();
    return new Promise((resolve) => this.server.close(() => resolve()));
  }

  #now(): number {
    return this.#o.now?.() ?? Math.floor(Date.now() / 1000);
  }

  #offers(op: Op): Offer[] {
    return op === "connect" && this.#o.connectPowBits !== undefined ? [{ scheme: "pow", params: encodePowParams(this.#o.connectPowBits), maxConnectionAge: 30 }] : [];
  }

  /** Core §6.3 for the `pk` scheme: returns the claim or an error code. */
  #authenticate(op: Op, auth: RequestAuth, body: Uint8Array): RoomAuthClaim | ErrorCode {
    if (Math.abs(this.#now() - auth.timestamp) > (this.#o.window ?? 30)) return "clock_skew";
    const proof = RequestProof.encode(RequestProof.of(op, "pk", auth.credential, auth.timestamp, auth.requestNonce, body));
    const offers = this.#offers(op);
    if (offers.length > 0) {
      const a = auth.admission;
      if (a === undefined || a.scheme !== "pow") return "admission_required";
      if (!verifyPow(proof, a.credential, this.#o.connectPowBits!)) return "admission_rejected";
    }
    let claim: RoomAuthClaim;
    try {
      claim = verifyPkRequest(auth.credential, proof, auth.proof);
    } catch {
      return "unauthorized";
    }
    if (this.#now() >= claim.expiry) return "unauthorized";
    const need = op === "connect" ? 1 : 2;
    if ((claim.permissions & need) === 0) return "forbidden";
    return claim;
  }

  async #http(req: IncomingMessage, res: import("node:http").ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = new Uint8Array(Buffer.concat(chunks));
    const fail = (code: ErrorCode): void => {
      this.log.push(`http ${req.method} ${req.url} ${code}`);
      if (code === "admission_required" || code === "admission_rejected") {
        res.writeHead(402, { "content-type": "application/cbor" });
        res.end(Buffer.from(AdmissionChallenge.encode({ code: ErrorCode.closeCode(code), offers: this.#offers("send") })));
      } else {
        res.writeHead(ErrorCode.httpStatus(code) ?? 500, { "content-type": "text/plain" });
        res.end(code);
      }
    };
    if (req.method === "GET" && req.url === "/v1/info") {
      const info: Info = {
        roomSchemes: ["pk"],
        maxCiphertext: 49152,
        maxConnectionAge: this.#o.maxConnectionAge ?? 60,
        admission: { connect: this.#offers("connect"), send: [], admit: [], grants: [], ticketTtl: 0 },
      };
      res.writeHead(200, { "content-type": "application/cbor", "cache-control": "no-store" });
      res.end(Buffer.from(Info.encode(info)));
      return;
    }
    if (req.method !== "POST" || req.url !== "/v1/r/pk/send") return fail("not_found");
    let auth: RequestAuth;
    try {
      auth = decodeAuth(String(req.headers["siggy-auth"] ?? ""));
    } catch {
      return fail("bad_request");
    }
    const claim = this.#authenticate("send", auth, body);
    if (typeof claim === "string") {
      this.rejectedSends++;
      return fail(claim);
    }
    let env: Envelope;
    try {
      env = Envelope.decode(body);
    } catch {
      return fail("bad_request");
    }
    if (env.senderRole !== claim.role) return fail("forbidden");
    if (!guardCheck(env.ciphertext).pass) return fail("plaintext_suspected");
    const room = RoomRef.of("pk", claim.roomId);
    const channel = `${toHex(claim.roomId)}:${claim.role === 0 ? 1 : 0}`;
    for (const s of this.subs) if (s.channel === channel) s.socket.write(frame(2, body));
    this.published++;
    res.writeHead(202, { "siggy-message-id": messageId(room, body) });
    res.end();
  }

  #upgrade(req: IncomingMessage, socket: Duplex): void {
    const reject = (code: ErrorCode): void => {
      this.log.push(`upgrade ${code}`);
      socket.end(`HTTP/1.1 ${ErrorCode.httpStatus(code) ?? 500} ${code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
    };
    if (req.url !== "/v1/r/pk/connect") return reject("not_found");
    let auth: RequestAuth | undefined;
    try {
      auth = parseSubprotocols(String(req.headers["sec-websocket-protocol"] ?? ""));
    } catch {
      return reject("bad_request");
    }
    if (auth === undefined) return reject("bad_request");
    const claim = this.#authenticate("connect", auth, new Uint8Array());
    if (typeof claim === "string") return reject(claim);
    const key = String(req.headers["sec-websocket-key"]);
    const accept = createHash("sha1").update(key + GUID).digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: siggy.v1\r\n\r\n`);
    this.connects++;
    const age = this.#offers("connect").length > 0 ? 30 : (this.#o.maxConnectionAge ?? 60);
    const expiresAt = Math.min(this.#now() + age, claim.expiry);
    const sub: Sub = {
      socket,
      channel: `${toHex(claim.roomId)}:${claim.role}`,
      timer: setTimeout(() => this.#closeSub(sub, 4001), (expiresAt - this.#now()) * 1000),
    };
    this.subs.add(sub);
    socket.on("data", (d: Buffer) => this.#clientFrames(sub, d));
    socket.on("close", () => {
      clearTimeout(sub.timer);
      this.subs.delete(sub);
    });
    socket.on("error", () => undefined);
    socket.write(frame(1, new TextEncoder().encode(`{"type":"subscribed","expires_at":${expiresAt}}`)));
  }

  #clientFrames(sub: Sub, data: Buffer): void {
    // Only close and text frames are expected; clients never send binary frames.
    const opcode = (data[0] ?? 0) & 0x0f;
    if (opcode === 8) this.#closeSub(sub, 1000);
    if (opcode === 2) this.#closeSub(sub, 4400);
  }

  #closeSub(sub: Sub, code: number): void {
    if (!this.subs.has(sub)) return;
    this.subs.delete(sub);
    clearTimeout(sub.timer);
    sub.socket.write(frame(8, Uint8Array.of(code >> 8, code & 0xff)));
    sub.socket.end();
  }

  /** Closes every subscription with `code` (for example 4001 session_expired). */
  closeAll(code: number): void {
    for (const s of [...this.subs]) this.#closeSub(s, code);
  }
}
