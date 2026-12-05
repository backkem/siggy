# siggy binding: WebTransport

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md))
- **Binding id:** 1
- **Used by:** [host-standalone.md](host-standalone.md)

This binding carries the core's logical operations (core §12.1) over WebTransport sessions (HTTP/3):

- Info and Admit each use a short-lived session.
- Connect is a long-lived session.
- Send uses one stream per message on the Connect session.

Browser WebTransport cannot set request headers. Session URLs therefore carry only the path, and authentication travels in-band on the session's first stream.

## 1. Framing

Frames on unidirectional streams are `type ‖ length ‖ value`. Both `type` and `length` use the QUIC variable-length integer encoding (RFC 9000 §16).

Messages on bidirectional streams are one canonical CBOR value per direction, each followed by the end of the stream (FIN).

Clients MUST ignore frame types they do not recognize.

## 2. Sessions

```text
https://{authority}/v1/info
https://{authority}/v1/r/{scheme}/admit
https://{authority}/v1/r/{scheme}/connect
```

`{scheme}` is the room security scheme identifier. URLs carry nothing else (core §3.2).

A request whose path is not a valid session URL is refused during the WebTransport handshake with its HTTP status (for example 404). A relay whose per-source connection limit is exhausted MAY refuse the connection before any session exists. In both cases no siggy close code reaches the client, which treats the refusal as a failed connection.

The relay accepts an Admit or Connect session before authenticating it. It closes a session with `bad_request` if the client has not sent its first message within 10 seconds. Unauthenticated sessions count against the host's per-source limits.

**Transport resources.** Counting sessions is not enough: one session can hold many streams, and each stream can hold flow-control credit.

- A relay MUST bound the transport-level resources an unauthenticated session can hold: its concurrent streams, its per-stream and per-connection flow-control credit, and buffered datagrams.
- It MAY raise these bounds once Connect succeeds, to make room for concurrent sends (§6).
- A host SHOULD count a session against its source only once the QUIC handshake is complete, and SHOULD require address validation (QUIC Retry, RFC 9000 §8.1) when many handshakes are pending. Otherwise packets with a spoofed source address can use up that address's limits.

RECOMMENDED values:

| Resource | Before authentication | After a successful Connect |
|---|---|---|
| Concurrent client-initiated bidirectional streams | 4 | 20 |
| Concurrent client-initiated unidirectional streams | 4 | 4 |
| Receive window per stream | 64 KiB | 64 KiB |
| Receive window per connection | 64 KiB | 1 MiB |
| Datagram receive buffer | 1 200 bytes | 1 200 bytes |

- Bidirectional streams: the CONNECT stream, the auth stream and two to spare; later the CONNECT stream, 16 concurrent sends and three to spare.
- Unidirectional streams: the HTTP/3 control stream, the two QPACK streams and one to spare.
- A stream's window holds one `SendRequest` of the maximum size (§6: 57 683 bytes at the default ciphertext limit, the 49 235-byte maximum envelope plus 8 448). The authenticated connection window holds 16 of them.
- Datagrams are not used (§6). WebTransport over HTTP/3 still requires HTTP/3 datagram support, which RFC 9297 §2.1.1 ties to the QUIC DATAGRAM extension, so the buffer is small rather than absent. A larger datagram closes the connection.

## 3. Info

The relay opens one unidirectional stream and writes one frame, type `0x10`, whose value is a canonical `Info`. It then finishes the stream and closes the session with code 0. A relay that does not offer `Info` closes the session with `not_found`.

## 4. Admit

1. The client opens one bidirectional stream and writes:

```cddl
AdmitCall = [
  auth:    bstr .cbor RequestAuth,
  request: bstr .cbor AdmitRequest,     ; body_hash covers these bytes
]
```

2. The relay verifies the request and replies:

```cddl
AdmitReply = [
  code:     uint,                   ; 0 = success, otherwise a close code from core §12.2
  response: AdmitResponse / null,   ; present on success
  offers:   [* Offer] / null,       ; present for 4402 and 4412
]
```

3. The relay closes the session with code 0.

Native grant headers do not exist on this binding. The grant always travels in `AdmitRequest.grant`.

## 5. Connect

1. The client opens one bidirectional **auth stream** and writes a canonical `RequestAuth`, at most 9 216 bytes. That is the raw-byte equivalent of the 12 KiB base64url limit on the HTTPS + WebSocket binding.
2. The relay authenticates the request and applies admission. It replies on the auth stream:

```cddl
ConnectReply = [
  code: uint,            ; 0 = success, otherwise a close code from core §12.2
]
```

3. **On success**, the relay opens exactly one unidirectional **delivery stream**, carrying these frames:

| Type | Value |
|---|---|
| `0x00` Subscribed | canonical CBOR `[expires_at: unix-time]` |
| `0x01` Deliver | one envelope, byte for byte |
| `0x02` Closing | canonical CBOR `[code: uint]`, a close code from core §12.2 |

Before the relay closes an established Connect session, including at `expires_at` and on shutdown, it writes a Closing frame and finishes the delivery stream. It then closes the session with the same code. Some WebTransport implementations cannot deliver the session close code to the peer, and browsers may not expose it, so clients take the code from the Closing frame.

4. **On failure**, the relay closes the session with the error's close code, after writing the reply. For admission errors, the client checks its configuration, or `Info` if the relay offers it.

The relay closes the session at `expires_at` with `session_expired`, after a Closing frame. This holds from the moment Connect succeeds, including while the relay writes the reply and opens the delivery stream. If the delivery stream cannot be opened by `expires_at`, for example because the client grants no stream credit, the relay closes the session without a Closing frame.

## 6. Send

Each send uses one client-initiated bidirectional stream on an established Connect session. The client writes:

```cddl
SendRequest = [
  timestamp:     unix-time,
  request_nonce: bstr .size 16,
  proof:         bstr,
  admission:     Admission / null,
  envelope:      bstr .cbor Envelope,
]
```

A send inherits `credential` from its session's `RequestAuth`. The relay rebuilds the full request from the session and the `SendRequest`, then verifies it as in core §6.3, including the authorization's expiry.

Every send carries the same credential bytes. A relay MAY therefore verify the credential's own signatures once per session, and only each send's request proof after that. Every other check of core §6.3 still applies to each send: the timestamp window, the claim, the permission, the expiry and admission.

The relay reads at most the maximum envelope size plus 8 448 bytes. It replies:

```cddl
SendResponse = [
  code:       uint,            ; 0 = accepted, otherwise a close code from core §12.2
  message_id: tstr / null,     ; present when accepted
]
```

Datagrams are not used. A client-initiated unidirectional stream is `bad_request`.

## 7. Wire structures

```cddl
AdmitCall    = [auth: bstr .cbor RequestAuth, request: bstr .cbor AdmitRequest]
AdmitReply   = [code: uint, response: AdmitResponse / null, offers: [* Offer] / null]
ConnectReply = [code: uint]
SendRequest  = [timestamp: unix-time, request_nonce: bstr .size 16, proof: bstr,
                admission: Admission / null, envelope: bstr .cbor Envelope]
SendResponse = [code: uint, message_id: tstr / null]
Subscribed   = [expires_at: unix-time]
Closing      = [code: uint]
```

| Delivery frame type | Meaning |
|---|---|
| `0x00` | Subscribed |
| `0x01` | Deliver |
| `0x02` | Closing |
| `0x10` | Info (Info session only) |
