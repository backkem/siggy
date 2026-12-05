# siggy binding: HTTPS + WebSocket

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md))
- **Binding id:** 0
- **Used by:** [host-fastly.md](host-fastly.md), [host-cloudflare.md](host-cloudflare.md), [host-standalone.md](host-standalone.md) (optional)

This binding carries the core's logical operations (core §12.1):

- **Info, Admit and Send** are plain HTTPS requests.
- **Connect** is a WebSocket.

## 1. Paths

```text
GET  /v1/info
POST /v1/r/{scheme}/admit
GET  /v1/r/{scheme}/connect          ; upgraded to WebSocket
POST /v1/r/{scheme}/send
```

`{scheme}` is the room security scheme identifier, for example `/v1/r/pk/connect`. URLs carry nothing else: no room identifier, no credential, no query string (core §3.2). A query string on an operation path is `bad_request`. `GET /v1/info` carries no authentication, so a query string there (a browser's cache-buster, say) is ignored and the answer is the same; the relay never reads it.

**Base URL.** A relay hint's `base_url` (core §4.1), for example `https://relay.example`, is the URL these paths are appended to. Connect uses the same URL with `wss:`.

- `base_url` MUST use `https:`.
- The one exception is a loopback host (`localhost`, an address in `127.0.0.0/8`, or `[::1]`) during development, which MAY use `http:`, and `ws:` for Connect.
- Clients MUST refuse every other base URL, whatever its source. A bundle is input from whoever made it, and a plain URL would expose `RequestAuth` and envelopes on the network.

## 2. Authentication

A request carries `canonical(RequestAuth)` (core §6.1), base64url-encoded, in one of two places:

| Carrier | Used for |
|---|---|
| `Siggy-Auth: <base64url(RequestAuth)>` header | Admit, Send, and Connect from non-browser clients |
| WebSocket subprotocol `siggy.auth.<base64url(RequestAuth)>` | Connect from browsers, which cannot set headers on a WebSocket |

For the subprotocol, the client offers two protocols:

```text
Sec-WebSocket-Protocol: siggy.v1, siggy.auth.<base64url(RequestAuth)>
```

base64url characters are all valid in a protocol token. The relay MUST answer with `Sec-WebSocket-Protocol: siggy.v1`, because browsers fail a handshake whose offered protocols get no answer. It MUST NOT echo the `siggy.auth.` value.

A request MUST carry `RequestAuth` exactly once. Carrying it in both places is `bad_request`.

**No reusable secrets in the subprotocol.** A static `bearer` token (admission-bearer.md §2) MUST NOT be carried inline in the `siggy.auth.` subprotocol.

- The request proof does not cover inline admission (core §7.3). A logged subprotocol value would therefore leak a key that works on any later request, not one request that expires with its timestamp.
- A relay MUST reject, with `bad_request`, a Connect whose subprotocol carries a `bearer` admission credential.
- Browsers present a ticket instead (core §7.5).

**URLs and logs.** The relay MUST NOT read authentication or admission material from the URL.

- Operators MUST NOT log the values of `Siggy-Auth`, `Sec-WebSocket-Protocol`, `Cookie`, or the native grant headers of any offered scheme (§4).
- The rule covers every component the operator deploys that terminates TLS or sees request headers: reverse proxies, tunnels, CDNs, WAFs, load balancers, and the host platform's own request logs. Operators configure each of them to drop or redact these headers.

## 3. Info

```text
GET /v1/info
```

Returns `200` with:

- `Content-Type: application/cbor`;
- a canonical `Info` body;
- `Cache-Control: no-store`.

A relay that does not offer `Info` answers `404`.

## 4. Admit

```text
POST /v1/r/{scheme}/admit
Content-Type: application/cbor
Siggy-Auth: …
[native grant headers]
```

The body is a canonical `AdmitRequest` (core §7.4).

Responses:

- **Success:** `200`, `Content-Type: application/cbor`, a canonical `AdmitResponse` body. It MAY also carry native receipt headers defined by the grant scheme.
- **`admission_required` or `admission_rejected`:** `402`, `Content-Type: application/cbor`, a canonical `AdmissionChallenge` body listing the `grants` offers.
- **Any other error:** as in §7.

**Native grant headers.** A grant scheme's document may define native request and response headers for its upstream protocol. Examples are x402's `PAYMENT-SIGNATURE`, MPP's `Authorization: Payment` and Cashu's `X-Cashu`.

- When `AdmitRequest.grant` is null and the request carries a native credential header of an offered scheme, the relay uses it as the grant.
- A `402` response MAY carry each offered scheme's native challenge headers alongside the CBOR body.
- Existing 402 client libraries can therefore wrap the Admit request unchanged. They see a 402, pay, and retry the same request with the credential header.

The retried request reuses the original `Siggy-Auth` and body.

- It must therefore arrive within the timestamp window (core §9).
- Hosts that remember request nonces (core §9) record only requests they accept. The retry of a request answered with `402` is therefore not a replay.
- A native credential header is not covered by the request proof.

## 5. Connect

```text
GET /v1/r/{scheme}/connect
```

This request is upgraded to WebSocket, and carries `RequestAuth` as described in §2.

A failed authentication or admission is answered with its HTTP status before the upgrade. Browsers cannot read that status. A browser client that fails to connect SHOULD:

1. refresh its strategy's parameters, for example the PoW difficulty from `Info` if the relay offers it;
2. retry once.

If the retry also fails, the device clock may be wrong, or the client's admission strategy may not match the relay's policy. The application or the user has to resolve that.

To tell these cases apart, a browser client MAY fetch `GET /v1/info`:

- **A network error** means the relay is unreachable. That is a connection failure, after which core §13 moves on to the next hint of the same deployment.
- **Any HTTP response**, even `404`, shows that the relay is up and refused the handshake. The response's `Date` header (§8) shows whether the device clock is off.

Relay-to-client frames:

- **Text frame** `{"type":"subscribed","expires_at":<unix-time>}` carries the `Subscribed` event. This is unsigned relay control.
- **Binary frame** carries one delivered envelope, byte for byte.

Clients MUST ignore a text frame whose `type` they do not recognize, as on WebTransport (binding-webtransport.md §1), so that a relay can add frame types later. A text frame that is not a JSON object with a string `type`, or a known type with invalid fields, is still an error.

Clients MUST NOT send binary frames. Clients MAY send the text frame `{"type":"ping"}` at most once every 15 seconds. On a Connect the relay does not answer it: a Connect lasts about a minute and needs no keepalive (a Listen does, doorbell-relay.md §7.3). The relay MAY use pings to enforce connection lifetime. It MAY close a connection that pings more often with `bad_request`.

The relay closes the connection with the close codes of core §12.2.

## 6. Send

```text
POST /v1/r/{scheme}/send
Content-Type: application/octet-stream
Siggy-Auth: …
```

The body is the encrypted envelope. The relay authenticates the request, applies admission, checks the envelope (core §11.6), and publishes the unchanged body to the peer role's channel.

Success: `202` with `Siggy-Message-Id: <message_id>`.

## 7. Errors

An error response carries the HTTP status from core §12.2. The body is:

- for `admission_required` and `admission_rejected`: a canonical `AdmissionChallenge` (`application/cbor`) listing the offers of the failed operation;
- otherwise: the code name as `text/plain`.


## 8. Browser access

The relay answers CORS preflight requests on `/v1/…` with:

- `Access-Control-Allow-Origin: *`;
- `Access-Control-Allow-Methods: GET, POST`;
- `Access-Control-Allow-Headers`: `Content-Type`, `Siggy-Auth`, and the native request headers of every scheme the relay offers;
- `Access-Control-Max-Age` of at least 3600.

Responses expose, through `Access-Control-Expose-Headers`, `Siggy-Message-Id`, `Date` and the native response headers of every offered scheme.

**Cookies.** The relay never uses cookies or any other ambient credential, and never sends `Access-Control-Allow-Credentials`.

- Browsers still send the relay host's cookies on the WebSocket handshake. The relay MUST ignore `Cookie`, and MUST NOT log it.
- Relays SHOULD run on a host name that sets no cookies, for example a dedicated subdomain.

**Origins.** CORS covers `fetch` only. WebSocket handshakes are not subject to it: the browser sends `Origin`, and the relay alone decides.

- An operator who restricts which origins may use a relay MUST check `Origin` on the Connect upgrade, not only narrow `Access-Control-Allow-Origin`.
- Such a check binds browsers only. Other clients send any `Origin`, or none.
- `Origin` also tells the relay which application a user runs (core §19).
- With `*`, any website can make its visitors' browsers call the relay for rooms it creates. That load is an operator cost (core §17.1), and per-source limits count the visitors, not the site.

**Private networks.** Relays MUST NOT opt in to Private Network Access: they never send `Access-Control-Allow-Private-Network`.

- Where browsers enforce Private or Local Network Access, a public page then cannot reach a relay on a private or loopback address, or only after the user allows it.
- This is intended. A crafted bundle cannot turn a guest's browser into a probe of its local network.

**Clock.** Every response carries `Date` (RFC 9110 §6.6.1).

- A client MAY compare it with its own clock, for example after an `Info` request or a failed Connect, and tell the user that the device clock is off (core §9).
- This is a diagnostic only. Clients MUST NOT adjust request timestamps, or any other time, from it.

## 9. Limits

| Item | Limit |
|---|---|
| `Siggy-Auth`, or the `siggy.auth.` protocol token | 12 KiB |
| Admit body | 16 KiB |
| Send body | the maximum envelope size: 49 235 bytes at the default ciphertext limit |
| Time to receive a request body | 10 seconds after the request headers |

**Request bodies.** A relay SHOULD close a connection whose Admit or Send body has not arrived in full within 10 seconds. It SHOULD apply its per-source limits (core §16) before reading a body, so that slow or unauthenticated requests hold few resources.

**Header size.** Many proxies cap one header line at about 8 KiB, name included: Apache's default is 8 190 bytes, and nginx's buffer is 8 KiB. A browser sees only a failed handshake.

- Clients SHOULD keep the encoded `RequestAuth` under 8 000 characters.
- Every credential that siggy's schemes define fits, together with a ticket: a `pk` request with a ticket encodes to well under 1 000 characters.
- Clients SHOULD present a ticket rather than a large inline credential on Connect, keeping the handshake small.
- Operators MUST configure the intermediaries they deploy to pass header values up to the 12 KiB limit.
