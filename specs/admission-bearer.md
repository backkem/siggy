# siggy admission scheme: `bearer`

- **Extends:** siggy core protocol v1, §7 ([spec.md](../spec.md))
- **Implementation:** specified, not built.
- **Scheme identifier:** `bearer`
- **Usage:**
  - static backend: inline and grant;
  - validator backend: grant only.
- **Third parties:** the downstream validator (validator backend only)

Bearer tokens are API keys, issued by the operator or by the operator's billing system. The relay checks them against either:

- a **static list** held in relay configuration; or
- a **downstream validator**: an HTTP service outside this repository, for example backed by a database of customers and plans.

An optional **structured token format** carries a MAC. The relay can then reject garbage tokens locally, before touching the validator or its database.

## 1. Offer parameters

```cddl
BearerParams = [
  realm:  tstr / null,   ; human-readable name of the token issuer
  prefix: tstr / null,   ; expected structured-token prefix, e.g. "sig_live"; null if tokens are unstructured
]
```

`params` is `canonical(BearerParams)`.

## 2. Credential

The token as bytes: 16 to 512 characters of printable ASCII (`0x21`–`0x7E`).

Carriage rules:

- Tokens travel inside `RequestAuth.admission`, inside `AdmitRequest.grant`, or as a native header (below). Bindings keep all of these out of URLs (core §3.2).
- On the HTTPS + WebSocket binding, the relay MAY accept `Authorization: Bearer <token>` as a native grant header on Admit.
- A token MUST NOT be carried inline in the `siggy.auth.` WebSocket subprotocol. The relay rejects such a Connect with `bad_request` ([binding-https-ws.md](binding-https-ws.md) §2).

Browsers SHOULD NOT hold bearer tokens. An application backend holds the token, calls Admit for its peers, and hands them tickets (core §7.5).

## 3. Structured tokens (optional)

```abnf
token   = prefix "_" env "_" key-id "_" secret "_" mac
prefix  = 1*16(LOWER / DIGIT)            ; e.g. "sig"
env     = "live" / "test"
key-id  = 1*32(ALPHA / DIGIT)            ; identifies the key record
secret  = 22*64(ALPHA / DIGIT)           ; random, at least 128 bits of entropy
mac     = 32(DIGIT / %x61-66)            ; lowercase hex
```

```text
mac = hex(HMAC-SHA256(K_prefilter, prefix "_" env "_" key-id "_" secret)[0..16])
```

- The issuer and the relay share `K_prefilter`. During rotation the relay may hold up to two keys and accept a MAC under either.
- When the offer has a `prefix`, the relay first checks the grammar, that `prefix "_" env` matches the offer's `prefix`, and the MAC. It does this before any static lookup or validator call. A failure is `admission_rejected`, with no further work.
- Holding `K_prefilter` lets someone mint tokens that pass the filter, not tokens that pass the list or the validator. Its compromise disables the filter, not authentication.
- `key-id` lets the validator find the key record with an indexed lookup.
- A relay configured for `live` MUST reject `test` tokens, and vice versa.

## 4. Static backend

The relay configuration holds a set of `SHA-256(token)` values. Each value may carry a subject label. Plaintext tokens are never configured.

Verification is local:

1. the structured-token check, if configured;
2. `SHA-256(token)`;
3. set membership.

A static backend is usable inline and as a grant. The resulting ticket's `subject` is the entry's label. Revocation takes effect when the configuration is redeployed. Tickets already issued remain valid until they expire.

## 5. Validator backend

A validator backend is grant-only, since it calls a third party. The relay calls the validator only after the Admit request has passed room security verification, and after the structured-token check if configured.

### 5.1 Request

```text
POST <validator_url>
Authorization: Bearer <validator_secret>
Content-Type: application/json
```

```json
{
  "v": 1,
  "token_sha256": "<base64url SHA-256 of the token>",
  "key_id": "<key-id or null>",
  "room_scheme": "<room security scheme, e.g. pk>",
  "room_id": "<base64url room_id>",
  "peer_id": "<base64url peer_id, or null for scope 1>",
  "scope": "peer",
  "relay": "<relay name>"
}
```

- The raw token never leaves the relay. The validator stores `SHA-256(token)` for each key, finds the record by `key_id` or by the hash, and compares hashes in constant time.
- `room_scheme`, `room_id` and `peer_id` come from the request's room authorization (core §3.1). A validator may use them for per-room quotas; it may also ignore them.
- `scope` is `"peer"` or `"room"` (core §7.4).
- `validator_secret` authenticates the relay to the validator. Validators MUST check it before any database access.

### 5.2 Response

`200` with a JSON body, either:

```json
{"allow": true, "subject": "<string or null>", "ttl": 3600}
```

or:

```json
{"allow": false, "reason": "<string>"}
```

| Outcome | Result |
|---|---|
| `allow: true` | Ticket issued. Its lifetime is min(policy `ticket_ttl`, `ttl`), and its `subject` is `subject`. |
| `allow: false` | `admission_rejected` |
| Any other status, a malformed body, or no response within 3 s (configurable) | `admission_unavailable` |

The JSON is unsigned plumbing between the relay and the validator, protected by TLS. Nothing in it is signed (core §5).

### 5.3 Metering

Each Admit costs one validator call. A validator can count calls against the key's plan and refuse over quota. Revocation takes effect for new Admits immediately, and for issued tickets when they expire.

## 6. Issuance (informative)

A billing flow outside this repository might work like this:

```text
Stripe Payment Link
       ↓
Stripe webhook
       ↓
validator service (e.g. Cloudflare Workers + D1, or Val Town)
       ↓
generate a structured token with K_prefilter
store (customer, key_id, token_sha256, plan, status)
show the token to the customer once
```

The same service answers the validator contract of §5.

## 7. Security considerations

- Tokens are secrets. Relays and validators MUST NOT log them. Neither side needs the raw token after hashing it.
- Hash comparisons SHOULD be constant-time. Timing on `SHA-256` membership leaks nothing useful about high-entropy tokens.
- Tokens in browsers leak. Prefer backend-held tokens and delegated tickets.
- Inline, a token travels in `RequestAuth` on every request, in a header, and the request proof does not cover it (core §7.3). A logged header then leaks a key that works on any later request. Inline use therefore suits backends and native clients that send `Siggy-Auth` over connections they control, not browsers.
- Revocation latency is bounded by the ticket lifetime.

## 8. Configuration

| Item | Backend |
|---|---|
| Token hashes and subject labels | static |
| `K_prefilter` (up to two), expected `prefix` and `env` | structured tokens |
| `validator_url`, `validator_secret`, timeout | validator |

## 9. Test vectors

To be written with the implementation, in `vectors/v1/`:

- structured tokens with valid and invalid MACs;
- static-list hashes;
- validator request bodies.
