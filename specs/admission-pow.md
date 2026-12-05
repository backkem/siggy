# siggy admission scheme: `pow`

- **Extends:** siggy core protocol v1, §7 ([spec.md](../spec.md))
- **Implementation:** inline on Connect, Send, Listen and Ring, in both hosts and both SDKs; the grant form (Admit) is not built.
- **Scheme identifier:** `pow`
- **Usage:** inline (Admit, Connect, Send) and grant
- **Third parties:** none

Proof of work is pure anti-spam. It carries no identity and no payment. It makes each request cost the client measurable work, while costing the relay one hash to check.

## 1. Offer parameters

```cddl
PowParams = [
  bits: 1..32,       ; required difficulty
]
```

`params` is `canonical(PowParams)`. The relay verifies against its own configured difficulty, never against a value the client supplies.

## 2. Credential

8 bytes, chosen by the client.

## 3. Verification

A solution is valid when a SHA-256 hash, taken over the input below, begins with at least `bits` zero bits. Bits are counted from the most significant bit of the first byte.

**Inline:**

```text
SHA-256("siggy-pow" ‖ canonical(RequestProof) ‖ credential)
```

`RequestProof` is the request's own proof (core §6.2). The inline credential is not part of the body, so there is no circularity.

**Grant** (inside `AdmitRequest.grant`):

```text
SHA-256("siggy-pow-grant" ‖ credential_hash ‖ u64be(timestamp) ‖ request_nonce ‖ u8(scope) ‖ credential)
```

The values are taken from the Admit request's RequestProof and `AdmitRequest`. The proof's `body_hash` covers the credential, so the grant form excludes the body.

Verification is local and costs one hash. It MAY run before room security verification (core §6.3).

## 4. Properties

- **Bound to one request.** A solution is valid only for that request, and only within the timestamp window (core §9). Hosts that remember request nonces reject a replay of the identical request. Other hosts accept it until its timestamp leaves the window.
- **Cost.** The expected client work is `2^bits` hashes.
- **As a grant.** A solution buys a ticket for its lifetime. An operator using `pow` as a grant therefore sets a higher difficulty than for inline use.

## 5. Choosing a difficulty

Starting points, to be tuned against measured client rates:

| Use | Bits | Approximate cost in browser wasm |
|---|---|---|
| Connect, inline | 18 | ~100 ms |
| Send, inline | 10 | ~1 ms |
| Grant | 22 | ~2 s |

Browser clients SHOULD solve in a Web Worker.

The request's timestamp is fixed before solving, and the relay accepts it only within the window (core §9). A solve therefore has to finish well inside `W`.

- A client SHOULD restart with a fresh timestamp once a solve has run for about half of `W`, for example after a hidden tab was throttled.
- `Info` is unsigned (core §12.3), so a relay could ask for any difficulty. Clients SHOULD refuse offers above a configured maximum, 24 bits by default.

PoW-admitted connections SHOULD get the shortest connection age, near the 30-second minimum (core §15). A client that stays connected longer rolls over and solves again. A peer following the presence schedule ([presence-schedule.md](presence-schedule.md)) solves once per window: every 16 minutes once its schedule reaches the default maximum level.

## 6. Security considerations

- PoW slows casual abuse. It does not stop attackers with GPUs or large fleets. Hosts without counters should combine it with other schemes where abuse matters.
- PoW reveals nothing about the client.

## 7. Configuration

- Difficulty per list: Connect, Send, Admit and grants.

## 8. Test vectors

`vectors/v1/pow.json`: inline solutions at several difficulties, and near misses. Grant solutions come with Admit, which is not built.
