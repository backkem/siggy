# siggy admission scheme: `cashu`

- **Extends:** siggy core protocol v1, §7 ([spec.md](../spec.md))
- **Implementation:** specified, not built.
- **Scheme identifier:** `cashu`
- **Usage:** grant only
- **Third parties:** a Cashu mint, reached through the operator's redeemer
- **Upstream:** Cashu NUTs:
  - NUT-24 (HTTP 402 Payment Required);
  - NUT-18 and NUT-26 (payment requests);
  - NUT-00 (tokens);
  - NUT-03 (swap);
  - NUT-10 and NUT-11 (P2PK);
  - NUT-12 (DLEQ proofs).

Cashu ecash is bearer money. The request carries the payment itself: no account, no invoice, no on-chain transaction per request. Blind signatures hide the payer from the mint and from the relay.

## 1. Offer parameters

`params` is a NUT-18 payment request string (`creqA…`) or a NUT-26 one (`creqB…`). It carries:

- `a`: the price of one ticket;
- `u`: the unit, for example `"sat"`;
- `m`: the accepted mints;
- `nut10` (optional): a P2PK locking condition to the operator's redeemer key. This is RECOMMENDED.

## 2. Credential

A `cashuB…` token string (NUT-00, version 4).

## 3. Native HTTP mapping

On the HTTPS + WebSocket binding ([binding-https-ws.md](binding-https-ws.md) §4, Admit):

| Direction | Header |
|---|---|
| 402 response to Admit | `X-Cashu: creqA…` |
| Admit retry, with `AdmitRequest.grant` null | `X-Cashu: cashuB…` |

NUT-24 suggests `400` for an unacceptable token. The relay answers `402 admission_rejected` with fresh offers instead, which NUT-24 clients treat as a new payment request.

## 4. Verification

**Local checks:**

1. Decode the token.
2. Check:
   - its mint is in `m`;
   - its unit equals `u`;
   - the sum of its proof amounts is at least `a`.
3. If the offer requires P2PK: every proof's secret MUST be a NUT-10 P2PK secret locked to the operator's redeemer key. The relay then cannot spend the proofs; only the redeemer can.
4. If the relay is configured with the mints' keysets: verify the proofs' NUT-12 DLEQ proofs locally. This rejects forged proofs without a network call.

**Third-party step:**

5. Forward the token to the operator's redeemer. The redeemer swaps the proofs at the mint (NUT-03). The mint refuses proofs that were already spent, which gives single use.

### 4.1 Redeemer contract

```text
POST <redeemer_url>
Authorization: Bearer <redeemer_secret>
Content-Type: application/json
```

```json
{"v": 1, "token": "cashuB…", "amount": 21, "unit": "sat"}
```

Response `200`, either:

```json
{"ok": true, "amount": 21}
```

or:

```json
{"ok": false, "reason": "<string>"}
```

| Outcome | Result |
|---|---|
| `ok: true`, with `amount` at least the price | Ticket issued. `subject` is null. |
| `ok: false` | `admission_rejected` |
| Any other status, a malformed body, or a timeout | `admission_unavailable` |

## 5. Why a redeemer

Swapped proofs are money, and must be stored. The relay keeps no state. The redeemer is a wallet service run by the operator, outside this repository.

With P2PK locking, the relay never holds spendable ecash at all. A compromised relay or a leaked log cannot steal payments.

## 6. Single use

The mint enforces single use when the redeemer swaps the proofs.

Relays MUST redeem synchronously, before issuing a ticket. Deferred redemption would let a stateless relay accept the same token again and again until it is finally redeemed.

## 7. Change

NUT-24 has no change mechanism, so any overpayment is kept. Clients SHOULD pay the exact amount.

## 8. Security considerations

- Tokens are money. Relays MUST NOT log or store them, and SHOULD require P2PK locking.
- The operator trusts the listed mints to honor their ecash.
- Cashu hides the payer from the relay, so tickets carry no payer identity.

## 9. Configuration

- The price and unit.
- The accepted mints, and optionally their keysets for DLEQ checks.
- The redeemer's P2PK public key.
- `redeemer_url` and `redeemer_secret`.

## 10. Test vectors

To be written with the implementation, in `vectors/v1/`: payment request encoding, and local checks (wrong mint, wrong unit, short amount, missing P2PK lock, bad DLEQ).
