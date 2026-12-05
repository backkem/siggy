# siggy admission scheme: `x402`

- **Extends:** siggy core protocol v1, §7 ([spec.md](../spec.md))
- **Implementation:** specified, not built.
- **Scheme identifier:** `x402`
- **Usage:** grant only
- **Third parties:** an x402 facilitator
- **Upstream:** x402 version 2 (x402 specification v2 and its HTTP transport)

x402 lets a client pay for an HTTP resource with a signed stablecoin authorization. The relay sells tickets through it: one payment buys one ticket (core §7.5).

## 1. Offer parameters

`params` is the UTF-8 JSON of an x402 `PaymentRequired` object:

- `x402Version`: `2`.
- `resource`:
  - `url`: `<relay base URL>/v1/admit`. This identifies the ticket product; it is not a fetchable endpoint.
  - `description`: for example `"siggy relay ticket"`.
- `accepts`: the relay's configured `PaymentRequirements`, each with:
  - `scheme` (for example `"exact"`);
  - `network` (CAIP-2, for example `"eip155:8453"`);
  - `amount` (atomic units);
  - `asset`;
  - `payTo`;
  - `maxTimeoutSeconds`;
  - `extra`, where the scheme needs it.

## 2. Credential

The UTF-8 JSON of an x402 `PaymentPayload` object, with `x402Version` 2 and `accepted` set to the chosen requirement.

## 3. Native HTTP mapping

On the HTTPS + WebSocket binding ([binding-https-ws.md](binding-https-ws.md) §4, Admit):

| Direction | Header | Value |
|---|---|---|
| 402 response to Admit | `PAYMENT-REQUIRED` | base64 of the `PaymentRequired` JSON |
| Admit retry, with `AdmitRequest.grant` null | `PAYMENT-SIGNATURE` | base64 of the `PaymentPayload` JSON |
| Successful Admit | `PAYMENT-RESPONSE` | base64 of the facilitator's settlement response JSON |

x402 client libraries can therefore pay for Admit unchanged.

## 4. Verification

**Local checks:**

1. Parse the `PaymentPayload`, and check that `x402Version` is 2.
2. Check that `accepted` equals one of the relay's configured requirements. Compare `scheme`, `network`, `amount`, `asset` and `payTo` field by field. The relay recomputes its requirements from configuration and keeps no state.
3. Apply scheme-specific pre-checks where the x402 scheme defines them. For `exact` on EVM networks:
   - `authorization.to` equals `payTo`;
   - `authorization.value` equals `amount`;
   - `validAfter ≤ now < validBefore − 5 s`.

   The relay MAY also verify the EIP-712 signature locally.

**Third-party step:**

4. `POST <facilitator>/settle` with `{x402Version, paymentPayload, paymentRequirements}`. The relay MAY call `/verify` first.
5. Map the result:

| Facilitator result | siggy result |
|---|---|
| `success: true` | Ticket issued. `subject` MAY be the `payer` address. |
| `success: false` | `admission_rejected` |
| Unreachable, timed out, or malformed | `admission_unavailable` |

The relay waits for settlement before issuing the ticket. It SHOULD allow at least the requirement's `maxTimeoutSeconds`, capped by its Admit time bound.

## 5. Single use

The payment rail enforces single use. For `exact` on EVM networks, the EIP-3009 authorization nonce can be consumed once on chain, so a replayed payload fails settlement.

Relays MUST accept only x402 schemes whose settlement is single-use at the rail. They keep no record of spent payloads.

## 6. Security considerations

- The relay holds no wallet keys. `payTo` is the operator's receiving address.
- The facilitator is trusted to report settlement truthfully.
- Payer addresses are public on chain. Recording them as `subject` links tickets to payers, so relays MAY leave `subject` null.
- Prices are public, in `Info`.

## 7. Configuration

- Facilitator URL and credentials.
- The list of `PaymentRequirements`: the price per ticket, per network and asset.

## 8. Test vectors

To be written with the implementation, in `vectors/v1/`: requirement matching, and local pre-check cases (wrong `payTo`, wrong amount, expired window).
