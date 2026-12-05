# siggy admission scheme: `mpp`

- **Extends:** siggy core protocol v1, §7 ([spec.md](../spec.md))
- **Implementation:** specified, not built.
- **Scheme identifier:** `mpp`
- **Usage:** grant only
- **Third parties:** the payment method's provider (for example Stripe, or a Tempo node or facilitator)
- **Upstream:** Machine Payments Protocol, the `Payment` HTTP authentication scheme (mpp.dev, mpp-specs)

MPP standardizes a challenge, credential and receipt flow over HTTP 402. It is independent of the payment method: cards through Stripe, stablecoins and others. The relay sells tickets through it (core §7.5).

## 1. Offer parameters

```cddl
MppParams = [+ tstr]     ; one MPP challenge per accepted payment method
```

Each string is the value of one `WWW-Authenticate: Payment …` challenge, including its auth-params: `id`, `realm`, `method`, `intent`, `request`, `expires` and optionally `description`.

`params` is `canonical(MppParams)`. The relay mints the challenges when it builds `Info` or a 402 response.

## 2. Credential

The credential token of an `Authorization: Payment <credential>` header: the base64url JSON credential. It echoes the challenge and carries the method-specific payload.

## 3. Native HTTP mapping

On the HTTPS + WebSocket binding ([binding-https-ws.md](binding-https-ws.md) §4, Admit):

| Direction | Header |
|---|---|
| 402 response to Admit | one `WWW-Authenticate: Payment …` header per challenge |
| Admit retry, with `AdmitRequest.grant` null | `Authorization: Payment …` |
| Successful Admit | `Payment-Receipt`, together with `Cache-Control: private` |

siggy's own authentication uses `Siggy-*` headers, so `Authorization` stays free for MPP.

## 4. Stateless challenges

The relay keeps no challenge table.

- `intent` MUST be `charge`. The `session` and `subscription` intents need server state, and are out of scope.
- `expires` MUST be at most 10 minutes after minting.
- `id` binds the other parameters:

```text
id = base64url(HMAC-SHA256(K_mpp, canonical([realm, method, intent, request, expires])))
```

The relay verifies an echoed challenge by recomputing `id`. It rejects a challenge that does not verify, or whose `expires` has passed.

**Single use.** The relay cannot remember used challenge ids, so single use MUST come from the payment method at settlement.

- Relays MUST accept only methods whose credential is consumed when the relay settles it. Examples: a Stripe Shared Payment Token that the relay charges; a signed transaction that the relay submits.
- Methods whose credential only refers to a payment already completed elsewhere (for example a bare transaction hash) MUST NOT be accepted by hosts without state. Such a credential could be presented again.

## 5. Verification

**Local checks:**

1. Decode the credential.
2. Verify the echoed challenge's `id`, and check it has not expired.
3. Check that the method is among those offered, and the intent is `charge`.
4. Check that the echoed `request` (amount, currency, recipient) equals the relay's configuration.

**Third-party step:**

5. Settle through the method. For Stripe, create and confirm a payment with the Shared Payment Token. For Tempo, submit the signed transaction, or verify through the configured node or facilitator.
6. Map the result:

| Settlement result | siggy result |
|---|---|
| Success | Ticket issued, with a `Payment-Receipt` on the native mapping |
| Declined or invalid | `admission_rejected` |
| Provider unreachable, or timed out | `admission_unavailable` |

## 6. Methods

The relay can offer any MPP method that meets the single-use rule of §4. The method's own specification defines its `request` and credential payload.

MPP clients can also pay x402 services. A relay that wants x402 payers SHOULD offer the `x402` scheme directly, rather than through MPP.

## 7. Security considerations

- Provider secrets (for example the Stripe secret key) stay in the host's secret store.
- The relay never sees card data. Shared Payment Tokens stand in for it.
- Refunds and disputes are handled in the provider's dashboard, outside this protocol.

## 8. Configuration

- `K_mpp`.
- Accepted methods, each with its price and recipient.
- Provider credentials.

## 9. Test vectors

To be written with the implementation, in `vectors/v1/`: challenge minting and verification, and expired or tampered challenges.
