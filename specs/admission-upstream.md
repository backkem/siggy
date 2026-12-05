# siggy admission scheme: `upstream`

- **Extends:** siggy core protocol v1, §7 ([spec.md](../spec.md))
- **Implementation:** specified, not built.
- **Scheme identifier:** `upstream`
- **Usage:** inline and grant
- **Third parties:** a gateway in front of the relay

Admission is done before the request reaches the relay, by a component in front of it. Examples are a payment proxy (such as the Cloudflare x402 or MPP proxy), an API gateway or an access proxy. The relay does not check a credential. It trusts the path the request arrived on.

## 1. Offer parameters

An empty byte string.

## 2. Credential

An empty byte string. A client configured for such a deployment sends `["upstream", h'']` wherever the policy lists this scheme.

## 3. Verification

The relay accepts the credential only for a request that arrived through the trusted gateway. Its configuration establishes that path in one of two ways:

- **Exclusive route.** The relay is reachable only through the gateway: for example a Cloudflare service binding, a private network, or a loopback interface.
- **Gateway secret.** The gateway adds `Siggy-Upstream: <secret>` to each request it forwards, and strips any copy a client sends. The relay compares the secret in constant time.

Any other request with this credential fails with `admission_rejected`. Verification is local.

## 4. Single use

Whatever must be spent once, the gateway spends: a payment proxy charges per request or per session. The relay keeps no state.

## 5. As a grant

An Admit request that the gateway admitted yields a ticket (core §7.5), with `subject` null. Connect and Send can then carry that ticket, even when the gateway does not price them.

## 6. Security considerations

- A route that bypasses the gateway turns this scheme into no admission at all. Operators MUST verify that the relay has no public route other than through the gateway, or MUST use the gateway secret.
- The gateway secret MUST NOT reach clients or logs.
- The scheme gives no permissionless path. Admission is whatever the gateway enforces.

## 7. Configuration

- The trust mode: exclusive route, or gateway secret.
- The secret, when used.

## 8. Test vectors

None beyond header handling. Tests cover bypass attempts: a request with the credential but without the trusted path, and a client-supplied `Siggy-Upstream` header.
