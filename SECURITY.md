# Security policy

siggy's purpose is to keep signaling private from the relay that carries it. A flaw that breaks that, or that lets someone take a relay down cheaply, is a security issue, and we want to hear about it before anyone else does.

## How to report

Use GitHub's private vulnerability reporting on this repository: the **Security** tab, then **Report a vulnerability**. The report is visible only to the maintainers until an advisory is published.

Please do not open a public issue, pull request or discussion for a vulnerability.

A useful report says which component and revision it concerns, what an attacker needs (a room's credentials, an admitted connection, nothing at all), what they gain, and how to reproduce it. A test, or a program like those in [dev/experiments](dev/experiments/), is the best evidence.

## What to report

Anything that breaks one of the invariants in [AGENTS.md](AGENTS.md), for example:

- reading signaling plaintext (SDP, ICE candidates, application messages) without the room's `signaling_secret`, or decrypting a recorded session with a secret learned later beyond what spec §18 states;
- entering someone else's room: forging a capability, a request proof or a passkey-derived room, or being routed to another room's channel;
- forging a doorbell ring that a listener acts on, or replaying one beyond what specs/doorbell.md §14 allows;
- room identifiers, credentials, `RequestAuth` or admission credentials reaching a URL, a log or storage;
- a relay that can be exhausted, crashed or made to misroute cheaply, before or after authentication, beyond the limits its host profile states;
- an SDK that leaks, persists or mishandles secret keys, accepts what its decoders should reject, or panics on input from a relay or a peer.

## Scope

- **In scope:** the code and specifications in this repository: the relay core, both hosts (standalone and Cloudflare Workers), the Rust and TypeScript SDKs, and the example app.
- **Out of scope:** deployments run by others; their operators answer for them. Components that are specified but not built (the Fastly host, Admit and tickets, the grant admission schemes, the doorbell on Nostr). Limits a document already states as accepted, such as a Workers Free deployment's daily allowance (specs/host-cloudflare.md §5) or what the relay operator can observe (spec §19), unless the report shows more than the document says.

## What to expect

We acknowledge a report, work out a fix with the reporter where we can, and publish a GitHub security advisory with the fix, crediting the reporter if they wish. siggy is maintained on a best-effort basis, so we make no promise of response times.

## Reviews

The security and privacy reviews of the project, their findings and what was fixed, are in [docs/security/](docs/security/).
