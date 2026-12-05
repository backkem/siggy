# siggy transport: the doorbell on Nostr relays

- **Carries:** the doorbell protocol ([doorbell.md](doorbell.md)) as a transport ([transports.md](transports.md))
- **Kind:** transport mapping (optional)
- **Status:** **outline.** It collects what belongs to this mapping rather than to the protocol, from the design of the doorbell on public Nostr relays that preceded doorbell.md. It is not a specification: it is written in full, with vectors, when the transport is built. Nothing here is tested against a public relay, and no pool of relays is chosen.

Nostr relays carry rings only: no offer, answer or candidate ever passes through them. They are a second pool, beside the room's own relay (doorbell-relay.md), that needs nobody's permission but depends on volunteers' relays tolerating it.

## What the protocol already fixes (doorbell.md)

- The ring's meaning, validation order, tolerance, replay memory and rate (doorbell.md §5).
- Behavior: when to listen and ring, attempts, pacing, keepalive and reconnect, the schedule as fallback (§6, §8).

## Derivations already pinned

These bytes are fixed now, with vectors in `vectors/v1/doorbell.json` (kinds `keys`, `epoch`, `rank`, `transport_seed`), so that the transport, when built, uses them rather than choosing them. `E` is as in doorbell.md §1.

**Rotation.** Keys and the choice of relays change every epoch, with a per-room boundary, so that a relay sees no identifier that lasts:

```text
epoch_offset = u64be(E("doorbell epoch offset", 8)) mod 86400
epoch(t)     = floor((t + epoch_offset) / 86400)            ; 24-hour epochs
```

The relay's own doorbell does not rotate (doorbell-relay.md §2): it knows the room from its credential anyway.

**Ranking the pool.** Both peers choose the same relays without talking:

```text
K_rank          = E("doorbell rank key", 32)
score(e, addr)  = HMAC(K_rank, u64be(e) ‖ addr)        ; e = epoch(now); addr = the relay's canonical address
```

The pool is ordered by `score`, highest first, comparing scores as unsigned 256-bit big-endian numbers. Addresses in a pool are distinct, so scores do not tie. The score depends only on the epoch and the address, not on the pool's other members or a version of the list, so two peers with slightly different pools agree on the order of every address they share.

**A key per relay.** The 48 bytes from which a peer's BIP-340 key for one role, epoch and relay is made (item 2 below):

```text
seed(r, e, addr) = E("doorbell transport key" ‖ u8(r) ‖ u64be(e) ‖ addr, 48)
```

A different key per role, epoch and address means that one relay sees no identifier that is stable across epochs, and two relays see no identifier in common.

**Using the pool.** A client:

- ranks the pool for the current epoch;
- uses the first 3 relays in rank order that accept it, walking down the ranking past relays that refuse, fail or close;
- probes a skipped relay again after 60 s, doubling per failure to 1 hour, and moves back to it when it accepts;
- within 180 s of an epoch boundary, also uses the relays, keys and subscriptions of the neighboring epoch, subscribing to the new ones before dropping the old.

Both peers walk the same ranking, so they converge on the same relays without talking, and a relay that fails for both is passed over by both.

## What this mapping will specify

1. **Addresses.** The canonical form of a relay's address, whose bytes enter `score` and `seed`: `wss://` only, host in lowercase (A-labels for internationalized names), the port omitted when it is 443, the path kept without a trailing `/`, no user information, query or fragment. Pool entries not in canonical form are invalid (the ranking above). Self-run relays are allowed in a pool, and recommended.
2. **Keys.** The rule from `seed(r, e, addr)` (48 bytes) to a secp256k1 private key: a wide reduction, `d = (u384be(seed) mod (n − 1)) + 1`, with `n` the group order, so that every seed gives a valid key with negligible bias. The public key is BIP-340's x-only key. Vectors with the public keys.
3. **The ring as an event** (NIP-01): kind in the ephemeral range (`20000 ≤ k < 30000`, "not expected to be stored by relays"; 28173 was proposed), `content` empty, `tags` empty, `created_at` the ring's `created_at`, `pubkey` the sender's key for the epoch of `created_at`, `id` and `sig` as NIP-01 and BIP-340 define them. The event's signature takes the place of the tag (doorbell.md §4.2); the ring's identity stays `(sender_role, created_at)`.
4. **Validation**, mapped onto doorbell.md §5.3: a frame of at most 4 096 bytes before parsing; a well-formed `EVENT` message; the expected kind; `pubkey` equal to the other role's key for `epoch(created_at)` (a listener subscribes to both epochs' keys within the overlap); the time check; the replay memory read; `id` and `sig` verified; then the memory written. Unknown tags are ignored, for later versions.
5. **Subscribing.** One `REQ` per relay with a random subscription identifier, filtering on `kinds` and on `authors` (the other role's key), with `limit: 0` ("the relay MUST NOT return stored events"); `EOSE` as the confirmation that the subscription is active. `CLOSED` and `OK` messages with their standard prefixes (`rate-limited`, `pow`, `blocked`, `restricted`, …) mapped to "refused" for the walk down the ranking.
6. **Connections.** One socket per relay per client, carrying the subscriptions of all its rooms within the relay's limit on subscriptions; a new socket for a new epoch on the same relay, opened at a jittered time. WebSocket Ping frames where the platform allows; reconnect where it does not.
7. **Bounds.** Rings per relay per minute; the largest frame; what a client does when a relay asks for authentication or proof of work (bounded proof of work where a relay asks for it, or pass it over).
8. **Admission to the pool.** Before a relay is listed: that it accepts events from a key it has never seen, of an unknown ephemeral kind; that it delivers them live to a `limit: 0` subscription; that it does not store them.

## What the operators of a pool learn

- Each relay sees a key that changes every epoch and differs per relay (above), the client's address, and the timing of its rings and subscriptions.
- Cooperating relays can still link a waiting device by address and timing, across relays and across epochs. Say so to users.
- New keys every day with an unknown kind look like spam to many relays (reputation gates, paid writes, authentication, proof of work, allow-lists of kinds), and operators have blocked other non-Nostr uses. The pool must be tested, and may need self-run relays.

## Sources used for this outline

- NIP-01 (github.com/nostr-protocol/nips, `01.md`, read 2026-12-05): event serialization and id, kind ranges, `REQ` with `limit`, `EOSE`, `OK` and `CLOSED` prefixes, BIP-340 keys and signatures in lowercase hex.
- BIP-340 and SEC 2 for the key encoding and the group order: to be read and cited when this mapping is written.
