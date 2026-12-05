# siggy protocol: the doorbell

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md)): §10.2 (key schedule), §13 (rendezvous); the presence schedule convention ([presence-schedule.md](presence-schedule.md))
- **Kind:** client protocol (optional)
- **Version:** 1
- **Status:** complete. Transports: [doorbell-relay.md](doorbell-relay.md) (the relay's own doorbell, complete) and [doorbell-nostr.md](doorbell-nostr.md) (outline).
- **Interoperability:** two clients that share a room and at least one doorbell transport, and follow this document, meet within seconds of the second one's arrival. A client that does not follow it still meets one that does, through the presence schedule (§11).

The relay buffers nothing (core §13), so two peers meet only while both are connected to the signaller. The presence schedule makes their connections overlap without an agreed time, at the price of a wait of up to one period: 16 minutes at its default cap.

The doorbell removes that wait. A waiting peer holds a long, cheap subscription on a **doorbell transport**, which carries nothing but **rings**. A peer that wants contact rings; a peer that hears a valid ring connects to the signaller at once. The two then meet through the core's greeting (core §13.1). The ring has no payload: no offer, answer, candidate or other signaling ever passes through a doorbell transport.

The doorbell never replaces the schedule. The schedule still runs and still bounds the wait when every ring is lost (§9). What the doorbell changes is how fast peers meet when it works, and how rarely the schedule must then run.

This document is the protocol, independent of what carries it. A transport document maps it onto one transport ([transports.md](transports.md) §7).

## 1. Conventions

As in the core (spec.md, Conventions). In addition:

- `E(info, L)` is `HKDF-Expand(PRK = master, info = info, L = L)` (RFC 5869 §2.3, with SHA-256), where `master` is the room's E2E master key (core §10.2).
- `HMAC(k, m)` is HMAC-SHA256 (RFC 2104).
- `trunc16(x)` is the first 16 bytes of `x`.
- "Now" is the device's clock, in seconds (core §9).

## 2. Terms

| Term | Meaning |
|---|---|
| **ring** | A message with no payload that says: the peer of this role wants contact now (§5). |
| **ringer**, **listener** | What a peer is doing at a moment: ringing, or holding a doorbell subscription. Both are activities, not roles: a peer may do both at once. |
| **doorbell transport** | A transport that carries rings ([transports.md](transports.md)). A room may use one or several. |
| **attempt** | A period in which a peer is connected and subscribed on the signaller for this room, following core §13: a presence window (presence-schedule.md §3), or an attempt started by this document (§6.5). |
| **contact** | The first authenticated envelope from the other peer (core §13.2). |
| **peer connection** | Whatever carries the peers' traffic after handover: today the WebRTC data channel of core §14. Other carriers may follow; this document only asks whether it is **well**, **unwell** or **failed** (§6.7). |
| **wanting** | A peer wants contact: it has started and has no peer connection, or its peer connection is unwell or failed, and the application has not given up. |
| **healthy** | A listener's subscription on a transport is confirmed and its keepalive answered (§6.8). |

## 3. Roles

The doorbell uses the room's two roles, `initiator` (0) and `responder` (1), as the room's credentials fix them (core §3.1; `pk`: the capability). They are fixed when the room is made, never per connection or per attempt.

- A peer rings under its own role's key (§4.2), and listens for rings of the other role.
- A peer accepts only rings whose `sender_role` is the other role.

Either peer may listen, ring, or both. Which peer is likely to wait (an always-on machine) and which is likely to arrive (a page that is opened) is the application's knowledge, not a role: the protocol is the same for both, including between two always-on machines.

## 4. Derivations

Every key and number the doorbell needs is derived from `master` (core §10.2) by `E`. The relay never learns `signaling_secret`, so it can compute none of them.

`master` is the room's long-lived key: it comes from `signaling_secret` and the room reference alone (core §10.2), and is the same in every session. The ephemeral key pairs of the signaling sessions (core §10.1), and the hello and session keys derived from them, play no part here: a ring is sent before any session exists, often while the ringer has not yet connected to the signaller, and the listener must check it without knowing the ringer's session. So rings have no forward secrecy (§14), and the doorbell's bytes do not depend on the session keys.

### 4.1 Ring keys

```text
K_ring(r) = E("doorbell ring key" ‖ u8(r), 32)          ; r = 0 initiator, 1 responder
```

### 4.2 The ring's tag

```text
tag_input = "siggy-ring" ‖ u8(1) ‖ u8(sender_role) ‖ u64be(created_at)
tag       = trunc16(HMAC(K_ring(sender_role), tag_input))
```

`u8(1)` is the ring's version. A transport that authenticates rings in its own way (doorbell-nostr.md: a signature by a per-epoch key) states what replaces the tag.

### 4.3 Other transports

A transport whose operator should not be able to link a room across time, or that offers a pool to choose from, derives what it needs from `master` with labels of its own. The derivations proposed for Nostr relays (24-hour epochs, a keyed ranking of a pool, a key per role, epoch and relay) are kept with that mapping, [doorbell-nostr.md](doorbell-nostr.md), which is an outline; their bytes are already pinned by vectors (§15).

### 4.4 Constants

| Constant | Used in |
|---|---|
| `"doorbell ring key"` ‖ `u8(r)` | §4.1 |
| `"siggy-ring"` | §4.2 |
| `"doorbell epoch offset"`, `"doorbell rank key"`, `"doorbell transport key"` ‖ … | doorbell-nostr.md |

None is a prefix of another, or of the core's HKDF labels (core Appendix A), so no two derivations share an input.

## 5. The ring

### 5.1 Wire

A ring that travels as bytes is:

```cddl
Ring = [
  version:     1,
  sender_role: role,
  created_at:  unix-time,
  tag:         bstr .size 16,     ; §4.2
]
```

encoded canonically (core §5). Until 2106 (`created_at < 2^32`) every valid ring is exactly 25 bytes; after that, 29.

A ring carries nothing else. Its existence is the message; `created_at` and `tag` only make it verifiable by the receiver.

**Why not an empty ring.** A ring with no content at all, trusted because the transport delivered it, was weighed and not chosen. The waiting peer could not tell a ring from its peer from one the transport made up: the relay operator, or whoever controls the relay's host or its TLS termination, could make a waiting device connect to the signaller, and pay its admission, whenever they liked. With the tag the waiting peer verifies a ring without trusting any transport, and the rule is the same on every transport (§5.3). The cost is 16 bytes the relay cannot inspect (doorbell-relay.md §2).

### 5.2 Sending

A ringer:

1. sets `created_at` to now. It MUST make it strictly greater than the `created_at` of every ring it sent before for this room under this role, waiting for the next second if needed. It therefore sends at most one new ring per second per room;
2. computes the tag (§4.2) and encodes the ring (§5.1);
3. sends the **same ring** on every doorbell transport it rings on at that moment. It MUST NOT send two different rings with one `created_at`.

A client that restarts loses its last `created_at`. A ring sent within the same second as one before the restart is dropped as a replay (§5.4). That costs nothing: the ringer's own attempt runs anyway, and its retry carries a new time (§6.3).

### 5.3 Validation

A receiver MUST apply these checks to every delivered ring, in this order, and MUST drop the ring at the first check that fails. The order puts the cheap checks first and keeps the replay memory free of forged entries.

1. **Size.** The delivered bytes are at most 64 bytes, before any parsing (a transport with its own framing, such as Nostr, states its own bound before parsing).
2. **Encoding.** The bytes are the canonical encoding of a `Ring` with `version` 1 (core §5). Anything else, including an unknown version, is dropped.
3. **Role.** `sender_role` is the other role (§3).
4. **Time.** `|created_at − now| ≤ T`, with `T` = 30 seconds (§9).
5. **Replay.** `(sender_role, created_at)` is not in the replay memory (§5.4). This check only reads the memory.
6. **Tag.** The tag equals `trunc16(HMAC(K_ring(sender_role), tag_input))`, compared in constant time.
7. **Remember.** Insert `(sender_role, created_at)` into the replay memory. A receiver MUST NOT insert a ring that has not passed every check above.

The vectors' `ring_check` cases give the result of checks 1 to 6 for a set of rings (§15).

A ring that passes is **valid**. A valid ring that arrives on several transports, or twice on one, is acted on once: check 5 drops the copies.

### 5.4 Replay memory

The receiver keeps, per room and per sender role, a set of `created_at` values and a floor `F` (initially 0):

- **Length.** Values MUST be kept for at least `M` seconds after they were inserted, with `M ≥ 2T` (default 120 s). A ring accepted at one end of the tolerance stays acceptable for `2T`, so a shorter memory would let a replay through.
- **Size.** The set MAY be bounded, at no fewer than 8 values (default 64). When a value must be inserted into a full set, the smallest value is removed and `F` becomes the largest removed value. A ring with `created_at ≤ F` is dropped at check 5 as if remembered. The sender's rate (§5.2, §6.3) keeps a correct ringer far below 64 rings in `M`, so the floor only ever stops a flood.
- **Lifetime.** The memory is transient. A client that restarts starts with an empty memory; a ring older than `T` is then dropped by check 4.

The ring's identity is `(sender_role, created_at)`. The sender never sends two different rings with one identity (§5.2), so a second ring with a known identity is a copy or a forgery: either way it is dropped.

## 6. Behavior

### 6.1 State

Per room, a client running the doorbell keeps:

| State | Meaning |
|---|---|
| `wanting` | §2. |
| `listens` | For each doorbell transport in use: none, connecting, healthy, or failed with a retry time. |
| `attempt` | None; an own attempt (a presence window, or one started on wanting); or a ring-triggered attempt. At most one at a time (§6.5). |
| `last_created_at` | The last ring this client sent for the room (§5.2). |
| `quiet_until`, `quiet_step` | Pacing of ring-triggered attempts (§6.6). |
| the replay memory | §5.4. |
| the presence schedule | presence-schedule.md §3, with the cap of §8. |

### 6.2 Listening

A client that uses the doorbell for a room listens on its doorbell transports (§7):

- from the moment it starts wanting, for as long as it wants;
- from the moment its peer connection looks unwell (§6.7). It SHOULD NOT wait until the connection has failed;
- for `linger` (10 s) after handover (core §14) and after its peer connection becomes well again. A ringer's retry, or a ring sent on the other side of a disconnect race, then still lands.

It stops listening otherwise. A client that listens keeps each subscription alive and renews it before its hold ends (§6.8).

### 6.3 Ringing

A client rings when it starts an attempt of its own and has no contact:

1. **On wanting.** When it starts wanting (on start, or when its peer connection looks unwell or has failed), it starts an own attempt at once (§6.5), and rings once on each doorbell transport as soon as that transport can publish. It MUST NOT wait for its doorbell subscriptions, or for the transports to be ready, before connecting to the signaller: the greeting of core §13.1 works in either order of subscription, so a ring that arrives before the ringer's own `Subscribed` costs nothing.
2. **Retry.** If there is no contact `ring_retry` (2 s) after its first ring, it rings once more on each transport. It MUST NOT send more than two rings per transport per attempt.
3. **On its own windows.** While it still wants and has no contact, it SHOULD ring once at the start of each of its later presence windows whose level is at most `ring_levels` (3), that is during roughly its first quarter-hour of waiting. A peer that arrives during a doorbell outage is then heard as soon as the doorbell is back, instead of at the listener's next slot (§12).

A client MUST NOT ring:

- in answer to a ring, or during a ring-triggered attempt: the ringer is already on its way;
- after contact, in this attempt;
- on a transport that cannot publish before the attempt ends.

### 6.4 On a valid ring

On a valid ring (§5.3), in this order:

- If now is before `quiet_until`, nothing happens (§6.6). Pacing comes first, so that a peer ringing wrongly cannot keep an attempt going by extending it either.
- Else, if an attempt is active for the room, the client keeps it for at least `attempt` (30 s) from now, and starts nothing new. The ringer may take a few seconds to subscribe, and an attempt that was about to end (the end of a presence window) would otherwise end before it does.
- Else, the client starts a **ring-triggered attempt** at once (§6.5).

In every case it MUST NOT ring.

### 6.5 Attempts

An attempt is one connection on the signaller (core §12.1 Connect, admitted as usual, core §7) held for at least `attempt` (30 s, the core's minimum connection age, core §15), during which the client follows core §13 from its `Subscribed`: it sends `hello`, and on contact it negotiates and stays connected until handover or abandonment (core §13.4).

- **One attempt per room.** A client MUST NOT run two attempts for one room at once. A presence window that starts during an attempt starts nothing: the existing connection serves. A valid ring during an attempt extends it (§6.4).
- **Ending.** An attempt without contact ends after `attempt`, or at the end of the presence window it coincides with, whichever is later.
- **Sessions.** An attempt runs a signaling session (core §10.1). A client that has abandoned or completed its previous negotiation starts the attempt with a new ephemeral key pair; so does one whose key pair waited 600 s without contact (core §13.2), which on the doorbell alone is the common case. Within an attempt the core's rules apply unchanged: the `hello` carries its send time, envelopes are sealed to the pinned key, and after handover the peers may compare the short authentication string (core §10.6).
- **Role contention.** A client that backs off after role contention (core §13.2) connects to the signaller for no attempt until the back-off ends: an attempt the doorbell asks for meanwhile waits for it. The doorbell keeps listening and may ring; the back-off is the core's, not the doorbell's.

### 6.6 Pacing

A ring-triggered attempt, or an attempt a ring extended, that ends without contact MUST set:

```text
quiet_until = now + quiet_step
quiet_step  = min(2 · quiet_step, quiet_max)          ; quiet_step starts at quiet_min
```

with `quiet_min` = 30 s and `quiet_max` = 15 minutes. Contact, and handover, reset `quiet_step` to `quiet_min` and clear `quiet_until`.

Pacing bounds what a peer that rings wrongly can cost: a buggy peer, a peer whose signaller attempts fail, or a doorbell transport that replays rings within the tolerance. A correct ringer is present when it rings (§6.3), so the first ring-triggered attempt normally makes contact.

### 6.7 The peer connection

A client watches its peer connection while it has one:

- It is **unwell** when its carrier says so (WebRTC: ICE connection state `disconnected`), or when nothing has been heard from the peer for `unwell_after` (25 s) although the application expects traffic. Applications that use the doorbell SHOULD send a heartbeat on the peer connection every 10 s; its bytes are the application's.
- It is **failed** when its carrier says so (WebRTC: `failed` or `closed`).
- It is **well** otherwise.

On unwell or failed, the client starts wanting (§2): it SHOULD listen (§6.2) and ring (§6.3) at once. Waiting for `failed` would leave a restarted peer's ring unheard for the 20 to 40 seconds a carrier takes to declare failure (§12, case C). If the connection becomes well again before contact, the client stops ringing; it MAY end its attempt, and it stops listening after `linger`.

What a client does with a peer connection that recovers while a new one is being negotiated is the application's choice. The doorbell only brings both peers to the signaller.

### 6.8 Keeping a subscription

For each doorbell transport it listens on, a client SHOULD do the following, and a client that does otherwise MUST still find a dead subscription within a minute:

- treats the subscription as **healthy** once the transport confirms it (transports.md §3), and for as long as every keepalive is answered within `keepalive_timeout` (10 s). It sends a keepalive every `keepalive` (30 s) of the transport's kind (transports.md §3: protocol pings where it can, answered messages where it cannot);
- on a missed answer, a close, or a refused subscription: marks it failed, and subscribes again after a backoff of 1 s, doubling per failure to 60 s, each multiplied by a random factor between 0.8 and 1.2;
- renews it before its hold ends: it subscribes anew `renew_ahead` (30 s) before the end, and closes the old subscription once the new one is confirmed. A ring may arrive on both during the overlap; the replay memory drops the copy; a subscription confirmed with no more than `renew_ahead` left is kept to its end instead, since a renewal would end no later (a relay grants a Listen no longer than the credential lives, doorbell-relay.md §5.2), and renewing it would repeat at once until then;
- after the device wakes from sleep, or its network changes: closes every doorbell subscription and subscribes again at once, recomputing the epoch from the wall clock where the transport rotates (doorbell-nostr.md).

A client uses one connection per doorbell transport for all its rooms where the transport allows several subscriptions on one connection (doorbell-nostr.md), and a new connection when the epoch changes.

## 7. Transports

A room's doorbell transports come from the application, in the same way as its relays (core §4.1): the room's relay deployment, if it serves the doorbell (doorbell-relay.md), and any pool the application configures (doorbell-nostr.md).

A client rings on, and listens on, every doorbell transport it has. Two peers meet through the doorbell when they have at least one transport in common. Both use the room's one relay deployment (core §13); choosing among several relays is configuration today and is left to a later document.

## 8. The schedule as fallback

The presence schedule always runs (presence-schedule.md §3). A peer starts waiting on it whenever it starts wanting, as it would without the doorbell.

A listener MAY raise its maximum level from its normal maximum (default 5) to `fallback_level` (default 6, every 32 minutes; at most 6, presence-schedule.md §3) while both hold:

1. at least one of its doorbell subscriptions is healthy (§6.8), and
2. it knows that the other peer rings, for example because both run the same application.

While either does not hold, it MUST keep the slots of its normal maximum level. Since `slots(6) ⊂ slots(5)` (presence-schedule.md §2), this only adds windows: when a listener's doorbell becomes unhealthy, it attends the slots of level 5 again from the next one.

The schedule's meeting guarantee then holds at the listener's maximum level (presence-schedule.md §4): whatever happens to rings, a peer that arrives while the other waits meets it within `30 · 2^L` seconds, where `L` is the waiting peer's level at that moment. The doorbell can only shorten that.

**The doorbell alone.** A listener MAY instead run without the schedule, on the signaller only for attempts and contact, when its application accepts that a ring lost for good is a meeting lost: the other peer's own schedule rings it at each window up to level 3 (§6.3), and after that nothing brings the two together until the next ring. This is for a machine that waits for a page to ring it and must cost the signaller nothing while it waits; the default is the schedule as above. A peer that does not ring cannot reach such a listener at all (§11).

**Back to the schedule.** A listener that runs the doorbell alone MUST return to the presence schedule when none of its doorbell subscriptions has been healthy (§6.8) for `doorbell_down` (5 minutes), whatever the reason: the transport unreachable, its subscriptions refused, the relay over its allowance (doorbell-relay.md §4.5). It then attends the slots of `fallback_level` (its slowest level, every 32 minutes by default) from the next one, without climbing from level 0, and keeps listening and ringing as before. Once a subscription is healthy again, it returns to the doorbell alone. A long doorbell outage therefore costs the listener the schedule's slowest level (45 signaller connections a day at level 6) instead of every meeting. A deployment that does not serve the doorbell at all sends the listener back at once and for good, at its normal maximum level (doorbell-relay.md §4.5).

## 9. Timers and defaults

| Name | Default | Rule | Why |
|---|---|---|---|
| `T`, ring tolerance | 30 s | MUST NOT exceed 60 s | The core's timestamp window (core §9). Clocks are assumed within a few seconds. |
| `M`, replay memory | 120 s | MUST be at least `2T` | §5.4. |
| replay memory size | 64 per sender role | at least 8 | §5.4. |
| ring spacing | 1 s | `created_at` strictly increasing: MUST | §5.2. |
| `ring_retry` | 2 s | 1 to 5 s | The model: with half the rings lost, the 95th percentile falls from 3.0 to 1.8 minutes (§12). |
| rings per transport per attempt | 2 | MUST NOT exceed 2 | A ringer that is present needs no more: a second ring covers one lost (§6.3), and a third would only load the transport. |
| `ring_levels` | 3 | 0 to the normal maximum | The model, four seeds of 100 000 arrivals: for two pages with the doorbell down 5 % of the time, ringing only on arrival leaves a 95th percentile of 65 to 89 s; ringing on the first windows too, 22 to 33 s. For a machine and a page the difference is within the noise. Costs at most 8 rings in the first quarter-hour of a wait, none afterwards. |
| `attempt` | 30 s | at least 30 s | One connection at the core's minimum age (core §15). |
| `quiet_min`, `quiet_max` | 30 s, 15 min | | §6.6. |
| `linger` | 10 s | | §6.2. |
| heartbeat, `unwell_after` | 10 s, 25 s | | §6.7. The model: listening when unwell instead of failed takes the restart race's 95th percentile from 37 s to 4 s (§12). |
| `keepalive`, `keepalive_timeout` | 30 s, 10 s | `keepalive` at least 15 s (binding-https-ws.md §5) | Proxies commonly close idle connections after 60 to 100 s (not measured here); a dead subscription is found within 40 s. |
| reconnect backoff | 1 s doubling to 60 s, ×0.8 to 1.2 | | §6.8. |
| `renew_ahead` | 30 s | | §6.8. |
| `subscribe_timeout` | 30 s | | §6.8: a subscription the transport has not confirmed within this long has failed, and is retried after the backoff. |
| `fallback_level` | 6 (32 min) | at most 6 | §8. The model: a waiting peer's signaller connections fall from 90 to 45 a day; the longest wait when every ring is lost is 32 minutes. Level 7 would halve the cost again but double that wait, and needs a change to the presence schedule. |
| `doorbell_down` | 5 min | | §8: how long a listener on the doorbell alone waits without a healthy subscription before it returns to the schedule. Long enough to ride out a renewal or a reconnect backoff (at most 60 s, §6.8); short enough that a peer arriving during an outage is met within about 40 minutes (5 minutes, then at most 32). |
| frame bound before parsing | 64 bytes (a `Ring`) | transports with their own framing state theirs | §5.3. |
| Listen age (relay) | 4 h | doorbell-relay.md §5 | |

## 10. Readiness

A review of an earlier design asked clients to wait up to 2 seconds for their doorbell subscriptions before trying the signaller. This document does not: the signaller attempt starts at once (§6.3). A client's own doorbell subscription is for hearing the other peer, not for being heard; and ringing needs a transport that can publish, not a subscription. On transports where publishing needs an open connection (doorbell-nostr.md), the client rings on each as it becomes ready, within its attempt, and at most twice (§6.3).

## 11. Interoperability

Two clients meet through the doorbell when they share:

1. the room: its reference and `signaling_secret`, hence `master` (core §10.2), and its roles (§3);
2. this document's version (the `Ring` version, §5.1);
3. at least one doorbell transport (§7): the room's relay deployment (core §13), or, later, a Nostr pool (doorbell-nostr.md);
4. clocks within `T` of each other (30 s), and within 10 s for the schedule (presence-schedule.md §4).

With a client that does not follow this document:

- **It never rings.** The listener's schedule meets it within the listener's period. That is why a listener raises its cap only when it knows the other peer rings (§8): otherwise a newcomer could wait 32 minutes instead of 16.
- **It never rings, and the listener runs the doorbell alone (§8).** They never meet. A listener runs the doorbell alone only when it knows every peer that may come rings.
- **It never listens.** Rings are lost; the ringer's own schedule (from level 0) meets the other's schedule as without the doorbell.
- **It sends a later `Ring` version.** The ring is dropped at check 2 (§5.3), and the schedule meets it.

## 12. What it achieves

`cargo run --release -p siggy-rendezvous-model` (dev/model) prints the table below: 100 000 arrivals per row. The wait is the time from the second peer's arrival to first contact (case C: from the restarted peer's return). The cost is that of one peer waiting at rest, per day: signaller connections, doorbell connections and keepalive pings. The model is arithmetic over who is connected when, not the protocol code. Its latencies: a signaller connection 0.5 to 2 s to `Subscribed`, a ring 0.3 to 1.5 s to leave the ringer, 0.05 to 0.3 s to reach the listener.

- **baseline:** the presence schedule as specified, with the arrivals of presence-schedule.md §5 (gaps log-uniform from 10 s to 3 days, maximum levels drawn from 3 to 6).
- **A:** an always-on machine that has waited for 1 hour to 3 days, and a page that turns up.
- **B:** two pages opened 1 to 12 hours apart, both still running; their sockets die four times as often (sleep, a change of network).
- **C:** two always-on machines that were connected; one restarts (half within 5 to 30 s, half within 1 to 10 minutes). The other sees the connection unwell 5 to 15 s after, and failed 20 to 40 s after that (inferred, not measured).
- **Faults:** "10% lost" loses each ring independently; "down 5%" takes the doorbell transport down 5 % of the time in outages of 30 minutes on average, and kills a listening socket silently 4 times a day (16 for pages).

| case           | configuration                          |    median |       p95 |     worst | > bound |  signaller | doorbell |   pings |
|----------------|----------------------------------------|-----------|-----------|-----------|---------|------------|----------|---------|
| baseline       | schedule alone (reconstructed)         |    79.5 s |  16.4 min |  31.7 min |       0 |       90.0 |      0.0 |       0 |
| A machine+page | schedule alone, cap 5                  |   7.6 min |  14.8 min |  15.7 min |       0 |       90.0 |      0.0 |       0 |
| A machine+page | doorbell, cap 5                        |     2.3 s |     3.2 s |     3.8 s |       0 |       90.0 |      6.0 |    2880 |
| A machine+page | doorbell, cap 6                        |     2.3 s |     3.2 s |     3.8 s |       0 |       45.0 |      6.0 |    2880 |
| A machine+page | doorbell, cap 7                        |     2.3 s |     3.2 s |     3.8 s |       0 |       22.5 |      6.0 |    2880 |
| A machine+page | cap 6, 10% rings lost                  |     2.4 s |     4.3 s |   4.8 min |       0 |       45.0 |      6.0 |    2880 |
| A machine+page | cap 6, 50% lost                        |     3.3 s |   1.9 min |  31.3 min |       0 |       45.0 |      6.0 |    2880 |
| A machine+page | cap 6, 50% lost, no retry              |     3.3 s |   3.0 min |  31.6 min |       0 |       45.0 |      6.0 |    2880 |
| A machine+page | cap 6, down 5%, sockets die            |     2.3 s |     5.1 s |  31.5 min |       0 |       47.3 |     12.3 |    2880 |
| A machine+page | cap 6, down 5%, ring on arrival only   |     2.4 s |    17.2 s |  31.6 min |       0 |       47.3 |     12.3 |    2880 |
| A machine+page | cap 6, 10% lost, down 5%               |     2.4 s |    27.2 s |  31.6 min |       0 |       47.3 |     12.3 |    2880 |
| A machine+page | cap 7, 10% lost, down 5%               |     2.4 s |    29.3 s |  63.0 min |       0 |       26.0 |     12.3 |    2880 |
| B two pages    | schedule alone, cap 5                  |   7.6 min |  14.8 min |  15.7 min |       0 |       90.0 |      0.0 |       0 |
| B two pages    | doorbell, cap 5                        |     2.3 s |     3.2 s |     3.8 s |       0 |       90.0 |      6.0 |    2880 |
| B two pages    | doorbell, cap 6                        |     2.3 s |     3.2 s |     3.8 s |       0 |       45.0 |      6.0 |    2880 |
| B two pages    | doorbell, cap 7                        |     2.3 s |     3.2 s |     3.8 s |       0 |       22.5 |      6.0 |    2880 |
| B two pages    | cap 6, 10% rings lost                  |     2.4 s |     4.3 s |   2.5 min |       0 |       45.0 |      6.0 |    2880 |
| B two pages    | cap 6, 50% lost                        |     3.3 s |   1.8 min |  31.5 min |       0 |       45.0 |      6.0 |    2880 |
| B two pages    | cap 6, 50% lost, no retry              |     3.3 s |   3.0 min |  31.5 min |       0 |       45.0 |      6.0 |    2880 |
| B two pages    | cap 6, down 5%, sockets die            |     2.3 s |    31.2 s |  31.6 min |       0 |       47.5 |     24.3 |    2880 |
| B two pages    | cap 6, down 5%, ring on arrival only   |     2.4 s |    84.4 s |  31.6 min |       0 |       47.5 |     24.3 |    2880 |
| B two pages    | cap 6, 10% lost, down 5%               |     2.4 s |    33.6 s |  31.5 min |       0 |       47.5 |     24.3 |    2880 |
| B two pages    | cap 7, 10% lost, down 5%               |     2.4 s |    34.8 s |  63.5 min |       0 |       26.2 |     24.3 |    2880 |
| C restart      | schedule alone, cap 5                  |    24.4 s |   2.6 min |   3.7 min |       0 |       90.0 |      0.0 |       0 |
| C restart      | doorbell, listen when unwell           |     1.8 s |     4.2 s |    11.9 s |       0 |       45.0 |      6.0 |    2880 |
| C restart      | doorbell, listen when failed           |     3.5 s |    36.7 s |    52.3 s |       0 |       45.0 |      6.0 |    2880 |
| C restart      | unwell, 10% lost, down 5%              |     1.8 s |     6.0 s |   3.7 min |       0 |       47.3 |     12.3 |    2880 |

The rows show:

- With the doorbell working, a newcomer meets a waiting peer in about 2.3 s (95th percentile 3.2 s), against 7.6 minutes on the schedule alone, and the waiting peer opens half as many signaller connections.
- The worst case is set by the fallback cap: about 31 minutes at level 6, 63 at level 7. No row exceeds the schedule's bound ("> bound" counts trials that did).
- The 95th percentile under outages depends on how close the outage share is to 5 %: across seeds it moves between a few seconds and a minute. The median does not move.

The bounds that the model's tests hold (dev/model/tests/bounds.rs):

1. With the transport delivering and the listener live, contact follows the second arrival within 5 s at the 95th percentile and 10 s at worst.
2. Whatever the doorbell does, including every ring lost, no wait exceeds the schedule's bound at the listener's maximum level (§8).
3. With one ring in ten lost and the transport down 5 % of the time, the median stays under 5 s and the 95th percentile under 3 minutes.
4. A peer that listens when its connection looks unwell finds a restarted peer within 10 s at the 95th percentile.
5. At the defaults, a waiting peer at rest opens 45 signaller connections and 6 doorbell connections a day when nothing fails, and at most 50 and 15 with the faults above.

## 13. Privacy

What each party learns, beyond what the core's signaling already shows (core §19):

- **The other peer** learns when this peer wanted contact. Nothing else: a ring has no payload.
- **A doorbell transport's operator** learns that someone waits, from which address, and for how long; and when someone rings. What it can tie that to depends on the transport:
  - the relay's doorbell authenticates with the room's credential, so its operator sees the room and the peer for the whole wait: the schedule's periodic windows ([threat model](../docs/security/threat-model-standalone.md) T-57) become one continuous presence. doorbell-relay.md §10 says what is and is not done about it;
  - a rotating transport sees a key that changes every epoch and differs per transport (doorbell-nostr.md). Cooperating operators can still link peers by address and timing.
- **A network observer** sees a long-lived connection to each doorbell transport with a keepalive every 30 s, and short requests when someone rings. This is less periodic than the schedule's windows, whose rhythm identified a waiting device.

The ring's tag reveals nothing about the room to anyone without `master`. `created_at` is the time of sending, which the transport sees anyway.

## 14. Security considerations

- **Forged rings.** Making a valid ring needs `K_ring` of the sender's role, which comes from `signaling_secret`. A doorbell transport, the relay operator included, cannot forge one. Whoever holds `signaling_secret` can: the two peers, who can also signal, so a ring gives them nothing new.
- **No forward secrecy.** Ring keys come from `master` (§4), not from the ephemeral keys of a session (core §10.1). Whoever learns `signaling_secret`, even later, can forge rings for the room until it is replaced, and can check which recorded rings were genuine, learning when each peer wanted contact. Rings carry nothing else; the signaling itself keeps the forward secrecy of core §18.
- **Replayed rings.** A transport can deliver a recorded ring again. Within `T` the replay memory drops it (§5.4); after `T` check 4 drops it. A transport that replays a ring to a listener that never received the original makes it start one attempt, as the original would have.
- **Poisoning the replay memory.** A ring's identity is predictable (`created_at` is the time), so a transport could send a ring with a future `created_at` and a wrong tag to block the real one. Inserting only after the tag verified (§5.3, check 7) prevents this. A receiver MAY read the memory before verifying the tag (check 5), to save work on copies; it MUST NOT write it before.
- **A transport that drops rings,** or a transport that is down, costs time, never contact: the schedule still bounds the wait (§8).
- **A transport that floods.** Every delivered ring costs the receiver at most a size check, a decode, a comparison and one HMAC, in that order (§5.3). Pacing (§6.6) bounds the signaller attempts that valid but useless rings can cause, and the replay memory's floor bounds its size.
- **Timing.** Tags are compared in constant time.
- **Key separation.** Doorbell keys are derived with labels of their own (§4.4). A ring key never signs, encrypts or authenticates anything but a ring.
- **What waiting exposes.** §13.

## 15. Test vectors

`vectors/v1/doorbell.json` ([dev/vectors](../dev/vectors/src/doorbell.rs)):

- `keys`: per room, `master`, both ring keys, and for doorbell-nostr.md the rank key and the epoch offset with the bytes it comes from;
- `ring`: rings of both roles at several times, with the tag input, the tag and the encoded ring, including one past `2^32`;
- `ring_invalid`: encodings a receiver MUST reject at check 2, each with its reason;
- `ring_check`: rings, a receiver's role and its clock, and the first check (§5.3, 1 to 6) that fails, or `accept`;
- for doorbell-nostr.md: `epoch` (epochs around a boundary), `rank` (a pool ranked in two epochs, and with one address more: the others keep their order) and `transport_seed` (seeds per role, epoch and address);
- `channel`: the relay's doorbell channels (doorbell-relay.md §3).

Where this text and the vectors disagree, the disagreement is a bug to be resolved in this document.
