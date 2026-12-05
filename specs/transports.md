# siggy: transports

- **Extends:** siggy core protocol v1 ([spec.md](../spec.md)), §12
- **Kind:** architecture: the seam between protocols and what carries them
- **Status:** complete. Describes the two existing bindings without changing their wire. The trait of §6 is built in `siggy-client` (`transport::seam`), and its TypeScript counterpart in `@siggy/client` (`transport/seam.ts`).

siggy has two **protocols**:

- the **signaller** (the core protocol: signed requests, sealed envelopes, greeting, negotiation and handover, core §6 to §14);
- the **doorbell** ([doorbell.md](doorbell.md): a ring with no payload that tells a waiting peer to come to the signaller now).

Neither protocol depends on what carries it. A **transport** carries a protocol's messages between the two peers of a room. This document says what a transport is, what it declares, and how the transports that exist today are described in those terms. Nothing here changes a byte on any wire.

A transport carries signaling or rings between peers, before they are connected. The **peer connection** (today a WebRTC data channel, core §14; other carriers may follow) is not a transport in this sense: what carries the peers' traffic after handover does not change either protocol.

## 1. Terms

| Term | Meaning |
|---|---|
| **protocol** | The signaller or the doorbell: the messages, their bytes and the rules for sending them. |
| **transport** | A service and the way to reach it that lets a peer **subscribe** to a channel and lets the other peer **publish** to it. Examples: a siggy relay reached through its HTTPS + WebSocket binding; the same relay's doorbell ([doorbell-relay.md](doorbell-relay.md)); a pool of Nostr relays ([doorbell-nostr.md](doorbell-nostr.md)); a simulated network in tests. |
| **binding** | The bytes of one transport's wire: paths, frames, status codes (core §12.4, `binding-*.md`). One relay deployment can serve several bindings (core §13). |
| **host** | Where a relay runs, and what that costs (`host-*.md`). |
| **subscription** | A peer's standing request to receive what is published to one channel, held on one connection. |
| **hold** | How long a transport lets one subscription stand before the peer must renew it. |

## 2. What a transport is

Every transport, whatever it carries, has these properties. A protocol may rely on them and on nothing more.

1. **Subscribe.** A peer asks to receive one channel. The channel is chosen by the transport from the peer's authenticated identity, or derived by both peers from shared secrets; never named by a party that should not know it (core §8: clients never learn the relay's channel names).
2. **Publish.** A peer sends one message to the other peer's channel.
3. **Nothing buffered.** A message published while nobody is subscribed is lost. A transport keeps no message for later delivery. This is what keeps the relay free of memory (core §1); a transport that does store messages, for example a Nostr relay keeping regular events, is used as if it did not (doorbell-nostr.md).
4. **At most once, best effort.** A message reaches each subscriber that was subscribed when it was published, at most once per subscription, unless a connection ends first. Order is not guaranteed across subscriptions. Protocols suppress duplicates themselves (core §9, doorbell.md §5.4).
5. **A subscription ends.** At its hold, when the network fails, or when the transport closes it. The peer learns of the end, sooner or later (§3, keepalive).

## 3. What a transport declares

A transport declares the following, so that a protocol can choose what to ask for. Values come from the binding, the host and the admission that admitted the subscription; where they vary per relay, the relay states them (core §12.3 `Info`, doorbell-relay.md §6 `DoorbellInfo`). Forward compatibility: every declaration is meant to be something a deployment can publish about itself; today `Info` and `DoorbellInfo` carry some of them (`protocols`, connection ages, payload limits, admission offers).

| Declaration | Question it answers |
|---|---|
| **protocols** | Which protocols it carries: signaller, doorbell, or both. |
| **hold** | How long one subscription may be held, and whether the peer can ask for a long hold. Some transports grant a hold per admission (core §15), some have no stated limit. |
| **confirms subscription** | Whether it tells the subscriber when the subscription is active (core §12.1 `Subscribed`). A protocol that must not miss a message waits for that confirmation before asking the other peer to publish. |
| **publish path** | Whether a peer can publish without holding a subscription (a separate request), or only on an open connection. A protocol that publishes on arrival needs to know whether it must connect first. |
| **payload** | The largest message it takes, and whether it inspects messages (core §11.6). |
| **keepalive** | Who can keep an idle connection alive and detect that it died: the client with protocol-level pings, the client with application-level messages that the service answers, the service, or the transport itself (QUIC). Browsers cannot send WebSocket ping frames; they can send messages. |
| **wait cost** | What holding a subscription costs the operator: per connection admitted, per hour held, per keepalive, per message. A protocol that waits for hours asks only transports whose waiting is cheap. |
| **visibility** | What the operator and a network observer learn: room identity, peer identity, addresses, timing (core §19). |
| **authentication** | Who may publish to a channel, and who verifies it: the relay, from the room security scheme (core §3); or the receiving peer, from the message itself (doorbell.md §5). |

## 4. The signaller's bindings, as transports

Both bindings of the core carry the signaller. Neither changes here.

| Declaration | HTTPS + WebSocket ([binding-https-ws.md](binding-https-ws.md)) | WebTransport ([binding-webtransport.md](binding-webtransport.md)) |
|---|---|---|
| protocols | signaller | signaller |
| subscribe | Connect: a WebSocket to `/v1/r/{scheme}/connect` | Connect: a session to `/v1/r/{scheme}/connect`, authenticated on its first stream |
| publish path | Send: a separate `POST` to `/v1/r/{scheme}/send`; no subscription needed | Send: a stream on the peer's own Connect session; a subscription is needed |
| confirms subscription | yes: the `subscribed` text frame | yes: the `Subscribed` frame |
| hold | the connection age of the admitting offer: 60 s by default, at least 30 s, longer for paid admission (core §15); renewed by rollover (core §13.4) | the same |
| payload | one envelope: 144 to 49 152 bytes of ciphertext, checked by the relay (core §11.6) | the same |
| keepalive | the client MAY send `{"type":"ping"}` at most every 15 s; the relay does not answer it. A connection lasts a minute: none is needed | QUIC's own idle handling; none is needed |
| wait cost | each connection admitted separately; on Cloudflare one Worker request and one Durable Object request per Connect and per Send (host-cloudflare.md §5) | standalone only: memory per session, counted per source |
| visibility | core §19 | core §19 |
| authentication | the relay, by the room security scheme, per request | the same, per request |

The signaller's connections are short by design (core §15): a connection covers a greeting and a negotiation, not a wait. A peer that waits uses the presence schedule ([presence-schedule.md](presence-schedule.md)), and with the doorbell it waits on a transport made for waiting.

## 5. The doorbell's transports

| Declaration | The relay's doorbell ([doorbell-relay.md](doorbell-relay.md)) | Nostr relays ([doorbell-nostr.md](doorbell-nostr.md), outline) |
|---|---|---|
| protocols | doorbell | doorbell only (no signaling over Nostr, doorbell-nostr.md) |
| subscribe | Listen: a WebSocket to `/v1/r/{scheme}/listen` | a `REQ` for the other role's key, on a socket to each relay of the pool |
| publish path | Ring: a separate `POST`; no subscription needed | an `EVENT` on an open socket; a socket is needed |
| confirms subscription | yes: `subscribed` | `EOSE`, for relays that send it |
| hold | the Listen age: hours (doorbell-relay.md §5), asked for by the client and granted by admission | no stated limit; relays close idle sockets at their own discretion |
| payload | one `Ring`: 25 bytes (doorbell.md §5.1) | one signed event with empty content |
| keepalive | native clients: WebSocket ping frames; browsers: `{"type":"ping"}`, which the relay answers with `{"type":"pong"}` (doorbell-relay.md §7.3) | WebSocket ping frames where the platform allows; otherwise reconnect |
| wait cost | one Listen connection per hold; on Cloudflare a hibernated socket bills no duration (doorbell-relay.md §8.1) | nothing for siggy's operator; the volunteer relay bears it |
| visibility | the relay operator sees who waits, from where, for as long as they wait (doorbell-relay.md §10) | each relay sees a key that changes every epoch, and addresses |
| authentication | the relay, by the room security scheme; the receiving peer, by the ring's tag | the relay and the receiving peer, by the event's BIP-340 signature |

## 6. The trait, for the code (sketch)

The client's transports are behind one trait, with the declarations of §3 as data (`siggy-client`, `transport::seam`). The protocol machines stay sans-IO: the signaller's `Session` and the doorbell's machine (`siggy-doorbell`) take time and events in and emit commands, and the driver executes the commands through the trait. The relay's doorbell is a transport of this kind on the client: `transport::ws::WsDoorbell` (`ClientBuilder::doorbell_on_relay`). What was built differs from the sketch below in three places: a request is a `Request` (`Relay(LogicalRequest)`, or a `Doorbell` request for transports that need no relay authentication) rather than a type per protocol; the doorbell's `Command` lives in `siggy-doorbell`, and the session keeps its own `Output`, the driver mapping both onto the trait; capabilities carry no visibility or authentication field yet, as nothing reads them.

The browser SDK (`@siggy/client`) keeps the same seam in TypeScript's habits. The declarations of §3 are `Capabilities` in `transport/seam.ts`. The signaller's transports stay the `RelayTransport`s they were; the doorbell's are `DoorbellTransport`s, whose `listen` takes a callback for its events (`subscribed`, `delivered`, `keepaliveAnswered`, `closed`) instead of a stream to poll, and whose `ring` is a request of its own. The relay's doorbell is `RelayDoorbell` (`transport/relay-doorbell.ts`), with the browser's answered keepalive (`{"type":"ping"}`, doorbell-relay.md §7.3). The doorbell machine (`doorbell/machine.ts`) is the Rust machine's rules, written again from the same specification and checked by the same vectors; the driver (`session/driver.ts`) executes its commands through the seam and owns the presence schedule, so the doorbell's attempts and maximum level go to the driver rather than to the session.

```rust
/// What a transport declares (specs/transports.md §3).
#[non_exhaustive]
pub struct Capabilities {
    pub protocols: Protocols,               // signaller, doorbell, or both
    pub hold: Hold,
    pub confirms_subscription: bool,
    pub publish_needs_subscription: bool,   // WebTransport Send, Nostr EVENT
    pub max_payload: u32,                   // bytes
    pub keepalive: Keepalive,
    pub wait_cost: WaitCost,
}

#[non_exhaustive]
pub enum Hold {
    /// Granted per subscription by admission, between these bounds (seconds).
    Granted { min: u64, max: u64 },
    /// No stated limit; the service may close at any time.
    Unstated,
}

/// What a protocol asks for when it subscribes. A long hold is a request:
/// the transport answers with the `expires_at` it granted.
#[non_exhaustive]
pub enum HoldRequest {
    /// One attempt: the shortest hold that covers a greeting (core §15).
    Attempt,
    /// As long as the transport grants: a doorbell listener waiting for hours.
    Long,
}

#[non_exhaustive]
pub enum Keepalive {
    ProtocolPing,                        // WebSocket ping frames (native clients)
    AnsweredMessage { min_interval: u64 }, // `{"type":"ping"}` answered by `{"type":"pong"}`
    TransportManaged,                    // QUIC
    None,                                // short connections need none
}

/// The I/O side, implemented per binding and platform. Futures, so that the
/// native, browser and simulated drivers can each run it on their own runtime.
pub trait Transport {
    fn capabilities(&self) -> &Capabilities;
    fn subscribe(&self, request: Subscribe) -> BoxFuture<'_, Result<Box<dyn Subscription>, TransportError>>;
    /// A publish that needs no subscription (`publish_needs_subscription == false`).
    fn publish(&self, request: Publish) -> BoxFuture<'static, Result<Receipt, TransportError>>;
}

pub trait Subscription {
    /// `Subscribed { expires_at }` once, then `Delivered(bytes)`s, `KeepaliveAnswered`s,
    /// and at most one `Closed(code)`.
    fn next_event(&mut self) -> BoxFuture<'_, Option<TransportEvent>>;
    /// A publish on this subscription's connection, where the transport needs one.
    fn publish(&self, request: Publish) -> BoxFuture<'static, Result<Receipt, TransportError>>;
    fn keepalive(&mut self) -> BoxFuture<'_, Result<(), TransportError>>;
    fn close(&mut self) -> BoxFuture<'_, ()>;
}

/// What the sans-IO machines emit; the driver maps each onto the trait.
#[non_exhaustive]
pub enum Command {
    Subscribe { transport: TransportId, request: Subscribe, hold: HoldRequest },
    Publish { transport: TransportId, request: Publish },
    Keepalive { subscription: SubscriptionId },
    Close { subscription: SubscriptionId },
    /// The doorbell's output to the signaller: start an attempt now.
    AttemptNow { reason: AttemptReason },
}
```

Today's `RelayTransport` and `RelayConnection` (crates/client `transport`) are this trait for the signaller with `Hold::Granted`, `HoldRequest::Attempt` and `Keepalive::None`. `Subscribe` and `Publish` carry the protocol's own request values (`LogicalRequest` for the signaller and the relay's doorbell), so that the binding codecs stay where they are (docs/implementation.md §4).

## 7. Adding a transport

A document that specifies a new transport for a protocol states, for that protocol:

1. every declaration of §3, with values;
2. how subscribe and publish map to its wire, and what confirms a subscription;
3. how a waiting peer keeps a subscription alive and detects that it died;
4. what it costs whoever operates it while a peer waits;
5. what its operator and a network observer learn;
6. what a peer must check on a delivered message that the transport does not check.
