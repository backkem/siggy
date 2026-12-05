//! The seam between protocols and what carries them (specs/transports.md §6).
//!
//! A [`Transport`] lets a peer subscribe to a channel and publish to the
//! other peer's, holding nothing for later (specs/transports.md §2), and
//! declares what it can do in [`Capabilities`] (§3). The signaller's two
//! bindings are transports through [`SignallerTransport`], which wraps a
//! [`RelayTransport`]; nothing on their wire changes. Doorbell transports
//! implement [`Transport`] directly.
//!
//! The sans-IO machines (`Session`, `siggy_doorbell::Doorbell`) do not call
//! this trait: the driver executes their outputs through it.

use std::fmt;
use std::sync::Arc;

use futures::future::BoxFuture;
use siggy_proto::envelope::MAX_ENVELOPE;
use siggy_proto::{ErrorCode, LogicalRequest, RelayEvent, UnixTime};

use super::{RelayConnection, RelayTransport, TransportError};

/// Which protocols a transport carries (specs/transports.md §3 "protocols").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Protocols {
    /// The signaller (core §12): Connect and Send.
    pub signaller: bool,
    /// The doorbell (specs/doorbell.md): Listen and Ring, or their mapping.
    pub doorbell: bool,
}

/// How long one subscription may be held (specs/transports.md §3 "hold").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Hold {
    /// Granted per subscription by admission: at least `min` seconds; the
    /// subscription's `expires_at` says how long.
    Granted {
        /// The shortest hold the transport grants (core §15: 30 s).
        min: u64,
    },
    /// No stated limit; the service may close at any time.
    Unstated,
}

/// What a protocol asks for when it subscribes (specs/transports.md §6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum HoldRequest {
    /// One attempt: the shortest hold that covers a greeting (core §15).
    Attempt,
    /// As long as the transport grants: a doorbell listener waiting for hours.
    Long,
}

/// Who keeps an idle subscription alive and finds out that it died
/// (specs/transports.md §3 "keepalive").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Keepalive {
    /// WebSocket ping frames from the client, answered by pongs.
    ProtocolPing,
    /// A message the service answers, at most once per `min_interval` seconds
    /// (`{"type":"ping"}` and `{"type":"pong"}`, doorbell-relay.md §7.3).
    AnsweredMessage {
        /// The shortest interval allowed.
        min_interval: u64,
    },
    /// The transport itself (QUIC).
    TransportManaged,
    /// None: subscriptions are short.
    None,
}

/// What holding a subscription costs whoever runs the transport
/// (specs/transports.md §3 "wait cost").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WaitCost {
    /// Each subscription is admitted, and paid for, separately.
    pub per_subscription: bool,
    /// Holding an idle subscription costs by the hour (memory, duration).
    pub per_hour_held: bool,
    /// Each keepalive costs.
    pub per_keepalive: bool,
}

/// What a transport declares (specs/transports.md §3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Capabilities {
    /// The protocols it carries.
    pub protocols: Protocols,
    /// How long a subscription may be held.
    pub hold: Hold,
    /// It confirms when a subscription is active (`Subscribed`).
    pub confirms_subscription: bool,
    /// A publish needs a confirmed subscription on the same connection
    /// (WebTransport Send, Nostr); otherwise it is a request of its own.
    pub publish_needs_subscription: bool,
    /// The largest message it takes, in bytes.
    pub max_payload: u32,
    /// Who keeps an idle subscription alive.
    pub keepalive: Keepalive,
    /// What waiting costs its operator.
    pub wait_cost: WaitCost,
}

impl Capabilities {
    /// A siggy relay's signaller over a binding (specs/transports.md §4):
    /// holds of at least 30 s granted by admission, `Subscribed`, envelopes
    /// up to the maximum size, no keepalive (connections are short), each
    /// connection admitted.
    pub const fn signaller(publish_needs_subscription: bool) -> Capabilities {
        Capabilities {
            protocols: Protocols { signaller: true, doorbell: false },
            hold: Hold::Granted { min: 30 },
            confirms_subscription: true,
            publish_needs_subscription,
            max_payload: MAX_ENVELOPE as u32,
            keepalive: Keepalive::None,
            wait_cost: WaitCost { per_subscription: true, per_hour_held: false, per_keepalive: false },
        }
    }
}

/// What the doorbell asks of a transport that carries rings as they are.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum DoorbellRequest {
    /// Subscribe to the other role's rings.
    Listen,
    /// Publish this ring (its canonical bytes, specs/doorbell.md §5.1).
    Ring(Vec<u8>),
}

/// A request for a transport, in its protocol's own form.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Request {
    /// A signed request of the relay API (core §12.1): Connect, Send.
    Relay(LogicalRequest),
    /// A doorbell request, for transports that need no relay authentication.
    Doorbell(DoorbellRequest),
}

/// What a publish returns.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Receipt {
    /// The relay's `message_id` (core §9), where there is one.
    pub message_id: Option<String>,
}

/// An event on a subscription.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Event {
    /// The subscription is active until `expires_at`.
    Subscribed {
        /// When the transport ends it (seconds).
        expires_at: UnixTime,
    },
    /// A message, byte for byte.
    Delivered(Vec<u8>),
    /// A keepalive was answered.
    KeepaliveAnswered,
    /// The subscription ended with this code (core §12.2).
    Closed(ErrorCode),
}

/// A transport (specs/transports.md §6).
pub trait Transport: Send + Sync + fmt::Debug {
    /// What it declares.
    fn capabilities(&self) -> Capabilities;

    /// Subscribes, asking for a hold. Resolves once the transport accepted
    /// the request; the subscription then yields `Subscribed` and the rest.
    fn subscribe(&self, request: Request, hold: HoldRequest) -> BoxFuture<'_, Result<Box<dyn Subscription>, TransportError>>;

    /// Publishes without a subscription. Transports whose publish needs one
    /// (`publish_needs_subscription`) refuse with `TransportError::Protocol`.
    fn publish(&self, request: Request) -> BoxFuture<'static, Result<Receipt, TransportError>>;
}

/// An established subscription.
pub trait Subscription: Send + fmt::Debug {
    /// The next event; `None` when it ended without a code. Cancel-safe.
    fn next_event(&mut self) -> BoxFuture<'_, Option<Event>>;

    /// Publishes on this subscription's connection. The future does not
    /// borrow the subscription, so publishes run beside `next_event`.
    fn publish(&self, request: Request) -> BoxFuture<'static, Result<Receipt, TransportError>>;

    /// Sends a keepalive; the answer arrives as [`Event::KeepaliveAnswered`].
    fn keepalive(&mut self) -> BoxFuture<'_, Result<(), TransportError>>;

    /// Closes it normally.
    fn close(&mut self) -> BoxFuture<'_, ()>;
}

fn not_carried() -> TransportError {
    TransportError::Protocol("this transport does not carry that request".into())
}

/// The signaller over a [`RelayTransport`] (a binding): Connect is
/// [`Transport::subscribe`], Send is [`Subscription::publish`] on the newest
/// connection. The wire is the binding's, unchanged.
#[derive(Clone, Debug)]
pub struct SignallerTransport {
    inner: Arc<dyn RelayTransport>,
}

impl SignallerTransport {
    /// Wraps a binding's transport.
    pub fn new(inner: Arc<dyn RelayTransport>) -> Self {
        SignallerTransport { inner }
    }

    /// The binding's transport, for what the seam does not carry (`Info`).
    pub fn relay(&self) -> &Arc<dyn RelayTransport> {
        &self.inner
    }
}

impl Transport for SignallerTransport {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn subscribe(&self, request: Request, _hold: HoldRequest) -> BoxFuture<'_, Result<Box<dyn Subscription>, TransportError>> {
        // The hold of a Connect is decided by admission (core §15); a
        // longer one is asked for through the admission strategy, not here.
        match request {
            Request::Relay(req) => Box::pin(async move {
                let conn = self.inner.connect(req).await?;
                Ok(Box::new(SignallerSubscription { conn }) as Box<dyn Subscription>)
            }),
            Request::Doorbell(_) => Box::pin(async { Err(not_carried()) }),
        }
    }

    fn publish(&self, _request: Request) -> BoxFuture<'static, Result<Receipt, TransportError>> {
        // Send rides on a Connect (the driver always has one when it sends).
        Box::pin(async { Err(not_carried()) })
    }
}

/// A Connect, as a [`Subscription`].
#[derive(Debug)]
pub struct SignallerSubscription {
    conn: Box<dyn RelayConnection>,
}

impl Subscription for SignallerSubscription {
    fn next_event(&mut self) -> BoxFuture<'_, Option<Event>> {
        let next = self.conn.next_event();
        Box::pin(async move {
            match next.await? {
                RelayEvent::Subscribed { expires_at } => Some(Event::Subscribed { expires_at }),
                RelayEvent::Deliver(env) => Some(Event::Delivered(env)),
                RelayEvent::Closing(code) => Some(Event::Closed(code)),
            }
        })
    }

    fn publish(&self, request: Request) -> BoxFuture<'static, Result<Receipt, TransportError>> {
        match request {
            Request::Relay(req) => {
                let send = self.conn.send(req);
                Box::pin(async move { send.await.map(|id| Receipt { message_id: Some(id) }) })
            }
            Request::Doorbell(_) => Box::pin(async { Err(not_carried()) }),
        }
    }

    fn keepalive(&mut self) -> BoxFuture<'_, Result<(), TransportError>> {
        // A Connect needs none (specs/transports.md §4).
        Box::pin(async { Ok(()) })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        self.conn.close()
    }
}
