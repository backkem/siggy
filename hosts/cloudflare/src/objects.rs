//! The channel objects (host-cloudflare.md §3.2, §3.3;
//! specs/doorbell-relay.md §8.1): one Durable Object per channel, holding
//! that channel's WebSockets through the hibernation interface.
//!
//! Two classes, one per kind of channel:
//!
//! - [`SignalChannel`], named `base64url(channel_id)`: Connect sockets and
//!   envelopes. A client's `{"type":"ping"}` stays unanswered
//!   (binding-https-ws.md §5).
//! - [`DoorbellChannel`], named `base64url(doorbell_id)`: Listen sockets and
//!   rings. The platform answers `{"type":"ping"}` with `{"type":"pong"}`
//!   without waking the object (`setWebSocketAutoResponse`), and the object
//!   counts the rings of its one room and sender role.
//!
//! An automatic response belongs to the whole object, so a class that
//! served both kinds would answer pings on Connect too, or have to remember
//! across hibernation which kind it is.
//!
//! Each socket's `expires_at` and its ping budget are its attachment
//! ([`Attachment`]); one alarm, at the earliest `expires_at`, closes
//! expired sockets with `session_expired`. No timers, no
//! storage written: the platform keeps the sockets, their attachments and
//! the alarm while the object hibernates.

use std::cell::{Cell, RefCell};

use siggy_binding::wspost::{self, ControlFrame, ListenFrame};
use siggy_proto::ErrorCode;
use worker::js_sys::Date as JsDate;
use worker::wasm_bindgen::JsValue;
use worker::{
    Date, DurableObject, Env, Method, Request, Response, Result, ScheduledTime, State, WebSocket, WebSocketIncomingMessage, WebSocketPair,
    WebSocketRequestResponsePair, console_error, console_log, durable_object,
};

use crate::channel::{Attachment, Recent, Repeat, Requests, RingWindow, alarm_at, expired, internal};
use crate::config::{HostConfig, LOG_OBJECT_EVENTS};

/// What differs between the two kinds of channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Signal,
    Doorbell,
}

/// The behavior both classes share.
struct Channel {
    state: State,
    kind: Kind,
    /// Simultaneous sockets allowed (exact: the platform's own list).
    limit: usize,
    /// Rings per minute (doorbell only; 0 for none).
    ring_rate: u32,
    /// Best-effort duplicate suppression (core §9), lost on hibernation.
    recent: RefCell<Recent>,
    /// The subscribing requests of the last `W + F` seconds (core §9), lost on
    /// hibernation (best effort, host-cloudflare.md §3.2).
    requests: RefCell<Requests>,
    /// The rings of the last minute, lost on hibernation (best effort,
    /// specs/doorbell-relay.md §9).
    rings: RefCell<RingWindow>,
    /// Whether to log the object's events ([`LOG_OBJECT_EVENTS`]).
    log: bool,
    /// The alarm as last set by this instance, in milliseconds.
    alarm: Cell<Option<u64>>,
}

fn now_ms() -> u64 {
    Date::now().as_millis()
}

fn close(ws: &WebSocket, code: ErrorCode) {
    let _ = ws.close(Some(code.close_code()), Some(code.name()));
}

fn status(code: u16) -> Result<Response> {
    Ok(Response::empty()?.with_status(code))
}

/// A socket's attachment. A socket accepted before the ping budget was
/// kept holds only its `expires_at`, and gets a full budget.
fn attachment(ws: &WebSocket) -> Option<Attachment> {
    match ws.deserialize_attachment::<(u64, u64)>() {
        Ok(Some(pair)) => Some(Attachment::from_pair(pair)),
        _ => ws.deserialize_attachment::<u64>().ok().flatten().map(Attachment::new),
    }
}

/// A request key of exactly 96 hex digits.
fn hex_key(v: &str) -> Option<[u8; 48]> {
    let mut key = [0u8; 48];
    hex::decode_to_slice(v.trim(), &mut key).ok()?;
    Some(key)
}

impl Channel {
    fn new(state: State, env: &Env, kind: Kind) -> Channel {
        let config = HostConfig::from_vars(|name| env.var(name).ok().map(|v| v.to_string())).unwrap_or_else(|e| {
            console_error!("siggy: configuration: {e}; the channel object uses its defaults");
            HostConfig::default()
        });
        let bell = config.doorbell.unwrap_or_default();
        let (limit, ring_rate) = match kind {
            Kind::Signal => (config.connections_per_channel, 0),
            Kind::Doorbell => (bell.listeners_per_channel, bell.rings_per_minute),
        };
        let log = env.var(LOG_OBJECT_EVENTS).is_ok_and(|v| v.to_string() == "on");
        if log {
            console_log!("siggy: {kind:?} object: started, holding {} sockets", state.get_websockets().len());
        }
        Channel {
            state,
            kind,
            limit: limit as usize,
            ring_rate,
            recent: RefCell::default(),
            requests: RefCell::default(),
            rings: RefCell::default(),
            alarm: Cell::new(None),
            log,
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Get, "/subscribe") => self.subscribe(&req).await,
            (Method::Post, "/publish") => self.publish(req).await,
            _ => status(404),
        }
    }

    /// Arms the alarm, then accepts a socket for hibernation, records its
    /// `expires_at` and sends `subscribed` (after the socket is registered,
    /// core §12.1).
    ///
    /// The alarm comes first (security finding #36): when arming fails, the
    /// Worker gets the error and nothing is held. Before, the socket was
    /// accepted first and stayed in the object, counted against its limit,
    /// with no alarm of its own. A step that fails after the accept closes
    /// the socket again. An alarm armed for a socket that is then not held
    /// fires once with nothing to close, as for a client that left early.
    async fn subscribe(&self, req: &Request) -> Result<Response> {
        let Some(expires_at) = req.headers().get(internal::EXPIRES_AT)?.and_then(|v| v.parse::<u64>().ok()) else {
            return status(400);
        };
        if self.state.get_websockets().len() >= self.limit {
            self.note(format_args!("refused a socket: {} held", self.limit));
            return status(internal::STATUS_LIMITED);
        }
        // The repeat check (core §9) last, as relay-core does: a request refused
        // for another reason is not remembered.
        let key = req.headers().get(internal::REPLAY_KEY)?.and_then(|v| hex_key(&v));
        let horizon = req.headers().get(internal::REPLAY_HORIZON)?.and_then(|v| v.parse::<u64>().ok());
        if let (Some(key), Some(horizon)) = (key, horizon) {
            match self.requests.borrow_mut().record(key, now_ms() / 1000, horizon) {
                Ok(()) => {}
                Err(Repeat::Repeated) => {
                    self.note(format_args!("refused a repeated request"));
                    return status(internal::STATUS_REPEATED);
                }
                Err(Repeat::Full) => return status(internal::STATUS_LIMITED),
            }
        }
        self.arm(expires_at.saturating_mul(1000)).await?;
        // No await from here on. While `arm` waited on storage, the object's
        // input gate held every other event back, so the count checked above
        // still holds.
        let pair = WebSocketPair::new()?;
        self.state.accept_web_socket(&pair.server);
        let answer = self.hand_over(req, &pair, expires_at);
        if answer.is_err() {
            close(&pair.server, ErrorCode::Internal);
        }
        answer
    }

    /// The accepted socket's attachment and `subscribed` frame, and the 101
    /// that hands the client's end to the Worker.
    fn hand_over(&self, req: &Request, pair: &WebSocketPair, expires_at: u64) -> Result<Response> {
        pair.server.serialize_attachment(Attachment::new(expires_at).to_pair())?;
        let subscribed = match self.kind {
            Kind::Signal => ControlFrame::Subscribed { expires_at }.to_json(),
            Kind::Doorbell => ListenFrame::Subscribed { expires_at }.to_json(),
        };
        pair.server.send_with_str(subscribed)?;
        self.note(format_args!("subscribed a socket, holding {}", self.state.get_websockets().len()));
        let mut resp = Response::from_websocket(pair.client.clone())?;
        if req.headers().get(internal::SUBPROTOCOL)?.is_some() {
            resp.headers_mut().set(wspost::PROTOCOL_HEADER, wspost::SUBPROTOCOL)?;
        }
        Ok(resp)
    }

    /// Sets the alarm to `at` (milliseconds) unless one is set earlier. A
    /// time past the last one a JavaScript `Date` holds (an operator's very
    /// long age) is taken as that last time, so that arming cannot fail after
    /// the socket was accepted.
    async fn arm(&self, at: u64) -> Result<()> {
        // ECMAScript's time value range: ±8.64e15 ms around the epoch.
        let at = at.min(8_640_000_000_000_000);
        let current = match self.alarm.get() {
            Some(a) => Some(a),
            None => self.state.storage().get_alarm().await?.and_then(|ms| u64::try_from(ms).ok()),
        };
        match current {
            Some(c) if c <= at => self.alarm.set(Some(c)),
            _ => {
                // An absolute time: `set_alarm` reads a bare integer as an offset from now.
                let date = JsDate::new(&JsValue::from_f64(at as f64));
                self.state.storage().set_alarm(ScheduledTime::new(date)).await?;
                self.alarm.set(Some(at));
            }
        }
        Ok(())
    }

    /// Delivers one envelope or ring as a binary frame to every socket that
    /// has not expired, unless it was published in the last minute; a
    /// doorbell first applies its ring rate.
    async fn publish(&self, mut req: Request) -> Result<Response> {
        let Some(message_id) = req.headers().get(internal::MESSAGE_ID)? else {
            return status(400);
        };
        let body = req.bytes().await?;
        let now = now_ms();
        if self.kind == Kind::Doorbell && !self.rings.borrow_mut().admit(now / 1000, self.ring_rate) {
            self.note(format_args!("refused a ring: the ring rate"));
            return status(internal::STATUS_LIMITED);
        }
        if self.recent.borrow_mut().first_time(&message_id, now / 1000) {
            let mut sent = 0;
            for ws in self.state.get_websockets() {
                if attachment(&ws).is_some_and(|a| !expired(a.expires_at, now)) {
                    sent += usize::from(ws.send_with_bytes(&body).is_ok());
                }
            }
            self.note(format_args!("published to {sent} sockets"));
        } else {
            self.note(format_args!("suppressed a duplicate"));
        }
        status(internal::STATUS_PUBLISHED)
    }

    /// Closes the sockets whose time has come with `session_expired`, and
    /// re-arms for the next.
    async fn alarm(&self) -> Result<Response> {
        let now = now_ms();
        self.alarm.set(None);
        let mut remaining = Vec::new();
        let mut closed = 0;
        for ws in self.state.get_websockets() {
            match attachment(&ws) {
                Some(a) if !expired(a.expires_at, now) => remaining.push(a.expires_at),
                _ => {
                    close(&ws, ErrorCode::SessionExpired);
                    closed += 1;
                }
            }
        }
        self.note(format_args!("alarm: closed {closed}, {} left", remaining.len()));
        if let Some(at) = alarm_at(remaining) {
            self.arm(at).await?;
        }
        Response::empty()
    }

    /// Takes one ping from `ws`'s budget and keeps the budget in its
    /// attachment; `false` when the budget is spent, or the attachment
    /// cannot be read or written.
    fn take_ping(&self, ws: &WebSocket) -> bool {
        let Some(mut a) = attachment(ws) else {
            return false;
        };
        a.take_ping(now_ms()) && ws.serialize_attachment(a.to_pair()).is_ok()
    }

    /// Completes a close the client started.
    fn closed(&self, ws: &WebSocket, code: usize) {
        self.note(format_args!("a client closed"));
        let code = u16::try_from(code).ok().filter(|c| *c == 1000 || (3000..=4999).contains(c)).unwrap_or(1000);
        let _ = ws.close(Some(code), Some(""));
    }

    /// Logs one event of this object when [`LOG_OBJECT_EVENTS`] is on: counts
    /// only, never a room, a channel or bytes.
    fn note(&self, what: std::fmt::Arguments<'_>) {
        if self.log {
            console_log!("siggy: {:?} object: {what}", self.kind);
        }
    }

    /// A client frame: a text `{"type":"ping"}` is all a client may send.
    /// On a Listen it is answered here only when the platform's automatic
    /// response did not match it (another spelling of the same JSON).
    ///
    /// Every frame that reaches the object wakes it and is billed as an
    /// incoming message, so pings beyond the socket's budget (a burst of 4,
    /// then one per 15 s, kept in its attachment) close it with
    /// `bad_request`, as binding-https-ws.md §5 allows.
    fn message(&self, ws: &WebSocket, message: WebSocketIncomingMessage) {
        let ping = match &message {
            WebSocketIncomingMessage::String(text) => {
                (self.kind == Kind::Signal || text.len() <= wspost::MAX_LISTEN_CLIENT_FRAME)
                    && matches!(ControlFrame::from_json(text), Ok(ControlFrame::Ping))
            }
            WebSocketIncomingMessage::Binary(_) => false,
        };
        self.note(format_args!("a client frame, {}", if ping { "a ping" } else { "refused" }));
        if ping && !self.take_ping(ws) {
            self.note(format_args!("closed a socket over its ping budget"));
            close(ws, ErrorCode::BadRequest);
            return;
        }
        match (ping, self.kind) {
            (true, Kind::Signal) => {}
            (true, Kind::Doorbell) => {
                if ws.send_with_str(wspost::PONG_FRAME).is_err() {
                    close(ws, ErrorCode::Internal);
                }
            }
            (false, _) => close(ws, ErrorCode::BadRequest),
        }
    }
}

/// A signaling channel's object (host-cloudflare.md §3.2).
#[durable_object]
pub struct SignalChannel {
    channel: Channel,
}

impl DurableObject for SignalChannel {
    fn new(state: State, env: Env) -> Self {
        SignalChannel { channel: Channel::new(state, &env, Kind::Signal) }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.channel.fetch(req).await
    }

    async fn alarm(&self) -> Result<Response> {
        self.channel.alarm().await
    }

    async fn websocket_message(&self, ws: WebSocket, message: WebSocketIncomingMessage) -> Result<()> {
        self.channel.message(&ws, message);
        Ok(())
    }

    async fn websocket_close(&self, ws: WebSocket, code: usize, _reason: String, _was_clean: bool) -> Result<()> {
        self.channel.closed(&ws, code);
        Ok(())
    }

    async fn websocket_error(&self, _ws: WebSocket, _error: worker::Error) -> Result<()> {
        Ok(())
    }
}

/// A doorbell channel's object (host-cloudflare.md §3.3,
/// specs/doorbell-relay.md §8.1).
#[durable_object]
pub struct DoorbellChannel {
    channel: Channel,
}

impl DurableObject for DoorbellChannel {
    fn new(state: State, env: Env) -> Self {
        // Answered by the platform, hibernated or not, without waking the
        // object (specs/doorbell-relay.md §8.1).
        match WebSocketRequestResponsePair::new(&ControlFrame::Ping.to_json(), wspost::PONG_FRAME) {
            Ok(pair) => state.set_websocket_auto_response(&pair),
            Err(_) => console_error!("siggy: the doorbell's automatic pong could not be set"),
        }
        DoorbellChannel { channel: Channel::new(state, &env, Kind::Doorbell) }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.channel.fetch(req).await
    }

    async fn alarm(&self) -> Result<Response> {
        self.channel.alarm().await
    }

    async fn websocket_message(&self, ws: WebSocket, message: WebSocketIncomingMessage) -> Result<()> {
        self.channel.message(&ws, message);
        Ok(())
    }

    async fn websocket_close(&self, ws: WebSocket, code: usize, _reason: String, _was_clean: bool) -> Result<()> {
        self.channel.closed(&ws, code);
        Ok(())
    }

    async fn websocket_error(&self, _ws: WebSocket, _error: worker::Error) -> Result<()> {
        Ok(())
    }
}

impl std::fmt::Debug for SignalChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignalChannel")
    }
}

impl std::fmt::Debug for DoorbellChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DoorbellChannel")
    }
}
