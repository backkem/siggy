//! The front Worker (host-cloudflare.md §3.1): every client request.
//!
//! It runs relay-core (authentication, admission, channel derivation, the
//! envelope and ring checks, the conformance test) and then hands a Connect
//! or Listen to the channel object as an internal WebSocket upgrade, and a
//! Send or Ring as an internal publish. It never copies a client's headers
//! into an internal request, never logs `Siggy-Auth` or
//! `Sec-WebSocket-Protocol`, and writes no storage.

use futures::StreamExt;
use siggy_binding::wspost::{self, Route, cors};
use siggy_proto::{ErrorCode, LogicalRequest, Offer, Op};
use siggy_relay_core::{Clock, Source};
use worker::js_sys::Uint8Array;
use worker::{Date, Env, Headers, Method, Request, RequestInit, Response, Result, console_error};

use crate::channel::internal;
use crate::config::{self, HostConfig};
use crate::relay::{self, HostRelay, Outbox};

/// The Durable Object binding of the signaling channel objects.
pub const SIGNAL_BINDING: &str = "SIGNAL_CHANNELS";
/// The Durable Object binding of the doorbell objects.
pub const DOORBELL_BINDING: &str = "DOORBELL_CHANNELS";

/// The `bearer` admission scheme, whose static tokens must never ride in the
/// `siggy.auth.` subprotocol (binding-https-ws.md §2, admission-bearer.md).
const BEARER: &str = "bearer";

/// The Workers clock, in seconds. Inside a request it advances only across
/// I/O; relay-core reads it once per request.
#[derive(Clone, Copy, Debug, Default)]
pub struct WorkerClock;

impl Clock for WorkerClock {
    fn now(&self) -> siggy_proto::UnixTime {
        Date::now().as_millis() / 1000
    }
}

/// Answers one request.
pub async fn handle(req: Request, env: Env) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_owned();
    if req.method() == Method::Options {
        return if path.starts_with("/v1/") { preflight() } else { error(ErrorCode::NotFound) };
    }
    let path_and_query = match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.clone(),
    };
    let Some(route) = wspost::parse_path(&path_and_query) else {
        // A valid operation path with a query string is malformed, not
        // unknown: URLs carry nothing but the path (core §3.2).
        let code = match (url.query(), wspost::parse_path(&path)) {
            (Some(_), Some(Route::Op { .. })) => ErrorCode::BadRequest,
            _ => ErrorCode::NotFound,
        };
        return error(code);
    };

    let config = match HostConfig::from_vars(|name| env.var(name).ok().map(|v| v.to_string())) {
        Ok(c) => c,
        Err(e) => {
            console_error!("siggy: configuration: {e}");
            return error(ErrorCode::Internal);
        }
    };
    let key = match env.secret(config::K_CHANNEL).map(|s| config::channel_key(&s.to_string())) {
        Ok(Ok(k)) => k,
        Ok(Err(e)) => {
            console_error!("siggy: configuration: {e}");
            return error(ErrorCode::Internal);
        }
        Err(_) => {
            console_error!("siggy: configuration: the secret {} is not set", config::K_CHANNEL);
            return error(ErrorCode::Internal);
        }
    };
    let outbox = Outbox::default();
    let relay = match relay::build(&config, key, WorkerClock, outbox.clone()) {
        Ok(r) => r,
        Err(e) => {
            console_error!("siggy: configuration: {e}");
            return error(ErrorCode::Internal);
        }
    };
    let src = Source(req.headers().get("cf-connecting-ip").ok().flatten().unwrap_or_default().into_bytes());

    match (route, req.method()) {
        (Route::Info, Method::Get) if config.info => cbor(relay.info().encode()),
        (Route::DoorbellInfo, Method::Get) => match relay.doorbell_info() {
            Some(info) => cbor(info.encode()),
            None => error(ErrorCode::NotFound),
        },
        (Route::Op { op: op @ (Op::Connect | Op::Listen), scheme }, Method::Get) => subscribe(&req, &env, &relay, &src, op, scheme).await,
        (Route::Op { op: op @ (Op::Send | Op::Ring), scheme }, Method::Post) => publish(req, &env, &relay, &outbox, &src, op, scheme).await,
        // Admit is not offered: the policy has no grants.
        _ => error(ErrorCode::NotFound),
    }
}

/// Connect (binding-https-ws.md §5) and Listen (specs/doorbell-relay.md
/// §7.2): authentication and admission failures are answered before the
/// upgrade; then the channel object accepts the socket.
async fn subscribe(req: &Request, env: &Env, relay: &HostRelay<WorkerClock>, src: &Source, op: Op, scheme: String) -> Result<Response> {
    let upgrade = req.headers().get("upgrade")?;
    if !upgrade.is_some_and(|u| u.eq_ignore_ascii_case("websocket")) {
        return error(ErrorCode::BadRequest);
    }
    // The Fetch API joins repeated headers with ", ": two `Siggy-Auth`
    // headers then fail to decode, so they are still `bad_request` (§2).
    let auth_header = req.headers().get(wspost::AUTH_HEADER)?;
    let protocols = req.headers().get(wspost::PROTOCOL_HEADER)?;
    let carried = match wspost::connect_auth(auth_header.as_deref(), protocols.as_deref()) {
        Ok(c) => c,
        Err(e) => return error(e.code()),
    };
    // A static bearer token in the subprotocol would outlive its request
    // wherever the header is logged; browsers present a ticket instead
    // (binding-https-ws.md §2).
    if auth_header.is_none() && carried.auth.admission.as_ref().is_some_and(|a| a.scheme == BEARER) {
        return error(ErrorCode::BadRequest);
    }
    let logical = LogicalRequest { op, scheme, auth: carried.auth, body: Vec::new() };
    let (binding, object, expires_at, replay) = match op {
        Op::Listen => match relay.listen(&logical, src) {
            Ok(l) => (DOORBELL_BINDING, l.channel.name(), l.expires_at, l.replay),
            Err(code) => return relay_error(relay, op, code),
        },
        _ => match relay.connect(&logical, src) {
            Ok(s) => (SIGNAL_BINDING, s.channel.name(), s.expires_at, s.replay),
            Err(code) => return relay_error(relay, op, code),
        },
    };

    let headers = Headers::new();
    headers.set("upgrade", "websocket")?;
    headers.set(internal::EXPIRES_AT, &expires_at.to_string())?;
    // The channel object remembers the request: a Worker keeps nothing between
    // requests (host-cloudflare.md §3.2, core §9).
    headers.set(internal::REPLAY_KEY, &hex::encode(replay.to_bytes()))?;
    headers.set(internal::REPLAY_HORIZON, &relay.config().replay_horizon().to_string())?;
    if carried.answer_subprotocol {
        headers.set(internal::SUBPROTOCOL, wspost::SUBPROTOCOL)?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);
    let internal_req = Request::new_with_init(internal::SUBSCRIBE_URL, &init)?;
    match to_object(env, binding, &object, internal_req).await {
        Ok(resp) if resp.status_code() == 101 => Ok(resp),
        Ok(resp) if resp.status_code() == internal::STATUS_REPEATED => error(ErrorCode::Unauthorized),
        Ok(resp) if resp.status_code() == internal::STATUS_LIMITED => error(ErrorCode::RateLimited),
        Ok(resp) => {
            console_error!("siggy: a channel object answered a subscribe with {}", resp.status_code());
            error(ErrorCode::Internal)
        }
        Err(code) => error(code),
    }
}

/// Send (binding-https-ws.md §6) and Ring (specs/doorbell-relay.md §7.4).
///
/// The deployment's allowance and the doorbell-only check come first
/// ([`Relay::admit_send`](siggy_relay_core::Relay::admit_send)), then the
/// body is read as a stream and refused as soon as it passes its limit, so a
/// body declared or sent too long is never buffered (host-cloudflare.md §4).
async fn publish(
    mut req: Request,
    env: &Env,
    relay: &HostRelay<WorkerClock>,
    outbox: &Outbox,
    src: &Source,
    op: Op,
    scheme: String,
) -> Result<Response> {
    let admitted = if op == Op::Ring { relay.admit_ring(src) } else { relay.admit_send(src) };
    let admission = match admitted {
        Ok(a) => a,
        Err(code) => return relay_error(relay, op, code),
    };
    let auth = match req.headers().get(wspost::AUTH_HEADER)? {
        Some(value) => match wspost::decode_auth(&value) {
            Ok(a) => a,
            Err(e) => return error(e.code()),
        },
        None => return error(ErrorCode::BadRequest),
    };
    let limit = if op == Op::Ring { wspost::MAX_RING_BODY } else { relay.config().max_body() };
    let Some(body) = read_body(&mut req, limit).await? else {
        return error(ErrorCode::TooLarge);
    };
    let logical = LogicalRequest { op, scheme, auth, body };
    let message_id = match op {
        Op::Ring => relay.ring_admitted(admission, &logical),
        _ => relay.send_admitted(admission, &logical, None).map(|receipt| receipt.message_id),
    };
    let message_id = match message_id {
        Ok(id) => id,
        Err(code) => return relay_error(relay, op, code),
    };
    let Some(out) = outbox.take() else {
        console_error!("siggy: relay-core accepted a publication but made none");
        return error(ErrorCode::Internal);
    };

    let headers = Headers::new();
    headers.set(internal::MESSAGE_ID, &out.message_id)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_headers(headers).with_body(Some(Uint8Array::from(out.body.as_slice()).into()));
    let internal_req = Request::new_with_init(internal::PUBLISH_URL, &init)?;
    let binding = if op == Op::Ring { DOORBELL_BINDING } else { SIGNAL_BINDING };
    match to_object(env, binding, &out.object, internal_req).await {
        Ok(resp) if resp.status_code() == internal::STATUS_PUBLISHED => {}
        Ok(resp) if resp.status_code() == internal::STATUS_LIMITED => return error(ErrorCode::RateLimited),
        Ok(resp) => {
            console_error!("siggy: a channel object answered a publish with {}", resp.status_code());
            return error(ErrorCode::Internal);
        }
        Err(code) => return error(code),
    }
    let mut resp = respond(wspost::STATUS_ACCEPTED, None, Vec::new())?;
    if op == Op::Send {
        resp.headers_mut().set(wspost::MESSAGE_ID_HEADER, &message_id)?;
    }
    Ok(resp)
}

/// Sends an internal request to the channel object named `object`.
///
/// A failure to reach it is `unavailable` (specs/doorbell-relay.md §4.5):
/// on the Free plan, Durable Object operations fail once the day's
/// allowance is spent, and that is how the Worker learns it.
async fn to_object(env: &Env, binding: &str, object: &str, req: Request) -> std::result::Result<Response, ErrorCode> {
    let unusable = |e: worker::Error| {
        console_error!("siggy: the {binding} binding is not usable: {e}");
        ErrorCode::Internal
    };
    let namespace = env.durable_object(binding).map_err(unusable)?;
    let stub = namespace.id_from_name(object).and_then(|id| id.get_stub()).map_err(unusable)?;
    stub.fetch_with_request(req).await.map_err(|e| {
        console_error!("siggy: a channel object could not be reached: {e}");
        ErrorCode::Unavailable
    })
}

/// A relay-core error, with the failed operation's offers for admission
/// errors (spec §12.2).
fn relay_error(relay: &HostRelay<WorkerClock>, op: Op, code: ErrorCode) -> Result<Response> {
    match code {
        ErrorCode::AdmissionRequired | ErrorCode::AdmissionRejected => error_with(code, &relay.offers(op)),
        _ => error(code),
    }
}

fn error(code: ErrorCode) -> Result<Response> {
    error_with(code, &[])
}

/// An error response (binding-https-ws.md §7).
fn error_with(code: ErrorCode, offers: &[Offer]) -> Result<Response> {
    let e = wspost::error_response(code, offers);
    respond(e.status, Some(e.content_type), e.body)
}

/// `200`, canonical CBOR, not cached (binding-https-ws.md §3).
fn cbor(body: Vec<u8>) -> Result<Response> {
    let mut r = respond(wspost::STATUS_OK, Some(wspost::CONTENT_TYPE_CBOR), body)?;
    r.headers_mut().set(wspost::CACHE_CONTROL_HEADER, wspost::CACHE_CONTROL_NO_STORE)?;
    Ok(r)
}

/// A response with the CORS headers every `/v1/` response carries
/// (binding-https-ws.md §8). An empty body is a null body, which statuses
/// such as 204 require.
fn respond(status: u16, content_type: Option<&str>, body: Vec<u8>) -> Result<Response> {
    let headers = Headers::new();
    if let Some(ct) = content_type {
        headers.set(wspost::CONTENT_TYPE_HEADER, ct)?;
    }
    headers.set(cors::ALLOW_ORIGIN_HEADER, cors::ALLOW_ORIGIN)?;
    headers.set(cors::EXPOSE_HEADERS_HEADER, cors::EXPOSE_HEADERS)?;
    let r = if body.is_empty() { Response::empty()? } else { Response::from_bytes(body)? };
    Ok(r.with_status(status).with_headers(headers))
}

/// A CORS preflight answer (binding-https-ws.md §8).
fn preflight() -> Result<Response> {
    let mut r = respond(204, None, Vec::new())?;
    let h = r.headers_mut();
    h.set(cors::ALLOW_METHODS_HEADER, cors::ALLOW_METHODS)?;
    h.set(cors::ALLOW_HEADERS_HEADER, cors::ALLOW_HEADERS)?;
    h.set(cors::MAX_AGE_HEADER, cors::MAX_AGE)?;
    Ok(r)
}

/// Reads a POST body of at most `limit` bytes as a stream: `None` as soon as
/// its `Content-Length` or its bytes pass the limit, before more is read.
async fn read_body(req: &mut Request, limit: usize) -> Result<Option<Vec<u8>>> {
    let declared = req.headers().get("content-length")?.and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return Ok(None);
    }
    // A request without a body has no stream.
    let Ok(mut stream) = req.stream() else {
        return Ok(Some(Vec::new()));
    };
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}
