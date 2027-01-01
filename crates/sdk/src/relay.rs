use super::{
    EVENTS_PING_TEXT, EVENTS_PONG_TEXT, EVENTS_PUSH_AAD, EVENTS_PUSH_KEY_LABEL, Identity,
    MAX_PACKET, RelayPushEvent, Request, Store, WS_CLOSE_UNAUTHORIZED, now,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{
        DefaultBodyLimit, FromRequestParts, Request as HttpRequest, State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use horon_network_core::Action;
use horon_network_crypto::{Zeroizing, accept, encode_base64, seal};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, broadcast, watch},
    time::{Instant, sleep, timeout},
};

const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const WS_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const EVENTS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const EVENTS_CHANNEL_CAPACITY: usize = 1024;
const MAX_UNAUTH_RPC_SOCKETS: usize = 32;
const MAX_UNAUTH_EVENT_SOCKETS: usize = 32;
const MAX_RPC_SOCKETS_PER_ACTOR: usize = 8;
const MAX_EVENT_SOCKETS_PER_ACTOR: usize = 8;
const EVENTS_KEEPALIVE_WINDOW: Duration = Duration::from_secs(10);
const MAX_EVENTS_KEEPALIVES_PER_WINDOW: u8 = 15;
const MAX_UNAUTH_PINGS: u8 = 2;
const MAX_IDLE_PINGS: u8 = 4;
const WS_CLOSE_SERVICE_RESTART: u16 = 1012;
const WS_CLOSE_TRY_AGAIN_LATER: u16 = 1013;
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Configuration for running the authenticated relay, including zero-downtime handover options.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub bind: SocketAddr,
    pub socket: Option<PathBuf>,
    /// When `true`, binds alongside an existing `SO_REUSEPORT` listener on Unix during an
    /// authorized handover instead of refusing an already-listening address.
    pub handover: bool,
    /// Optional private loopback listener dedicated to direct readiness probes and targeted drain.
    pub control_bind: Option<SocketAddr>,
    /// Optional path where the relay atomically writes its live readiness metadata (PID, version,
    /// protocol range, and `control_addr`).
    pub ready_file: Option<PathBuf>,
    /// Maximum time to wait for active RPCs and WebSocket sessions to drain cleanly on shutdown.
    pub drain_timeout: Duration,
    /// Optional SQLite database path used to preload persisted `filters` rules at relay startup.
    pub db_path: Option<PathBuf>,
    /// Optional handover completion watch receiver; when flipped to `true` after the old relay
    /// releases `daemon.lock`, reloads SQLite `filters` and closes pre-promotion `/v1/events`
    /// sockets with `1013` so every subscriber re-authenticates against post-handover state.
    pub handover_promoted: Option<watch::Receiver<bool>>,
}

impl ServeOptions {
    /// Creates standard non-handover relay options for `bind`.
    #[must_use]
    pub fn new(bind: SocketAddr) -> Self {
        Self {
            bind,
            socket: None,
            handover: false,
            control_bind: None,
            ready_file: None,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            db_path: None,
            handover_promoted: None,
        }
    }
}

#[derive(Clone, Debug)]
enum RelayEvent {
    Message {
        room: String,
        seq: i64,
        actor: String,
    },
    MembershipAdded {
        room: String,
        actor: String,
    },
    MembershipRemoved {
        room: String,
        actor: String,
    },
    Invited {
        room: String,
        actor: String,
    },
    KeyPublished {
        room: String,
        actor: String,
    },
    RequiredTaskChanged {
        room: String,
        actor: String,
    },
    ActorKeyChanged {
        actor: String,
        reason: &'static str,
    },
    HandoverResync,
}

enum PostAction {
    None,
    Send {
        room: String,
        actor: String,
    },
    CreateOrJoin {
        room: String,
        actor: String,
    },
    RedeemInvite {
        actor: String,
    },
    Dm {
        actor: String,
        peer: String,
    },
    Invite {
        room: String,
        peer: String,
    },
    Role {
        room: String,
        peer: String,
        remove: bool,
    },
    PublishKey {
        room: String,
        recipient: String,
    },
    SetPolicy {
        room: String,
    },
    RetryRequired {
        room: String,
    },
    Filter {
        actor: String,
        peer: String,
        mode: String,
    },
    Revoke {
        id: String,
    },
    Rekey {
        id: String,
    },
}

fn classify_post_action(req: &Request) -> PostAction {
    match &req.action {
        Action::Send { room, .. } => PostAction::Send {
            room: room.clone(),
            actor: req.actor.clone(),
        },
        Action::Create { room, .. } | Action::Join { room } => PostAction::CreateOrJoin {
            room: room.clone(),
            actor: req.actor.clone(),
        },
        Action::RedeemInvite { .. } => PostAction::RedeemInvite {
            actor: req.actor.clone(),
        },
        Action::Dm { peer, .. } => PostAction::Dm {
            actor: req.actor.clone(),
            peer: peer.clone(),
        },
        Action::Invite { room, peer } => PostAction::Invite {
            room: room.clone(),
            peer: peer.clone(),
        },
        Action::Role { room, peer, role } => PostAction::Role {
            room: room.clone(),
            peer: peer.clone(),
            remove: role == "remove",
        },
        Action::PublishKey {
            room, recipient, ..
        } => PostAction::PublishKey {
            room: room.clone(),
            recipient: recipient.clone(),
        },
        Action::SetPolicy { room, .. } => PostAction::SetPolicy { room: room.clone() },
        Action::RetryRequired { room, .. } => PostAction::RetryRequired { room: room.clone() },
        Action::Filter { peer, mode } => PostAction::Filter {
            actor: req.actor.clone(),
            peer: peer.clone(),
            mode: mode.clone(),
        },
        Action::Revoke { id } => PostAction::Revoke { id: id.clone() },
        Action::Rekey { id, .. } => PostAction::Rekey { id: id.clone() },
        _ => PostAction::None,
    }
}

fn emit_post_events(
    tx: &broadcast::Sender<RelayEvent>,
    filters: &Mutex<HashMap<(String, String), String>>,
    action: PostAction,
    result: &Value,
) {
    match action {
        PostAction::None => {}
        PostAction::Send { room, actor } => {
            if result["duplicate"] != true
                && let Some(seq) = result["seq"].as_i64()
            {
                let _ = tx.send(RelayEvent::Message { room, seq, actor });
            }
        }
        PostAction::CreateOrJoin { room, actor } => {
            let _ = tx.send(RelayEvent::MembershipAdded { room, actor });
        }
        PostAction::RedeemInvite { actor } => {
            if let Some(room) = result["room"].as_str() {
                let _ = tx.send(RelayEvent::MembershipAdded {
                    room: room.to_owned(),
                    actor,
                });
            }
        }
        PostAction::Dm { actor, peer } => {
            if let Some(room) = result["room"].as_str() {
                let _ = tx.send(RelayEvent::MembershipAdded {
                    room: room.to_owned(),
                    actor,
                });
                let _ = tx.send(RelayEvent::MembershipAdded {
                    room: room.to_owned(),
                    actor: peer,
                });
            }
        }
        PostAction::Invite { room, peer } => {
            let _ = tx.send(RelayEvent::Invited { room, actor: peer });
        }
        PostAction::Role { room, peer, remove } => {
            if remove {
                let _ = tx.send(RelayEvent::MembershipRemoved { room, actor: peer });
            } else {
                let _ = tx.send(RelayEvent::MembershipAdded { room, actor: peer });
            }
        }
        PostAction::PublishKey { room, recipient } => {
            let _ = tx.send(RelayEvent::KeyPublished {
                room,
                actor: recipient,
            });
        }
        PostAction::SetPolicy { room } => {
            if let Some(actors) = result["required_task"]["actors"].as_array() {
                let mut seen = HashSet::new();
                for item in actors {
                    if let Some(actor) = item.as_str()
                        && seen.insert(actor)
                    {
                        let _ = tx.send(RelayEvent::RequiredTaskChanged {
                            room: room.clone(),
                            actor: actor.to_owned(),
                        });
                    }
                }
            }
        }
        PostAction::RetryRequired { room } => {
            if let Some(turns) = result["turns"].as_array() {
                let mut seen = HashSet::new();
                for turn in turns {
                    if turn["status"].as_str() == Some("pending")
                        && let Some(actor) = turn["actor"].as_str()
                        && seen.insert(actor)
                    {
                        let _ = tx.send(RelayEvent::RequiredTaskChanged {
                            room: room.clone(),
                            actor: actor.to_owned(),
                        });
                    }
                }
            }
        }
        PostAction::Filter { actor, peer, mode } => {
            if let Ok(mut map) = filters.lock() {
                if mode == "allow" {
                    map.remove(&(actor, peer));
                } else {
                    map.insert((actor, peer), mode);
                }
            }
        }
        PostAction::Revoke { id } => {
            // Match SQLite `DELETE FROM filters WHERE actor=?1` while preserving filters set by peers.
            if let Ok(mut map) = filters.lock() {
                map.retain(|(a, _), _| a != &id);
            }
            let _ = tx.send(RelayEvent::ActorKeyChanged {
                actor: id,
                reason: "revoked",
            });
        }
        PostAction::Rekey { id } => {
            let _ = tx.send(RelayEvent::ActorKeyChanged {
                actor: id,
                reason: "rekeyed",
            });
        }
    }
}

struct Relay {
    key: Identity,
    store: Mutex<Store>,
    workers: Arc<Semaphore>,
    sockets: Arc<Semaphore>,
    unauth_sockets: Arc<Semaphore>,
    event_sockets: Arc<Semaphore>,
    unauth_event_sockets: Arc<Semaphore>,
    actor_rpc_sockets: Mutex<HashMap<String, usize>>,
    actor_event_sockets: Mutex<HashMap<String, usize>>,
    filters: Mutex<HashMap<(String, String), String>>,
    draining: AtomicBool,
    active_requests: AtomicUsize,
    active_sockets: AtomicUsize,
    active_event_sockets: AtomicUsize,
    events_tx: broadcast::Sender<RelayEvent>,
    quit: watch::Sender<bool>,
}
type Shared = Arc<Relay>;

struct ActorRpcSocketGuard {
    state: Shared,
    actor: String,
}

impl Drop for ActorRpcSocketGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.actor_rpc_sockets.lock()
            && let Some(count) = map.get_mut(&self.actor)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.actor);
            }
        }
    }
}

struct ActorEventSocketGuard {
    state: Shared,
    actor: String,
}

impl Drop for ActorEventSocketGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.actor_event_sockets.lock()
            && let Some(count) = map.get_mut(&self.actor)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.actor);
            }
        }
    }
}

impl Relay {
    fn try_acquire_actor_rpc_slot(self: &Arc<Self>, actor: &str) -> Option<ActorRpcSocketGuard> {
        let mut map = self.actor_rpc_sockets.lock().ok()?;
        let count = map.entry(actor.to_owned()).or_insert(0);
        if *count >= MAX_RPC_SOCKETS_PER_ACTOR {
            return None;
        }
        *count += 1;
        Some(ActorRpcSocketGuard {
            state: Arc::clone(self),
            actor: actor.to_owned(),
        })
    }

    fn try_acquire_actor_event_slot(
        self: &Arc<Self>,
        actor: &str,
    ) -> Option<ActorEventSocketGuard> {
        let mut map = self.actor_event_sockets.lock().ok()?;
        let count = map.entry(actor.to_owned()).or_insert(0);
        if *count >= MAX_EVENT_SOCKETS_PER_ACTOR {
            return None;
        }
        *count += 1;
        Some(ActorEventSocketGuard {
            state: Arc::clone(self),
            actor: actor.to_owned(),
        })
    }

    fn is_sender_filtered_for(&self, subscriber: &str, sender: &str) -> bool {
        let Ok(map) = self.filters.lock() else {
            return false;
        };
        let sub_hides_sender = map
            .get(&(subscriber.to_owned(), sender.to_owned()))
            .is_some_and(|m| m == "mute" || m == "block");
        let sender_blocks_sub = map
            .get(&(sender.to_owned(), subscriber.to_owned()))
            .is_some_and(|m| m == "block");
        sub_hides_sender || sender_blocks_sub
    }
}

enum ActiveCounter {
    Request,
    Socket,
    EventSocket,
}

struct ActiveGuard {
    state: Shared,
    kind: ActiveCounter,
}

impl ActiveGuard {
    fn new(state: Shared, kind: ActiveCounter) -> Self {
        match kind {
            ActiveCounter::Request => state.active_requests.fetch_add(1, Ordering::SeqCst),
            ActiveCounter::Socket => state.active_sockets.fetch_add(1, Ordering::SeqCst),
            ActiveCounter::EventSocket => state.active_event_sockets.fetch_add(1, Ordering::SeqCst),
        };
        Self { state, kind }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        match self.kind {
            ActiveCounter::Request => self.state.active_requests.fetch_sub(1, Ordering::SeqCst),
            ActiveCounter::Socket => self.state.active_sockets.fetch_sub(1, Ordering::SeqCst),
            ActiveCounter::EventSocket => self
                .state
                .active_event_sockets
                .fetch_sub(1, Ordering::SeqCst),
        };
    }
}

fn is_browser_request(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || headers.contains_key("sec-fetch-site")
        || headers.contains_key("sec-fetch-mode")
        || headers.contains_key("sec-fetch-dest")
}

fn has_websocket_upgrade_header(headers: &HeaderMap) -> bool {
    headers.get_all(header::UPGRADE).iter().any(|val| {
        val.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("websocket"))
        })
    })
}

fn exceeds_packet_limit(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_LENGTH).is_some_and(|raw| {
        !raw.to_str()
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|len| len <= MAX_PACKET)
    })
}

const CORP_HEADER: HeaderName = HeaderName::from_static("cross-origin-resource-policy");

async fn security_headers(req: HttpRequest, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(CORP_HEADER, HeaderValue::from_static("same-origin"));
    response
}

async fn health(State(state): State<Shared>) -> impl IntoResponse {
    let draining = state.draining.load(Ordering::SeqCst);
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "ok": !draining,
            "draining": draining,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": {"min": 1, "max": 1},
            "schema_version": horon_network_core::SCHEMA_VERSION,
            "pid": std::process::id(),
            "active_requests": state.active_requests.load(Ordering::SeqCst),
            "active_sockets": state.active_sockets.load(Ordering::SeqCst),
            "active_event_sockets": state.active_event_sockets.load(Ordering::SeqCst),
        })),
    )
}

async fn endpoint_info(
    State(state): State<Shared>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    if is_browser_request(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let public = state.key.public();
    let fp = public.fingerprint();
    Ok((
        StatusCode::OK,
        Json(json!({
            "protocol": {"min": 1, "max": 1},
            "version": env!("CARGO_PKG_VERSION"),
            "relay": public,
            "fingerprint": fp,
            "events_push": ["ws", "sse"],
        })),
    )
        .into_response())
}

struct ProcessOutcome {
    reply: Vec<u8>,
    authenticated_actor: Option<String>,
    retryable: bool,
}

async fn process(state: Shared, input: Bytes) -> Result<ProcessOutcome, StatusCode> {
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let slot = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let active = ActiveGuard::new(state.clone(), ActiveCounter::Request);
    let state_bg = state.clone();
    tokio::task::spawn_blocking(move || -> Result<ProcessOutcome> {
        let _slot = slot;
        let _active = active;
        let (public, plain, session) = accept(&state_bg.key, serde_json::from_slice(&input)?)?;
        let plain = Zeroizing::new(plain);
        let req: Request = serde_json::from_slice(&plain)?;
        let req_actor = req.actor.clone();
        let req_now = now();
        let pre_auth_valid = horon_network_core::valid_id(&req.actor).is_ok()
            && req.nonce.len() == 64
            && req
                .nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && req_now.abs_diff(req.time) <= 90;
        let post_action = classify_post_action(&req);
        let result = {
            let mut store = state_bg
                .store
                .lock()
                .map_err(|_| anyhow::anyhow!("store unavailable"))?;
            let out = store.apply_with_public(&public, req, req_now);
            // Emit while holding `store` lock so event order matches SQLite commit order.
            if let Ok(ref v) = out
                && v.get("error").is_none()
            {
                emit_post_events(&state_bg.events_tx, &state_bg.filters, post_action, v);
            }
            out
        };
        let (response, authenticated_actor, retryable) = match result {
            Ok(v) if v["shutting_down"] == true => {
                state_bg.draining.store(true, Ordering::SeqCst);
                state_bg.quit.send_replace(true);
                (json!({"result": v}), Some(req_actor), false)
            }
            Ok(v) if v.get("error").is_some() => (json!({"error": v}), Some(req_actor), false),
            Ok(v) => (json!({"result": v}), Some(req_actor), false),
            Err(e) => {
                let retry = is_retryable_store_error(&e);
                let msg = e.to_string();
                let is_sqlite_err = e.chain().any(|cause| cause.is::<rusqlite::Error>());
                let msg_lower = msg.to_ascii_lowercase();
                let auth_ok = pre_auth_valid
                    && !retry
                    && !is_sqlite_err
                    && !msg_lower.starts_with("identity rejected")
                    && msg_lower != "replayed request"
                    && msg_lower != "clock skew"
                    && msg_lower != "clock outside the 90 second window";
                (
                    json!({"error": msg, "retryable": retry}),
                    auth_ok.then_some(req_actor),
                    retry,
                )
            }
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
        let reply = session.reply(&encoded)?;
        Ok(ProcessOutcome {
            reply,
            authenticated_actor,
            retryable,
        })
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::BAD_REQUEST)
}

async fn rpc(
    State(state): State<Shared>,
    headers: HeaderMap,
    body: Body,
) -> Result<Vec<u8>, StatusCode> {
    if is_browser_request(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if exceeds_packet_limit(&headers) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let bytes = timeout(BODY_READ_TIMEOUT, to_bytes(body, MAX_PACKET))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    process(state, bytes).await.map(|o| o.reply)
}

async fn upgrade(State(state): State<Shared>, req: HttpRequest) -> Result<Response, StatusCode> {
    if is_browser_request(req.headers()) {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if !has_websocket_upgrade_header(req.headers()) {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    let (mut parts, _body) = req.into_parts();
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let slot = state
        .sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let unauth_slot = state
        .unauth_sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    Ok(upgrade
        .max_message_size(MAX_PACKET)
        .max_frame_size(MAX_PACKET)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            let _active = ActiveGuard::new(state.clone(), ActiveCounter::Socket);
            frames(state, socket, unauth_slot).await
        })
        .into_response())
}

fn restart_close_frame() -> Message {
    Message::Close(Some(CloseFrame {
        code: WS_CLOSE_SERVICE_RESTART,
        reason: "service restart".into(),
    }))
}

fn close_frame(code: u16, reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

async fn upgrade_events(
    State(state): State<Shared>,
    req: HttpRequest,
) -> Result<Response, StatusCode> {
    if is_browser_request(req.headers()) {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if !has_websocket_upgrade_header(req.headers()) {
        return Err(StatusCode::UPGRADE_REQUIRED);
    }
    let (mut parts, _body) = req.into_parts();
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let slot = state
        .event_sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let unauth_slot = state
        .unauth_event_sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    Ok(upgrade
        .max_message_size(MAX_PACKET)
        .max_frame_size(MAX_PACKET)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            let _active = ActiveGuard::new(state.clone(), ActiveCounter::EventSocket);
            event_frames(state, socket, unauth_slot).await
        })
        .into_response())
}

fn seal_sse_close_frame(push_key: &[u8; 32], code: u16, reason: &str) -> Option<Bytes> {
    let payload =
        Zeroizing::new(serde_json::to_vec(&json!({ "code": code, "reason": reason })).ok()?);
    let sealed = seal(push_key, EVENTS_PUSH_AAD, &payload).ok()?;
    Some(Bytes::from(format!(
        "event: close\ndata: {}\n\n",
        encode_base64(&sealed)
    )))
}

struct SseStreamState {
    state: Shared,
    quit: watch::Receiver<bool>,
    sub: AuthenticatedEventSubscriber,
    _slot: OwnedSemaphorePermit,
    _actor_guard: ActorEventSocketGuard,
    _active_guard: ActiveGuard,
    initial_reply: Option<Vec<u8>>,
    closed: bool,
}

async fn sse_events(
    State(state): State<Shared>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, StatusCode> {
    if is_browser_request(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if exceeds_packet_limit(&headers) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let bytes = timeout(BODY_READ_TIMEOUT, to_bytes(body, MAX_PACKET))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    let slot = state
        .event_sockets
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    match authenticate_event_handshake(state.clone(), bytes).await? {
        EventHandshakeOutcome::Unauthorized(reply) => Ok((
            StatusCode::UNAUTHORIZED,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            )],
            reply,
        )
            .into_response()),
        EventHandshakeOutcome::Deferred(reply) => Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            )],
            reply,
        )
            .into_response()),
        EventHandshakeOutcome::Authenticated(reply, sub) => {
            let Some(actor_guard) = state.try_acquire_actor_event_slot(&sub.actor) else {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            };
            let active_guard = ActiveGuard::new(state.clone(), ActiveCounter::EventSocket);
            let quit = state.quit.subscribe();
            let sse_state = SseStreamState {
                state,
                quit,
                sub,
                _slot: slot,
                _actor_guard: actor_guard,
                _active_guard: active_guard,
                initial_reply: Some(reply),
                closed: false,
            };
            let stream = futures_util::stream::unfold(sse_state, |mut st| async move {
                if st.closed {
                    return None;
                }
                if let Some(reply) = st.initial_reply.take() {
                    let chunk =
                        Bytes::from(format!("event: ready\ndata: {}\n\n", encode_base64(&reply)));
                    return Some((Ok::<Bytes, std::io::Error>(chunk), st));
                }
                loop {
                    if *st.quit.borrow() || st.state.draining.load(Ordering::SeqCst) {
                        st.closed = true;
                        let chunk = seal_sse_close_frame(
                            &st.sub.push_key,
                            WS_CLOSE_SERVICE_RESTART,
                            "service restart",
                        )?;
                        return Some((Ok(chunk), st));
                    }
                    let ping_sleep = sleep(SSE_KEEPALIVE_INTERVAL);
                    tokio::pin!(ping_sleep);
                    tokio::select! {
                        _ = st.quit.changed() => {
                            st.closed = true;
                            let chunk = seal_sse_close_frame(
                                &st.sub.push_key,
                                WS_CLOSE_SERVICE_RESTART,
                                "service restart",
                            )?;
                            return Some((Ok(chunk), st));
                        }
                        _ = &mut ping_sleep => {
                            return Some((Ok(Bytes::from_static(b": ping\n\n")), st));
                        }
                        ev = st.sub.events_rx.recv() => {
                            match ev {
                                Ok(RelayEvent::ActorKeyChanged { actor, reason })
                                    if actor == st.sub.actor =>
                                {
                                    st.closed = true;
                                    let chunk = seal_sse_close_frame(
                                        &st.sub.push_key,
                                        WS_CLOSE_UNAUTHORIZED,
                                        reason,
                                    )?;
                                    return Some((Ok(chunk), st));
                                }
                                Ok(RelayEvent::MembershipAdded { room, actor })
                                    if actor == st.sub.actor =>
                                {
                                    st.sub.joined_rooms.insert(room.clone());
                                    if let Ok(sealed) = seal_push_event(
                                        &st.sub.push_key,
                                        &RelayPushEvent::RoomsChanged { room: Some(room) },
                                    ) {
                                        let chunk = Bytes::from(format!(
                                            "event: push\ndata: {}\n\n",
                                            encode_base64(&sealed)
                                        ));
                                        return Some((Ok(chunk), st));
                                    }
                                }
                                Ok(RelayEvent::MembershipRemoved { room, actor })
                                    if actor == st.sub.actor =>
                                {
                                    st.sub.joined_rooms.remove(&room);
                                    if let Ok(sealed) = seal_push_event(
                                        &st.sub.push_key,
                                        &RelayPushEvent::RoomsChanged { room: Some(room) },
                                    ) {
                                        let chunk = Bytes::from(format!(
                                            "event: push\ndata: {}\n\n",
                                            encode_base64(&sealed)
                                        ));
                                        return Some((Ok(chunk), st));
                                    }
                                }
                                Ok(RelayEvent::Invited { room, actor })
                                    if actor == st.sub.actor =>
                                {
                                    if let Ok(sealed) = seal_push_event(
                                        &st.sub.push_key,
                                        &RelayPushEvent::RoomsChanged { room: Some(room) },
                                    ) {
                                        let chunk = Bytes::from(format!(
                                            "event: push\ndata: {}\n\n",
                                            encode_base64(&sealed)
                                        ));
                                        return Some((Ok(chunk), st));
                                    }
                                }
                                Ok(RelayEvent::KeyPublished { room, actor })
                                    if actor == st.sub.actor
                                        && st.sub.joined_rooms.contains(&room) =>
                                {
                                    if let Ok(sealed) = seal_push_event(
                                        &st.sub.push_key,
                                        &RelayPushEvent::RoomsChanged { room: Some(room) },
                                    ) {
                                        let chunk = Bytes::from(format!(
                                            "event: push\ndata: {}\n\n",
                                            encode_base64(&sealed)
                                        ));
                                        return Some((Ok(chunk), st));
                                    }
                                }
                                Ok(RelayEvent::RequiredTaskChanged { room, actor })
                                    if actor == st.sub.actor
                                        && st.sub.joined_rooms.contains(&room) =>
                                {
                                    if let Ok(sealed) = seal_push_event(
                                        &st.sub.push_key,
                                        &RelayPushEvent::RoomsChanged { room: Some(room) },
                                    ) {
                                        let chunk = Bytes::from(format!(
                                            "event: push\ndata: {}\n\n",
                                            encode_base64(&sealed)
                                        ));
                                        return Some((Ok(chunk), st));
                                    }
                                }
                                Ok(RelayEvent::Message { room, seq, actor }) => {
                                    if st.sub.joined_rooms.contains(&room)
                                        && !st.state.is_sender_filtered_for(&st.sub.actor, &actor)
                                        && let Ok(sealed) = seal_push_event(
                                            &st.sub.push_key,
                                            &RelayPushEvent::Message { room, seq, actor },
                                        )
                                    {
                                        let chunk = Bytes::from(format!(
                                            "event: push\ndata: {}\n\n",
                                            encode_base64(&sealed)
                                        ));
                                        return Some((Ok(chunk), st));
                                    }
                                }
                                Ok(RelayEvent::HandoverResync)
                                | Err(broadcast::error::RecvError::Lagged(_)) => {
                                    st.closed = true;
                                    let chunk = seal_sse_close_frame(
                                        &st.sub.push_key,
                                        WS_CLOSE_TRY_AGAIN_LATER,
                                        "resync required",
                                    )?;
                                    return Some((Ok(chunk), st));
                                }
                                Ok(_) => {}
                                Err(broadcast::error::RecvError::Closed) => {
                                    return None;
                                }
                            }
                        }
                    }
                }
            });
            let mut resp = Response::new(Body::from_stream(stream));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream; charset=utf-8"),
            );
            resp.headers_mut().insert(
                HeaderName::from_static("x-accel-buffering"),
                HeaderValue::from_static("no"),
            );
            Ok(resp)
        }
    }
}

struct AuthenticatedEventSubscriber {
    actor: String,
    push_key: Zeroizing<[u8; 32]>,
    joined_rooms: HashSet<String>,
    events_rx: broadcast::Receiver<RelayEvent>,
}

fn extract_joined_rooms(rooms_value: &Value) -> HashSet<String> {
    rooms_value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let role = row["role"].as_str()?;
            if matches!(role, "writer" | "reader") {
                row["room"].as_str().map(str::to_owned)
            } else {
                None
            }
        })
        .collect()
}

enum EventHandshakeOutcome {
    Authenticated(Vec<u8>, AuthenticatedEventSubscriber),
    Deferred(Vec<u8>),
    Unauthorized(Vec<u8>),
}

async fn authenticate_event_handshake(
    state: Shared,
    input: Bytes,
) -> Result<EventHandshakeOutcome, StatusCode> {
    if state.draining.load(Ordering::SeqCst) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let slot = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let active = ActiveGuard::new(state.clone(), ActiveCounter::Request);
    let state_bg = state.clone();
    tokio::task::spawn_blocking(move || -> Result<EventHandshakeOutcome> {
        let _slot = slot;
        let _active = active;
        let (public, plain, session) = accept(&state_bg.key, serde_json::from_slice(&input)?)?;
        let plain = Zeroizing::new(plain);
        let req: Request = serde_json::from_slice(&plain)?;
        ensure!(
            matches!(req.action, Action::Rooms),
            "event stream handshake requires Action::Rooms"
        );
        let actor = req.actor.clone();
        let push_key = session.derive_key(EVENTS_PUSH_KEY_LABEL);
        let (result, events_rx) = {
            let mut store = state_bg
                .store
                .lock()
                .map_err(|_| anyhow::anyhow!("store unavailable"))?;
            // Subscribe before applying Rooms while holding store lock so no event can race.
            let rx = state_bg.events_tx.subscribe();
            let out = store.apply_with_public(&public, req, now());
            (out, rx)
        };
        let (response, outcome_kind) = match result {
            Ok(v) if v.get("error").is_some() => (json!({"error": v}), None),
            Ok(v) => {
                let joined_rooms = extract_joined_rooms(&v);
                (
                    json!({"result": v}),
                    Some(Ok(AuthenticatedEventSubscriber {
                        actor,
                        push_key,
                        joined_rooms,
                        events_rx,
                    })),
                )
            }
            Err(e) => {
                let retryable = is_retryable_store_error(&e);
                (
                    json!({"error": e.to_string(), "retryable": retryable}),
                    if retryable { Some(Err(())) } else { None },
                )
            }
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
        let reply = session.reply(&encoded)?;
        Ok(match outcome_kind {
            Some(Ok(sub)) => EventHandshakeOutcome::Authenticated(reply, sub),
            Some(Err(())) => EventHandshakeOutcome::Deferred(reply),
            None => EventHandshakeOutcome::Unauthorized(reply),
        })
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::BAD_REQUEST)
}

fn is_retryable_store_error(err: &anyhow::Error) -> bool {
    err.is::<horon_network_core::Deferred>()
        || err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<rusqlite::Error>(),
                Some(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error {
                        code: rusqlite::ErrorCode::DatabaseBusy
                            | rusqlite::ErrorCode::DatabaseLocked,
                        ..
                    },
                    _
                ))
            )
        })
}

fn seal_push_event(key: &[u8; 32], event: &RelayPushEvent) -> Result<Vec<u8>> {
    let encoded = Zeroizing::new(serde_json::to_vec(event)?);
    seal(key, EVENTS_PUSH_AAD, &encoded)
}

async fn event_frames(state: Shared, mut socket: WebSocket, unauth_slot: OwnedSemaphorePermit) {
    let mut quit = state.quit.subscribe();
    let mut unauth_pings: u8 = 0;

    // Phase 1: authenticated Action::Rooms handshake within fixed WS_AUTH_TIMEOUT.
    let auth_sleep = sleep(WS_AUTH_TIMEOUT);
    tokio::pin!(auth_sleep);
    let (mut sub, _actor_guard) = loop {
        if *quit.borrow() || state.draining.load(Ordering::SeqCst) {
            let _ = timeout(Duration::from_secs(1), socket.send(restart_close_frame())).await;
            return;
        }
        let next = tokio::select! {
            _ = quit.changed() => {
                let _ = timeout(Duration::from_secs(1), socket.send(restart_close_frame())).await;
                return;
            }
            _ = &mut auth_sleep => {
                let _ = timeout(
                    Duration::from_secs(1),
                    socket.send(close_frame(1008, "authentication timeout")),
                )
                .await;
                return;
            }
            msg = socket.recv() => msg,
        };
        match next {
            Some(Ok(Message::Binary(bytes))) => {
                match authenticate_event_handshake(state.clone(), bytes).await {
                    Ok(EventHandshakeOutcome::Authenticated(reply, subscriber)) => {
                        let Some(actor_guard) =
                            state.try_acquire_actor_event_slot(&subscriber.actor)
                        else {
                            let _ = timeout(
                                Duration::from_secs(1),
                                socket.send(close_frame(
                                    WS_CLOSE_TRY_AGAIN_LATER,
                                    "per-actor socket limit",
                                )),
                            )
                            .await;
                            return;
                        };
                        drop(unauth_slot);
                        if !matches!(
                            timeout(
                                Duration::from_secs(5),
                                socket.send(Message::Binary(reply.into())),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            return;
                        }
                        break (subscriber, actor_guard);
                    }
                    Ok(EventHandshakeOutcome::Deferred(reply)) => {
                        let _ = timeout(
                            Duration::from_secs(2),
                            socket.send(Message::Binary(reply.into())),
                        )
                        .await;
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_TRY_AGAIN_LATER, "try again later")),
                        )
                        .await;
                        return;
                    }
                    Ok(EventHandshakeOutcome::Unauthorized(reply)) => {
                        let _ = timeout(
                            Duration::from_secs(2),
                            socket.send(Message::Binary(reply.into())),
                        )
                        .await;
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_UNAUTHORIZED, "unauthorized")),
                        )
                        .await;
                        return;
                    }
                    Err(status) => {
                        let frame = if state.draining.load(Ordering::SeqCst)
                            || status == StatusCode::SERVICE_UNAVAILABLE
                        {
                            restart_close_frame()
                        } else if status == StatusCode::TOO_MANY_REQUESTS {
                            close_frame(WS_CLOSE_TRY_AGAIN_LATER, "try again later")
                        } else {
                            close_frame(1008, "invalid event handshake")
                        };
                        let _ = timeout(Duration::from_secs(1), socket.send(frame)).await;
                        return;
                    }
                }
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                unauth_pings = unauth_pings.saturating_add(1);
                if unauth_pings > MAX_UNAUTH_PINGS {
                    let _ = timeout(
                        Duration::from_secs(1),
                        socket.send(close_frame(1008, "authentication required")),
                    )
                    .await;
                    return;
                }
            }
            Some(Ok(Message::Text(_))) => {
                // Reject pre-auth text frames including premature ping frames.
                let _ = timeout(
                    Duration::from_secs(1),
                    socket.send(close_frame(1008, "authentication required")),
                )
                .await;
                return;
            }
            _ => return,
        }
    };

    // Phase 2: stream encrypted metadata wake notifications until disconnect, revoke/rekey, idle
    // timeout (reset ONLY by client keepalive traffic, never by outbound broadcasts), or drain.
    let idle_sleep = sleep(EVENTS_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    let mut keepalive_window = Instant::now();
    let mut keepalive_count: u8 = 0;
    loop {
        if *quit.borrow() || state.draining.load(Ordering::SeqCst) {
            let _ = timeout(Duration::from_secs(1), socket.send(restart_close_frame())).await;
            break;
        }
        tokio::select! {
            _ = quit.changed() => {
                let _ = timeout(Duration::from_secs(1), socket.send(restart_close_frame())).await;
                break;
            }
            _ = &mut idle_sleep => {
                let _ = timeout(
                    Duration::from_secs(1),
                    socket.send(close_frame(1000, "idle timeout")),
                )
                .await;
                break;
            }
            ev = sub.events_rx.recv() => {
                match ev {
                    Ok(RelayEvent::ActorKeyChanged { actor, reason }) if actor == sub.actor => {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_UNAUTHORIZED, reason)),
                        )
                        .await;
                        break;
                    }
                    Ok(RelayEvent::MembershipAdded { room, actor }) if actor == sub.actor => {
                        sub.joined_rooms.insert(room.clone());
                        if let Ok(sealed) = seal_push_event(
                            &sub.push_key,
                            &RelayPushEvent::RoomsChanged { room: Some(room) },
                        ) && !matches!(
                            timeout(Duration::from_secs(5), socket.send(Message::Binary(sealed.into()))).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Ok(RelayEvent::MembershipRemoved { room, actor }) if actor == sub.actor => {
                        sub.joined_rooms.remove(&room);
                        if let Ok(sealed) = seal_push_event(
                            &sub.push_key,
                            &RelayPushEvent::RoomsChanged { room: Some(room) },
                        ) && !matches!(
                            timeout(Duration::from_secs(5), socket.send(Message::Binary(sealed.into()))).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Ok(RelayEvent::Invited { room, actor }) if actor == sub.actor => {
                        // Never add invited rooms to `joined_rooms`; only notify room-list change.
                        if let Ok(sealed) = seal_push_event(
                            &sub.push_key,
                            &RelayPushEvent::RoomsChanged { room: Some(room) },
                        ) && !matches!(
                            timeout(Duration::from_secs(5), socket.send(Message::Binary(sealed.into()))).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Ok(RelayEvent::KeyPublished { room, actor })
                        if actor == sub.actor && sub.joined_rooms.contains(&room) =>
                    {
                        if let Ok(sealed) = seal_push_event(
                            &sub.push_key,
                            &RelayPushEvent::RoomsChanged { room: Some(room) },
                        ) && !matches!(
                            timeout(Duration::from_secs(5), socket.send(Message::Binary(sealed.into()))).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Ok(RelayEvent::RequiredTaskChanged { room, actor })
                        if actor == sub.actor && sub.joined_rooms.contains(&room) =>
                    {
                        if let Ok(sealed) = seal_push_event(
                            &sub.push_key,
                            &RelayPushEvent::RoomsChanged { room: Some(room) },
                        ) && !matches!(
                            timeout(Duration::from_secs(5), socket.send(Message::Binary(sealed.into()))).await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Ok(RelayEvent::Message { room, seq, actor }) => {
                        if sub.joined_rooms.contains(&room)
                            && !state.is_sender_filtered_for(&sub.actor, &actor)
                            && let Ok(sealed) = seal_push_event(
                                &sub.push_key,
                                &RelayPushEvent::Message { room, seq, actor },
                            )
                            && !matches!(
                                timeout(Duration::from_secs(5), socket.send(Message::Binary(sealed.into()))).await,
                                Ok(Ok(()))
                            )
                        {
                            break;
                        }
                    }
                    Ok(RelayEvent::HandoverResync) => {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_TRY_AGAIN_LATER, "resync required")),
                        )
                        .await;
                        break;
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // Fail closed on lag: a Revoke, Rekey, or Role remove may have been skipped.
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_TRY_AGAIN_LATER, "resync required")),
                        )
                        .await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(text))) if text.as_str() == EVENTS_PING_TEXT => {
                        if keepalive_window.elapsed() >= EVENTS_KEEPALIVE_WINDOW {
                            keepalive_window = Instant::now();
                            keepalive_count = 0;
                        }
                        keepalive_count = keepalive_count.saturating_add(1);
                        if keepalive_count > MAX_EVENTS_KEEPALIVES_PER_WINDOW {
                            let _ = timeout(
                                Duration::from_secs(1),
                                socket.send(close_frame(1008, "keepalive rate exceeded")),
                            )
                            .await;
                            break;
                        }
                        idle_sleep.as_mut().reset(Instant::now() + EVENTS_IDLE_TIMEOUT);
                        if !matches!(
                            timeout(
                                Duration::from_secs(5),
                                socket.send(Message::Text(EVENTS_PONG_TEXT.into())),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        if keepalive_window.elapsed() >= EVENTS_KEEPALIVE_WINDOW {
                            keepalive_window = Instant::now();
                            keepalive_count = 0;
                        }
                        keepalive_count = keepalive_count.saturating_add(1);
                        if keepalive_count > MAX_EVENTS_KEEPALIVES_PER_WINDOW {
                            let _ = timeout(
                                Duration::from_secs(1),
                                socket.send(close_frame(1008, "keepalive rate exceeded")),
                            )
                            .await;
                            break;
                        }
                        idle_sleep.as_mut().reset(Instant::now() + EVENTS_IDLE_TIMEOUT);
                    }
                    Some(Ok(Message::Text(_))) => {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(1008, "unexpected text frame")),
                        )
                        .await;
                        break;
                    }
                    Some(Ok(Message::Binary(_))) => {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(1008, "unexpected binary frame")),
                        )
                        .await;
                        break;
                    }
                    _ => break,
                }
            }
        }
    }
}

async fn frames(state: Shared, mut socket: WebSocket, unauth_slot: OwnedSemaphorePermit) {
    let mut quit = state.quit.subscribe();
    let mut events_rx = state.events_tx.subscribe();
    let mut unauth_slot = Some(unauth_slot);
    let mut authenticated_actor: Option<String> = None;
    let mut _actor_rpc_guard: Option<ActorRpcSocketGuard> = None;
    let mut pings_since_rpc: u8 = 0;
    let idle_sleep = sleep(WS_AUTH_TIMEOUT);
    tokio::pin!(idle_sleep);
    loop {
        if *quit.borrow() || state.draining.load(Ordering::SeqCst) {
            let _ = timeout(Duration::from_secs(2), socket.send(restart_close_frame())).await;
            break;
        }
        let next = tokio::select! {
            _ = quit.changed() => {
                let _ = timeout(Duration::from_secs(2), socket.send(restart_close_frame())).await;
                break;
            }
            _ = &mut idle_sleep => {
                let _ = timeout(
                    Duration::from_secs(1),
                    socket.send(close_frame(1000, "idle timeout")),
                )
                .await;
                break;
            }
            ev = events_rx.recv() => {
                match ev {
                    Ok(RelayEvent::ActorKeyChanged { actor, reason })
                        if authenticated_actor.as_deref() == Some(actor.as_str()) =>
                    {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_UNAUTHORIZED, reason)),
                        )
                        .await;
                        break;
                    }
                    Ok(RelayEvent::HandoverResync) if authenticated_actor.is_some() => {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_TRY_AGAIN_LATER, "resync required")),
                        )
                        .await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) if authenticated_actor.is_some() => {
                        let _ = timeout(
                            Duration::from_secs(1),
                            socket.send(close_frame(WS_CLOSE_TRY_AGAIN_LATER, "resync required")),
                        )
                        .await;
                        break;
                    }
                    _ => continue,
                }
            }
            msg = socket.recv() => msg,
        };
        match next {
            Some(Ok(Message::Binary(bytes))) => {
                let outcome = match process(state.clone(), bytes).await {
                    Ok(outcome) => outcome,
                    Err(status) => {
                        let frame = if state.draining.load(Ordering::SeqCst)
                            || status == StatusCode::SERVICE_UNAVAILABLE
                        {
                            restart_close_frame()
                        } else if status == StatusCode::TOO_MANY_REQUESTS {
                            Message::Close(Some(CloseFrame {
                                code: 1013,
                                reason: "try again later".into(),
                            }))
                        } else {
                            Message::Close(None)
                        };
                        let _ = timeout(Duration::from_secs(2), socket.send(frame)).await;
                        break;
                    }
                };
                let mut actor_mismatch = false;
                let mut per_actor_limit_exceeded = false;
                if let Some(actor) = outcome.authenticated_actor {
                    if let Some(ref existing) = authenticated_actor {
                        if existing != &actor {
                            actor_mismatch = true;
                        }
                    } else if let Some(guard) = state.try_acquire_actor_rpc_slot(&actor) {
                        _actor_rpc_guard = Some(guard);
                        authenticated_actor = Some(actor);
                        drop(unauth_slot.take());
                    } else {
                        per_actor_limit_exceeded = true;
                    }
                    if !actor_mismatch && !per_actor_limit_exceeded {
                        pings_since_rpc = 0;
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                    }
                }
                if !matches!(
                    timeout(
                        Duration::from_secs(10),
                        socket.send(Message::Binary(outcome.reply.into()))
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    break;
                }
                if per_actor_limit_exceeded {
                    let _ = timeout(
                        Duration::from_secs(2),
                        socket.send(close_frame(
                            WS_CLOSE_TRY_AGAIN_LATER,
                            "per-actor socket limit",
                        )),
                    )
                    .await;
                    break;
                }
                if actor_mismatch {
                    let _ = timeout(
                        Duration::from_secs(2),
                        socket.send(close_frame(WS_CLOSE_UNAUTHORIZED, "actor mismatch")),
                    )
                    .await;
                    break;
                }
                if authenticated_actor.is_none() {
                    let frame = if outcome.retryable {
                        close_frame(WS_CLOSE_TRY_AGAIN_LATER, "try again later")
                    } else {
                        close_frame(WS_CLOSE_UNAUTHORIZED, "unauthorized")
                    };
                    let _ = timeout(Duration::from_secs(2), socket.send(frame)).await;
                    break;
                }
                if state.draining.load(Ordering::SeqCst) {
                    let _ =
                        timeout(Duration::from_secs(2), socket.send(restart_close_frame())).await;
                    break;
                }
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                pings_since_rpc = pings_since_rpc.saturating_add(1);
                let max_pings = if authenticated_actor.is_some() {
                    MAX_IDLE_PINGS
                } else {
                    MAX_UNAUTH_PINGS
                };
                if pings_since_rpc > max_pings {
                    let _ =
                        timeout(Duration::from_secs(2), socket.send(Message::Close(None))).await;
                    break;
                }
                if authenticated_actor.is_some() {
                    idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                }
                continue;
            }
            Some(Ok(Message::Text(_))) => {
                let _ = timeout(
                    Duration::from_secs(2),
                    socket.send(Message::Close(Some(CloseFrame {
                        code: 1008,
                        reason: "expected binary sealed packet".into(),
                    }))),
                )
                .await;
                break;
            }
            _ => break,
        }
    }
}

async fn signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn bind_tcp_listener(bind: SocketAddr, handover: bool) -> Result<TcpListener> {
    #[cfg(unix)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        use tokio::net::TcpStream;

        if !handover && bind.port() != 0 {
            // Refuse binding when another listener already owns this address, so SO_REUSEPORT
            // cannot be abused to silently split traffic with an unrelated local node.
            let probe_addr = if bind.ip().is_unspecified() {
                if bind.is_ipv4() {
                    SocketAddr::from(([127, 0, 0, 1], bind.port()))
                } else {
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], bind.port()))
                }
            } else {
                bind
            };
            let occupied = matches!(
                timeout(Duration::from_millis(80), TcpStream::connect(probe_addr)).await,
                Ok(Ok(_))
            );
            ensure!(
                !occupied,
                "cannot bind relay address {bind}: address already in use"
            );
        }
        let socket = Socket::new(Domain::for_address(bind), Type::STREAM, Some(Protocol::TCP))
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .set_reuse_address(true)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .set_reuse_port(true)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .set_nonblocking(true)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .bind(&bind.into())
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        socket
            .listen(1024)
            .with_context(|| format!("cannot bind relay address {bind}"))?;
        let std_listener: std::net::TcpListener = socket.into();
        TcpListener::from_std(std_listener)
            .with_context(|| format!("cannot bind relay address {bind}"))
    }
    #[cfg(not(unix))]
    {
        ensure!(
            !handover,
            "SO_REUSEPORT handover is only supported on macOS and Linux"
        );
        TcpListener::bind(bind)
            .await
            .with_context(|| format!("cannot bind relay address {bind}"))
    }
}

fn current_exe_sha256() -> Option<String> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    const MAX_EXE_BYTES: u64 = 512 * 1024 * 1024;
    let exe = std::env::current_exe().ok()?;
    let meta = std::fs::metadata(&exe).ok()?;
    if !meta.is_file() || meta.len() > MAX_EXE_BYTES {
        return None;
    }
    let mut file = std::fs::File::open(&exe).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.checked_add(n as u64)?;
                if total > MAX_EXE_BYTES {
                    return None;
                }
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(hex::encode(hasher.finalize()))
}

fn write_ready_file(path: &Path, bind: SocketAddr, control_addr: Option<SocketAddr>) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "ready file path must be a regular non-symlink file"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut ready = json!({
        "pid": std::process::id(),
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": {"min": 1, "max": 1},
        "schema_version": horon_network_core::SCHEMA_VERSION,
        "bind": bind.to_string(),
        "control_addr": control_addr.map(|addr| addr.to_string()),
        "started_at": now(),
    });
    if let Some(exe_sha256) = current_exe_sha256() {
        ready["binary_sha256"] = json!(exe_sha256);
    }
    let payload = serde_json::to_vec_pretty(&ready)?;
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".ready-{}-{}.tmp",
        std::process::id(),
        &super::random_id()[..8]
    ));
    let write_res: Result<()> = (|| {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res.and_then(|()| std::fs::rename(&tmp, path).map_err(Into::into)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn remove_ready_file_if_owned(path: &Path) {
    use std::io::Read as _;
    const MAX_READY_BYTES: u64 = 64 * 1024;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_READY_BYTES {
        return;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_READY_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_READY_BYTES
    {
        return;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return;
    };
    if value["pid"].as_u64() == Some(u64::from(std::process::id())) {
        let _ = std::fs::remove_file(path);
    }
}

/// Serve a single authenticated protocol on TCP and optionally a local Unix socket.
pub async fn serve(
    store: Store,
    key: Identity,
    bind: SocketAddr,
    socket: Option<&Path>,
) -> Result<()> {
    let mut options = ServeOptions::new(bind);
    options.socket = socket.map(Path::to_path_buf);
    serve_with_options(store, key, options).await
}

fn load_filters_from_sqlite(path: &Path) -> Result<HashMap<(String, String), String>> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let mut stmt =
        conn.prepare("SELECT actor, peer, mode FROM filters WHERE mode IN ('mute', 'block')")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut out = HashMap::new();
    for row in rows {
        let (k, v) = row?;
        out.insert(k, v);
    }
    Ok(out)
}

fn preload_filters(
    store: &Store,
    db_path: Option<&Path>,
) -> Result<HashMap<(String, String), String>> {
    if let Some(path) = db_path {
        // Fail closed when db_path is explicitly provided; NEVER fall back to /tmp backup.
        return load_filters_from_sqlite(path)
            .with_context(|| format!("cannot preload SQLite filters from {}", path.display()));
    }
    // Embedder/test fallback when db_path is omitted: create an exclusive 0700 temp directory
    // with RAII cleanup so network.db is never exposed world-readable in /tmp.
    struct PrivateTempDir(PathBuf);
    impl Drop for PrivateTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir_path = std::env::temp_dir().join(format!(
        "horon-relay-filters-{}-{}",
        std::process::id(),
        &super::random_id()[..16]
    ));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir_path)
        .context("cannot create private temp dir for filter preload")?;
    let _guard = PrivateTempDir(dir_path.clone());
    let snap = dir_path.join("filters-snap.db");
    store
        .backup(&snap)
        .context("cannot snapshot store for filter preload")?;
    load_filters_from_sqlite(&snap).context("cannot read SQLite filters from snapshot")
}

/// Serve the authenticated relay with zero-downtime handover, drain timeout, and control options.
pub async fn serve_with_options(store: Store, key: Identity, options: ServeOptions) -> Result<()> {
    if let Some(control_bind) = options.control_bind {
        ensure!(
            control_bind.ip().is_loopback(),
            "control listener must bind to loopback"
        );
    }
    let initial_filters = preload_filters(&store, options.db_path.as_deref())?;
    let listener = bind_tcp_listener(options.bind, options.handover).await?;
    let bound_addr = listener.local_addr()?;

    let (quit, mut rx) = watch::channel(false);
    let (events_tx, _) = broadcast::channel(EVENTS_CHANNEL_CAPACITY);
    let state = Arc::new(Relay {
        store: Mutex::new(store),
        key,
        workers: Arc::new(Semaphore::new(16)),
        sockets: Arc::new(Semaphore::new(128)),
        unauth_sockets: Arc::new(Semaphore::new(MAX_UNAUTH_RPC_SOCKETS)),
        event_sockets: Arc::new(Semaphore::new(256)),
        unauth_event_sockets: Arc::new(Semaphore::new(MAX_UNAUTH_EVENT_SOCKETS)),
        actor_rpc_sockets: Mutex::new(HashMap::new()),
        actor_event_sockets: Mutex::new(HashMap::new()),
        filters: Mutex::new(initial_filters),
        draining: AtomicBool::new(false),
        active_requests: AtomicUsize::new(0),
        active_sockets: AtomicUsize::new(0),
        active_event_sockets: AtomicUsize::new(0),
        events_tx,
        quit: quit.clone(),
    });
    struct ServeCleanupGuard {
        state: Shared,
        quit: watch::Sender<bool>,
        handover_watcher: Option<tokio::task::JoinHandle<()>>,
        control: Option<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)>,
        #[cfg(unix)]
        local: Option<(tokio::task::JoinHandle<std::io::Result<()>>, PathBuf, u64)>,
        ready_file: Option<PathBuf>,
        disarmed: bool,
    }
    impl Drop for ServeCleanupGuard {
        fn drop(&mut self) {
            if self.disarmed {
                return;
            }
            self.state.draining.store(true, Ordering::SeqCst);
            self.quit.send_replace(true);
            if let Some(watcher) = self.handover_watcher.take() {
                watcher.abort();
            }
            if let Some((_, ctrl_task)) = self.control.take() {
                ctrl_task.abort();
            }
            #[cfg(unix)]
            if let Some((task, path, inode)) = self.local.take() {
                use std::os::unix::fs::MetadataExt;
                task.abort();
                if let Ok(meta) = std::fs::symlink_metadata(&path)
                    && meta.ino() == inode
                {
                    let _ = std::fs::remove_file(&path);
                }
            }
            if let Some(ready_path) = self.ready_file.take() {
                remove_ready_file_if_owned(&ready_path);
            }
        }
    }

    let mut cleanup_guard = ServeCleanupGuard {
        state: state.clone(),
        quit: quit.clone(),
        handover_watcher: None,
        control: None,
        #[cfg(unix)]
        local: None,
        ready_file: None,
        disarmed: false,
    };

    cleanup_guard.handover_watcher = options.handover_promoted.map(|mut promoted_rx| {
        let state_bg = state.clone();
        let db_path = options.db_path.clone();
        let mut quit_bg = quit.subscribe();
        tokio::spawn(async move {
            loop {
                if *promoted_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = quit_bg.changed() => return,
                    res = promoted_rx.changed() => {
                        if res.is_err() {
                            return;
                        }
                    }
                }
            }
            // Reload SQLite filters under `store` lock so no concurrent Action::Filter is lost,
            // then close pre-promotion /v1/events sockets with 1013 so membership/revocations resync.
            let state_reload = state_bg.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(store_guard) = state_reload.store.lock()
                    && let Ok(reloaded) = preload_filters(&store_guard, db_path.as_deref())
                    && let Ok(mut f) = state_reload.filters.lock()
                {
                    *f = reloaded;
                }
            })
            .await;
            let _ = state_bg.events_tx.send(RelayEvent::HandoverResync);
        })
    });
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/endpoint", get(endpoint_info))
        .route("/v1/rpc", post(rpc))
        .route("/v1/ws", get(upgrade))
        .route("/v1/events", get(upgrade_events).post(sse_events))
        .layer(DefaultBodyLimit::max(MAX_PACKET))
        .layer(middleware::from_fn(security_headers))
        .with_state(state.clone());

    cleanup_guard.control = if let Some(control_bind) = options.control_bind {
        let ctrl_listener = TcpListener::bind(control_bind)
            .await
            .context("cannot bind relay control address")?;
        let ctrl_addr = ctrl_listener.local_addr()?;
        let ctrl_router = app.clone();
        let mut ctrl_done = rx.clone();
        let task = tokio::spawn(async move {
            axum::serve(ctrl_listener, ctrl_router)
                .with_graceful_shutdown(async move {
                    let _ = ctrl_done.changed().await;
                })
                .await
        });
        Some((ctrl_addr, task))
    } else {
        None
    };

    #[cfg(not(unix))]
    ensure!(
        options.socket.is_none(),
        "Unix sockets require macOS or Linux"
    );

    #[cfg(unix)]
    {
        cleanup_guard.local = if let Some(path) = options.socket.as_deref() {
            use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    ensure!(
                        !meta.file_type().is_symlink() && meta.file_type().is_socket(),
                        "socket path is not a Unix socket"
                    );
                    if !options.handover {
                        ensure!(
                            tokio::net::UnixStream::connect(path).await.is_err(),
                            "socket path busy"
                        );
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            // Keep the staged name compact (`.s<4hex>`, 6 bytes) so any valid Unix socket path
            // within macOS sun_path (103 non-NUL bytes) or Linux sun_path (107 bytes) binds cleanly,
            // and set mode 0600 before moving into place so umask never exposes the socket.
            #[cfg(target_os = "linux")]
            const MAX_SUN_PATH_BYTES: usize = 107;
            #[cfg(not(target_os = "linux"))]
            const MAX_SUN_PATH_BYTES: usize = 103;
            let (sock, staged) = {
                let mut bound = None;
                let mut last_err = None;
                for _ in 0..8 {
                    let candidate = parent.join(format!(".s{}", &super::random_id()[..4]));
                    if candidate.as_os_str().len() > MAX_SUN_PATH_BYTES {
                        anyhow::bail!(
                            "Unix socket staging path {} exceeds platform sun_path limit ({MAX_SUN_PATH_BYTES} bytes); choose a shorter socket directory",
                            candidate.display()
                        );
                    }
                    match tokio::net::UnixListener::bind(&candidate) {
                        Ok(listener) => {
                            bound = Some((listener, candidate));
                            break;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                            last_err = Some(err);
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
                match bound {
                    Some(pair) => pair,
                    None => {
                        return Err(last_err
                            .unwrap_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::AddrInUse,
                                    "cannot allocate unique Unix socket staging path",
                                )
                            })
                            .into());
                    }
                }
            };
            let bind_res: Result<u64> = (|| {
                std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
                let inode = std::fs::symlink_metadata(&staged)?.ino();
                std::fs::rename(&staged, path)?;
                Ok(inode)
            })();
            let inode = match bind_res {
                Ok(inode) => inode,
                Err(err) => {
                    let _ = std::fs::remove_file(&staged);
                    return Err(err);
                }
            };
            let router = app.clone();
            let mut done = rx.clone();
            Some((
                tokio::spawn(async move {
                    axum::serve(sock, router)
                        .with_graceful_shutdown(async move {
                            let _ = done.changed().await;
                        })
                        .await
                }),
                path.to_path_buf(),
                inode,
            ))
        } else {
            None
        };
    }

    if let Some(ready_path) = options.ready_file.as_deref() {
        let ctrl_addr = cleanup_guard.control.as_ref().map(|(addr, _)| *addr);
        write_ready_file(ready_path, bound_addr, ctrl_addr)?;
        cleanup_guard.ready_file = Some(ready_path.to_path_buf());
    }

    let state_shutdown = state.clone();
    let quit_signal = quit.clone();
    let main_serve = axum::serve(listener, app).with_graceful_shutdown(async move {
        tokio::select! {
            _ = signal() => {
                state_shutdown.draining.store(true, Ordering::SeqCst);
                quit_signal.send_replace(true);
            }
            _ = rx.changed() => {
                state_shutdown.draining.store(true, Ordering::SeqCst);
            }
        }
    });

    let result = main_serve.await;
    state.draining.store(true, Ordering::SeqCst);
    quit.send_replace(true);

    let drain_budget = options.drain_timeout;
    let _ = timeout(drain_budget, async {
        while state.active_requests.load(Ordering::SeqCst) > 0
            || state.active_sockets.load(Ordering::SeqCst) > 0
            || state.active_event_sockets.load(Ordering::SeqCst) > 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    if let Some((_, mut ctrl_task)) = cleanup_guard.control.take()
        && timeout(Duration::from_secs(2), &mut ctrl_task)
            .await
            .is_err()
    {
        ctrl_task.abort();
    }

    #[cfg(unix)]
    if let Some((mut task, path, inode)) = cleanup_guard.local.take() {
        use std::os::unix::fs::MetadataExt;
        if timeout(Duration::from_secs(5), &mut task).await.is_err() {
            task.abort();
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.ino() == inode
        {
            let _ = std::fs::remove_file(&path);
        }
    }

    if let Some(watcher) = cleanup_guard.handover_watcher.take() {
        watcher.abort();
    }
    if let Some(ready_path) = cleanup_guard.ready_file.take() {
        remove_ready_file_if_owned(&ready_path);
    }
    cleanup_guard.disarmed = true;

    result?;
    Ok(())
}
