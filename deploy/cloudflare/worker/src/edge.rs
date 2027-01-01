//! Cloudflare Workers edge router, SQLite-backed Durable Object (`RelayObject`) with
//! WebSocket Hibernation, Cron Trigger maintenance/R2 snapshots, and Queue/D1 audit consumer.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result as AnyResult, anyhow};
use futures_channel::mpsc;
use futures_util::{FutureExt, StreamExt};
use horon_network_crypto::Identity;
use serde_json::json;
use worker::*;
use zeroize::Zeroizing;

use crate::{
    events_wire::{
        EVENTS_PING_TEXT, EVENTS_PONG_TEXT, EVENTS_WS_TAG, EventHandshakeOutcome,
        EventSocketAttachment, MAX_EVENT_SOCKETS, MAX_EVENT_SOCKETS_PER_ACTOR,
        MAX_RPC_SOCKETS_PER_ACTOR, RPC_WS_TAG, RpcPushHint, RpcSocketAttachment, SSE_PING_FRAME,
        SocketDirective, SweepAlarmDecision, UNAUTH_SOCKET_TTL_SECS, WS_CLOSE_TRY_AGAIN_LATER,
        WS_CLOSE_UNAUTHORIZED, authenticate_event_packet, evaluate_event_admission,
        evaluate_rpc_admission, format_sse_close, format_sse_push, format_sse_ready,
        handle_rpc_packet_with_push, has_websocket_upgrade_header, plan_event_directives,
        plan_rpc_revocation_closes, plan_sweep_alarm_update, select_excess_actor_sockets,
        select_excess_rpc_actor_sockets,
    },
    protocol::{AuditEvent, MAX_PACKET},
    sql_db::DoSqlDb,
    store::{CloudflareStore, endpoint_payload, health_payload, parse_store_key, valid_hash},
};

const DEFAULT_RELAY_OBJECT_NAME: &str = "primary";
const INTERNAL_MAINTENANCE_PATH: &str = "/internal/maintenance";
const INTERNAL_HEADER: &str = "x-horon-internal";
const INTERNAL_HEADER_VALUE: &str = "scheduled";
const DEFAULT_BACKUP_RETENTION: usize = 30;
const MAX_BACKUP_RETENTION: usize = 365;
const MAX_BACKUP_LIST_PAGES: usize = 8;
const MAX_ACTIVE_SOCKETS: usize = 128;
static D1_SCHEMA_READY: AtomicBool = AtomicBool::new(false);

struct RelaySecrets {
    identity: Identity,
    store_key: Zeroizing<[u8; 32]>,
}

fn now_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn is_browser_request(headers: &Headers) -> bool {
    [
        "origin",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
    ]
    .iter()
    .any(|name| headers.get(name).ok().flatten().is_some())
}

fn with_security_headers(mut resp: Response) -> Result<Response> {
    let headers = resp.headers_mut();
    headers.set("cache-control", "no-store")?;
    headers.set("x-content-type-options", "nosniff")?;
    headers.set("x-frame-options", "DENY")?;
    headers.set("referrer-policy", "no-referrer")?;
    headers.set("cross-origin-resource-policy", "same-origin")?;
    Ok(resp)
}

fn exceeds_packet_limit(headers: &Headers) -> bool {
    headers
        .get("content-length")
        .ok()
        .flatten()
        .is_some_and(|raw| {
            !raw.trim()
                .parse::<usize>()
                .is_ok_and(|len| len <= MAX_PACKET)
        })
}

fn backup_retention(env: &Env) -> usize {
    env.var("HORON_BACKUP_RETENTION")
        .ok()
        .and_then(|v| v.to_string().trim().parse::<usize>().ok())
        .map(|n| n.min(MAX_BACKUP_RETENTION))
        .unwrap_or(DEFAULT_BACKUP_RETENTION)
}

fn relay_object_name(env: &Env) -> String {
    env.var("HORON_RELAY_OBJECT_NAME")
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY_OBJECT_NAME.to_owned())
}

fn load_and_bootstrap(state: &State, env: &Env) -> AnyResult<RelaySecrets> {
    let raw_identity = Zeroizing::new(
        env.secret("HORON_RELAY_IDENTITY")
            .map_err(|_| anyhow!("missing secret HORON_RELAY_IDENTITY"))?
            .to_string(),
    );
    let identity: Identity =
        serde_json::from_str(&raw_identity).context("invalid HORON_RELAY_IDENTITY JSON")?;

    let raw_store_key = Zeroizing::new(
        env.secret("HORON_STORE_KEY")
            .map_err(|_| anyhow!("missing secret HORON_STORE_KEY"))?
            .to_string(),
    );
    let store_key = parse_store_key(&raw_store_key)?;

    let admin_fingerprint = env
        .secret("HORON_ADMIN_FINGERPRINT")
        .map(|s| s.to_string())
        .or_else(|_| env.var("HORON_ADMIN_FINGERPRINT").map(|v| v.to_string()))
        .map_err(|_| anyhow!("missing HORON_ADMIN_FINGERPRINT"))?
        .trim()
        .to_owned();
    valid_hash(&admin_fingerprint)?;

    let db = DoSqlDb::new(state);
    let _ = CloudflareStore::init(&db, *store_key, &admin_fingerprint)?;

    Ok(RelaySecrets {
        identity,
        store_key,
    })
}

async fn emit_audit_event(env: &Env, event: Option<AuditEvent>) {
    let Some(event) = event else {
        return;
    };
    if let Ok(queue) = env.queue("HORON_EVENTS") {
        let _ = queue.send(event).await;
    }
}

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();
    let method = req.method();

    if method == Method::Get && path == "/health" {
        let resp = Response::from_json(&health_payload())?;
        return with_security_headers(resp);
    }

    if is_browser_request(req.headers()) {
        return with_security_headers(Response::error("forbidden", 403)?);
    }

    match (method, path.as_str()) {
        (Method::Get, "/v1/endpoint") => {
            let namespace = env.durable_object("HORON_RELAY")?;
            let stub = namespace.get_by_name(&relay_object_name(&env))?;
            stub.fetch_with_request(req).await
        }
        (Method::Post, "/v1/rpc") | (Method::Post, "/v1/events") => {
            if exceeds_packet_limit(req.headers()) {
                return with_security_headers(Response::error("payload too large", 413)?);
            }
            let namespace = env.durable_object("HORON_RELAY")?;
            let stub = namespace.get_by_name(&relay_object_name(&env))?;
            // Responses from Durable Object stubs have immutable headers; RelayObject
            // attaches security headers before returning non-101 responses.
            stub.fetch_with_request(req).await
        }
        (Method::Get, "/v1/ws") | (Method::Get, "/v1/events") => {
            let namespace = env.durable_object("HORON_RELAY")?;
            let stub = namespace.get_by_name(&relay_object_name(&env))?;
            stub.fetch_with_request(req).await
        }
        _ => with_security_headers(Response::error("not found", 404)?),
    }
}

#[event(scheduled)]
pub async fn scheduled(_event: ScheduledEvent, env: Env, ctx: ScheduleContext) {
    ctx.wait_until(async move {
        if let Ok(namespace) = env.durable_object("HORON_RELAY")
            && let Ok(stub) = namespace.get_by_name(&relay_object_name(&env))
        {
            let headers = Headers::new();
            let _ = headers.set(INTERNAL_HEADER, INTERNAL_HEADER_VALUE);
            let mut init = RequestInit::new();
            init.with_method(Method::Post).with_headers(headers);
            if let Ok(req) = Request::new_with_init(
                &format!("https://relay.internal{INTERNAL_MAINTENANCE_PATH}"),
                &init,
            ) {
                let _ = stub.fetch_with_request(req).await;
            }
        }
    });
}

#[event(queue)]
pub async fn queue(batch: MessageBatch<AuditEvent>, env: Env, _ctx: Context) -> Result<()> {
    let d1 = env.d1("HORON_D1").ok();
    if let Some(db) = &d1
        && !D1_SCHEMA_READY.load(Ordering::Acquire)
    {
        db.prepare(
            "CREATE TABLE IF NOT EXISTS horon_audit_mirror(id INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL, room TEXT, seq INTEGER)",
        )
        .run()
        .await?;
        db.prepare(
            "CREATE INDEX IF NOT EXISTS horon_audit_mirror_stamp ON horon_audit_mirror(stamp)",
        )
        .run()
        .await?;
        db.prepare(
            "CREATE INDEX IF NOT EXISTS horon_audit_mirror_actor ON horon_audit_mirror(actor, stamp)",
        )
        .run()
        .await?;
        D1_SCHEMA_READY.store(true, Ordering::Release);
    }

    for msg in batch.messages()? {
        let ev = msg.body();
        if let Some(db) = &d1 {
            let room_val = ev
                .room
                .as_deref()
                .map_or(wasm_bindgen::JsValue::NULL, wasm_bindgen::JsValue::from_str);
            let seq_val = ev.seq.map_or(wasm_bindgen::JsValue::NULL, |s| {
                wasm_bindgen::JsValue::from_f64(s as f64)
            });
            db.prepare(
                "INSERT INTO horon_audit_mirror(stamp,actor,action,outcome,room,seq) VALUES(?1,?2,?3,?4,?5,?6)",
            )
            .bind(&[
                wasm_bindgen::JsValue::from_f64(ev.stamp as f64),
                wasm_bindgen::JsValue::from_str(&ev.actor),
                wasm_bindgen::JsValue::from_str(&ev.action),
                wasm_bindgen::JsValue::from_str(&ev.outcome),
                room_val,
                seq_val,
            ])?
            .run()
            .await?;
        }
        msg.ack();
    }
    Ok(())
}

struct SseSubscriber {
    attachment: EventSocketAttachment,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

struct SseCleanupGuard {
    id: u64,
    subscribers: Arc<Mutex<HashMap<u64, SseSubscriber>>>,
}

impl Drop for SseCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.subscribers.lock() {
            map.remove(&self.id);
        }
    }
}

#[durable_object]
pub struct RelayObject {
    state: State,
    env: Env,
    secrets: OnceLock<RelaySecrets>,
    sse_subscribers: Arc<Mutex<HashMap<u64, SseSubscriber>>>,
    next_sse_id: AtomicU64,
}

impl RelayObject {
    fn ensure_ready(&self) -> AnyResult<&RelaySecrets> {
        if let Some(cached) = self.secrets.get() {
            return Ok(cached);
        }
        let loaded = load_and_bootstrap(&self.state, &self.env)?;
        let _ = self.secrets.set(loaded);
        self.secrets
            .get()
            .ok_or_else(|| anyhow!("relay secrets unavailable"))
    }

    fn process_packet(
        &self,
        raw_packet: &[u8],
    ) -> AnyResult<(Vec<u8>, Option<AuditEvent>, RpcPushHint, bool)> {
        let secrets = self.ensure_ready()?;
        let db = DoSqlDb::new(&self.state);
        let store = CloudflareStore::initialized(&db, *secrets.store_key);
        handle_rpc_packet_with_push(&store, &secrets.identity, raw_packet, now_secs())
    }

    fn is_events_socket(&self, ws: &WebSocket) -> bool {
        self.state
            .get_tags(ws)
            .iter()
            .any(|tag| tag == EVENTS_WS_TAG)
    }

    fn sweep_expired_sockets(&self, now: i64) -> Option<u64> {
        let mut next_delay: Option<u64> = None;
        for ws in self.state.get_websockets() {
            if self.is_events_socket(&ws) {
                match ws
                    .deserialize_attachment::<EventSocketAttachment>()
                    .ok()
                    .flatten()
                {
                    None => {
                        let _ = ws.close(Some(1008), Some("invalid event attachment"));
                    }
                    Some(att) if att.is_stale_unauthenticated(now) => {
                        let _ = ws.close(Some(1008), Some("authentication timeout"));
                    }
                    Some(att) => {
                        if let Some(rem) = att.remaining_unauth_secs(now) {
                            next_delay = Some(next_delay.map_or(rem, |cur| cur.min(rem)));
                        }
                    }
                }
            } else {
                match ws
                    .deserialize_attachment::<RpcSocketAttachment>()
                    .ok()
                    .flatten()
                {
                    None => {
                        let _ = ws.close(Some(1008), Some("invalid rpc attachment"));
                    }
                    Some(att) if att.is_stale_unauthenticated(now) => {
                        let _ = ws.close(Some(1008), Some("authentication timeout"));
                    }
                    Some(att) if att.is_idle_expired(now) => {
                        let _ = ws.close(Some(1000), Some("idle timeout"));
                    }
                    Some(att) => {
                        let rem = att.remaining_ttl_secs(now);
                        next_delay = Some(next_delay.map_or(rem, |cur| cur.min(rem)));
                    }
                }
            }
        }
        next_delay
    }

    async fn ensure_sweep_alarm(&self, delay_secs: u64) {
        let storage = self.state.storage();
        let now = now_secs();
        let now_ms = now.saturating_mul(1000);
        let delay_secs = delay_secs.max(1);
        let existing = storage.get_alarm().await.ok().flatten();
        match plan_sweep_alarm_update(existing, now_ms, delay_secs) {
            SweepAlarmDecision::Keep => {}
            SweepAlarmDecision::SetDelay(secs) => {
                let _ = storage
                    .set_alarm(std::time::Duration::from_secs(secs))
                    .await;
            }
            SweepAlarmDecision::SweepNowAndReschedule => {
                let next_delay = self.sweep_expired_sockets(now);
                let final_delay = next_delay
                    .map_or(delay_secs, |rem| rem.min(delay_secs))
                    .max(1);
                let _ = storage
                    .set_alarm(std::time::Duration::from_secs(final_delay))
                    .await;
            }
        }
    }

    fn notify_event_subscribers(&self, hint: &RpcPushHint) {
        if matches!(hint, RpcPushHint::None) {
            return;
        }
        if matches!(hint, RpcPushHint::ActorKeyChanged { .. }) {
            let rpc_sockets: Vec<WebSocket> = self
                .state
                .get_websockets()
                .into_iter()
                .filter(|ws| !self.is_events_socket(ws))
                .collect();
            if !rpc_sockets.is_empty() {
                let rpc_atts: Vec<Option<RpcSocketAttachment>> = rpc_sockets
                    .iter()
                    .map(|ws| ws.deserialize_attachment().ok().flatten())
                    .collect();
                for idx in plan_rpc_revocation_closes(hint, &rpc_atts) {
                    if let Some(ws) = rpc_sockets.get(idx) {
                        let _ = ws.close(
                            Some(WS_CLOSE_UNAUTHORIZED),
                            Some("actor revoked or rekeyed"),
                        );
                    }
                }
            }
        }
        let sockets = self.state.get_websockets_with_tag(EVENTS_WS_TAG);
        let sse_snapshot: Vec<(u64, EventSocketAttachment)> = self
            .sse_subscribers
            .lock()
            .map(|map| {
                map.iter()
                    .map(|(id, sub)| (*id, sub.attachment.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if sockets.is_empty() && sse_snapshot.is_empty() {
            return;
        }
        let db = DoSqlDb::new(&self.state);
        if !sockets.is_empty() {
            let attachments: Vec<Option<EventSocketAttachment>> = sockets
                .iter()
                .map(|ws| ws.deserialize_attachment().ok().flatten())
                .collect();
            if let Ok(directives) = plan_event_directives(&db, hint, &attachments, now_secs()) {
                for (idx, directive) in directives {
                    let Some(ws) = sockets.get(idx) else {
                        continue;
                    };
                    match directive {
                        SocketDirective::Send(frame) => {
                            if ws.send_with_bytes(&frame).is_err() {
                                let _ = ws.close(Some(1011), Some("event delivery failed"));
                            }
                        }
                        SocketDirective::Close { code, reason } => {
                            let _ = ws.close(Some(code), Some(reason));
                        }
                    }
                }
            }
        }
        if !sse_snapshot.is_empty() {
            let sse_atts: Vec<Option<EventSocketAttachment>> = sse_snapshot
                .iter()
                .map(|(_, att)| Some(att.clone()))
                .collect();
            if let Ok(directives) = plan_event_directives(&db, hint, &sse_atts, now_secs()) {
                let mut dead_ids = Vec::new();
                if let Ok(map) = self.sse_subscribers.lock() {
                    for (idx, directive) in directives {
                        let Some((sub_id, att)) = sse_snapshot.get(idx) else {
                            continue;
                        };
                        let Some(sub) = map.get(sub_id) else {
                            continue;
                        };
                        match directive {
                            SocketDirective::Send(frame) => {
                                if sub.tx.unbounded_send(format_sse_push(&frame)).is_err() {
                                    dead_ids.push(*sub_id);
                                }
                            }
                            SocketDirective::Close { code, reason } => {
                                if let Ok(push_key) = att.decode_push_key()
                                    && let Ok(close_chunk) =
                                        format_sse_close(&push_key, code, reason)
                                {
                                    let _ = sub.tx.unbounded_send(close_chunk);
                                }
                                sub.tx.close_channel();
                                dead_ids.push(*sub_id);
                            }
                        }
                    }
                }
                if !dead_ids.is_empty()
                    && let Ok(mut map) = self.sse_subscribers.lock()
                {
                    for id in dead_ids {
                        map.remove(&id);
                    }
                }
            }
        }
    }
}

impl DurableObject for RelayObject {
    fn new(state: State, env: Env) -> Self {
        if let Ok(pair) = WebSocketRequestResponsePair::new(EVENTS_PING_TEXT, EVENTS_PONG_TEXT) {
            state.set_websocket_auto_response(&pair);
        }
        Self {
            state,
            env,
            secrets: OnceLock::new(),
            sse_subscribers: Arc::new(Mutex::new(HashMap::new())),
            next_sse_id: AtomicU64::new(1),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Get, "/v1/endpoint") => {
                if is_browser_request(req.headers()) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                let secrets = match self.ensure_ready() {
                    Ok(s) => s,
                    Err(_) => {
                        return with_security_headers(Response::error(
                            "relay secrets not configured",
                            503,
                        )?);
                    }
                };
                with_security_headers(Response::from_json(&endpoint_payload(
                    &secrets.identity.public(),
                ))?)
            }
            (Method::Post, "/v1/rpc") => {
                if is_browser_request(req.headers()) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                if exceeds_packet_limit(req.headers()) {
                    return with_security_headers(Response::error("payload too large", 413)?);
                }
                let bytes = req.bytes().await?;
                if bytes.len() > MAX_PACKET {
                    return with_security_headers(Response::error("payload too large", 413)?);
                }
                match self.process_packet(&bytes) {
                    Ok((reply, event, push_hint, _retryable)) => {
                        self.notify_event_subscribers(&push_hint);
                        emit_audit_event(&self.env, event).await;
                        with_security_headers(Response::from_bytes(reply)?)
                    }
                    Err(_) => with_security_headers(Response::error("bad request", 400)?),
                }
            }
            (Method::Get, "/v1/ws") => {
                if is_browser_request(req.headers()) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                let upgrade = req.headers().get("upgrade")?;
                if !has_websocket_upgrade_header(upgrade.as_deref()) {
                    return with_security_headers(Response::error(
                        "expected websocket upgrade",
                        426,
                    )?);
                }
                let now = now_secs();
                let rpc_sockets: Vec<WebSocket> = self
                    .state
                    .get_websockets()
                    .into_iter()
                    .filter(|ws| !self.is_events_socket(ws))
                    .collect();
                let rpc_attachments: Vec<Option<RpcSocketAttachment>> = rpc_sockets
                    .iter()
                    .map(|ws| ws.deserialize_attachment().ok().flatten())
                    .collect();
                let (evict_indices, admit) =
                    evaluate_rpc_admission(&rpc_attachments, MAX_ACTIVE_SOCKETS, now);
                for idx in evict_indices {
                    if let Some(stale_ws) = rpc_sockets.get(idx) {
                        let _ = stale_ws.close(Some(1008), Some("authentication timeout"));
                    }
                }
                if !admit {
                    return with_security_headers(Response::error(
                        "too many websocket connections",
                        429,
                    )?);
                }
                let pair = WebSocketPair::new()?;
                self.state
                    .accept_websocket_with_tags(&pair.server, &[RPC_WS_TAG]);
                if pair
                    .server
                    .serialize_attachment(RpcSocketAttachment::unauthenticated(now))
                    .is_err()
                {
                    let _ = pair.server.close(Some(1011), Some("attachment error"));
                    return with_security_headers(Response::error(
                        "websocket initialization failed",
                        500,
                    )?);
                }
                self.ensure_sweep_alarm(UNAUTH_SOCKET_TTL_SECS as u64 + 1)
                    .await;
                Response::from_websocket(pair.client)
            }
            (Method::Get, "/v1/events") => {
                if is_browser_request(req.headers()) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                let upgrade = req.headers().get("upgrade")?;
                if !has_websocket_upgrade_header(upgrade.as_deref()) {
                    return with_security_headers(Response::error(
                        "expected websocket upgrade",
                        426,
                    )?);
                }
                let now = now_secs();
                let existing = self.state.get_websockets_with_tag(EVENTS_WS_TAG);
                let attachments: Vec<Option<EventSocketAttachment>> = existing
                    .iter()
                    .map(|ws| ws.deserialize_attachment().ok().flatten())
                    .collect();
                let sse_count = self.sse_subscribers.lock().map(|m| m.len()).unwrap_or(0);
                let (evict_indices, admit) = evaluate_event_admission(&attachments, now);
                for idx in evict_indices {
                    if let Some(stale_ws) = existing.get(idx) {
                        let _ = stale_ws.close(Some(1008), Some("authentication timeout"));
                    }
                }
                if !admit || existing.len().saturating_add(sse_count) >= MAX_EVENT_SOCKETS {
                    return with_security_headers(Response::error(
                        "too many event stream connections",
                        429,
                    )?);
                }
                let pair = WebSocketPair::new()?;
                self.state
                    .accept_websocket_with_tags(&pair.server, &[EVENTS_WS_TAG]);
                if pair
                    .server
                    .serialize_attachment(EventSocketAttachment::unauthenticated(now))
                    .is_err()
                {
                    let _ = pair.server.close(Some(1011), Some("attachment error"));
                    return with_security_headers(Response::error(
                        "event stream initialization failed",
                        500,
                    )?);
                }
                self.ensure_sweep_alarm(UNAUTH_SOCKET_TTL_SECS as u64 + 1)
                    .await;
                Response::from_websocket(pair.client)
            }
            (Method::Post, "/v1/events") => {
                if is_browser_request(req.headers()) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                if exceeds_packet_limit(req.headers()) {
                    return with_security_headers(Response::error("payload too large", 413)?);
                }
                let bytes = req.bytes().await?;
                if bytes.len() > MAX_PACKET {
                    return with_security_headers(Response::error("payload too large", 413)?);
                }
                let secrets = match self.ensure_ready() {
                    Ok(s) => s,
                    Err(_) => {
                        return with_security_headers(Response::error(
                            "relay secrets not configured",
                            503,
                        )?);
                    }
                };
                let now = now_secs();
                let db = DoSqlDb::new(&self.state);
                let store = CloudflareStore::initialized(&db, *secrets.store_key);
                let hs = match authenticate_event_packet(&store, &secrets.identity, &bytes, now) {
                    Ok(hs) => hs,
                    Err(_) => {
                        return with_security_headers(Response::error("bad request", 400)?);
                    }
                };
                match hs.outcome {
                    EventHandshakeOutcome::Unauthorized => {
                        emit_audit_event(&self.env, hs.audit_event).await;
                        let resp = Response::from_bytes(hs.reply)?.with_status(401);
                        with_security_headers(resp)
                    }
                    EventHandshakeOutcome::Deferred => {
                        emit_audit_event(&self.env, hs.audit_event).await;
                        let resp = Response::from_bytes(hs.reply)?.with_status(503);
                        with_security_headers(resp)
                    }
                    EventHandshakeOutcome::Authenticated(authed) => {
                        let ws_sockets = self.state.get_websockets_with_tag(EVENTS_WS_TAG);
                        let ws_count = ws_sockets.len();
                        let ws_actor_count = if let Some(actor) = authed.actor.as_deref() {
                            ws_sockets
                                .iter()
                                .filter(|s| {
                                    s.deserialize_attachment::<EventSocketAttachment>()
                                        .ok()
                                        .flatten()
                                        .is_some_and(|a| {
                                            a.authenticated && a.actor.as_deref() == Some(actor)
                                        })
                                })
                                .count()
                        } else {
                            0
                        };
                        let (tx, rx) = mpsc::unbounded::<Vec<u8>>();
                        let sub_id = self.next_sse_id.fetch_add(1, Ordering::Relaxed);
                        {
                            let Ok(mut map) = self.sse_subscribers.lock() else {
                                return with_security_headers(Response::error(
                                    "event stream unavailable",
                                    500,
                                )?);
                            };
                            map.retain(|_, sub| !sub.tx.is_closed());
                            if ws_count.saturating_add(map.len()) >= MAX_EVENT_SOCKETS {
                                return with_security_headers(Response::error(
                                    "too many event stream connections",
                                    429,
                                )?);
                            }
                            if let Some(actor) = authed.actor.as_deref() {
                                let sse_actor_count = map
                                    .values()
                                    .filter(|sub| sub.attachment.actor.as_deref() == Some(actor))
                                    .count();
                                if ws_actor_count.saturating_add(sse_actor_count)
                                    >= MAX_EVENT_SOCKETS_PER_ACTOR
                                {
                                    return with_security_headers(Response::error(
                                        "per-actor event stream limit",
                                        429,
                                    )?);
                                }
                            }
                            map.insert(
                                sub_id,
                                SseSubscriber {
                                    attachment: authed,
                                    tx,
                                },
                            );
                        }
                        emit_audit_event(&self.env, hs.audit_event).await;
                        let guard = SseCleanupGuard {
                            id: sub_id,
                            subscribers: Arc::clone(&self.sse_subscribers),
                        };
                        let ready_chunk = format_sse_ready(&hs.reply);
                        let stream = futures_util::stream::unfold(
                            (Some(ready_chunk), rx, guard),
                            |(mut initial, mut rx, guard)| async move {
                                if let Some(chunk) = initial.take() {
                                    return Some((
                                        Ok::<Vec<u8>, Error>(chunk),
                                        (initial, rx, guard),
                                    ));
                                }
                                let mut ping = Delay::from(Duration::from_secs(25)).fuse();
                                let mut next_msg = rx.next().fuse();
                                futures_util::select! {
                                    item = next_msg => {
                                        item.map(|chunk| (Ok::<Vec<u8>, Error>(chunk), (initial, rx, guard)))
                                    }
                                    _ = ping => {
                                        Some((Ok::<Vec<u8>, Error>(SSE_PING_FRAME.to_vec()), (initial, rx, guard)))
                                    }
                                }
                            },
                        );
                        let mut resp = Response::from_stream(stream)?;
                        resp.headers_mut()
                            .set("content-type", "text/event-stream; charset=utf-8")?;
                        resp.headers_mut().set("x-accel-buffering", "no")?;
                        with_security_headers(resp)
                    }
                }
            }
            (Method::Post, INTERNAL_MAINTENANCE_PATH) => {
                if req.headers().get(INTERNAL_HEADER)?.as_deref() != Some(INTERNAL_HEADER_VALUE) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                let now = now_secs();
                if let Some(delay_secs) = self.sweep_expired_sockets(now) {
                    self.ensure_sweep_alarm(delay_secs).await;
                }
                let secrets = match self.ensure_ready() {
                    Ok(s) => s,
                    Err(_) => {
                        return with_security_headers(Response::error(
                            "relay secrets not configured",
                            503,
                        )?);
                    }
                };
                let db = DoSqlDb::new(&self.state);
                let store = CloudflareStore::initialized(&db, *secrets.store_key);
                let pruned = store.prune_expired_replays(now).unwrap_or(0);
                let mut backup_key = None;
                let mut pruned_backups = 0usize;
                if let Ok(bucket) = self.env.bucket("HORON_BACKUPS")
                    && let Ok(snapshot) = store.export_encrypted_snapshot(now)
                {
                    let key = format!("backups/snapshot-{now:012}.hn.enc");
                    if bucket.put(key.clone(), snapshot).execute().await.is_ok() {
                        backup_key = Some(key);
                        let keep = backup_retention(&self.env);
                        if keep > 0 {
                            let mut keys = Vec::new();
                            let mut cursor: Option<String> = None;
                            for _ in 0..MAX_BACKUP_LIST_PAGES {
                                let mut req = bucket.list().prefix("backups/snapshot-");
                                if let Some(c) = cursor.take() {
                                    req = req.cursor(c);
                                }
                                let Ok(listed) = req.execute().await else {
                                    break;
                                };
                                keys.extend(listed.objects().into_iter().map(|obj| obj.key()));
                                if !listed.truncated() {
                                    break;
                                }
                                cursor = listed.cursor();
                                if cursor.is_none() {
                                    break;
                                }
                            }
                            keys.sort();
                            if keys.len() > keep {
                                for stale in &keys[..keys.len() - keep] {
                                    if bucket.delete(stale.as_str()).await.is_ok() {
                                        pruned_backups += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                with_security_headers(Response::from_json(&json!({
                    "ok": true,
                    "pruned_replays": pruned,
                    "backup_key": backup_key,
                    "pruned_backups": pruned_backups,
                }))?)
            }
            _ => with_security_headers(Response::error("not found", 404)?),
        }
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        if self.is_events_socket(&ws) {
            let Some(att) = ws
                .deserialize_attachment::<EventSocketAttachment>()
                .ok()
                .flatten()
            else {
                let _ = ws.close(Some(1008), Some("invalid event attachment"));
                return Ok(());
            };
            if att.authenticated {
                let _ = ws.close(Some(1008), Some("unexpected frame on event stream"));
                return Ok(());
            }
            let now = now_secs();
            if att.is_stale_unauthenticated(now) {
                let _ = ws.close(Some(1008), Some("authentication timeout"));
                return Ok(());
            }
            let bytes = match message {
                WebSocketIncomingMessage::Binary(b) => b,
                WebSocketIncomingMessage::String(_) => {
                    let _ = ws.close(Some(1008), Some("authentication required"));
                    return Ok(());
                }
            };
            if bytes.len() > MAX_PACKET {
                let _ = ws.close(Some(1009), Some("packet too large"));
                return Ok(());
            }
            let Ok(secrets) = self.ensure_ready() else {
                let _ = ws.close(Some(1011), Some("relay secrets not configured"));
                return Ok(());
            };
            let db = DoSqlDb::new(&self.state);
            let store = CloudflareStore::initialized(&db, *secrets.store_key);
            match authenticate_event_packet(&store, &secrets.identity, &bytes, now) {
                Ok(hs) => match hs.outcome {
                    EventHandshakeOutcome::Authenticated(authed) => {
                        if let Some(actor) = authed.actor.as_deref() {
                            let existing = self.state.get_websockets_with_tag(EVENTS_WS_TAG);
                            let atts: Vec<Option<EventSocketAttachment>> = existing
                                .iter()
                                .map(|s| s.deserialize_attachment().ok().flatten())
                                .collect();
                            for evict_idx in select_excess_actor_sockets(
                                actor,
                                &atts,
                                MAX_EVENT_SOCKETS_PER_ACTOR,
                            ) {
                                if let Some(old_ws) = existing.get(evict_idx) {
                                    let _ = old_ws.close(
                                        Some(WS_CLOSE_TRY_AGAIN_LATER),
                                        Some("per-actor socket limit"),
                                    );
                                }
                            }
                        }
                        if ws.serialize_attachment(authed).is_err() {
                            let _ = ws.close(Some(1011), Some("attachment update failed"));
                            return Ok(());
                        }
                        if ws.send_with_bytes(&hs.reply).is_err() {
                            let _ = ws.close(Some(1011), Some("reply delivery failed"));
                        }
                        emit_audit_event(&self.env, hs.audit_event).await;
                    }
                    EventHandshakeOutcome::Deferred => {
                        let _ = ws.send_with_bytes(&hs.reply);
                        let _ = ws.close(Some(WS_CLOSE_TRY_AGAIN_LATER), Some("try again later"));
                        emit_audit_event(&self.env, hs.audit_event).await;
                    }
                    EventHandshakeOutcome::Unauthorized => {
                        let _ = ws.send_with_bytes(&hs.reply);
                        let _ = ws.close(Some(WS_CLOSE_UNAUTHORIZED), Some("unauthorized"));
                        emit_audit_event(&self.env, hs.audit_event).await;
                    }
                },
                Err(_) => {
                    let _ = ws.close(Some(1008), Some("invalid event handshake"));
                }
            }
            return Ok(());
        }

        let now = now_secs();
        let Some(rpc_att) = ws
            .deserialize_attachment::<RpcSocketAttachment>()
            .ok()
            .flatten()
        else {
            let _ = ws.close(Some(1008), Some("invalid rpc attachment"));
            return Ok(());
        };
        if rpc_att.is_stale_unauthenticated(now) {
            let _ = ws.close(Some(1008), Some("authentication timeout"));
            return Ok(());
        }
        if rpc_att.is_idle_expired(now) {
            let _ = ws.close(Some(1000), Some("idle timeout"));
            return Ok(());
        }
        let bytes = match message {
            WebSocketIncomingMessage::Binary(b) => b,
            WebSocketIncomingMessage::String(_) => {
                let _ = ws.close(Some(1008), Some("expected binary sealed packet"));
                return Ok(());
            }
        };
        if bytes.len() > MAX_PACKET {
            let _ = ws.close(Some(1009), Some("packet too large"));
            return Ok(());
        }
        match self.process_packet(&bytes) {
            Ok((reply, event, push_hint, retryable)) => {
                let mut actor_mismatch = false;
                let mut schedule_rpc_idle_alarm = false;
                if let Some(ref ev) = event {
                    if rpc_att.authenticated {
                        if rpc_att.actor.as_deref() != Some(ev.actor.as_str()) {
                            actor_mismatch = true;
                        } else {
                            let mut refreshed = rpc_att.clone();
                            refreshed.last_active_at = now;
                            let _ = ws.serialize_attachment(refreshed);
                            schedule_rpc_idle_alarm = true;
                        }
                    } else {
                        let existing_rpc: Vec<WebSocket> = self
                            .state
                            .get_websockets()
                            .into_iter()
                            .filter(|s| !self.is_events_socket(s))
                            .collect();
                        let rpc_atts: Vec<Option<RpcSocketAttachment>> = existing_rpc
                            .iter()
                            .map(|s| s.deserialize_attachment().ok().flatten())
                            .collect();
                        for evict_idx in select_excess_rpc_actor_sockets(
                            &ev.actor,
                            &rpc_atts,
                            MAX_RPC_SOCKETS_PER_ACTOR,
                        ) {
                            if let Some(old_ws) = existing_rpc.get(evict_idx) {
                                let _ = old_ws.close(
                                    Some(WS_CLOSE_TRY_AGAIN_LATER),
                                    Some("per-actor socket limit"),
                                );
                            }
                        }
                        let _ = ws.serialize_attachment(RpcSocketAttachment::authenticated(
                            ev.actor.clone(),
                            now,
                        ));
                        schedule_rpc_idle_alarm = true;
                    }
                }
                if ws.send_with_bytes(&reply).is_err() {
                    let _ = ws.close(Some(1011), Some("reply delivery failed"));
                } else if actor_mismatch {
                    let _ = ws.close(Some(WS_CLOSE_UNAUTHORIZED), Some("actor mismatch"));
                } else if !rpc_att.authenticated && event.is_none() {
                    let (code, reason) = if retryable {
                        (WS_CLOSE_TRY_AGAIN_LATER, "try again later")
                    } else {
                        (WS_CLOSE_UNAUTHORIZED, "unauthorized")
                    };
                    let _ = ws.close(Some(code), Some(reason));
                }
                // Notify/revoke subscribers AFTER delivering this RPC's own reply so self-Rekey
                // or self-Revoke does not close the caller's socket before sending the response.
                self.notify_event_subscribers(&push_hint);
                if schedule_rpc_idle_alarm {
                    self.ensure_sweep_alarm(crate::events_wire::RPC_IDLE_TTL_SECS as u64 + 1)
                        .await;
                }
                emit_audit_event(&self.env, event).await;
            }
            Err(_) => {
                let _ = ws.close(Some(1008), Some("invalid sealed packet"));
            }
        }
        Ok(())
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now_secs();
        if let Some(delay_secs) = self.sweep_expired_sockets(now) {
            let delay = std::time::Duration::from_secs(delay_secs);
            let _ = self.state.storage().set_alarm(delay).await;
        }
        Response::ok("ok")
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        let reply_code: u16 = match u16::try_from(code) {
            Ok(1000) => 1000,
            Ok(c @ 3000..=4999) => c,
            _ => 1000,
        };
        let _ = ws.close(Some(reply_code), Some("closed"));
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        let _ = ws.close(Some(1011), Some("websocket error"));
        Ok(())
    }
}
