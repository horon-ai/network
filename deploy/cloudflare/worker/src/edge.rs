//! Cloudflare Workers edge router, SQLite-backed Durable Object (`RelayObject`) with
//! WebSocket Hibernation, Cron Trigger maintenance/R2 snapshots, and Queue/D1 audit consumer.

use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

use anyhow::{Context as _, Result as AnyResult, anyhow};
use horon_network_crypto::Identity;
use serde_json::json;
use worker::*;
use zeroize::Zeroizing;

use crate::{
    protocol::{AuditEvent, MAX_PACKET, PROTOCOL_VERSION},
    sql_db::DoSqlDb,
    store::{CloudflareStore, parse_store_key, valid_hash},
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
        let resp = Response::from_json(&json!({
            "ok": true,
            "draining": false,
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": { "min": PROTOCOL_VERSION, "max": PROTOCOL_VERSION },
            "runtime": "cloudflare-workers",
            "durable_object": "RelayObject"
        }))?;
        return with_security_headers(resp);
    }

    if is_browser_request(req.headers()) {
        return with_security_headers(Response::error("forbidden", 403)?);
    }

    match (method, path.as_str()) {
        (Method::Post, "/v1/rpc") => {
            if exceeds_packet_limit(req.headers()) {
                return with_security_headers(Response::error("payload too large", 413)?);
            }
            let namespace = env.durable_object("HORON_RELAY")?;
            let stub = namespace.get_by_name(&relay_object_name(&env))?;
            // Responses from Durable Object stubs have immutable headers; RelayObject
            // attaches security headers before returning non-101 responses.
            stub.fetch_with_request(req).await
        }
        (Method::Get, "/v1/ws") => {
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

#[durable_object]
pub struct RelayObject {
    state: State,
    env: Env,
    secrets: OnceLock<RelaySecrets>,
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

    fn process_packet(&self, raw_packet: &[u8]) -> AnyResult<(Vec<u8>, Option<AuditEvent>)> {
        let secrets = self.ensure_ready()?;
        let db = DoSqlDb::new(&self.state);
        let store = CloudflareStore::initialized(&db, *secrets.store_key);
        store.handle_packet(&secrets.identity, raw_packet, now_secs())
    }
}

impl DurableObject for RelayObject {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            secrets: OnceLock::new(),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        match (req.method(), path.as_str()) {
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
                    Ok((reply, event)) => {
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
                let upgrade = req
                    .headers()
                    .get("upgrade")?
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if upgrade != "websocket" {
                    return with_security_headers(Response::error(
                        "expected websocket upgrade",
                        426,
                    )?);
                }
                if self.state.get_websockets().len() >= MAX_ACTIVE_SOCKETS {
                    return with_security_headers(Response::error(
                        "too many websocket connections",
                        429,
                    )?);
                }
                let pair = WebSocketPair::new()?;
                self.state.accept_web_socket(&pair.server);
                Response::from_websocket(pair.client)
            }
            (Method::Post, INTERNAL_MAINTENANCE_PATH) => {
                if req.headers().get(INTERNAL_HEADER)?.as_deref() != Some(INTERNAL_HEADER_VALUE) {
                    return with_security_headers(Response::error("forbidden", 403)?);
                }
                let now = now_secs();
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
            Ok((reply, event)) => {
                emit_audit_event(&self.env, event).await;
                ws.send_with_bytes(&reply)?;
            }
            Err(_) => {
                let _ = ws.close(Some(1008), Some("invalid sealed packet"));
            }
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        _ws: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        let _ = ws.close(Some(1011), Some("websocket error"));
        Ok(())
    }
}
