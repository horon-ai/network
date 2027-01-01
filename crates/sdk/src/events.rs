//! Authenticated real-time push event client (`GET /v1/events` WebSocket with automatic
//! `POST /v1/events` authenticated HTTP SSE push fallback).
//!
//! Connects over WebSocket using [`crate::net`] (inheriting native/custom CA trust stores and
//! HTTP/HTTPS `CONNECT` proxy rules), authenticates with a standard sealed `Action::Rooms`
//! packet, derives a session-bound symmetric push key via [`horon_network_crypto::Session::derive_key`],
//! and receives AEAD-encrypted metadata wake notifications. When a proxy or intermediary blocks
//! WebSocket upgrades (`HTTP 400`, `405`, `426`, `501`, `200`, or `CONNECT` refusal), the client
//! automatically upgrades to `POST /v1/events` authenticated SSE push over standard HTTP(S) so
//! real-time delivery works without degrading to polling.

use crate::{
    CONNECT_TIMEOUT, Endpoint, Identity, MAX_PACKET, MAX_REPLY, Request, net, now, random_id,
};
use anyhow::{Context, anyhow};
use futures_util::{SinkExt, StreamExt};
use horon_network_core::Action;
use horon_network_crypto::{Zeroizing, decode_base64, open, request};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashSet, VecDeque},
    fmt,
    time::Duration,
};
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::{
    Error as WsError, Message,
    protocol::{CloseFrame, WebSocketConfig, frame::coding::CloseCode},
};

/// HKDF label for deriving the `/v1/events` push encryption key from the handshake
/// [`horon_network_crypto::Session`].
pub const EVENTS_PUSH_KEY_LABEL: &[u8] = b"horon-network/v1/events-push";
/// ChaCha20-Poly1305 associated data for `/v1/events` server-push frames.
pub const EVENTS_PUSH_AAD: &[u8] = b"horon-events-v1";
/// Lightweight heartbeat text frame supported by both Axum and Cloudflare DO `auto_response`.
pub const EVENTS_PING_TEXT: &str = "horon-ping";
/// Expected heartbeat reply text frame.
pub const EVENTS_PONG_TEXT: &str = "horon-pong";
/// Application-level close code sent when credentials are revoked or rekeyed.
pub const WS_CLOSE_UNAUTHORIZED: u16 = 4003;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PUSH_FRAME_BYTES: usize = 64 * 1024;
const MAX_SSE_EVENT_BYTES: usize = 128 * 1024;
const MAX_CLIENT_CONTROL_FRAMES_PER_WINDOW: u8 = 15;
const CLIENT_CONTROL_WINDOW: Duration = Duration::from_secs(10);
const MAX_SEEN_PUSH_FRAMES: usize = 512;
const MAX_REPLAY_DROPS_PER_WINDOW: u8 = 32;

/// Active underlying push transport negotiated by [`EventStream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventTransportKind {
    WebSocket,
    HttpSse,
}

impl EventTransportKind {
    /// Short machine-readable transport name for status and doctor output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebSocket => "websocket",
            Self::HttpSse => "http_sse",
        }
    }
}

/// Metadata-only server push notification emitted over `/v1/events`.
///
/// Never carries message plaintext or E2EE ciphertext; receivers fetch authoritative decrypted
/// messages via `Action::History`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayPushEvent {
    /// A new message was committed in `room` at `seq` by `actor`.
    Message {
        room: String,
        seq: i64,
        actor: String,
    },
    /// Membership changed for this actor; refresh `Action::Rooms` and catch up.
    RoomsChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room: Option<String>,
    },
    /// Broadcast buffer lagged; caller should refresh rooms and catch up via `Action::History`.
    Resync,
}

/// Typed failure classification for [`EventStream`] so callers distinguish unsupported legacy
/// relays (polling fallback) from fatal credential revocation and transient reconnectable drops.
#[derive(Debug)]
pub enum EventStreamError {
    /// Relay does not expose `/v1/events` (e.g., v0.1.2 relay returning 404 or `unix:` transport).
    Unsupported(String),
    /// Relay rejected authentication or closed the stream due to revocation/rekey (`4003`).
    Unauthorized(String),
    /// Stream closed cleanly or unexpectedly after connecting (reconnectable with backoff).
    Closed(String),
    /// Network, TLS, proxy, or protocol framing failure (reconnectable unless permanent TLS error).
    Transport(anyhow::Error),
}

impl fmt::Display for EventStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(msg) => write!(f, "event stream unsupported: {msg}"),
            Self::Unauthorized(msg) => write!(f, "event stream unauthorized: {msg}"),
            Self::Closed(msg) => write!(f, "event stream closed: {msg}"),
            Self::Transport(err) => write!(f, "event stream transport error: {err:#}"),
        }
    }
}

impl std::error::Error for EventStreamError {}

struct SseReader {
    response: reqwest::Response,
    buf: Vec<u8>,
    event_name: Option<String>,
    data_lines: Vec<String>,
    pending_events: VecDeque<SseFrame>,
}

enum SseFrame {
    Comment,
    Event { name: String, data: String },
}

impl SseReader {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buf: Vec::new(),
            event_name: None,
            data_lines: Vec::new(),
            pending_events: VecDeque::new(),
        }
    }

    fn process_line(
        &mut self,
        line: &str,
        max_event_bytes: usize,
    ) -> std::result::Result<(), EventStreamError> {
        let trimmed = line.strip_suffix('\r').unwrap_or(line);
        if trimmed.is_empty() {
            if !self.data_lines.is_empty() || self.event_name.is_some() {
                let name = self
                    .event_name
                    .take()
                    .unwrap_or_else(|| "message".to_owned());
                let data = self.data_lines.join("\n");
                self.data_lines.clear();
                self.pending_events
                    .push_back(SseFrame::Event { name, data });
            }
            return Ok(());
        }
        if trimmed.starts_with(':') {
            self.pending_events.push_back(SseFrame::Comment);
            return Ok(());
        }
        let (field, value) = match trimmed.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (trimmed, ""),
        };
        match field {
            "event" => {
                if value.len() > 64 {
                    return Err(EventStreamError::Transport(anyhow!(
                        "SSE event name exceeds limit"
                    )));
                }
                self.event_name = Some(value.to_owned());
            }
            "data" => {
                let current_len: usize = self.data_lines.iter().map(String::len).sum();
                if current_len + value.len() > max_event_bytes {
                    return Err(EventStreamError::Transport(anyhow!(
                        "SSE event data exceeds {max_event_bytes} bytes"
                    )));
                }
                self.data_lines.push(value.to_owned());
            }
            _ => {}
        }
        Ok(())
    }

    async fn next_frame(
        &mut self,
        max_event_bytes: usize,
    ) -> std::result::Result<Option<SseFrame>, EventStreamError> {
        loop {
            if let Some(frame) = self.pending_events.pop_front() {
                return Ok(Some(frame));
            }
            while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
                let line =
                    std::str::from_utf8(&line_bytes[..line_bytes.len() - 1]).map_err(|_| {
                        EventStreamError::Transport(anyhow!("invalid UTF-8 in SSE stream"))
                    })?;
                self.process_line(line, max_event_bytes)?;
                if let Some(frame) = self.pending_events.pop_front() {
                    return Ok(Some(frame));
                }
            }
            if self.buf.len() > max_event_bytes {
                return Err(EventStreamError::Transport(anyhow!(
                    "SSE line exceeds {max_event_bytes} bytes"
                )));
            }
            match self.response.chunk().await {
                Ok(Some(chunk)) => {
                    if self.buf.len() + chunk.len() > max_event_bytes * 2 {
                        return Err(EventStreamError::Transport(anyhow!(
                            "SSE buffer exceeds limit"
                        )));
                    }
                    self.buf.extend_from_slice(&chunk);
                }
                Ok(None) => {
                    if !self.buf.is_empty() {
                        let rest = std::mem::take(&mut self.buf);
                        let line = std::str::from_utf8(&rest).map_err(|_| {
                            EventStreamError::Transport(anyhow!("invalid UTF-8 in SSE tail"))
                        })?;
                        self.process_line(line, max_event_bytes)?;
                        self.process_line("", max_event_bytes)?;
                        if let Some(frame) = self.pending_events.pop_front() {
                            return Ok(Some(frame));
                        }
                    }
                    return Ok(None);
                }
                Err(err) => return Err(EventStreamError::Closed(err.to_string())),
            }
        }
    }
}

enum EventInner {
    Ws(Box<net::WsStream>),
    Sse(Box<SseReader>),
}

/// Live authenticated connection receiving encrypted [`RelayPushEvent`] frames over WebSocket
/// or authenticated HTTP SSE.
pub struct EventStream {
    inner: EventInner,
    push_key: Zeroizing<[u8; 32]>,
    last_activity: Instant,
    next_heartbeat: Option<Instant>,
    overdue_grace_until: Option<Instant>,
    pending_ping_flush: bool,
    awaiting_pong: bool,
    control_window: Instant,
    control_count: u8,
    replay_drops: u8,
    seen_push_order: VecDeque<[u8; 24]>,
    seen_push_set: HashSet<[u8; 24]>,
}

fn parse_events_url(
    endpoint_url: &str,
    http_scheme_mode: bool,
) -> std::result::Result<String, EventStreamError> {
    let raw = endpoint_url.trim().trim_end_matches('/');
    if raw.starts_with("unix:") {
        return Err(EventStreamError::Unsupported(
            "unix socket endpoints use polling fallback".to_owned(),
        ));
    }
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(EventStreamError::Transport(anyhow!(
            "invalid relay URL for /v1/events"
        )));
    }
    // Explicitly require `://` and reject any `@` inside authority (blocks `https:@host`).
    let Some((_, rest)) = raw.split_once("://") else {
        return Err(EventStreamError::Transport(anyhow!(
            "relay URL must include scheme://host"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.contains('@') {
        return Err(EventStreamError::Transport(anyhow!(
            "relay URL must not contain credentials or userinfo"
        )));
    }
    let mut parsed = reqwest::Url::parse(raw)
        .map_err(|e| EventStreamError::Transport(anyhow!("invalid /v1/events URL: {e}")))?;
    let target_scheme = match (parsed.scheme(), http_scheme_mode) {
        ("http" | "ws", false) => "ws",
        ("https" | "wss", false) => "wss",
        ("http" | "ws", true) => "http",
        ("https" | "wss", true) => "https",
        _ => {
            return Err(EventStreamError::Transport(anyhow!(
                "unsupported relay URL scheme for /v1/events"
            )));
        }
    };
    if parsed.host_str().is_none_or(str::is_empty)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(EventStreamError::Transport(anyhow!(
            "relay URL must not contain credentials, query, or fragment"
        )));
    }
    parsed.set_scheme(target_scheme).map_err(|()| {
        EventStreamError::Transport(anyhow!("cannot switch URL scheme for /v1/events"))
    })?;
    let base_path = parsed.path().trim_end_matches('/');
    let events_path = format!("{base_path}/v1/events");
    parsed.set_path(&events_path);
    Ok(parsed.to_string())
}

/// Converts a Horon Network endpoint URL (`http`, `https`, `ws`, `wss`) to its `/v1/events` WS URL.
pub fn events_ws_url(endpoint_url: &str) -> std::result::Result<String, EventStreamError> {
    parse_events_url(endpoint_url, false)
}

/// Converts a Horon Network endpoint URL (`http`, `https`, `ws`, `wss`) to its `/v1/events` HTTP(S) URL.
pub fn events_http_url(endpoint_url: &str) -> std::result::Result<String, EventStreamError> {
    parse_events_url(endpoint_url, true)
}

#[derive(Deserialize)]
struct SealedClosePayload {
    code: u16,
    #[serde(default)]
    reason: String,
}

impl EventStream {
    /// Returns the active push transport (`WebSocket` or `HttpSse`).
    #[must_use]
    pub fn transport_kind(&self) -> EventTransportKind {
        match self.inner {
            EventInner::Ws(_) => EventTransportKind::WebSocket,
            EventInner::Sse(_) => EventTransportKind::HttpSse,
        }
    }

    /// Connects and authenticates `/v1/events` using process CA and proxy environment variables.
    ///
    /// Automatically falls back from WebSocket (`GET /v1/events`) to authenticated HTTP SSE push
    /// (`POST /v1/events`) when a proxy blocks or rejects WebSocket upgrades (`HTTP 400/405/426/501/200`
    /// or `CONNECT` tunnel refusal).
    pub async fn connect(
        endpoint: &Endpoint,
        actor: &str,
        identity: &Identity,
    ) -> std::result::Result<(Value, Self), EventStreamError> {
        Self::connect_with_env(
            endpoint,
            actor,
            identity,
            &net::CaEnv::from_process(),
            &net::ProxyEnv::from_process(),
        )
        .await
    }

    /// Connects and authenticates `/v1/events` using explicit CA and proxy environments.
    pub async fn connect_with_env(
        endpoint: &Endpoint,
        actor: &str,
        identity: &Identity,
        ca_env: &net::CaEnv,
        proxy_env: &net::ProxyEnv,
    ) -> std::result::Result<(Value, Self), EventStreamError> {
        horon_network_core::valid_id(actor)
            .map_err(|e| EventStreamError::Unauthorized(e.to_string()))?;
        let ws_url = events_ws_url(&endpoint.url)?;
        let config = WebSocketConfig::default()
            .max_frame_size(Some(MAX_REPLY))
            .max_message_size(Some(MAX_REPLY));
        let ws = match net::connect_websocket(&ws_url, config, ca_env, proxy_env, CONNECT_TIMEOUT)
            .await
        {
            Ok(ws) => ws,
            Err(err) => {
                let (classified, should_try_sse) = classify_ws_connect_error(err);
                if should_try_sse {
                    match Self::connect_sse_with_env(endpoint, actor, identity, ca_env, proxy_env)
                        .await
                    {
                        Ok(connected) => return Ok(connected),
                        Err(EventStreamError::Unauthorized(msg)) => {
                            return Err(EventStreamError::Unauthorized(msg));
                        }
                        Err(EventStreamError::Unsupported(sse_msg)) => {
                            return Err(EventStreamError::Unsupported(format!(
                                "{classified}; SSE fallback: {sse_msg}"
                            )));
                        }
                        Err(EventStreamError::Closed(sse_msg)) => {
                            return Err(EventStreamError::Closed(format!(
                                "{classified}; SSE fallback: {sse_msg}"
                            )));
                        }
                        Err(EventStreamError::Transport(_)) => return Err(classified),
                    }
                }
                return Err(classified);
            }
        };
        Self::finish_ws_handshake(ws, endpoint, actor, identity).await
    }

    /// Connects and authenticates `/v1/events` directly over `POST /v1/events` authenticated SSE.
    pub async fn connect_sse_with_env(
        endpoint: &Endpoint,
        actor: &str,
        identity: &Identity,
        ca_env: &net::CaEnv,
        proxy_env: &net::ProxyEnv,
    ) -> std::result::Result<(Value, Self), EventStreamError> {
        horon_network_core::valid_id(actor)
            .map_err(|e| EventStreamError::Unauthorized(e.to_string()))?;
        let sse_url = events_http_url(&endpoint.url)?;
        let parsed = reqwest::Url::parse(&sse_url)
            .map_err(|e| EventStreamError::Transport(anyhow!("invalid SSE URL: {e}")))?;
        let proxy = net::resolve_proxy(&parsed, proxy_env).map_err(EventStreamError::Transport)?;
        let http = net::http_client_builder_for_proxy(ca_env, proxy)
            .map_err(EventStreamError::Transport)?
            .user_agent(net::USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .tcp_nodelay(true)
            .build()
            .map_err(|e| EventStreamError::Transport(e.into()))?;

        let plain = Zeroizing::new(
            serde_json::to_vec(&Request {
                actor: actor.to_owned(),
                nonce: random_id(),
                time: now(),
                action: Action::Rooms,
            })
            .map_err(|e| EventStreamError::Transport(e.into()))?,
        );
        let (packet, session) =
            request(identity, &endpoint.relay, &plain).map_err(EventStreamError::Transport)?;
        let push_key = session.derive_key(EVENTS_PUSH_KEY_LABEL);
        let payload =
            serde_json::to_vec(&packet).map_err(|e| EventStreamError::Transport(e.into()))?;
        if payload.len() > MAX_PACKET {
            return Err(EventStreamError::Transport(anyhow!(
                "handshake packet exceeds relay frame limit"
            )));
        }

        let res = timeout(
            HANDSHAKE_TIMEOUT,
            http.post(&sse_url)
                .header("Content-Type", "application/json")
                .header("Accept", "text/event-stream")
                .body(payload)
                .send(),
        )
        .await
        .map_err(|_| {
            EventStreamError::Closed("timed out connecting to POST /v1/events".to_owned())
        })?
        .map_err(|e| EventStreamError::Transport(e.into()))?;

        let status = res.status().as_u16();
        let server_hdr = res
            .headers()
            .get(reqwest::header::SERVER)
            .and_then(|v| v.to_str().ok())
            .map(sanitize_close_reason);
        let content_type = res
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if status == 401 {
            let body = read_bounded_error_body(res, MAX_REPLY).await;
            if let Ok(decoded) = decode_sealed_handshake_reply(session, body) {
                return Err(decoded);
            }
            return Err(EventStreamError::Unauthorized(
                "relay returned HTTP 401 for POST /v1/events".to_owned(),
            ));
        }
        if status == 403 {
            return Err(EventStreamError::Unauthorized(
                "relay returned HTTP 403 for POST /v1/events".to_owned(),
            ));
        }
        if status == 503 || status == 429 {
            let body = read_bounded_error_body(res, MAX_REPLY).await;
            if let Ok(decoded) = decode_sealed_handshake_reply(session, body) {
                return Err(decoded);
            }
            return Err(EventStreamError::Closed(format!(
                "relay returned HTTP {status} for POST /v1/events"
            )));
        }
        if matches!(status, 400 | 404 | 405 | 501) {
            let body = read_bounded_error_body(res, 1024).await;
            let detail = format_http_diagnostic(status, server_hdr.as_deref(), &body);
            return Err(EventStreamError::Unsupported(format!(
                "POST /v1/events {detail}"
            )));
        }
        if status != 200 || !content_type.starts_with("text/event-stream") {
            let body = read_bounded_error_body(res, 1024).await;
            let detail = format_http_diagnostic(status, server_hdr.as_deref(), &body);
            return Err(EventStreamError::Transport(anyhow!(
                "unexpected POST /v1/events response ({detail}, content-type={content_type})"
            )));
        }

        let mut reader = SseReader::new(res);
        let ready_b64 = timeout(HANDSHAKE_TIMEOUT, async {
            let mut comments = 0u8;
            while let Some(frame) = reader.next_frame(MAX_REPLY * 2).await? {
                match frame {
                    SseFrame::Comment => {
                        comments = comments.saturating_add(1);
                        if comments > 8 {
                            return Err(EventStreamError::Transport(anyhow!(
                                "excessive SSE comments before ready event"
                            )));
                        }
                    }
                    SseFrame::Event { name, data } if name == "ready" => return Ok(data),
                    SseFrame::Event { name, .. } => {
                        return Err(EventStreamError::Transport(anyhow!(
                            "unexpected SSE event `{name}` before ready"
                        )));
                    }
                }
            }
            Err(EventStreamError::Closed(
                "relay closed SSE stream before ready event".to_owned(),
            ))
        })
        .await
        .map_err(|_| {
            EventStreamError::Closed("timed out waiting for SSE ready event".to_owned())
        })??;

        let reply_bytes = decode_base64(ready_b64.trim())
            .map_err(|e| EventStreamError::Transport(anyhow!("invalid SSE ready base64: {e}")))?;
        if reply_bytes.len() > MAX_REPLY {
            return Err(EventStreamError::Transport(anyhow!(
                "SSE handshake reply exceeds limit"
            )));
        }
        let rooms = open_handshake_rooms(session, reply_bytes)?;
        Ok((
            rooms,
            Self {
                inner: EventInner::Sse(Box::new(reader)),
                push_key,
                last_activity: Instant::now(),
                next_heartbeat: None,
                overdue_grace_until: None,
                pending_ping_flush: false,
                awaiting_pong: false,
                control_window: Instant::now(),
                control_count: 0,
                replay_drops: 0,
                seen_push_order: VecDeque::new(),
                seen_push_set: HashSet::new(),
            },
        ))
    }

    async fn finish_ws_handshake(
        mut ws: net::WsStream,
        endpoint: &Endpoint,
        actor: &str,
        identity: &Identity,
    ) -> std::result::Result<(Value, Self), EventStreamError> {
        let plain = Zeroizing::new(
            serde_json::to_vec(&Request {
                actor: actor.to_owned(),
                nonce: random_id(),
                time: now(),
                action: Action::Rooms,
            })
            .map_err(|e| EventStreamError::Transport(e.into()))?,
        );
        let (packet, session) =
            request(identity, &endpoint.relay, &plain).map_err(EventStreamError::Transport)?;
        let push_key = session.derive_key(EVENTS_PUSH_KEY_LABEL);
        let payload =
            serde_json::to_vec(&packet).map_err(|e| EventStreamError::Transport(e.into()))?;
        if payload.len() > MAX_PACKET {
            return Err(EventStreamError::Transport(anyhow!(
                "handshake packet exceeds relay frame limit"
            )));
        }

        timeout(HANDSHAKE_TIMEOUT, ws.send(Message::Binary(payload.into())))
            .await
            .map_err(|_| EventStreamError::Closed("timed out sending handshake".to_owned()))?
            .map_err(|e| EventStreamError::Transport(e.into()))?;

        let mut control_frames = 0u8;
        let reply_bytes = timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(item) = ws.next().await {
                match item {
                    Ok(Message::Binary(bytes)) => {
                        if bytes.len() > MAX_REPLY {
                            return Err(EventStreamError::Transport(anyhow!(
                                "handshake reply exceeds limit"
                            )));
                        }
                        return Ok(bytes.to_vec());
                    }
                    Ok(Message::Ping(_) | Message::Pong(_)) => {
                        control_frames = control_frames.saturating_add(1);
                        if control_frames > 8 {
                            return Err(EventStreamError::Transport(anyhow!(
                                "excessive control frames during handshake"
                            )));
                        }
                    }
                    Ok(Message::Close(frame)) => return Err(classify_close(frame)),
                    Ok(_) => {
                        return Err(EventStreamError::Transport(anyhow!(
                            "unexpected non-binary handshake reply"
                        )));
                    }
                    Err(e) => return Err(EventStreamError::Closed(e.to_string())),
                }
            }
            Err(EventStreamError::Closed(
                "relay closed connection before handshake reply".to_owned(),
            ))
        })
        .await
        .map_err(|_| {
            EventStreamError::Closed("timed out waiting for handshake reply".to_owned())
        })??;

        let rooms = open_handshake_rooms(session, reply_bytes)?;
        Ok((
            rooms,
            Self {
                inner: EventInner::Ws(Box::new(ws)),
                push_key,
                last_activity: Instant::now(),
                next_heartbeat: None,
                overdue_grace_until: None,
                pending_ping_flush: false,
                awaiting_pong: false,
                control_window: Instant::now(),
                control_count: 0,
                replay_drops: 0,
                seen_push_order: VecDeque::new(),
                seen_push_set: HashSet::new(),
            },
        ))
    }

    fn decode_and_dedup_push(
        &mut self,
        bytes: &[u8],
    ) -> std::result::Result<Option<RelayPushEvent>, EventStreamError> {
        if bytes.len() > MAX_PUSH_FRAME_BYTES {
            return Err(EventStreamError::Transport(anyhow!(
                "push event frame exceeds {MAX_PUSH_FRAME_BYTES} bytes"
            )));
        }
        let plain = Zeroizing::new(
            open(&self.push_key, EVENTS_PUSH_AAD, bytes)
                .context("push event authentication failed")
                .map_err(EventStreamError::Transport)?,
        );
        // Reject replayed encrypted push frames (e.g., MITM replay on ws:// or http://)
        // using the unique 12-byte AEAD nonce + 12-byte ciphertext prefix.
        if let Ok(fp) = <[u8; 24]>::try_from(&bytes[..24]) {
            if self.seen_push_set.contains(&fp) {
                if self.control_window.elapsed() >= CLIENT_CONTROL_WINDOW {
                    self.control_window = Instant::now();
                    self.control_count = 0;
                    self.replay_drops = 0;
                }
                self.replay_drops = self.replay_drops.saturating_add(1);
                if self.replay_drops > MAX_REPLAY_DROPS_PER_WINDOW {
                    return Err(EventStreamError::Transport(anyhow!(
                        "excessive replayed push frames on /v1/events"
                    )));
                }
                return Ok(None);
            }
            if self.seen_push_order.len() >= MAX_SEEN_PUSH_FRAMES
                && let Some(oldest) = self.seen_push_order.pop_front()
            {
                self.seen_push_set.remove(&oldest);
            }
            self.seen_push_order.push_back(fp);
            self.seen_push_set.insert(fp);
        }
        self.last_activity = Instant::now();
        self.overdue_grace_until = None;
        self.awaiting_pong = false;
        let event: RelayPushEvent = serde_json::from_slice(&plain)
            .context("invalid push event JSON")
            .map_err(EventStreamError::Transport)?;
        Ok(Some(event))
    }

    fn note_control_frame(&mut self) -> std::result::Result<(), EventStreamError> {
        if self.control_window.elapsed() >= CLIENT_CONTROL_WINDOW {
            self.control_window = Instant::now();
            self.control_count = 0;
            self.replay_drops = 0;
        }
        self.control_count = self.control_count.saturating_add(1);
        if self.control_count > MAX_CLIENT_CONTROL_FRAMES_PER_WINDOW {
            return Err(EventStreamError::Transport(anyhow!(
                "excessive control frames from relay"
            )));
        }
        Ok(())
    }

    /// Waits for the next encrypted push notification, sending periodic `"horon-ping"` heartbeats
    /// over WebSocket (or monitoring server `: ping` keepalives over HTTP SSE).
    pub async fn next_event(
        &mut self,
        heartbeat_interval: Duration,
    ) -> std::result::Result<RelayPushEvent, EventStreamError> {
        let interval = heartbeat_interval
            .max(Duration::from_secs(1))
            .min(Duration::from_secs(86_400));
        let idle_deadline = interval
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(15));

        match &mut self.inner {
            EventInner::Sse(_) => self.next_sse_event(idle_deadline).await,
            EventInner::Ws(_) => self.next_ws_event(interval, idle_deadline).await,
        }
    }

    async fn next_sse_event(
        &mut self,
        idle_deadline: Duration,
    ) -> std::result::Result<RelayPushEvent, EventStreamError> {
        let mut activity_deadline = self
            .last_activity
            .checked_add(idle_deadline)
            .unwrap_or_else(|| Instant::now() + idle_deadline);
        loop {
            let frame_res = {
                let EventInner::Sse(reader) = &mut self.inner else {
                    unreachable!();
                };
                let idle_sleep = tokio::time::sleep_until(activity_deadline);
                tokio::select! {
                    _ = idle_sleep => {
                        return Err(EventStreamError::Closed(
                            "event stream heartbeat timeout".to_owned(),
                        ));
                    }
                    item = reader.next_frame(MAX_SSE_EVENT_BYTES) => item,
                }
            };
            match frame_res? {
                Some(SseFrame::Comment) => {
                    self.note_control_frame()?;
                    self.last_activity = Instant::now();
                    activity_deadline = self
                        .last_activity
                        .checked_add(idle_deadline)
                        .unwrap_or_else(|| Instant::now() + idle_deadline);
                }
                Some(SseFrame::Event { name, data }) if name == "push" => {
                    let bytes = decode_base64(data.trim()).map_err(|e| {
                        EventStreamError::Transport(anyhow!("invalid SSE push base64: {e}"))
                    })?;
                    if let Some(event) = self.decode_and_dedup_push(&bytes)? {
                        return Ok(event);
                    }
                }
                Some(SseFrame::Event { name, data }) if name == "close" => {
                    let bytes = decode_base64(data.trim()).map_err(|e| {
                        EventStreamError::Transport(anyhow!("invalid SSE close base64: {e}"))
                    })?;
                    if bytes.len() > MAX_PUSH_FRAME_BYTES {
                        return Err(EventStreamError::Transport(anyhow!(
                            "SSE close frame exceeds limit"
                        )));
                    }
                    let plain = Zeroizing::new(
                        open(&self.push_key, EVENTS_PUSH_AAD, &bytes)
                            .context("SSE close frame authentication failed")
                            .map_err(EventStreamError::Transport)?,
                    );
                    let close: SealedClosePayload = serde_json::from_slice(&plain)
                        .context("invalid SSE close payload")
                        .map_err(EventStreamError::Transport)?;
                    let reason = sanitize_close_reason(&close.reason);
                    if close.code == WS_CLOSE_UNAUTHORIZED {
                        return Err(EventStreamError::Unauthorized(reason));
                    }
                    return Err(EventStreamError::Closed(format!(
                        "close {} ({reason})",
                        close.code
                    )));
                }
                Some(SseFrame::Event { name, .. }) => {
                    return Err(EventStreamError::Transport(anyhow!(
                        "unexpected SSE event `{name}` on /v1/events"
                    )));
                }
                None => {
                    return Err(EventStreamError::Closed(
                        "relay closed /v1/events SSE stream".to_owned(),
                    ));
                }
            }
        }
    }

    async fn next_ws_event(
        &mut self,
        interval: Duration,
        idle_deadline: Duration,
    ) -> std::result::Result<RelayPushEvent, EventStreamError> {
        // Complete any previously fed ping whose flush was cancelled by an outer `select!`/`timeout`.
        if self.pending_ping_flush {
            let EventInner::Ws(ws) = &mut self.inner else {
                unreachable!();
            };
            timeout(Duration::from_secs(5), ws.flush())
                .await
                .map_err(|_| EventStreamError::Closed("heartbeat send timeout".to_owned()))?
                .map_err(|e| EventStreamError::Closed(e.to_string()))?;
            self.pending_ping_flush = false;
            self.awaiting_pong = true;
            let next = Instant::now() + interval;
            self.next_heartbeat = Some(next);
            self.overdue_grace_until = Some(Instant::now() + Duration::from_secs(5));
        }

        let now_inst = Instant::now();
        let mut ping_due = self.next_heartbeat.unwrap_or(now_inst + interval);
        if self.next_heartbeat.is_none() {
            self.next_heartbeat = Some(ping_due);
        }

        if now_inst >= ping_due {
            let EventInner::Ws(ws) = &mut self.inner else {
                unreachable!();
            };
            timeout(
                Duration::from_secs(5),
                ws.feed(Message::Text(EVENTS_PING_TEXT.into())),
            )
            .await
            .map_err(|_| EventStreamError::Closed("heartbeat send timeout".to_owned()))?
            .map_err(|e| EventStreamError::Closed(e.to_string()))?;
            self.pending_ping_flush = true;
            timeout(Duration::from_secs(5), ws.flush())
                .await
                .map_err(|_| EventStreamError::Closed("heartbeat send timeout".to_owned()))?
                .map_err(|e| EventStreamError::Closed(e.to_string()))?;
            self.pending_ping_flush = false;
            self.awaiting_pong = true;
            ping_due = Instant::now() + interval;
            self.next_heartbeat = Some(ping_due);
            self.overdue_grace_until = Some(Instant::now() + Duration::from_secs(5));
        }

        let base_deadline = self
            .last_activity
            .checked_add(idle_deadline)
            .unwrap_or_else(|| Instant::now() + idle_deadline);
        let mut activity_deadline = match self.overdue_grace_until {
            Some(grace) => base_deadline.max(grace),
            None => base_deadline,
        };

        loop {
            enum WsStep {
                IdleTimeout,
                SendPing,
                Item(Option<std::result::Result<Message, WsError>>),
            }
            let step = {
                let EventInner::Ws(ws) = &mut self.inner else {
                    unreachable!();
                };
                let ping_sleep = tokio::time::sleep_until(ping_due);
                let idle_sleep = tokio::time::sleep_until(activity_deadline);
                tokio::select! {
                    _ = idle_sleep => WsStep::IdleTimeout,
                    _ = ping_sleep => WsStep::SendPing,
                    item = ws.next() => WsStep::Item(item),
                }
            };
            match step {
                WsStep::IdleTimeout => {
                    return Err(EventStreamError::Closed(
                        "event stream heartbeat timeout".to_owned(),
                    ));
                }
                WsStep::SendPing => {
                    let EventInner::Ws(ws) = &mut self.inner else {
                        unreachable!();
                    };
                    timeout(
                        Duration::from_secs(5),
                        ws.feed(Message::Text(EVENTS_PING_TEXT.into())),
                    )
                    .await
                    .map_err(|_| EventStreamError::Closed("heartbeat send timeout".to_owned()))?
                    .map_err(|e| EventStreamError::Closed(e.to_string()))?;
                    self.pending_ping_flush = true;
                    timeout(Duration::from_secs(5), ws.flush())
                        .await
                        .map_err(|_| EventStreamError::Closed("heartbeat send timeout".to_owned()))?
                        .map_err(|e| EventStreamError::Closed(e.to_string()))?;
                    self.pending_ping_flush = false;
                    self.awaiting_pong = true;
                    ping_due = Instant::now() + interval;
                    self.next_heartbeat = Some(ping_due);
                }
                WsStep::Item(item) => match item {
                    Some(Ok(Message::Binary(bytes))) => {
                        if let Some(event) = self.decode_and_dedup_push(&bytes)? {
                            return Ok(event);
                        }
                    }
                    Some(Ok(Message::Text(text))) if text.as_str() == EVENTS_PONG_TEXT => {
                        self.note_control_frame()?;
                        if self.awaiting_pong {
                            self.awaiting_pong = false;
                            self.overdue_grace_until = None;
                            self.last_activity = Instant::now();
                            activity_deadline = self
                                .last_activity
                                .checked_add(idle_deadline)
                                .unwrap_or_else(|| Instant::now() + idle_deadline);
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                        self.note_control_frame()?;
                        self.overdue_grace_until = None;
                        self.last_activity = Instant::now();
                        activity_deadline = self
                            .last_activity
                            .checked_add(idle_deadline)
                            .unwrap_or_else(|| Instant::now() + idle_deadline);
                    }
                    Some(Ok(Message::Close(frame))) => {
                        return Err(classify_close(frame));
                    }
                    Some(Ok(Message::Text(_))) => {
                        return Err(EventStreamError::Transport(anyhow!(
                            "unexpected text frame on /v1/events"
                        )));
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(err)) => {
                        return Err(EventStreamError::Closed(err.to_string()));
                    }
                    None => {
                        return Err(EventStreamError::Closed(
                            "relay closed /v1/events stream".to_owned(),
                        ));
                    }
                },
            }
        }
    }

    /// Gracefully closes the underlying connection.
    pub async fn close(&mut self) {
        if let EventInner::Ws(ws) = &mut self.inner {
            let _ = timeout(
                Duration::from_secs(2),
                ws.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "client shutdown".into(),
                }))),
            )
            .await;
        }
    }
}

async fn read_bounded_error_body(mut res: reqwest::Response, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = timeout(Duration::from_secs(2), res.chunk())
        .await
        .unwrap_or(Ok(None))
    {
        let take = chunk.len().min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= max_bytes {
            break;
        }
    }
    out
}

fn open_handshake_rooms(
    session: horon_network_crypto::Session,
    reply_bytes: Vec<u8>,
) -> std::result::Result<Value, EventStreamError> {
    let mut response = Zeroizing::new(reply_bytes);
    session
        .open_in_place(&mut response)
        .map_err(EventStreamError::Transport)?;
    let value: Value =
        serde_json::from_slice(&response).map_err(|e| EventStreamError::Transport(e.into()))?;
    if let Some(error) = value.get("error") {
        if value["retryable"] == true {
            return Err(EventStreamError::Closed(format!(
                "relay deferred handshake: {error}"
            )));
        }
        return Err(EventStreamError::Unauthorized(error.to_string()));
    }
    value
        .get("result")
        .cloned()
        .context("incomplete handshake response")
        .map_err(EventStreamError::Transport)
}

fn decode_sealed_handshake_reply(
    session: horon_network_crypto::Session,
    reply_bytes: Vec<u8>,
) -> std::result::Result<EventStreamError, ()> {
    if reply_bytes.is_empty() {
        return Err(());
    }
    let mut response = Zeroizing::new(reply_bytes);
    session.open_in_place(&mut response).map_err(|_| ())?;
    let value: Value = serde_json::from_slice(&response).map_err(|_| ())?;
    let Some(error) = value.get("error") else {
        return Err(());
    };
    if value["retryable"] == true {
        Ok(EventStreamError::Closed(format!(
            "relay deferred handshake: {error}"
        )))
    } else {
        Ok(EventStreamError::Unauthorized(error.to_string()))
    }
}

fn format_http_diagnostic(status: u16, server: Option<&str>, body: &[u8]) -> String {
    let mut parts = Vec::new();
    if let Some(s) = server.filter(|s| !s.is_empty()) {
        parts.push(format!("server={s}"));
    }
    if !body.is_empty() {
        let preview = sanitize_close_reason(&String::from_utf8_lossy(&body[..body.len().min(256)]));
        if !preview.is_empty() {
            parts.push(format!("body={preview}"));
        }
    }
    if parts.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status} ({})", parts.join(", "))
    }
}

fn classify_ws_connect_error(err: anyhow::Error) -> (EventStreamError, bool) {
    if let Some(ws_err) = err.downcast_ref::<WsError>()
        && let WsError::Http(resp) = ws_err
    {
        let status = resp.status().as_u16();
        let server = resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .map(sanitize_close_reason);
        let body = resp.body().as_deref().unwrap_or(&[]);
        let diag = format_http_diagnostic(status, server.as_deref(), body);
        if status == 404 {
            return (
                EventStreamError::Unsupported(format!("relay returned {diag} for /v1/events")),
                false,
            );
        }
        if matches!(status, 200 | 400 | 405 | 426 | 501) {
            return (
                EventStreamError::Unsupported(format!("relay returned {diag} for /v1/events")),
                true,
            );
        }
        if matches!(status, 401 | 403) {
            return (
                EventStreamError::Unauthorized(format!("relay returned {diag} for /v1/events")),
                false,
            );
        }
    }
    let msg = err.to_string();
    let proxy_connect_rejected = msg.contains("proxy rejected CONNECT tunnel");
    (EventStreamError::Transport(err), proxy_connect_rejected)
}

fn sanitize_close_reason(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= 160 {
            break;
        }
        let is_bidi = matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        );
        if ch.is_control() || is_bidi {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

fn classify_close(frame: Option<CloseFrame>) -> EventStreamError {
    match frame {
        Some(cf) if u16::from(cf.code) == WS_CLOSE_UNAUTHORIZED => {
            EventStreamError::Unauthorized(sanitize_close_reason(cf.reason.as_str()))
        }
        Some(cf) => EventStreamError::Closed(format!(
            "close {} ({})",
            cf.code,
            sanitize_close_reason(cf.reason.as_str())
        )),
        None => EventStreamError::Closed("peer closed connection".to_owned()),
    }
}
