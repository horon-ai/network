//! Authenticated real-time push event client (`GET /v1/events`).
//!
//! Connects over WebSocket using [`crate::net`] (inheriting native/custom CA trust stores and
//! HTTP/HTTPS `CONNECT` proxy rules), authenticates with a standard sealed `Action::Rooms`
//! packet, derives a session-bound symmetric push key via [`horon_network_crypto::Session::derive_key`],
//! and receives AEAD-encrypted metadata wake notifications.

use crate::{
    CONNECT_TIMEOUT, Endpoint, Identity, MAX_PACKET, MAX_REPLY, Request, net, now, random_id,
};
use anyhow::{Context, anyhow};
use futures_util::{SinkExt, StreamExt};
use horon_network_core::Action;
use horon_network_crypto::{Zeroizing, open, request};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fmt, time::Duration};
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
/// Application-level WebSocket close code sent when credentials are revoked or rekeyed.
pub const WS_CLOSE_UNAUTHORIZED: u16 = 4003;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PUSH_FRAME_BYTES: usize = 64 * 1024;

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

/// Live authenticated WebSocket connection receiving encrypted [`RelayPushEvent`] frames.
pub struct EventStream {
    ws: net::WsStream,
    push_key: Zeroizing<[u8; 32]>,
    last_activity: Instant,
}

/// Converts a Horon Network endpoint URL (`http`, `https`, `ws`, `wss`) to its `/v1/events` WS URL.
pub fn events_ws_url(endpoint_url: &str) -> std::result::Result<String, EventStreamError> {
    let raw = endpoint_url.trim_end_matches('/');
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
    let converted = if let Some(rest) = raw.strip_prefix("http://") {
        format!("ws://{rest}/v1/events")
    } else if let Some(rest) = raw.strip_prefix("https://") {
        format!("wss://{rest}/v1/events")
    } else if raw.starts_with("ws://") || raw.starts_with("wss://") {
        format!("{raw}/v1/events")
    } else {
        return Err(EventStreamError::Transport(anyhow!(
            "unsupported relay URL scheme for /v1/events"
        )));
    };
    let parsed = reqwest::Url::parse(&converted)
        .map_err(|e| EventStreamError::Transport(anyhow!("invalid /v1/events URL: {e}")))?;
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
    Ok(converted)
}

impl EventStream {
    /// Connects and authenticates `/v1/events` using process CA and proxy environment variables.
    ///
    /// Returns the initial authenticated `Action::Rooms` response alongside the active stream.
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
        let mut ws =
            match net::connect_websocket(&ws_url, config, ca_env, proxy_env, CONNECT_TIMEOUT).await
            {
                Ok(ws) => ws,
                Err(err) => return Err(classify_connect_error(err)),
            };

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
        let rooms = value
            .get("result")
            .cloned()
            .context("incomplete handshake response")
            .map_err(EventStreamError::Transport)?;

        Ok((
            rooms,
            Self {
                ws,
                push_key,
                last_activity: Instant::now(),
            },
        ))
    }

    /// Waits for the next encrypted push notification, sending periodic `"horon-ping"` heartbeats.
    pub async fn next_event(
        &mut self,
        heartbeat_interval: Duration,
    ) -> std::result::Result<RelayPushEvent, EventStreamError> {
        let interval = heartbeat_interval.max(Duration::from_secs(1));
        let idle_deadline = interval.saturating_mul(2) + Duration::from_secs(15);
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick so heartbeats fire after `interval`.
        ticker.tick().await;

        loop {
            if self.last_activity.elapsed() > idle_deadline {
                return Err(EventStreamError::Closed(
                    "event stream heartbeat timeout".to_owned(),
                ));
            }
            tokio::select! {
                _ = ticker.tick() => {
                    timeout(
                        Duration::from_secs(5),
                        self.ws.send(Message::Text(EVENTS_PING_TEXT.into())),
                    )
                    .await
                    .map_err(|_| EventStreamError::Closed("heartbeat send timeout".to_owned()))?
                    .map_err(|e| EventStreamError::Closed(e.to_string()))?;
                }
                item = self.ws.next() => {
                    match item {
                        Some(Ok(Message::Binary(bytes))) => {
                            self.last_activity = Instant::now();
                            if bytes.len() > MAX_PUSH_FRAME_BYTES {
                                return Err(EventStreamError::Transport(anyhow!(
                                    "push event frame exceeds {MAX_PUSH_FRAME_BYTES} bytes"
                                )));
                            }
                            let plain = Zeroizing::new(
                                open(&self.push_key, EVENTS_PUSH_AAD, &bytes)
                                    .context("push event authentication failed")
                                    .map_err(EventStreamError::Transport)?,
                            );
                            let event: RelayPushEvent = serde_json::from_slice(&plain)
                                .context("invalid push event JSON")
                                .map_err(EventStreamError::Transport)?;
                            return Ok(event);
                        }
                        Some(Ok(Message::Text(text))) if text.as_str() == EVENTS_PONG_TEXT => {
                            self.last_activity = Instant::now();
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {
                            self.last_activity = Instant::now();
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
                    }
                }
            }
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) {
        let _ = timeout(
            Duration::from_secs(2),
            self.ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "client shutdown".into(),
            }))),
        )
        .await;
    }
}

fn classify_connect_error(err: anyhow::Error) -> EventStreamError {
    if let Some(ws_err) = err.downcast_ref::<WsError>()
        && let WsError::Http(resp) = ws_err
    {
        let status = resp.status().as_u16();
        if matches!(status, 200 | 400 | 404 | 405 | 426 | 501) {
            return EventStreamError::Unsupported(format!(
                "relay returned HTTP {status} for /v1/events"
            ));
        }
        if matches!(status, 401 | 403) {
            return EventStreamError::Unauthorized(format!(
                "relay returned HTTP {status} for /v1/events"
            ));
        }
    }
    EventStreamError::Transport(err)
}

fn classify_close(frame: Option<CloseFrame>) -> EventStreamError {
    match frame {
        Some(cf) if u16::from(cf.code) == WS_CLOSE_UNAUTHORIZED => {
            EventStreamError::Unauthorized(cf.reason.to_string())
        }
        Some(cf) => EventStreamError::Closed(format!("close {} ({})", cf.code, cf.reason)),
        None => EventStreamError::Closed("peer closed connection".to_owned()),
    }
}
