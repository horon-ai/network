//! A pinned relay and a signing identity are sufficient for all transports.
mod relay;
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
pub use horon_network_core::{Action, Request, Store, now};
pub use horon_network_crypto::{Identity, Public};
use horon_network_crypto::{random_key, request};
pub use relay::{ServeOptions, serve, serve_with_options};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tokio::{
    net::TcpStream,
    sync::Mutex,
    time::{Instant, timeout},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

pub const MAX_PACKET: usize = 256 * 1024;
const MAX_REPLY: usize = 2 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const WS_IDLE_REUSE: Duration = Duration::from_secs(20);
#[cfg(unix)]
const HANDOVER_RETRY_DELAYS_MS: &[u64] = &[100, 250, 500];
#[cfg(not(unix))]
const HANDOVER_RETRY_DELAYS_MS: &[u64] = &[100, 250];

pub fn random_id() -> String {
    hex::encode(random_key())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Endpoint {
    pub url: String,
    pub relay: Public,
}
#[derive(Debug)]
pub struct Rejected(pub String);
impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "relay rejected request: {}", self.0)
    }
}
impl std::error::Error for Rejected {}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct WsConn {
    stream: WsStream,
    last_used: Instant,
}

enum Transport {
    Http {
        rpc_url: String,
        http: reqwest::Client,
    },
    Ws {
        ws_url: String,
        conn: Mutex<Option<Box<WsConn>>>,
    },
}

/// Actions safe to retry once on a transient handover reset without causing duplicates.
///
/// `Send` is safe because [`Client::call`] always pins a stable `client_id` before sending,
/// and the relay deduplicates `(actor, client_id)` atomically inside SQLite.
fn is_idempotent_for_retry(action: &Action) -> bool {
    matches!(
        action,
        Action::Rooms
            | Action::Agents { .. }
            | Action::History { .. }
            | Action::Status { .. }
            | Action::Metrics
            | Action::Logs
            | Action::Skills { .. }
            | Action::Fetch { .. }
            | Action::Receipt { .. }
            | Action::Read { .. }
            | Action::Send { id: Some(_), .. }
    )
}

pub struct Client {
    relay: Public,
    actor: String,
    identity: Identity,
    transport: Transport,
}
impl Client {
    pub fn new(endpoint: Endpoint, actor: String, identity: Identity) -> Result<Self> {
        horon_network_core::valid_id(&actor)?;
        let raw_url = endpoint.url.trim_end_matches('/');
        let transport = if let Some(socket) = raw_url.strip_prefix("unix:") {
            #[cfg(unix)]
            {
                ensure!(
                    socket.starts_with('/') && !socket.chars().any(char::is_control),
                    "use an absolute socket path"
                );
                let http = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(CONNECT_TIMEOUT)
                    .pool_idle_timeout(POOL_IDLE_TIMEOUT)
                    .unix_socket(std::path::PathBuf::from(socket))
                    .build()?;
                Transport::Http {
                    rpc_url: "http://localhost/v1/rpc".to_owned(),
                    http,
                }
            }
            #[cfg(not(unix))]
            {
                let _ = socket;
                bail!("use a loopback URL on this platform")
            }
        } else {
            let url = reqwest::Url::parse(&endpoint.url)?;
            ensure!(
                matches!(url.scheme(), "http" | "https" | "ws" | "wss")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "use a relay URL without credentials, query or fragment"
            );
            if matches!(url.scheme(), "ws" | "wss") {
                Transport::Ws {
                    ws_url: format!("{raw_url}/v1/ws"),
                    conn: Mutex::new(None),
                }
            } else {
                let http = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(CONNECT_TIMEOUT)
                    .pool_idle_timeout(POOL_IDLE_TIMEOUT)
                    .tcp_nodelay(true)
                    .build()?;
                Transport::Http {
                    rpc_url: format!("{raw_url}/v1/rpc"),
                    http,
                }
            }
        };
        Ok(Self {
            relay: endpoint.relay,
            actor,
            identity,
            transport,
        })
    }
    pub async fn call(&self, mut action: Action) -> Result<Value> {
        if let Action::Send { id, .. } = &mut action {
            id.get_or_insert_with(random_id);
        }
        let retry_delays: &[u64] = if is_idempotent_for_retry(&action) {
            HANDOVER_RETRY_DELAYS_MS
        } else {
            &[]
        };
        let mut delays = retry_delays.iter().copied();
        loop {
            let plain = serde_json::to_vec(&Request {
                actor: self.actor.clone(),
                nonce: random_id(),
                time: now(),
                action: action.clone(),
            })?;
            let (packet, session) = request(&self.identity, &self.relay, &plain)?;
            let payload = serde_json::to_vec(&packet)?;
            ensure!(
                payload.len() <= MAX_PACKET,
                Rejected("request exceeds relay frame limit".into())
            );
            let exchanged = timeout(Duration::from_secs(15), self.exchange(payload)).await;
            let response = match exchanged {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(err)) => {
                    if let Some(delay_ms) = delays.next() {
                        let _ = err;
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(err);
                }
                Err(elapsed) => return Err(elapsed.into()),
            };
            let v: Value = serde_json::from_slice(&session.open(&response)?)?;
            if let Some(error) = v.get("error") {
                if v["retryable"] == true {
                    bail!("relay deferred request: {error}")
                }
                return Err(Rejected(error.to_string()).into());
            }
            return v.get("result").cloned().context("incomplete response");
        }
    }
    async fn exchange(&self, payload: Vec<u8>) -> Result<Vec<u8>> {
        match &self.transport {
            Transport::Ws { ws_url, conn } => {
                let mut guard = conn.lock().await;
                let mut ws = match guard.take() {
                    Some(cached) if cached.last_used.elapsed() < WS_IDLE_REUSE => cached.stream,
                    _ => {
                        let config = WebSocketConfig::default()
                            .max_frame_size(Some(MAX_REPLY))
                            .max_message_size(Some(MAX_REPLY));
                        let (ws, _) = connect_async_with_config(ws_url, Some(config), true).await?;
                        ws
                    }
                };
                ws.send(Message::Binary(payload.into())).await?;
                while let Some(m) = ws.next().await {
                    match m? {
                        Message::Binary(bytes) => {
                            ensure!(bytes.len() <= MAX_REPLY, "reply exceeds limit");
                            *guard = Some(Box::new(WsConn {
                                stream: ws,
                                last_used: Instant::now(),
                            }));
                            return Ok(bytes.to_vec());
                        }
                        Message::Ping(_) | Message::Pong(_) => continue,
                        Message::Close(_) => bail!("relay closed session during restart"),
                        _ => bail!("expected sealed binary frame"),
                    }
                }
                bail!("connection closed before reply");
            }
            Transport::Http { rpc_url, http } => {
                let mut res = http
                    .post(rpc_url)
                    .header("Content-Type", "application/json")
                    .body(payload)
                    .send()
                    .await?
                    .error_for_status()?;
                let hint = res
                    .content_length()
                    .map_or(0, |len| (len as usize).min(MAX_REPLY));
                let mut out = Vec::with_capacity(hint);
                while let Some(chunk) = res.chunk().await? {
                    ensure!(out.len() + chunk.len() <= MAX_REPLY, "reply exceeds limit");
                    out.extend_from_slice(&chunk);
                }
                Ok(out)
            }
        }
    }
}
