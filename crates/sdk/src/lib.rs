//! A pinned relay and a signing identity are sufficient for all transports.
mod relay;
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
pub use horon_network_core::{Action, Request, Store, now};
pub use horon_network_crypto::{Identity, Public};
use horon_network_crypto::{random_key, request};
pub use relay::serve;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tokio::time::timeout;
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

pub const MAX_PACKET: usize = 256 * 1024;
const MAX_REPLY: usize = 2 * 1024 * 1024;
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

pub struct Client {
    endpoint: Endpoint,
    actor: String,
    identity: Identity,
    http: reqwest::Client,
}
impl Client {
    pub fn new(endpoint: Endpoint, actor: String, identity: Identity) -> Result<Self> {
        horon_network_core::valid_id(&actor)?;
        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let builder = if let Some(socket) = endpoint.url.strip_prefix("unix:") {
            #[cfg(unix)]
            {
                ensure!(socket.starts_with('/'), "use an absolute socket path");
                builder.unix_socket(std::path::PathBuf::from(socket))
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
            builder
        };
        Ok(Self {
            endpoint,
            actor,
            identity,
            http: builder.build()?,
        })
    }
    pub async fn call(&self, mut action: Action) -> Result<Value> {
        if let Action::Send { id, .. } = &mut action {
            id.get_or_insert_with(random_id);
        }
        let plain = serde_json::to_vec(&Request {
            actor: self.actor.clone(),
            nonce: random_id(),
            time: now(),
            action,
        })?;
        let (packet, session) = request(&self.identity, &self.endpoint.relay, &plain)?;
        let payload = serde_json::to_vec(&packet)?;
        ensure!(
            payload.len() <= MAX_PACKET,
            Rejected("request exceeds relay frame limit".into())
        );
        let response = timeout(Duration::from_secs(15), self.exchange(payload)).await??;
        let v: Value = serde_json::from_slice(&session.open(&response)?)?;
        if let Some(error) = v.get("error") {
            if v["retryable"] == true {
                bail!("relay deferred request: {error}")
            }
            return Err(Rejected(error.to_string()).into());
        }
        v.get("result").cloned().context("incomplete response")
    }
    async fn exchange(&self, payload: Vec<u8>) -> Result<Vec<u8>> {
        let url = self.endpoint.url.trim_end_matches('/');
        if url.starts_with("ws:") || url.starts_with("wss:") {
            let config = WebSocketConfig::default()
                .max_frame_size(Some(MAX_REPLY))
                .max_message_size(Some(MAX_REPLY));
            let (mut ws, _) =
                connect_async_with_config(format!("{url}/v1/ws"), Some(config), false).await?;
            ws.send(Message::Binary(payload.into())).await?;
            while let Some(m) = ws.next().await {
                match m? {
                    Message::Binary(bytes) => {
                        ensure!(bytes.len() <= MAX_REPLY, "reply exceeds limit");
                        return Ok(bytes.to_vec());
                    }
                    Message::Ping(_) | Message::Pong(_) => continue,
                    _ => bail!("expected sealed binary frame"),
                }
            }
            bail!("connection closed before reply");
        }
        let url = if url.starts_with("unix:") {
            "http://localhost"
        } else {
            url
        };
        let mut res = self
            .http
            .post(format!("{url}/v1/rpc"))
            .header("Content-Type", "application/json")
            .body(payload)
            .send()
            .await?
            .error_for_status()?;
        let mut out = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            ensure!(out.len() + chunk.len() <= MAX_REPLY, "reply exceeds limit");
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}
