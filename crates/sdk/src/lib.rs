//! A pinned relay and a signing identity are sufficient for all transports.
#![forbid(unsafe_code)]
pub mod events;
pub mod invite;
pub mod net;
mod relay;
use anyhow::{Context, Result, bail, ensure};
pub use events::{
    EVENTS_PING_TEXT, EVENTS_PONG_TEXT, EVENTS_PUSH_AAD, EVENTS_PUSH_KEY_LABEL, EventStream,
    EventStreamError, EventTransportKind, RelayPushEvent, WS_CLOSE_UNAUTHORIZED, events_http_url,
    events_ws_url,
};
use futures_util::{FutureExt, SinkExt, StreamExt};
pub use horon_network_core::{Action, Request, Store, now};
pub use horon_network_crypto::{Identity, Public, SealedInviteRoomKey, WrappedRoomKey};
use horon_network_crypto::{
    Zeroizing, derive_invite_redeem_secret, encode_base64url, hash_invite_redeem_secret,
    open_e2ee_message, open_invite_room_key, random_key, request, seal_e2ee_message,
    seal_invite_room_key, unwrap_room_key, wrap_room_key,
};
pub use invite::{
    BootstrappedE2eeKey, CreateInviteOptions, CreatedInvite, DEFAULT_PUBLIC_JOIN_PAGE_URL,
    INVITE_TOKEN_PREFIX, InviteToken, RedeemedInvite, discovery_endpoint_url,
    fetch_verified_endpoint, fetch_verified_endpoint_with_env, is_invite_input, public_join_url,
    validate_invite_url,
};
pub use relay::{ServeOptions, serve, serve_with_options};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout},
};
use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};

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

type WsStream = net::WsStream;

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
        tls: Option<Arc<rustls::ClientConfig>>,
        proxy: Option<reqwest::Url>,
        conn: Mutex<Option<Box<WsConn>>>,
    },
}

type SentCiphertextKey = (String, String, i64, Option<i64>, [u8; 32]);

#[derive(Default)]
struct E2eeCache {
    room_mode: HashMap<String, bool>,
    room_epoch: HashMap<String, i64>,
    room_owner_fp: HashMap<String, String>,
    keys: HashMap<String, HashMap<i64, Zeroizing<[u8; 32]>>>,
    /// Past epochs (`epoch < current_epoch`) verified unavailable after a key sync.
    unavailable_past_epochs: HashMap<String, HashSet<i64>>,
    /// Bounded cache of sealed E2EE ciphertexts keyed by `(room, client_id, epoch, parent, plain_hash)`
    /// so retrying an ambiguous `Action::Send` timeout submits the exact original ciphertext
    /// instead of tripping `message ID reused with different content` via a fresh random nonce,
    /// while never reusing a ciphertext across different `parent` AAD bindings.
    sent_ciphertexts: HashMap<SentCiphertextKey, String>,
}

/// Actions safe to retry on a transient handover reset without causing duplicates.
///
/// `Send` is safe because [`Client::call`] always pins a stable `client_id` before sending,
/// and the relay deduplicates `(actor, client_id)` atomically inside SQLite.
/// Read-only policy queries (`Policy`, `PolicyAudit`, `RequiredStatus`) are also safe to retry;
/// mutating policy writes (`SetPolicy`, `ClearPolicy`, `RetryRequired`) are intentionally excluded.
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
            | Action::Keys { .. }
            | Action::PublishKey { .. }
            | Action::Policy { .. }
            | Action::PolicyAudit { .. }
            | Action::RequiredStatus { .. }
            | Action::Invites { .. }
            | Action::Send { id: Some(_), .. }
    )
}

/// Parses the relay's E2EE cross-epoch duplicate hint:
/// `"message ID already committed at epoch <N>"` (`N > 0`).
fn parse_committed_epoch_hint(msg: &str) -> Option<i64> {
    let trimmed = msg.trim();
    let unwrapped = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let epoch = unwrapped
        .strip_prefix("message ID already committed at epoch ")?
        .parse::<i64>()
        .ok()?;
    (epoch > 0).then_some(epoch)
}

fn validate_plaintext_fields(
    text: &str,
    link: Option<&str>,
    attachment: Option<&str>,
) -> Result<()> {
    ensure!(
        !text.trim().is_empty() && text.len() <= 8192 && !text.contains('\0'),
        Rejected("send 1 to 8192 bytes of text without NUL".into())
    );
    ensure!(
        link.is_none_or(horon_network_core::valid_https_link),
        Rejected("only HTTPS link metadata is accepted".into())
    );
    ensure!(
        attachment.is_none_or(|n| {
            let trimmed = n.trim();
            !trimmed.is_empty()
                && trimmed != "."
                && trimmed != ".."
                && !n.contains(['/', '\\', '\0'])
                && !n.chars().any(char::is_control)
                && n.len() <= 256
        }),
        Rejected("attachment must be a filename".into())
    );
    Ok(())
}

pub struct Client {
    relay: Public,
    actor: String,
    identity: Identity,
    transport: Transport,
    e2ee: Mutex<E2eeCache>,
    sync_lock: Mutex<()>,
}
impl Client {
    /// Clears cached unavailable past epochs for `room` so newly backfilled keys can be synced.
    pub async fn clear_unavailable_past_epochs(&self, room: &str) {
        let mut cache = self.e2ee.lock().await;
        cache.unavailable_past_epochs.remove(room);
    }

    /// Seeds a verified E2EE room epoch key (along with the room owner's pinned fingerprint)
    /// into this client's in-memory cache so subsequent `Send` and `History` calls decrypt
    /// immediately without waiting for an out-of-band `sync-keys` round trip.
    pub async fn seed_e2ee_key(&self, room: &str, epoch: i64, owner_fp: &str, key: [u8; 32]) {
        let mut cache = self.e2ee.lock().await;
        if cache.room_owner_fp.get(room).map(String::as_str) != Some(owner_fp) {
            cache.keys.remove(room);
            cache.unavailable_past_epochs.remove(room);
            cache
                .room_owner_fp
                .insert(room.to_owned(), owner_fp.to_owned());
        }
        cache.room_mode.insert(room.to_owned(), true);
        let next_epoch = cache
            .room_epoch
            .get(room)
            .copied()
            .map_or(epoch, |cur| cur.max(epoch));
        cache.room_epoch.insert(room.to_owned(), next_epoch);
        cache
            .keys
            .entry(room.to_owned())
            .or_default()
            .insert(epoch, Zeroizing::new(key));
        if let Some(unavail) = cache.unavailable_past_epochs.get_mut(room) {
            unavail.remove(&epoch);
        }
    }

    /// Synchronizes room keys and returns the active E2EE `(epoch, owner_fingerprint, key)` for
    /// `room`, or `Ok(None)` if `room` is not E2EE enabled.
    pub async fn export_current_e2ee_key(
        &self,
        room: &str,
    ) -> Result<Option<(i64, String, Zeroizing<[u8; 32]>)>> {
        let synced = self.sync_room_keys(room).await?;
        if synced["e2ee"].as_bool() != Some(true) {
            return Ok(None);
        }
        let epoch = synced["epoch"].as_i64().unwrap_or(1);
        let cache = self.e2ee.lock().await;
        let owner_fp = cache
            .room_owner_fp
            .get(room)
            .cloned()
            .context("missing room owner fingerprint after key sync")?;
        let key = cache
            .keys
            .get(room)
            .and_then(|epochs| epochs.get(&epoch))
            .map(|k| Zeroizing::new(**k))
            .ok_or_else(|| {
                anyhow::Error::new(Rejected(format!(
                    "missing E2EE key for room '{room}' epoch {epoch}; ask the room owner to run sync-keys"
                )))
            })?;
        Ok(Some((epoch, owner_fp, key)))
    }

    /// Creates a single-use or bounded one-shot room invite on the relay and returns the
    /// encoded `hni1_<base64url>` invite token.
    ///
    /// For E2EE rooms, the room's current epoch key is sealed under the client-only HKDF key
    /// derived from the invite secret and signed with this identity's ML-DSA-65 key so the relay
    /// never learns the room key.
    pub async fn create_invite(&self, opts: CreateInviteOptions) -> Result<CreatedInvite> {
        let relay_url = validate_invite_url(&opts.relay_url)?;
        let invite_id = hex::encode(&random_key()[..16]);
        let invite_secret = Zeroizing::new(random_key());
        let redeem_secret = derive_invite_redeem_secret(&invite_secret);
        let redeem_hash = hash_invite_redeem_secret(&redeem_secret);

        let e2ee_key = self.export_current_e2ee_key(&opts.room).await?;
        let (e2ee, e2ee_epoch, e2ee_sealed) = match e2ee_key {
            Some((epoch, _owner_fp, room_key)) => {
                let sealed = seal_invite_room_key(
                    &self.identity,
                    &invite_secret,
                    &invite_id,
                    &opts.room,
                    epoch,
                    &room_key,
                )?;
                (true, Some(epoch), Some(serde_json::to_value(&sealed)?))
            }
            None => (false, None, None),
        };

        let response = self
            .call(Action::CreateInvite {
                room: opts.room.clone(),
                invite_id: invite_id.clone(),
                redeem_hash,
                target_actor: opts.target_actor.clone(),
                allow_register: opts.allow_register,
                capability: opts.capability,
                role: opts.role,
                ttl: opts.ttl,
                max_uses: opts.max_uses,
                e2ee_epoch,
                e2ee_sealed,
                welcome_seq: opts.welcome_seq,
            })
            .await?;

        let expires_at = response["expires_at"]
            .as_i64()
            .context("relay create_invite response missing expires_at")?;
        let payload = InviteToken {
            v: 1,
            url: relay_url,
            relay_fp: self.relay.fingerprint(),
            room: opts.room.clone(),
            invite_id: invite_id.clone(),
            secret: encode_base64url(invite_secret.as_slice()),
            actor: opts.target_actor,
            e2ee,
            expires_at: Some(expires_at),
        };
        let token = payload.encode()?;
        Ok(CreatedInvite {
            invite_id,
            room: opts.room,
            token,
            payload,
            e2ee,
            expires_at,
            welcome_seq: response["welcome_seq"].as_i64(),
            response,
        })
    }

    /// Redeems a one-shot [`InviteToken`], automatically verifying and caching any bootstrapped
    /// E2EE epoch key inside this client.
    pub async fn redeem_invite(
        &self,
        token: &InviteToken,
        capability: Option<String>,
    ) -> Result<RedeemedInvite> {
        token.validate()?;
        ensure!(
            self.relay.fingerprint() == token.relay_fp,
            "connected relay fingerprint does not match invite token"
        );
        let redeem_secret = token.redeem_secret_hex()?;
        let response = self
            .raw_call(Action::RedeemInvite {
                invite_id: token.invite_id.clone(),
                redeem_secret: redeem_secret.as_str().to_owned(),
                capability,
            })
            .await?;
        let room = response["room"]
            .as_str()
            .context("relay redeem_invite response missing room")?
            .to_owned();
        ensure!(
            room == token.room,
            "relay redeemed invite for unexpected room `{room}`"
        );
        let actor = response["actor"].as_str().unwrap_or(&self.actor).to_owned();
        let role = response["role"].as_str().unwrap_or("writer").to_owned();
        let registered = response["registered"].as_bool().unwrap_or(false);
        let e2ee = response["e2ee"].as_bool().unwrap_or(false);
        let epoch = response["epoch"].as_i64().unwrap_or(1);
        let welcome_seq = response["welcome_seq"].as_i64();

        let e2ee_key = if e2ee {
            let bootstrap = response
                .get("e2ee_bootstrap")
                .context("relay E2EE invite response missing e2ee_bootstrap")?;
            let bs_epoch = bootstrap["epoch"]
                .as_i64()
                .context("missing e2ee_bootstrap epoch")?;
            let owner_fp = bootstrap["owner_fingerprint"]
                .as_str()
                .context("missing e2ee_bootstrap owner_fingerprint")?
                .to_owned();
            let owner_public: Public = serde_json::from_value(bootstrap["owner_public"].clone())
                .context("missing or invalid e2ee_bootstrap owner_public")?;
            ensure!(
                owner_public.fingerprint() == owner_fp,
                "room owner public key does not match owner_fingerprint"
            );
            let sealed: SealedInviteRoomKey = serde_json::from_value(bootstrap["sealed"].clone())
                .context("invalid sealed E2EE invite room key")?;
            let root_secret = token.secret_bytes()?;
            let room_key = open_invite_room_key(
                &owner_public,
                &root_secret,
                &token.invite_id,
                &room,
                bs_epoch,
                &sealed,
            )?;
            self.seed_e2ee_key(&room, bs_epoch, &owner_fp, *room_key)
                .await;
            Some(BootstrappedE2eeKey {
                room: room.clone(),
                epoch: bs_epoch,
                owner_fingerprint: owner_fp,
                key: room_key,
            })
        } else {
            self.e2ee.lock().await.room_mode.insert(room.clone(), false);
            None
        };

        Ok(RedeemedInvite {
            registered,
            actor,
            room,
            role,
            e2ee,
            epoch,
            welcome_seq,
            e2ee_key,
            response,
        })
    }

    /// Creates a relay client using standard process CA overrides, OS native roots, and proxy rules.
    pub fn new(endpoint: Endpoint, actor: String, identity: Identity) -> Result<Self> {
        Self::new_with_env(
            endpoint,
            actor,
            identity,
            net::CaEnv::from_process(),
            net::ProxyEnv::from_process(),
        )
    }

    /// Creates a relay client with explicit CA and proxy environments instead of reading process env.
    pub fn new_with_env(
        endpoint: Endpoint,
        actor: String,
        identity: Identity,
        ca_env: net::CaEnv,
        proxy_env: net::ProxyEnv,
    ) -> Result<Self> {
        Self::build(endpoint, actor, identity, Some((ca_env, proxy_env)))
    }

    /// Creates a direct relay client bypassing all proxy environment variables.
    ///
    /// Intended for local loopback daemon control IPC and Unix sockets.
    pub fn new_direct(endpoint: Endpoint, actor: String, identity: Identity) -> Result<Self> {
        Self::build(endpoint, actor, identity, None)
    }

    fn build(
        endpoint: Endpoint,
        actor: String,
        identity: Identity,
        net_env: Option<(net::CaEnv, net::ProxyEnv)>,
    ) -> Result<Self> {
        horon_network_core::valid_id(&actor)?;
        let raw_url = endpoint.url.trim().trim_end_matches('/');
        let transport = if let Some(socket) = raw_url.strip_prefix("unix:") {
            #[cfg(unix)]
            {
                use std::path::Component;
                ensure!(
                    socket.starts_with('/')
                        && !socket.chars().any(char::is_control)
                        && !std::path::Path::new(socket)
                            .components()
                            .any(|c| matches!(c, Component::ParentDir)),
                    "use an absolute socket path without `..`"
                );
                let http = net::local_http_client_builder()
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
            ensure!(
                !endpoint.url.chars().any(char::is_control),
                "relay URL must not contain control characters"
            );
            let Some((_, rest)) = raw_url.split_once("://") else {
                bail!("relay URL must include scheme://host");
            };
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            ensure!(
                !authority.contains('@'),
                "use a relay URL without credentials or userinfo"
            );
            let url = reqwest::Url::parse(raw_url)?;
            ensure!(
                matches!(url.scheme(), "http" | "https" | "ws" | "wss")
                    && url.host_str().is_some_and(|h| !h.is_empty())
                    && !endpoint.url.contains('\\')
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "use a relay URL with a host and without credentials, backslashes, query or fragment"
            );
            let normalized_base = url.as_str().trim_end_matches('/');
            if matches!(url.scheme(), "ws" | "wss") {
                let (tls, proxy) = match net_env {
                    Some((ca_env, proxy_env)) => {
                        let proxy = net::resolve_proxy(&url, &proxy_env)?;
                        let tls = Arc::new(net::build_tls_config(&ca_env)?);
                        (Some(tls), proxy)
                    }
                    None => {
                        let tls = if url.scheme() == "wss" {
                            Some(Arc::new(net::build_tls_config(&net::CaEnv::default())?))
                        } else {
                            None
                        };
                        (tls, None)
                    }
                };
                Transport::Ws {
                    ws_url: format!("{normalized_base}/v1/ws"),
                    tls,
                    proxy,
                    conn: Mutex::new(None),
                }
            } else {
                let builder = match net_env {
                    Some((ca_env, proxy_env)) => {
                        let proxy = net::resolve_proxy(&url, &proxy_env)?;
                        net::http_client_builder_for_proxy(&ca_env, proxy)?
                    }
                    None => net::local_http_client_builder(),
                };
                let http = builder
                    .user_agent(net::USER_AGENT)
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(CONNECT_TIMEOUT)
                    .pool_idle_timeout(POOL_IDLE_TIMEOUT)
                    .tcp_nodelay(true)
                    .build()?;
                Transport::Http {
                    rpc_url: format!("{normalized_base}/v1/rpc"),
                    http,
                }
            }
        };
        Ok(Self {
            relay: endpoint.relay,
            actor,
            identity,
            transport,
            e2ee: Mutex::new(E2eeCache::default()),
            sync_lock: Mutex::new(()),
        })
    }

    /// Synchronizes post-quantum E2EE room epoch keys for `room`.
    ///
    /// - For all members: fetches wrapped keys addressed to this identity, verifies each
    ///   ML-DSA-65 signature matches the room owner's fingerprint, and caches unwrapped keys.
    /// - For the room owner: creates a fresh 32-byte key whenever the current epoch has none
    ///   (such as right after creation, member removal, or rekey) and wraps it with X-Wing +
    ///   ML-DSA-65 for every active member whose verified public key is available.
    pub async fn sync_room_keys(&self, room: &str) -> Result<Value> {
        Box::pin(async move {
            let _sync_guard = self.sync_lock.lock().await;
            let info = self
                .raw_call(Action::Keys {
                    room: room.to_owned(),
                })
                .await?;
            let e2ee = info["e2ee"].as_bool().unwrap_or(false);
            let current_epoch = info["epoch"].as_i64().unwrap_or(1);
            {
                let mut cache = self.e2ee.lock().await;
                cache.room_mode.insert(room.to_owned(), e2ee);
                cache.room_epoch.insert(room.to_owned(), current_epoch);
            }
            if !e2ee {
                return Ok(json!({
                    "room": room,
                    "e2ee": false,
                    "epoch": current_epoch,
                    "published": 0
                }));
            }

            let owner = info["owner"].as_str().context("missing room owner")?;
            let owner_fp = info["owner_fingerprint"]
                .as_str()
                .context("missing room owner fingerprint")?;

            let mut loaded = 0usize;
            {
                let mut cache = self.e2ee.lock().await;
                if cache.room_owner_fp.get(room).map(String::as_str) != Some(owner_fp) {
                    cache.keys.remove(room);
                    cache.unavailable_past_epochs.remove(room);
                    cache
                        .room_owner_fp
                        .insert(room.to_owned(), owner_fp.to_owned());
                }
                if let Some(entries) = info["wrapped_keys"].as_array() {
                    for entry in entries {
                        let epoch = entry["epoch"].as_i64().context("missing key epoch")?;
                        if cache
                            .keys
                            .get(room)
                            .is_some_and(|epochs| epochs.contains_key(&epoch))
                        {
                            loaded += 1;
                            continue;
                        }
                        let wrapped: WrappedRoomKey =
                            serde_json::from_value(entry["wrapped"].clone()).map_err(|_| {
                                anyhow::Error::new(Rejected("invalid wrapped room key".into()))
                            })?;
                        let (sender_pub, key) =
                            unwrap_room_key(&self.identity, room, epoch, &wrapped).map_err(
                                |_| {
                                    anyhow::Error::new(Rejected(
                                        "wrapped room key failed cryptographic verification".into(),
                                    ))
                                },
                            )?;
                        ensure!(
                            sender_pub.fingerprint() == owner_fp,
                            Rejected("wrapped room key was not signed by the room owner".into())
                        );
                        cache
                            .keys
                            .entry(room.to_owned())
                            .or_default()
                            .insert(epoch, key);
                        if let Some(unavail) = cache.unavailable_past_epochs.get_mut(room) {
                            unavail.remove(&epoch);
                        }
                        loaded += 1;
                    }
                }
            }

            if self.actor != owner {
                return Ok(json!({
                    "room": room,
                    "e2ee": true,
                    "epoch": current_epoch,
                    "keys_loaded": loaded
                }));
            }

            // Room owner persists its own wrapped epoch key FIRST before distributing to any other
            // member, preventing split-brain keys if a crash or network drop interrupts sync mid-way.
            let owner_has_key_on_relay = info["members"].as_array().is_some_and(|members| {
                members.iter().any(|m| {
                    m["id"].as_str() == Some(self.actor.as_str())
                        && m["has_current_key"].as_bool() == Some(true)
                })
            });
            let epoch_key = {
                let cache = self.e2ee.lock().await;
                if let Some(existing) = cache
                    .keys
                    .get(room)
                    .and_then(|epochs| epochs.get(&current_epoch))
                {
                    Zeroizing::new(**existing)
                } else {
                    Zeroizing::new(random_key())
                }
            };

            let mut published = 0usize;
            if !owner_has_key_on_relay {
                let wrapped_self = wrap_room_key(
                    &self.identity,
                    &self.identity.public(),
                    room,
                    current_epoch,
                    &epoch_key,
                )?;
                self.raw_call(Action::PublishKey {
                    room: room.to_owned(),
                    epoch: current_epoch,
                    recipient: self.actor.clone(),
                    wrapped: serde_json::to_value(&wrapped_self)?,
                })
                .await?;
                self.e2ee
                    .lock()
                    .await
                    .keys
                    .entry(room.to_owned())
                    .or_default()
                    .insert(current_epoch, Zeroizing::new(*epoch_key));
                published += 1;
            }

            let mut pending_members = Vec::new();
            if let Some(members) = info["members"].as_array() {
                for member in members {
                    let role = member["role"].as_str().unwrap_or("");
                    let member_id = member["id"].as_str().context("missing member id")?;
                    if member_id == self.actor
                        || role == "invited"
                        || member["has_current_key"].as_bool() == Some(true)
                    {
                        continue;
                    }
                    let expected_fp = member["fingerprint"]
                        .as_str()
                        .context("missing member fingerprint")?;
                    if member["public"].is_null() {
                        pending_members.push(member_id.to_owned());
                        continue;
                    }
                    let recipient_pub: Public = serde_json::from_value(member["public"].clone())
                        .map_err(|_| {
                            anyhow::Error::new(Rejected(format!(
                                "member '{member_id}' has an invalid public key"
                            )))
                        })?;
                    ensure!(
                        recipient_pub.fingerprint() == expected_fp,
                        Rejected(format!(
                            "member '{member_id}' public key does not match pinned fingerprint"
                        ))
                    );
                    let wrapped = wrap_room_key(
                        &self.identity,
                        &recipient_pub,
                        room,
                        current_epoch,
                        &epoch_key,
                    )?;
                    self.raw_call(Action::PublishKey {
                        room: room.to_owned(),
                        epoch: current_epoch,
                        recipient: member_id.to_owned(),
                        wrapped: serde_json::to_value(&wrapped)?,
                    })
                    .await?;
                    published += 1;
                }
            }

            Ok(json!({
                "room": room,
                "e2ee": true,
                "epoch": current_epoch,
                "published": published,
                "pending_members": pending_members
            }))
        })
        .await
    }

    /// Synchronizes room keys and reports whether this client can encrypt messages for `room`'s
    /// current epoch (`true` for non-E2EE rooms or when the current epoch key is available).
    pub async fn has_current_e2ee_key(&self, room: &str) -> Result<bool> {
        let synced = self.sync_room_keys(room).await?;
        if synced["e2ee"].as_bool() != Some(true) {
            return Ok(true);
        }
        let ep = synced["epoch"].as_i64().unwrap_or(1);
        let cache = self.e2ee.lock().await;
        Ok(cache
            .keys
            .get(room)
            .and_then(|epochs| epochs.get(&ep))
            .is_some())
    }

    /// Ensures that if `room` is end-to-end encrypted, this client holds the active epoch key.
    ///
    /// Refreshes room keys from the relay whenever `room` is not already known to be plaintext,
    /// catching stale cached epochs after member revocation or rekeying before a caller reserves
    /// a non-refundable turn permit or spawns an external adapter.
    pub async fn ensure_e2ee_send_ready(&self, room: &str) -> Result<()> {
        if self.e2ee.lock().await.room_mode.get(room).copied() == Some(false) {
            return Ok(());
        }
        let synced = self.sync_room_keys(room).await?;
        if synced["e2ee"] != true {
            return Ok(());
        }
        let ep = synced["epoch"].as_i64().unwrap_or(1);
        let has_key = self
            .e2ee
            .lock()
            .await
            .keys
            .get(room)
            .is_some_and(|epochs| epochs.contains_key(&ep));
        ensure!(
            has_key,
            Rejected(format!(
                "missing E2EE key for room '{room}' epoch {ep}; ask the room owner to run sync-keys"
            ))
        );
        Ok(())
    }

    pub async fn call(&self, action: Action) -> Result<Value> {
        Box::pin(async move {
            match action {
                Action::Create { ref room, e2ee, .. } => {
                let room_name = room.clone();
                let out = self.raw_call(action).await?;
                self.e2ee
                    .lock()
                    .await
                    .room_mode
                    .insert(room_name.clone(), e2ee);
                if e2ee {
                    self.sync_room_keys(&room_name).await?;
                }
                Ok(out)
            }
            Action::Dm { .. } => {
                let out = self.raw_call(action).await?;
                if let Some(room_name) = out["room"].as_str() {
                    let e2ee = out["e2ee"].as_bool().unwrap_or(false);
                    self.e2ee
                        .lock()
                        .await
                        .room_mode
                        .insert(room_name.to_owned(), e2ee);
                    if e2ee {
                        self.sync_room_keys(room_name).await?;
                    }
                }
                Ok(out)
            }
            Action::Rooms => {
                let out = self.raw_call(action).await?;
                if let Some(rows) = out.as_array() {
                    let mut cache = self.e2ee.lock().await;
                    for row in rows {
                        if let (Some(room), Some(e2ee)) =
                            (row["room"].as_str(), row["e2ee"].as_bool())
                        {
                            cache.room_mode.insert(room.to_owned(), e2ee);
                        }
                    }
                }
                Ok(out)
            }
            Action::Rekey { .. } | Action::Revoke { .. } => {
                let out = self.raw_call(action).await?;
                self.e2ee.lock().await.room_epoch.clear();
                Ok(out)
            }
            Action::Role { ref room, .. } | Action::Join { ref room } => {
                let room_name = room.clone();
                let out = self.raw_call(action).await?;
                let maybe_e2ee = self.e2ee.lock().await.room_mode.get(&room_name).copied();
                if maybe_e2ee != Some(false) {
                    let _ = self.sync_room_keys(&room_name).await;
                }
                Ok(out)
            }
            Action::Send {
                room,
                text,
                parent,
                mut id,
                permit,
                link,
                attachment,
                ciphertext,
                epoch,
                responders,
                require_all,
                require,
                no_require,
                deadline,
                max_retries,
            } => {
                let client_id = id.get_or_insert_with(random_id).clone();
                if ciphertext.is_some() {
                    return self
                        .raw_call(Action::Send {
                            room,
                            text,
                            parent,
                            id,
                            permit,
                            link,
                            attachment,
                            ciphertext,
                            epoch,
                            responders,
                            require_all,
                            require,
                            no_require,
                            deadline,
                            max_retries,
                        })
                        .await;
                }
                let (known_mode, cached_key) = {
                    let cache = self.e2ee.lock().await;
                    let mode = cache.room_mode.get(&room).copied();
                    let pair = if mode == Some(true) {
                        cache.room_epoch.get(&room).copied().and_then(|ep| {
                            cache
                                .keys
                                .get(&room)
                                .and_then(|epochs| epochs.get(&ep))
                                .map(|k| (ep, Zeroizing::new(**k)))
                        })
                    } else {
                        None
                    };
                    (mode, pair)
                };
                let (is_e2ee, mut active_key) = match (known_mode, cached_key) {
                    (Some(false), _) => (false, None),
                    (Some(true), Some(pair)) => (true, Some(pair)),
                    _ => {
                        let synced = self.sync_room_keys(&room).await?;
                        let flag = synced["e2ee"].as_bool().unwrap_or(false);
                        let pair = if flag {
                            let ep = synced["epoch"].as_i64().unwrap_or(1);
                            let k = {
                                let cache = self.e2ee.lock().await;
                                cache
                                    .keys
                                    .get(&room)
                                    .and_then(|epochs| epochs.get(&ep))
                                    .map(|k| Zeroizing::new(**k))
                            }
                            .ok_or_else(|| {
                                anyhow::Error::new(Rejected(format!(
                                    "missing E2EE key for room '{room}' epoch {ep}; ask the room owner to run sync-keys"
                                )))
                            })?;
                            Some((ep, k))
                        } else {
                            None
                        };
                        (flag, pair)
                    }
                };
                if !is_e2ee {
                    return self
                        .raw_call(Action::Send {
                            room,
                            text,
                            parent,
                            id,
                            permit,
                            link,
                            attachment,
                            ciphertext: None,
                            epoch: None,
                            responders,
                            require_all,
                            require,
                            no_require,
                            deadline,
                            max_retries,
                        })
                        .await;
                }
                validate_plaintext_fields(&text, link.as_deref(), attachment.as_deref())?;
                let plain = Zeroizing::new(serde_json::to_vec(&json!({
                    "text": text,
                    "link": link,
                    "attachment": attachment
                }))?);
                let mut retried = false;
                loop {
                    let (send_epoch, key) = match active_key.take() {
                        Some(pair) => pair,
                        None => {
                            let synced = self.sync_room_keys(&room).await?;
                            let ep = synced["epoch"].as_i64().unwrap_or(1);
                            let k = {
                                let cache = self.e2ee.lock().await;
                                cache
                                    .keys
                                    .get(&room)
                                    .and_then(|epochs| epochs.get(&ep))
                                    .map(|k| Zeroizing::new(**k))
                            }
                            .ok_or_else(|| {
                                anyhow::Error::new(Rejected(format!(
                                    "missing E2EE key for room '{room}' epoch {ep}; ask the room owner to run sync-keys"
                                )))
                            })?;
                            (ep, k)
                        }
                    };
                    let mut hash_input = Zeroizing::new(Vec::with_capacity(
                        32 + room.len() + client_id.len() + 9 + plain.len() + 12,
                    ));
                    hash_input.extend_from_slice(b"horon-e2ee-retry-cache-v2");
                    hash_input.extend_from_slice(&(room.len() as u32).to_le_bytes());
                    hash_input.extend_from_slice(room.as_bytes());
                    hash_input.extend_from_slice(&(client_id.len() as u32).to_le_bytes());
                    hash_input.extend_from_slice(client_id.as_bytes());
                    match parent {
                        Some(p) => {
                            hash_input.push(1);
                            hash_input.extend_from_slice(&p.to_le_bytes());
                        }
                        None => hash_input.push(0),
                    }
                    hash_input.extend_from_slice(&(plain.len() as u32).to_le_bytes());
                    hash_input.extend_from_slice(&plain);
                    let plain_hash = horon_network_crypto::derive(&key, &hash_input);
                    let cache_key = (
                        room.clone(),
                        client_id.clone(),
                        send_epoch,
                        parent,
                        plain_hash,
                    );
                    let ct = {
                        let cached = {
                            let cache = self.e2ee.lock().await;
                            cache.sent_ciphertexts.get(&cache_key).cloned()
                        };
                        if let Some(existing) = cached {
                            existing
                        } else {
                            let sealed = seal_e2ee_message(
                                &key,
                                &room,
                                send_epoch,
                                &self.actor,
                                &client_id,
                                parent,
                                &plain,
                            )?;
                            let mut cache = self.e2ee.lock().await;
                            if cache.sent_ciphertexts.len() >= 64 {
                                cache.sent_ciphertexts.clear();
                            }
                            cache
                                .sent_ciphertexts
                                .insert(cache_key.clone(), sealed.clone());
                            sealed
                        }
                    };
                    let attempt = self
                        .raw_call(Action::Send {
                            room: room.clone(),
                            text: String::new(),
                            parent,
                            id: Some(client_id.clone()),
                            permit: permit.clone(),
                            link: None,
                            attachment: None,
                            ciphertext: Some(ct),
                            epoch: Some(send_epoch),
                            responders: responders.clone(),
                            require_all,
                            require: require.clone(),
                            no_require,
                            deadline,
                            max_retries,
                        })
                        .await;
                    match attempt {
                        Ok(out) => return Ok(out),
                        Err(err)
                            if !retried
                                && err
                                    .downcast_ref::<Rejected>()
                                    .is_some_and(|r| r.0.contains("E2EE key sync required")) =>
                        {
                            self.e2ee.lock().await.sent_ciphertexts.remove(&cache_key);
                            retried = true;
                            continue;
                        }
                        Err(err)
                            if let Some(old_epoch) = err
                                .downcast_ref::<Rejected>()
                                .and_then(|r| parse_committed_epoch_hint(&r.0))
                                && old_epoch != send_epoch =>
                        {
                            self.e2ee.lock().await.sent_ciphertexts.remove(&cache_key);
                            let mut old_key = {
                                let cache = self.e2ee.lock().await;
                                cache
                                    .keys
                                    .get(&room)
                                    .and_then(|epochs| epochs.get(&old_epoch))
                                    .map(|k| Zeroizing::new(**k))
                            };
                            if old_key.is_none() {
                                self.sync_room_keys(&room).await?;
                                let cache = self.e2ee.lock().await;
                                old_key = cache
                                    .keys
                                    .get(&room)
                                    .and_then(|epochs| epochs.get(&old_epoch))
                                    .map(|k| Zeroizing::new(**k));
                            }
                            let Some(hist_key) = old_key else {
                                return Err(err);
                            };
                            let hist_ct = seal_e2ee_message(
                                &hist_key,
                                &room,
                                old_epoch,
                                &self.actor,
                                &client_id,
                                parent,
                                &plain,
                            )?;
                            return self
                                .raw_call(Action::Send {
                                    room,
                                    text: String::new(),
                                    parent,
                                    id: Some(client_id),
                                    permit,
                                    link: None,
                                    attachment: None,
                                    ciphertext: Some(hist_ct),
                                    epoch: Some(old_epoch),
                                    responders,
                                    require_all,
                                    require,
                                    no_require,
                                    deadline,
                                    max_retries,
                                })
                                .await;
                        }
                        Err(err) => {
                            if err.is::<Rejected>() {
                                self.e2ee.lock().await.sent_ciphertexts.remove(&cache_key);
                            }
                            return Err(err);
                        }
                    }
                }
            }
            Action::History { ref room, .. } => {
                let room_name = room.clone();
                let mut out = self.raw_call(action).await?;
                let needs_sync = if let Some(rows) = out.as_array() {
                    let cache = self.e2ee.lock().await;
                    let room_keys = cache.keys.get(&room_name);
                    let unavail = cache.unavailable_past_epochs.get(&room_name);
                    rows.iter().any(|row| {
                        row["e2ee"] == true
                            && row["epoch"].as_i64().is_some_and(|e| {
                                !room_keys.is_some_and(|epochs| epochs.contains_key(&e))
                                    && !unavail.is_some_and(|epochs| epochs.contains(&e))
                            })
                    })
                } else {
                    false
                };
                if needs_sync {
                    let synced = self.sync_room_keys(&room_name).await?;
                    let current_epoch = synced["epoch"].as_i64().unwrap_or(0);
                    if let Some(rows) = out.as_array() {
                        let mut cache = self.e2ee.lock().await;
                        for row in rows {
                            if row["e2ee"] == true
                                && let Some(e) = row["epoch"].as_i64()
                                && e < current_epoch
                                && !cache
                                    .keys
                                    .get(&room_name)
                                    .is_some_and(|epochs| epochs.contains_key(&e))
                            {
                                cache
                                    .unavailable_past_epochs
                                    .entry(room_name.clone())
                                    .or_default()
                                    .insert(e);
                            }
                        }
                    }
                }
                if let Some(rows) = out.as_array_mut() {
                    let cache = self.e2ee.lock().await;
                    let room_keys = cache.keys.get(&room_name);
                    let unavail = cache.unavailable_past_epochs.get(&room_name);
                    let known_cur_epoch = cache.room_epoch.get(&room_name).copied();
                    for row in rows.iter_mut() {
                        if row["e2ee"] != true {
                            continue;
                        }
                        let epoch_opt = row["epoch"].as_i64();
                        let has_key = epoch_opt
                            .and_then(|e| room_keys.and_then(|m| m.get(&e)))
                            .is_some();
                        let decrypted = (|| -> Option<Value> {
                            let epoch = epoch_opt?;
                            let msg_actor = row["actor"].as_str()?;
                            let client_id = row["client_id"].as_str()?;
                            let parent = row["parent"].as_i64();
                            let ct = row["untrusted"]["ciphertext"].as_str()?;
                            let key = room_keys?.get(&epoch)?;
                            let plain = Zeroizing::new(
                                open_e2ee_message(
                                    key, &room_name, epoch, msg_actor, client_id, parent, ct,
                                )
                                .ok()?,
                            );
                            serde_json::from_slice(&plain).ok()
                        })();
                        match decrypted {
                            Some(plain_json) => {
                                let invalid_text = plain_json["text"]
                                    .as_str()
                                    .is_some_and(|t| t.len() > 8192 || t.contains('\0'));
                                if invalid_text {
                                    row["decrypted"] = Value::Bool(false);
                                    row["decrypt_error"] =
                                        Value::String("malformed_ciphertext".to_owned());
                                } else {
                                    row["untrusted"] = plain_json;
                                    row["decrypted"] = Value::Bool(true);
                                }
                            }
                            None => {
                                row["decrypted"] = Value::Bool(false);
                                let reason = if has_key {
                                    "malformed_ciphertext"
                                } else if epoch_opt.is_some_and(|e| {
                                    unavail.is_some_and(|u| u.contains(&e))
                                        || known_cur_epoch.is_some_and(|cur| e < cur)
                                }) {
                                    "unavailable_past_epoch"
                                } else {
                                    "missing_current_epoch_key"
                                };
                                row["decrypt_error"] = Value::String(reason.to_owned());
                            }
                        }
                    }
                }
                Ok(out)
            }
            other => self.raw_call(other).await,
        }
        })
        .await
    }

    async fn raw_call(&self, mut action: Action) -> Result<Value> {
        Box::pin(async move {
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
                let plain = Zeroizing::new(serde_json::to_vec(&Request {
                    actor: self.actor.clone(),
                    nonce: random_id(),
                    time: now(),
                    action: action.clone(),
                })?);
                let (packet, session) = request(&self.identity, &self.relay, &plain)?;
                let payload = serde_json::to_vec(&packet)?;
                ensure!(
                    payload.len() <= MAX_PACKET,
                    Rejected("request exceeds relay frame limit".into())
                );
                let exchanged =
                    timeout(Duration::from_secs(15), self.exchange(payload, session)).await;
                match exchanged {
                    Ok(Ok(decoded)) => return decoded,
                    Ok(Err(err)) => {
                        if let Some(delay_ms) = delays.next() {
                            let _ = err;
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(err);
                    }
                    Err(elapsed) => return Err(elapsed.into()),
                }
            }
        })
        .await
    }
    fn decode_reply(session: horon_network_crypto::Session, response: Vec<u8>) -> Result<Value> {
        let mut response = Zeroizing::new(response);
        session.open_in_place(&mut response)?;
        let v: Value = serde_json::from_slice(&response)?;
        if let Some(error) = v.get("error") {
            if v["retryable"] == true {
                bail!("relay deferred request: {error}")
            }
            return Err(Rejected(error.to_string()).into());
        }
        v.get("result").cloned().context("incomplete response")
    }
    async fn exchange(
        &self,
        payload: Vec<u8>,
        session: horon_network_crypto::Session,
    ) -> Result<Result<Value>> {
        Box::pin(async move {
            match &self.transport {
                Transport::Ws {
                    ws_url,
                    tls,
                    proxy,
                    conn,
                } => {
                    let mut guard = conn.lock().await;
                    let reusable = match guard.take() {
                        Some(mut cached) if cached.last_used.elapsed() < WS_IDLE_REUSE => {
                            if cached.stream.next().now_or_never().is_none() {
                                Some(cached.stream)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let mut ws = match reusable {
                        Some(stream) => stream,
                        None => {
                            let config = WebSocketConfig::default()
                                .max_frame_size(Some(MAX_REPLY))
                                .max_message_size(Some(MAX_REPLY));
                            net::connect_websocket_with_parts(
                                ws_url,
                                config,
                                tls.clone(),
                                proxy.as_ref(),
                                CONNECT_TIMEOUT,
                            )
                            .await?
                        }
                    };
                    ws.send(Message::Binary(payload.into())).await?;
                    let mut control_frames = 0u8;
                    while let Some(m) = ws.next().await {
                        match m? {
                            Message::Binary(bytes) => {
                                ensure!(bytes.len() <= MAX_REPLY, "reply exceeds limit");
                                // Validate and decrypt while still holding `guard` so a corrupt,
                                // incomplete, or error-closing socket is never re-cached or handed
                                // to a concurrent caller waiting on `conn.lock()`.
                                let decoded = Self::decode_reply(session, bytes.to_vec());
                                if decoded.is_ok() {
                                    *guard = Some(Box::new(WsConn {
                                        stream: ws,
                                        last_used: Instant::now(),
                                    }));
                                }
                                return Ok(decoded);
                            }
                            Message::Ping(_) | Message::Pong(_) => {
                                control_frames = control_frames.saturating_add(1);
                                ensure!(
                                    control_frames <= 16,
                                    "relay sent excessive control frames before reply"
                                );
                                continue;
                            }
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
                    if let Some(len) = res.content_length() {
                        ensure!(len <= MAX_REPLY as u64, "reply exceeds limit");
                    }
                    let hint = res
                        .content_length()
                        .map_or(0, |len| (len as usize).min(MAX_REPLY));
                    let mut out = Vec::with_capacity(hint);
                    while let Some(chunk) = res.chunk().await? {
                        ensure!(out.len() + chunk.len() <= MAX_REPLY, "reply exceeds limit");
                        out.extend_from_slice(&chunk);
                    }
                    Ok(Self::decode_reply(session, out))
                }
            }
        })
        .await
    }
}
