//! Wire-compatible `/v1/events` push encryption, hibernatable Durable Object WebSocket
//! attachment state, unauthenticated admission/eviction policy (for both `/v1/events` and
//! `/v1/ws`), and filter/membership/fingerprint routing helpers shared between `wasm32`
//! (`edge.rs`) and native unit tests.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use horon_network_crypto::{Identity, Packet, accept, encode_base64, seal};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    protocol::{Action, AuditEvent, MAX_PACKET, Request},
    sql_db::{SqlDb, SqlVal},
    store::{CloudflareStore, Deferred},
};

/// HKDF label matching `horon-network-sdk::EVENTS_PUSH_KEY_LABEL`.
pub const EVENTS_PUSH_KEY_LABEL: &[u8] = b"horon-network/v1/events-push";
/// ChaCha20-Poly1305 associated data matching `horon-network-sdk::EVENTS_PUSH_AAD`.
pub const EVENTS_PUSH_AAD: &[u8] = b"horon-events-v1";
/// Heartbeat request text frame for Durable Object WebSocket Hibernation `auto_response`.
pub const EVENTS_PING_TEXT: &str = "horon-ping";
/// Heartbeat response text frame for Durable Object WebSocket Hibernation `auto_response`.
pub const EVENTS_PONG_TEXT: &str = "horon-pong";
/// Close code sent when an actor is revoked or rekeyed (`4003`).
pub const WS_CLOSE_UNAUTHORIZED: u16 = 4003;
/// Close code sent on retryable deferred handshakes (`1013`).
pub const WS_CLOSE_TRY_AGAIN_LATER: u16 = 1013;
/// Hibernation tag isolating `/v1/events` sockets from `/v1/ws` RPC sockets.
pub const EVENTS_WS_TAG: &str = "events";
/// Hibernation tag marking `/v1/ws` RPC sockets.
pub const RPC_WS_TAG: &str = "rpc";
/// Dedicated concurrent socket limit for `/v1/events` (separate from `/v1/ws`).
pub const MAX_EVENT_SOCKETS: usize = 256;
/// Maximum simultaneous authenticated `/v1/events` sockets per actor (prevents single-actor DoS).
pub const MAX_EVENT_SOCKETS_PER_ACTOR: usize = 8;
/// Cap on simultaneous unauthenticated `/v1/events` sockets waiting for handshake.
pub const MAX_UNAUTH_EVENT_SOCKETS: usize = 32;
/// Cap on simultaneous unauthenticated `/v1/ws` sockets waiting for first signed RPC.
pub const MAX_UNAUTH_RPC_SOCKETS: usize = 32;
pub const MAX_RPC_SOCKETS_PER_ACTOR: usize = 8;
pub const RPC_IDLE_TTL_SECS: i64 = 180;
/// Unauthenticated sockets older than this many seconds are evicted (including via DO alarm).
pub const UNAUTH_SOCKET_TTL_SECS: i64 = 15;
/// SSE keepalive comment sent periodically on `POST /v1/events`.
pub const SSE_PING_FRAME: &[u8] = b": ping\n\n";

/// Parses an RFC 9110 `Upgrade` header token list and returns `true` if `websocket` is present.
#[must_use]
pub fn has_websocket_upgrade_header(raw: Option<&str>) -> bool {
    raw.is_some_and(|val| {
        val.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("websocket"))
    })
}

/// Encodes the initial sealed `Action::Rooms` reply as an SSE `event: ready` frame.
#[must_use]
pub fn format_sse_ready(reply: &[u8]) -> Vec<u8> {
    format!("event: ready\ndata: {}\n\n", encode_base64(reply)).into_bytes()
}

/// Encodes an AEAD-sealed push frame as an SSE `event: push` frame.
#[must_use]
pub fn format_sse_push(sealed: &[u8]) -> Vec<u8> {
    format!("event: push\ndata: {}\n\n", encode_base64(sealed)).into_bytes()
}

/// Seals and encodes a terminal close directive (`code`, `reason`) as an SSE `event: close` frame.
pub fn format_sse_close(push_key: &[u8; 32], code: u16, reason: &str) -> Result<Vec<u8>> {
    let payload = Zeroizing::new(serde_json::to_vec(&json!({
        "code": code,
        "reason": reason,
    }))?);
    let sealed = seal(push_key, EVENTS_PUSH_AAD, &payload)?;
    Ok(format!("event: close\ndata: {}\n\n", encode_base64(&sealed)).into_bytes())
}

/// Stay strictly below Cloudflare Durable Object SQLite's 100 bind-parameter per-query cap.
const SQLITE_MAX_BIND_PARAMS: usize = 96;

/// Metadata-only push notification matching `horon_network_sdk::RelayPushEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayPushEvent {
    Message {
        room: String,
        seq: i64,
        actor: String,
    },
    RoomsChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room: Option<String>,
    },
    Resync,
}

/// Persisted across Durable Object hibernation via `WebSocket::serialize_attachment` for `/v1/events`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSocketAttachment {
    pub authenticated: bool,
    pub connected_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_key_hex: Option<String>,
}

impl std::fmt::Debug for EventSocketAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventSocketAttachment")
            .field("authenticated", &self.authenticated)
            .field("connected_at", &self.connected_at)
            .field("actor", &self.actor)
            .field("fingerprint", &self.fingerprint)
            .field(
                "push_key_hex",
                &self.push_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for EventSocketAttachment {
    fn drop(&mut self) {
        if let Some(ref mut hex_key) = self.push_key_hex {
            hex_key.zeroize();
        }
    }
}

impl EventSocketAttachment {
    #[must_use]
    pub fn unauthenticated(connected_at: i64) -> Self {
        Self {
            authenticated: false,
            connected_at,
            actor: None,
            fingerprint: None,
            push_key_hex: None,
        }
    }

    #[must_use]
    pub fn authenticated(
        connected_at: i64,
        actor: String,
        fingerprint: String,
        push_key: &[u8; 32],
    ) -> Self {
        Self {
            authenticated: true,
            connected_at,
            actor: Some(actor),
            fingerprint: Some(fingerprint),
            push_key_hex: Some(hex::encode(push_key)),
        }
    }

    #[must_use]
    pub fn is_stale_unauthenticated(&self, now_secs: i64) -> bool {
        !self.authenticated && now_secs.saturating_sub(self.connected_at) > UNAUTH_SOCKET_TTL_SECS
    }

    #[must_use]
    pub fn remaining_unauth_secs(&self, now_secs: i64) -> Option<u64> {
        if self.authenticated {
            return None;
        }
        let expires_at = self.connected_at.saturating_add(UNAUTH_SOCKET_TTL_SECS + 1);
        Some(expires_at.saturating_sub(now_secs).max(1) as u64)
    }

    pub fn decode_push_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        ensure!(self.authenticated, "socket is not authenticated");
        let raw_hex = self
            .push_key_hex
            .as_deref()
            .context("missing push key in attachment")?;
        let bytes = Zeroizing::new(hex::decode(raw_hex).context("invalid push key hex")?);
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("push key must be 32 bytes"))?;
        Ok(Zeroizing::new(arr))
    }
}

/// Persisted across Durable Object hibernation for `/v1/ws` RPC sockets so `auto_response`
/// cannot pin unauthenticated or idle `/v1/ws` slots indefinitely.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcSocketAttachment {
    pub authenticated: bool,
    pub connected_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default)]
    pub last_active_at: i64,
}

impl RpcSocketAttachment {
    #[must_use]
    pub fn unauthenticated(connected_at: i64) -> Self {
        Self {
            authenticated: false,
            connected_at,
            actor: None,
            last_active_at: connected_at,
        }
    }

    #[must_use]
    pub fn authenticated(actor: String, now_secs: i64) -> Self {
        Self {
            authenticated: true,
            connected_at: now_secs,
            actor: Some(actor),
            last_active_at: now_secs,
        }
    }

    #[must_use]
    pub fn is_stale_unauthenticated(&self, now_secs: i64) -> bool {
        !self.authenticated && now_secs.saturating_sub(self.connected_at) > UNAUTH_SOCKET_TTL_SECS
    }

    #[must_use]
    pub fn remaining_unauth_secs(&self, now_secs: i64) -> Option<u64> {
        if self.authenticated {
            return None;
        }
        let expires_at = self.connected_at.saturating_add(UNAUTH_SOCKET_TTL_SECS + 1);
        Some(expires_at.saturating_sub(now_secs).max(1) as u64)
    }

    #[must_use]
    pub fn is_idle_expired(&self, now_secs: i64) -> bool {
        let last = if self.last_active_at > 0 {
            self.last_active_at
        } else {
            self.connected_at
        };
        self.authenticated && now_secs.saturating_sub(last) > RPC_IDLE_TTL_SECS
    }

    /// Seconds until this `/v1/ws` socket next expires (unauth TTL if unauthenticated,
    /// idle TTL if authenticated), clamped to at least 1 second.
    #[must_use]
    pub fn remaining_ttl_secs(&self, now_secs: i64) -> u64 {
        let expires_at = if self.authenticated {
            let last = if self.last_active_at > 0 {
                self.last_active_at
            } else {
                self.connected_at
            };
            last.saturating_add(RPC_IDLE_TTL_SECS + 1)
        } else {
            self.connected_at.saturating_add(UNAUTH_SOCKET_TTL_SECS + 1)
        };
        expires_at.saturating_sub(now_secs).max(1) as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepAlarmDecision {
    /// Existing alarm is in the future and already fires on or before `target_ms`.
    Keep,
    /// No alarm exists, or existing alarm is further in the future than `target_ms`.
    SetDelay(u64),
    /// Existing alarm is overdue (`ts <= now_ms`) waiting for DO dispatch jitter; sweep
    /// immediately and reschedule for the minimum of remaining socket TTLs and `delay_secs`.
    SweepNowAndReschedule,
}

#[must_use]
pub fn plan_sweep_alarm_update(
    existing_ms: Option<i64>,
    now_ms: i64,
    requested_delay_secs: u64,
) -> SweepAlarmDecision {
    let delay_secs = requested_delay_secs.max(1);
    let target_ms = now_ms.saturating_add((delay_secs as i64).saturating_mul(1000));
    match existing_ms {
        None => SweepAlarmDecision::SetDelay(delay_secs),
        Some(ts) if ts <= now_ms => SweepAlarmDecision::SweepNowAndReschedule,
        Some(ts) if ts > target_ms => SweepAlarmDecision::SetDelay(delay_secs),
        Some(_) => SweepAlarmDecision::Keep,
    }
}

/// Computes the earliest remaining alarm delay (in seconds) needed to sweep surviving
/// unauthenticated `/v1/events` or any surviving `/v1/ws` sockets. Authenticated `/v1/events`
/// sockets hibernate indefinitely and never require an alarm.
#[must_use]
pub fn next_sweep_alarm_delay_secs(
    event_atts: &[Option<EventSocketAttachment>],
    rpc_atts: &[Option<RpcSocketAttachment>],
    now_secs: i64,
) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    for att in event_atts.iter().flatten() {
        if !att.is_stale_unauthenticated(now_secs)
            && let Some(rem) = att.remaining_unauth_secs(now_secs)
        {
            earliest = Some(earliest.map_or(rem, |cur| cur.min(rem)));
        }
    }
    for att in rpc_atts.iter().flatten() {
        if !att.is_stale_unauthenticated(now_secs) && !att.is_idle_expired(now_secs) {
            let rem = att.remaining_ttl_secs(now_secs);
            earliest = Some(earliest.map_or(rem, |cur| cur.min(rem)));
        }
    }
    earliest
}

/// Returns indices of oldest authenticated `/v1/ws` sockets belonging to `actor` that must be
/// evicted so keeping the current socket stays within `max_per_actor`.
pub fn select_excess_rpc_actor_sockets(
    actor: &str,
    attachments: &[Option<RpcSocketAttachment>],
    max_per_actor: usize,
) -> Vec<usize> {
    if max_per_actor == 0 {
        return Vec::new();
    }
    let mut matching: Vec<(usize, i64)> = attachments
        .iter()
        .enumerate()
        .filter_map(|(idx, att)| {
            let a = att.as_ref()?;
            let ts = if a.last_active_at > 0 {
                a.last_active_at
            } else {
                a.connected_at
            };
            (a.authenticated && a.actor.as_deref() == Some(actor)).then_some((idx, ts))
        })
        .collect();
    if matching.len() < max_per_actor {
        return Vec::new();
    }
    matching.sort_by_key(|(_, ts)| *ts);
    let drop_n = matching.len() + 1 - max_per_actor;
    matching.into_iter().take(drop_n).map(|(i, _)| i).collect()
}

/// Returns indices of oldest authenticated `/v1/events` sockets belonging to `actor` that must be
/// evicted so adding one new socket stays within `max_per_actor`.
pub fn select_excess_actor_sockets(
    actor: &str,
    attachments: &[Option<EventSocketAttachment>],
    max_per_actor: usize,
) -> Vec<usize> {
    if max_per_actor == 0 {
        return Vec::new();
    }
    let mut matching: Vec<(usize, i64)> = attachments
        .iter()
        .enumerate()
        .filter_map(|(idx, att)| {
            let a = att.as_ref()?;
            (a.authenticated && a.actor.as_deref() == Some(actor)).then_some((idx, a.connected_at))
        })
        .collect();
    if matching.len() < max_per_actor {
        return Vec::new();
    }
    matching.sort_by_key(|(_, ts)| *ts);
    let drop_n = matching.len() + 1 - max_per_actor;
    matching.into_iter().take(drop_n).map(|(i, _)| i).collect()
}

/// Returns indices of `/v1/ws` RPC sockets that must be closed with `4003` upon actor key change.
pub fn plan_rpc_revocation_closes(
    hint: &RpcPushHint,
    attachments: &[Option<RpcSocketAttachment>],
) -> Vec<usize> {
    let RpcPushHint::ActorKeyChanged { actor } = hint else {
        return Vec::new();
    };
    attachments
        .iter()
        .enumerate()
        .filter_map(|(idx, att)| {
            let a = att.as_ref()?;
            (a.authenticated && a.actor.as_deref() == Some(actor.as_str())).then_some(idx)
        })
        .collect()
}

/// Targeted push metadata extracted from an accepted RPC without modifying `store.rs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcPushHint {
    None,
    Message {
        room: String,
        seq: i64,
        actor: String,
    },
    MembershipChanged {
        room: Option<String>,
        actors: Vec<String>,
    },
    ActorKeyChanged {
        actor: String,
    },
}

/// Three-state `/v1/events` handshake outcome distinguishing retryable `Deferred` (`1013`)
/// from terminal authorization failures (`4003`).
#[derive(Debug)]
pub enum EventHandshakeOutcome {
    Authenticated(EventSocketAttachment),
    Deferred,
    Unauthorized,
}

/// Complete output of `authenticate_event_packet`, preserving `audit_event` for Queue/D1 parity.
#[derive(Debug)]
pub struct EventHandshakeResult {
    pub reply: Vec<u8>,
    pub audit_event: Option<AuditEvent>,
    pub outcome: EventHandshakeOutcome,
}

/// Seals a metadata wake notification using the session-derived push key and AAD.
pub fn seal_push_event(push_key: &[u8; 32], event: &RelayPushEvent) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(event)?);
    seal(push_key, EVENTS_PUSH_AAD, &plain)
}

/// Processes a normal RPC packet via `CloudflareStore::apply_with_public` and derives a targeted
/// [`RpcPushHint`] (suppressing duplicate idempotent sends and scoping DM/Role/Rekey wakes
/// strictly to affected actors) without touching `store.rs`.
pub fn handle_rpc_packet_with_push<D: SqlDb>(
    store: &CloudflareStore<'_, D>,
    relay: &Identity,
    raw_packet: &[u8],
    now_secs: i64,
) -> Result<(Vec<u8>, Option<AuditEvent>, RpcPushHint, bool)> {
    ensure!(raw_packet.len() <= MAX_PACKET, "request exceeds limit");
    let packet: Packet = serde_json::from_slice(raw_packet)?;
    let (public, plain, session) = accept(relay, packet)?;
    let plain = Zeroizing::new(plain);
    let req: Request = serde_json::from_slice(&plain)?;
    let actor = req.actor.clone();
    let hint_template = classify_rpc_action(&actor, &req.action);
    let out = store.apply_with_public(&public, req, now_secs);
    let push_hint = match &out.result {
        Ok(v) if v.get("error").is_none() => finalize_push_hint(hint_template, v),
        _ => RpcPushHint::None,
    };
    let retryable = out
        .result
        .as_ref()
        .err()
        .is_some_and(|e| e.is::<Deferred>());
    let response = match out.result {
        Ok(v) if v.get("error").is_some() => json!({"error": v}),
        Ok(v) => json!({"result": v}),
        Err(e) => {
            json!({"error": e.to_string(), "retryable": retryable})
        }
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
    let reply_bytes = session.reply(&encoded)?;
    Ok((reply_bytes, out.audit_event, push_hint, retryable))
}

enum PendingPushTemplate {
    None,
    Send { room: String, actor: String },
    CreateOrJoin { room: String, actor: String },
    RedeemInvite { actor: String },
    Dm { actor: String, peer: String },
    Invite { room: String, peer: String },
    Role { room: String, peer: String },
    KeyPublished { room: String, recipient: String },
    SetPolicy { room: String },
    RetryRequired { room: String },
    ActorKeyChanged { actor: String },
}

fn classify_rpc_action(actor: &str, action: &Action) -> PendingPushTemplate {
    match action {
        Action::Send { room, .. } => PendingPushTemplate::Send {
            room: room.clone(),
            actor: actor.to_owned(),
        },
        Action::Create { room, .. } | Action::Join { room } => PendingPushTemplate::CreateOrJoin {
            room: room.clone(),
            actor: actor.to_owned(),
        },
        Action::RedeemInvite { .. } => PendingPushTemplate::RedeemInvite {
            actor: actor.to_owned(),
        },
        Action::Dm { peer, .. } => PendingPushTemplate::Dm {
            actor: actor.to_owned(),
            peer: peer.clone(),
        },
        Action::Invite { room, peer } => PendingPushTemplate::Invite {
            room: room.clone(),
            peer: peer.clone(),
        },
        Action::Role { room, peer, .. } => PendingPushTemplate::Role {
            room: room.clone(),
            peer: peer.clone(),
        },
        Action::PublishKey {
            room, recipient, ..
        } => PendingPushTemplate::KeyPublished {
            room: room.clone(),
            recipient: recipient.clone(),
        },
        Action::SetPolicy { room, .. } => PendingPushTemplate::SetPolicy { room: room.clone() },
        Action::RetryRequired { room, .. } => {
            PendingPushTemplate::RetryRequired { room: room.clone() }
        }
        Action::Revoke { id } | Action::Rekey { id, .. } => {
            PendingPushTemplate::ActorKeyChanged { actor: id.clone() }
        }
        _ => PendingPushTemplate::None,
    }
}

fn finalize_push_hint(template: PendingPushTemplate, result: &Value) -> RpcPushHint {
    match template {
        PendingPushTemplate::None => RpcPushHint::None,
        PendingPushTemplate::Send { room, actor } => {
            if result["duplicate"] == true {
                return RpcPushHint::None;
            }
            match result["seq"].as_i64() {
                Some(seq) => RpcPushHint::Message { room, seq, actor },
                None => RpcPushHint::None,
            }
        }
        PendingPushTemplate::CreateOrJoin { room, actor } => RpcPushHint::MembershipChanged {
            room: Some(room),
            actors: vec![actor],
        },
        PendingPushTemplate::RedeemInvite { actor } => RpcPushHint::MembershipChanged {
            room: result["room"].as_str().map(str::to_owned),
            actors: vec![actor],
        },
        PendingPushTemplate::Dm { actor, peer } => {
            let room = result["room"].as_str().map(str::to_owned);
            let mut actors = vec![actor];
            if !actors.contains(&peer) {
                actors.push(peer);
            }
            RpcPushHint::MembershipChanged { room, actors }
        }
        PendingPushTemplate::Invite { room, peer } | PendingPushTemplate::Role { room, peer } => {
            RpcPushHint::MembershipChanged {
                room: Some(room),
                actors: vec![peer],
            }
        }
        PendingPushTemplate::KeyPublished { room, recipient } => RpcPushHint::MembershipChanged {
            room: Some(room),
            actors: vec![recipient],
        },
        PendingPushTemplate::SetPolicy { room } => {
            let mut actors = Vec::new();
            if let Some(arr) = result["required_task"]["actors"].as_array() {
                for item in arr {
                    if let Some(actor) = item.as_str()
                        && !actors.iter().any(|a: &String| a == actor)
                    {
                        actors.push(actor.to_owned());
                    }
                }
            }
            if actors.is_empty() {
                RpcPushHint::None
            } else {
                RpcPushHint::MembershipChanged {
                    room: Some(room),
                    actors,
                }
            }
        }
        PendingPushTemplate::RetryRequired { room } => {
            let mut actors = Vec::new();
            if let Some(turns) = result["turns"].as_array() {
                for turn in turns {
                    if turn["status"].as_str() == Some("pending")
                        && let Some(actor) = turn["actor"].as_str()
                        && !actors.iter().any(|a: &String| a == actor)
                    {
                        actors.push(actor.to_owned());
                    }
                }
            }
            if actors.is_empty() {
                RpcPushHint::None
            } else {
                RpcPushHint::MembershipChanged {
                    room: Some(room),
                    actors,
                }
            }
        }
        PendingPushTemplate::ActorKeyChanged { actor } => RpcPushHint::ActorKeyChanged { actor },
    }
}

/// Verifies the initial `Action::Rooms` sealed handshake packet on `/v1/events`.
pub fn authenticate_event_packet<D: SqlDb>(
    store: &CloudflareStore<'_, D>,
    relay: &Identity,
    raw_packet: &[u8],
    now_secs: i64,
) -> Result<EventHandshakeResult> {
    ensure!(raw_packet.len() <= MAX_PACKET, "request exceeds limit");
    let packet: Packet = serde_json::from_slice(raw_packet)?;
    let (public, plain, session) = accept(relay, packet)?;
    let plain = Zeroizing::new(plain);
    let req: Request = serde_json::from_slice(&plain)?;
    ensure!(
        matches!(req.action, Action::Rooms),
        "event stream handshake requires Action::Rooms"
    );
    let actor = req.actor.clone();
    let fingerprint = public.fingerprint();
    let push_key = session.derive_key(EVENTS_PUSH_KEY_LABEL);
    let out = store.apply_with_public(&public, req, now_secs);
    let (response, outcome) = match out.result {
        Ok(v) if v.get("error").is_some() => {
            (json!({"error": v}), EventHandshakeOutcome::Unauthorized)
        }
        Ok(v) => (
            json!({"result": v}),
            EventHandshakeOutcome::Authenticated(EventSocketAttachment::authenticated(
                now_secs,
                actor,
                fingerprint,
                &push_key,
            )),
        ),
        Err(e) => {
            let retryable = e.is::<Deferred>();
            (
                json!({"error": e.to_string(), "retryable": retryable}),
                if retryable {
                    EventHandshakeOutcome::Deferred
                } else {
                    EventHandshakeOutcome::Unauthorized
                },
            )
        }
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
    let reply = session.reply(&encoded)?;
    Ok(EventHandshakeResult {
        reply,
        audit_event: out.audit_event,
        outcome,
    })
}

/// Evaluates admission for a new `/v1/events` connection against dedicated event quotas.
#[must_use]
pub fn evaluate_event_admission(
    attachments: &[Option<EventSocketAttachment>],
    now_secs: i64,
) -> (Vec<usize>, bool) {
    let mut evict = Vec::new();
    let mut remaining_total = 0usize;
    let mut remaining_unauth = 0usize;

    for (idx, item) in attachments.iter().enumerate() {
        match item {
            None => evict.push(idx),
            Some(att) if att.is_stale_unauthenticated(now_secs) => evict.push(idx),
            Some(att) if !att.authenticated => {
                remaining_total += 1;
                remaining_unauth += 1;
            }
            Some(_) => {
                remaining_total += 1;
            }
        }
    }

    let admit = remaining_total < MAX_EVENT_SOCKETS && remaining_unauth < MAX_UNAUTH_EVENT_SOCKETS;
    (evict, admit)
}

/// Evaluates admission for a new `/v1/ws` RPC connection against RPC and unauth quotas.
#[must_use]
pub fn evaluate_rpc_admission(
    attachments: &[Option<RpcSocketAttachment>],
    max_total: usize,
    now_secs: i64,
) -> (Vec<usize>, bool) {
    let mut evict = Vec::new();
    let mut remaining_total = 0usize;
    let mut remaining_unauth = 0usize;

    for (idx, item) in attachments.iter().enumerate() {
        match item {
            None => evict.push(idx),
            Some(att)
                if att.is_stale_unauthenticated(now_secs) || att.is_idle_expired(now_secs) =>
            {
                evict.push(idx);
            }
            Some(att) if !att.authenticated => {
                remaining_total += 1;
                remaining_unauth += 1;
            }
            Some(_) => {
                remaining_total += 1;
            }
        }
    }

    let admit = remaining_total < max_total && remaining_unauth < MAX_UNAUTH_RPC_SOCKETS;
    (evict, admit)
}

/// Concrete per-socket action returned by [`plan_event_directives`].
#[derive(Debug, PartialEq, Eq)]
pub enum SocketDirective {
    Send(Vec<u8>),
    Close { code: u16, reason: &'static str },
}

/// Computes per-socket push frames and revocation/eviction closes against authoritative SQLite
/// `actors`, `members`, and `filters` tables using targeted [`RpcPushHint`].
pub fn plan_event_directives<D: SqlDb>(
    db: &D,
    hint: &RpcPushHint,
    sockets: &[Option<EventSocketAttachment>],
    now_secs: i64,
) -> Result<Vec<(usize, SocketDirective)>> {
    if sockets.is_empty() || matches!(hint, RpcPushHint::None) {
        return Ok(Vec::new());
    }

    let mut unique_actors: Vec<String> = Vec::new();
    for att in sockets.iter().flatten() {
        if att.authenticated
            && let Some(actor) = att.actor.as_deref()
            && !unique_actors.iter().any(|a| a == actor)
        {
            unique_actors.push(actor.to_owned());
        }
    }
    let mut current_fps = HashMap::with_capacity(unique_actors.len());
    for chunk in unique_actors.chunks(SQLITE_MAX_BIND_PARAMS) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("SELECT id, fingerprint FROM actors WHERE id IN ({placeholders})");
        let params: Vec<SqlVal> = chunk.iter().map(|a| SqlVal::Text(a.clone())).collect();
        let actor_rows = db.exec(&sql, &params)?.rows;
        for row in actor_rows {
            current_fps.insert(
                row.col(0)?.as_str()?.to_owned(),
                row.col(1)?.as_str()?.to_owned(),
            );
        }
    }

    let rekeyed_or_revoked = match hint {
        RpcPushHint::ActorKeyChanged { actor } => Some(actor.as_str()),
        _ => None,
    };

    let mut directives = Vec::new();
    let mut active_sockets: Vec<(usize, &str, Zeroizing<[u8; 32]>)> = Vec::new();

    for (idx, item) in sockets.iter().enumerate() {
        let Some(att) = item else {
            directives.push((
                idx,
                SocketDirective::Close {
                    code: 1008,
                    reason: "invalid event attachment",
                },
            ));
            continue;
        };
        if !att.authenticated {
            if att.is_stale_unauthenticated(now_secs) {
                directives.push((
                    idx,
                    SocketDirective::Close {
                        code: 1008,
                        reason: "authentication timeout",
                    },
                ));
            }
            continue;
        }
        let (Some(actor), Some(fp)) = (att.actor.as_deref(), att.fingerprint.as_deref()) else {
            directives.push((
                idx,
                SocketDirective::Close {
                    code: 1008,
                    reason: "incomplete event attachment",
                },
            ));
            continue;
        };
        if rekeyed_or_revoked == Some(actor)
            || current_fps.get(actor).map(String::as_str) != Some(fp)
        {
            directives.push((
                idx,
                SocketDirective::Close {
                    code: WS_CLOSE_UNAUTHORIZED,
                    reason: "actor revoked or rekeyed",
                },
            ));
            continue;
        }
        match att.decode_push_key() {
            Ok(key) => active_sockets.push((idx, actor, key)),
            Err(_) => directives.push((
                idx,
                SocketDirective::Close {
                    code: 1008,
                    reason: "corrupt push key",
                },
            )),
        }
    }

    if active_sockets.is_empty() {
        return Ok(directives);
    }

    match hint {
        RpcPushHint::None | RpcPushHint::ActorKeyChanged { .. } => {}
        RpcPushHint::Message { room, seq, actor } => {
            // Match `Action::History` visibility: exclude unjoined (`invited`) and filtered
            // (muted by recipient or mutually blocked) pairs so blocked activity never leaks.
            let rows = db
                .exec(
                    "SELECT m.actor FROM members m WHERE m.room = ?1 AND m.role != 'invited' \
                     AND NOT EXISTS ( \
                         SELECT 1 FROM filters f \
                         WHERE (f.actor = m.actor AND f.peer = ?2 AND f.mode IN ('mute', 'block')) \
                            OR (f.peer = m.actor AND f.actor = ?2 AND f.mode = 'block') \
                     )",
                    &[SqlVal::from(room.as_str()), SqlVal::from(actor.as_str())],
                )?
                .rows;
            let mut eligible = HashSet::with_capacity(rows.len());
            for row in rows {
                eligible.insert(row.col(0)?.as_str()?.to_owned());
            }
            let push = RelayPushEvent::Message {
                room: room.clone(),
                seq: *seq,
                actor: actor.clone(),
            };
            for (idx, sub_actor, key) in &active_sockets {
                if eligible.contains(*sub_actor)
                    && let Ok(frame) = seal_push_event(key, &push)
                {
                    directives.push((*idx, SocketDirective::Send(frame)));
                }
            }
        }
        RpcPushHint::MembershipChanged { room, actors } => {
            let targets: HashSet<&str> = actors.iter().map(String::as_str).collect();
            let push = RelayPushEvent::RoomsChanged { room: room.clone() };
            for (idx, sub_actor, key) in &active_sockets {
                if targets.contains(*sub_actor)
                    && let Ok(frame) = seal_push_event(key, &push)
                {
                    directives.push((*idx, SocketDirective::Send(frame)));
                }
            }
        }
    }

    Ok(directives)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::sql_db::SqliteTestDb;
    use horon_network_crypto::{open as crypto_open, request};

    fn open_push_event(push_key: &[u8; 32], frame: &[u8]) -> Result<RelayPushEvent> {
        let plain = Zeroizing::new(crypto_open(push_key, EVENTS_PUSH_AAD, frame)?);
        serde_json::from_slice(&plain).context("invalid push event JSON")
    }

    fn signed_packet(
        identity: &Identity,
        relay_pub: &horon_network_crypto::Public,
        actor: &str,
        nonce: &str,
        time: i64,
        action: Action,
    ) -> (Vec<u8>, horon_network_crypto::Session) {
        let plain = serde_json::to_vec(&Request {
            actor: actor.to_owned(),
            nonce: nonce.to_owned(),
            time,
            action,
        })
        .unwrap();
        let (pkt, sess) = request(identity, relay_pub, &plain).unwrap();
        (serde_json::to_vec(&pkt).unwrap(), sess)
    }

    fn nonce(n: u8) -> String {
        format!("{n:064x}")
    }

    #[test]
    fn handshake_push_encryption_attachment_and_quota_eviction_roundtrip() {
        let db = SqliteTestDb::in_memory().unwrap();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bot = Identity::generate();
        let now = 1_700_000_000;
        let store = CloudflareStore::init(&db, [9u8; 32], &admin.public().fingerprint()).unwrap();

        for (n, act, id, key) in [
            (
                1,
                Action::Register {
                    id: "bot".into(),
                    fingerprint: bot.public().fingerprint(),
                    human: false,
                    capability: "chat".into(),
                },
                "admin",
                &admin,
            ),
            (
                2,
                Action::Create {
                    room: "live".into(),
                    e2ee: false,
                    responders: None,
                    require_all: false,
                    deadline: None,
                    max_retries: None,
                },
                "admin",
                &admin,
            ),
            (
                3,
                Action::Invite {
                    room: "live".into(),
                    peer: "bot".into(),
                },
                "admin",
                &admin,
            ),
            (
                4,
                Action::Join {
                    room: "live".into(),
                },
                "bot",
                &bot,
            ),
        ] {
            let (pkt, _) = signed_packet(key, &relay.public(), id, &nonce(n), now, act);
            handle_rpc_packet_with_push(&store, &relay, &pkt, now).unwrap();
        }

        // Authenticate /v1/events handshake via Action::Rooms; preserves audit_event (R1A-6).
        let (hs_pkt, client_session) =
            signed_packet(&bot, &relay.public(), "bot", &nonce(5), now, Action::Rooms);
        let hs = authenticate_event_packet(&store, &relay, &hs_pkt, now).unwrap();
        assert_eq!(
            hs.audit_event.as_ref().map(|e| e.action.as_str()),
            Some("rooms")
        );
        let EventHandshakeOutcome::Authenticated(att) = hs.outcome else {
            panic!("expected Authenticated");
        };
        assert!(att.authenticated);
        assert_eq!(att.actor.as_deref(), Some("bot"));

        // Clock-skewed handshake returns Deferred (1013), NOT Unauthorized (4003) (R1A-8).
        let (skew_pkt, _) = signed_packet(
            &bot,
            &relay.public(),
            "bot",
            &nonce(6),
            now - 500,
            Action::Rooms,
        );
        let skew_hs = authenticate_event_packet(&store, &relay, &skew_pkt, now).unwrap();
        assert!(matches!(skew_hs.outcome, EventHandshakeOutcome::Deferred));

        // Attachment serializes cleanly and HKDF key matches client session.
        let restored: EventSocketAttachment =
            serde_json::from_slice(&serde_json::to_vec(&att).unwrap()).unwrap();
        let client_push_key = client_session.derive_key(EVENTS_PUSH_KEY_LABEL);
        assert_eq!(*restored.decode_push_key().unwrap(), *client_push_key);
        let mut reply_buf = hs.reply;
        client_session.open_in_place(&mut reply_buf).unwrap();

        let ev = RelayPushEvent::Message {
            room: "live".into(),
            seq: 1,
            actor: "admin".into(),
        };
        let sealed = seal_push_event(&client_push_key, &ev).unwrap();
        assert_eq!(open_push_event(&client_push_key, &sealed).unwrap(), ev);
        assert!(open_push_event(&[0u8; 32], &sealed).is_err());
        assert!(crypto_open(&client_push_key, b"wrong-aad", &sealed).is_err());

        // /v1/events and /v1/ws unauth quotas & stale (>15s) eviction (R1A-2).
        let mut slots: Vec<Option<EventSocketAttachment>> = (0..MAX_UNAUTH_EVENT_SOCKETS)
            .map(|_| Some(EventSocketAttachment::unauthenticated(now)))
            .collect();
        assert_eq!(evaluate_event_admission(&slots, now + 5), (vec![], false));
        slots[0] = Some(EventSocketAttachment::unauthenticated(now - 20));
        assert_eq!(evaluate_event_admission(&slots, now), (vec![0], true));

        let mut rpc_slots: Vec<Option<RpcSocketAttachment>> = (0..MAX_UNAUTH_RPC_SOCKETS)
            .map(|_| Some(RpcSocketAttachment::unauthenticated(now)))
            .collect();
        assert_eq!(
            evaluate_rpc_admission(&rpc_slots, 128, now + 5),
            (vec![], false)
        );
        rpc_slots[0] = Some(RpcSocketAttachment::unauthenticated(now - 20));
        assert_eq!(
            evaluate_rpc_admission(&rpc_slots, 128, now),
            (vec![0], true)
        );
    }

    #[test]
    fn directives_enforce_filters_duplicate_suppression_targeted_dm_and_same_fp_rekey() {
        let db = SqliteTestDb::in_memory().unwrap();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bot = Identity::generate();
        let bystander = Identity::generate();
        let now = 1_700_000_000;
        let store = CloudflareStore::init(&db, [3u8; 32], &admin.public().fingerprint()).unwrap();

        for (n, act) in [
            (
                10,
                Action::Register {
                    id: "bot".into(),
                    fingerprint: bot.public().fingerprint(),
                    human: false,
                    capability: "chat".into(),
                },
            ),
            (
                11,
                Action::Register {
                    id: "bystander".into(),
                    fingerprint: bystander.public().fingerprint(),
                    human: false,
                    capability: "chat".into(),
                },
            ),
            (
                12,
                Action::Create {
                    room: "priv".into(),
                    e2ee: false,
                    responders: None,
                    require_all: false,
                    deadline: None,
                    max_retries: None,
                },
            ),
            (
                13,
                Action::Invite {
                    room: "priv".into(),
                    peer: "bot".into(),
                },
            ),
        ] {
            let (pkt, _) = signed_packet(&admin, &relay.public(), "admin", &nonce(n), now, act);
            handle_rpc_packet_with_push(&store, &relay, &pkt, now).unwrap();
        }
        let (join_pkt, _) = signed_packet(
            &bot,
            &relay.public(),
            "bot",
            &nonce(14),
            now,
            Action::Join {
                room: "priv".into(),
            },
        );
        handle_rpc_packet_with_push(&store, &relay, &join_pkt, now).unwrap();

        let (bot_hs, bot_sess) =
            signed_packet(&bot, &relay.public(), "bot", &nonce(15), now, Action::Rooms);
        let EventHandshakeOutcome::Authenticated(bot_att) =
            authenticate_event_packet(&store, &relay, &bot_hs, now)
                .unwrap()
                .outcome
        else {
            panic!("expected bot auth");
        };
        let bot_key = bot_sess.derive_key(EVENTS_PUSH_KEY_LABEL);

        let (by_hs, _) = signed_packet(
            &bystander,
            &relay.public(),
            "bystander",
            &nonce(16),
            now,
            Action::Rooms,
        );
        let EventHandshakeOutcome::Authenticated(by_att) =
            authenticate_event_packet(&store, &relay, &by_hs, now)
                .unwrap()
                .outcome
        else {
            panic!("expected bystander auth");
        };

        let sockets = vec![Some(bot_att.clone()), Some(by_att.clone())];

        // 1. Idempotent duplicate Action::Send emits RpcPushHint::None (R1A-5).
        let (send1, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(17),
            now,
            Action::Send {
                room: "priv".into(),
                text: "hello".into(),
                parent: None,
                id: Some("dup-id-1".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            },
        );
        let (_, _, hint1, _) = handle_rpc_packet_with_push(&store, &relay, &send1, now).unwrap();
        assert!(matches!(hint1, RpcPushHint::Message { seq: 1, .. }));
        let (send2, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(18),
            now,
            Action::Send {
                room: "priv".into(),
                text: "hello".into(),
                parent: None,
                id: Some("dup-id-1".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            },
        );
        let (_, _, hint2, _) = handle_rpc_packet_with_push(&store, &relay, &send2, now).unwrap();
        assert_eq!(
            hint2,
            RpcPushHint::None,
            "duplicate send must not broadcast push"
        );

        // 2. Action::Dm notifies ONLY the DM participants, NEVER unrelated bystanders (R1A-7).
        let (dm_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(19),
            now,
            Action::Dm {
                peer: "bot".into(),
                e2ee: false,
            },
        );
        let (_, _, dm_hint, _) = handle_rpc_packet_with_push(&store, &relay, &dm_pkt, now).unwrap();
        let dm_dirs = plan_event_directives(&db, &dm_hint, &sockets, now).unwrap();
        assert_eq!(dm_dirs.len(), 1);
        assert_eq!(
            dm_dirs[0].0, 0,
            "only bot (index 0) should receive DM wake, not bystander"
        );
        if let SocketDirective::Send(frame) = &dm_dirs[0].1 {
            assert!(matches!(
                open_push_event(&bot_key, frame).unwrap(),
                RelayPushEvent::RoomsChanged { room: Some(_) }
            ));
        } else {
            panic!("expected Send");
        }

        // 3. Action::Filter block/mute suppresses Message push for blocked subscriber (R1A-4).
        let (blk_pkt, _) = signed_packet(
            &bot,
            &relay.public(),
            "bot",
            &nonce(20),
            now,
            Action::Filter {
                peer: "admin".into(),
                mode: "mute".into(),
            },
        );
        handle_rpc_packet_with_push(&store, &relay, &blk_pkt, now).unwrap();
        let muted_dirs = plan_event_directives(&db, &hint1, &sockets, now).unwrap();
        assert!(muted_dirs.is_empty(), "muted sender must not push to bot");

        // 4. Same-fingerprint Rekey STILL closes target actor's /v1/events socket with 4003 (R1A-7).
        let (same_rekey, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(21),
            now,
            Action::Rekey {
                id: "bot".into(),
                fingerprint: bot.public().fingerprint(),
            },
        );
        let (_, _, rk_hint, _) =
            handle_rpc_packet_with_push(&store, &relay, &same_rekey, now).unwrap();
        let rk_dirs = plan_event_directives(&db, &rk_hint, &sockets, now).unwrap();
        assert_eq!(
            rk_dirs,
            vec![(
                0,
                SocketDirective::Close {
                    code: WS_CLOSE_UNAUTHORIZED,
                    reason: "actor revoked or rekeyed",
                }
            )]
        );

        // 5. Action::PublishKey wakes ONLY the target recipient via MembershipChanged (R3B-3).
        let pk_template = classify_rpc_action(
            "admin",
            &Action::PublishKey {
                room: "sec".into(),
                epoch: 1,
                recipient: "bot".into(),
                wrapped: "wrapped_blob".into(),
            },
        );
        let pk_hint = finalize_push_hint(pk_template, &json!({"ok": true}));
        assert_eq!(
            pk_hint,
            RpcPushHint::MembershipChanged {
                room: Some("sec".into()),
                actors: vec!["bot".into()],
            }
        );
        let pk_dirs = plan_event_directives(&db, &pk_hint, &sockets, now).unwrap();
        assert_eq!(pk_dirs.len(), 1);
        assert_eq!(pk_dirs[0].0, 0);

        // 6. R4B-3: Per-actor /v1/events socket cap evicts oldest excess sockets for that actor
        // only, and /v1/ws RPC revocation closes only the target actor's sockets with 4003.
        let mut att_list = Vec::new();
        for i in 0..10 {
            att_list.push(Some(EventSocketAttachment::authenticated(
                now + i,
                "bot".into(),
                bot.public().fingerprint(),
                &bot_key,
            )));
        }
        att_list.push(Some(EventSocketAttachment::authenticated(
            now,
            "bystander".into(),
            bystander.public().fingerprint(),
            &bot_key,
        )));
        let evicted = select_excess_actor_sockets("bot", &att_list, MAX_EVENT_SOCKETS_PER_ACTOR);
        assert_eq!(evicted, vec![0, 1, 2]);
        assert!(
            select_excess_actor_sockets("bot", &att_list[..7], MAX_EVENT_SOCKETS_PER_ACTOR)
                .is_empty()
        );

        let rpc_sockets = vec![
            Some(RpcSocketAttachment::authenticated("bot".into(), now)),
            Some(RpcSocketAttachment::authenticated("bystander".into(), now)),
            Some(RpcSocketAttachment::unauthenticated(now)),
        ];
        let rpc_closes = plan_rpc_revocation_closes(
            &RpcPushHint::ActorKeyChanged {
                actor: "bot".into(),
            },
            &rpc_sockets,
        );
        assert_eq!(rpc_closes, vec![0]);

        // 7. H-3 & H-2: EventSocketAttachment Debug redacts push_key_hex; per-actor /v1/ws cap
        // evicts oldest excess sockets; evaluate_rpc_admission evicts idle authenticated sockets.
        let dbg_att = format!("{:?}", att_list[0].as_ref().unwrap());
        assert!(!dbg_att.contains(&hex::encode(*bot_key)));
        assert!(dbg_att.contains("[REDACTED]"));

        let mut rpc_many = Vec::new();
        for i in 0..10 {
            rpc_many.push(Some(RpcSocketAttachment::authenticated(
                "bot".into(),
                now + i,
            )));
        }
        rpc_many.push(Some(RpcSocketAttachment::authenticated(
            "bystander".into(),
            now,
        )));
        assert_eq!(
            select_excess_rpc_actor_sockets("bot", &rpc_many, MAX_RPC_SOCKETS_PER_ACTOR),
            vec![0, 1, 2]
        );
        let idle_rpc = vec![
            Some(RpcSocketAttachment::authenticated("bot".into(), now)),
            Some(RpcSocketAttachment::authenticated(
                "bystander".into(),
                now + RPC_IDLE_TTL_SECS + 10,
            )),
        ];
        let (evicted_idle, admit_idle) =
            evaluate_rpc_admission(&idle_rpc, 2, now + RPC_IDLE_TTL_SECS + 10);
        assert_eq!(evicted_idle, vec![0]);
        assert!(admit_idle);
    }

    #[test]
    fn round8_chunked_sqlite_bind_retry_set_policy_push_and_rpc_idle_alarm() {
        let db = SqliteTestDb::in_memory().unwrap();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let now = 1_700_000_000;
        let store = CloudflareStore::init(&db, [7u8; 32], &admin.public().fingerprint()).unwrap();

        // R8B-1: >100 unique authenticated /v1/events actors must succeed via chunked SQL queries
        // (staying strictly below Cloudflare DO SqlStorage's 100 bind-parameter limit).
        let (create_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &format!("{:064x}", 1u64),
            now,
            Action::Create {
                room: "bigroom".into(),
                e2ee: false,
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
            },
        );
        handle_rpc_packet_with_push(&store, &relay, &create_pkt, now).unwrap();

        let mut sockets: Vec<Option<EventSocketAttachment>> = Vec::with_capacity(120);
        let mut target_id = None;
        for idx in 0..120u64 {
            let actor = format!("bot-{idx:03}");
            let id = Identity::generate();
            let fp = id.public().fingerprint();
            let (reg_pkt, _) = signed_packet(
                &admin,
                &relay.public(),
                "admin",
                &format!("{:064x}", 10 + idx),
                now,
                Action::Register {
                    id: actor.clone(),
                    fingerprint: fp.clone(),
                    human: false,
                    capability: "chat".into(),
                },
            );
            handle_rpc_packet_with_push(&store, &relay, &reg_pkt, now).unwrap();
            if idx == 115 {
                let (inv_pkt, _) = signed_packet(
                    &admin,
                    &relay.public(),
                    "admin",
                    &format!("{:064x}", 500),
                    now,
                    Action::Invite {
                        room: "bigroom".into(),
                        peer: actor.clone(),
                    },
                );
                handle_rpc_packet_with_push(&store, &relay, &inv_pkt, now).unwrap();
                let (join_pkt, _) = signed_packet(
                    &id,
                    &relay.public(),
                    &actor,
                    &format!("{:064x}", 501),
                    now,
                    Action::Join {
                        room: "bigroom".into(),
                    },
                );
                handle_rpc_packet_with_push(&store, &relay, &join_pkt, now).unwrap();
                target_id = Some((actor.clone(), id));
            }
            let key = [(idx as u8).wrapping_add(1); 32];
            sockets.push(Some(EventSocketAttachment::authenticated(
                now, actor, fp, &key,
            )));
        }

        // Send message -> actor at index 115 (>100 bind params!) receives the sealed push frame
        // even under Cloudflare Durable Objects' strict 100 bind-parameter SQL query limit.
        struct CappedSqlDb<'a>(&'a SqliteTestDb);
        impl SqlDb for CappedSqlDb<'_> {
            fn exec(&self, sql: &str, params: &[SqlVal]) -> Result<crate::sql_db::SqlResult> {
                ensure!(
                    params.len() <= 100,
                    "SQLite bind parameter count {} exceeds Cloudflare DO limit of 100",
                    params.len()
                );
                self.0.exec(sql, params)
            }
            fn transaction<T, F>(&self, f: F) -> Result<T>
            where
                F: FnOnce() -> Result<T>,
            {
                self.0.transaction(f)
            }
        }
        let (msg_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &format!("{:064x}", 600),
            now,
            Action::Send {
                room: "bigroom".into(),
                text: "hello 120".into(),
                parent: None,
                id: Some("msg-120".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            },
        );
        let (_, _, send_hint, _) =
            handle_rpc_packet_with_push(&store, &relay, &msg_pkt, now).unwrap();
        assert!(matches!(send_hint, RpcPushHint::Message { .. }));
        let dirs = plan_event_directives(&CappedSqlDb(&db), &send_hint, &sockets, now).unwrap();
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0].0, 115);

        // R8A-1: Retroactive SetPolicy --require and RetryRequired emit targeted RoomsChanged push.
        let (target_actor, _) = target_id.unwrap();
        let sp_tpl = classify_rpc_action(
            "admin",
            &Action::SetPolicy {
                room: "bigroom".into(),
                thread: None,
                message: Some(1),
                responders: None,
                require_all: false,
                require: Some(vec![target_actor.clone()]),
                no_require: false,
                deadline: None,
                max_retries: None,
            },
        );
        assert_eq!(
            finalize_push_hint(
                sp_tpl,
                &json!({"required_task": {"actors": [target_actor.clone()]}})
            ),
            RpcPushHint::MembershipChanged {
                room: Some("bigroom".into()),
                actors: vec![target_actor.clone()],
            }
        );
        let sp_empty = classify_rpc_action(
            "admin",
            &Action::SetPolicy {
                room: "bigroom".into(),
                thread: None,
                message: None,
                responders: Some(vec!["all".into()]),
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            },
        );
        assert_eq!(
            finalize_push_hint(sp_empty, &json!({"required_task": null})),
            RpcPushHint::None
        );

        let rr_tpl = classify_rpc_action(
            "admin",
            &Action::RetryRequired {
                room: "bigroom".into(),
                seq: 1,
                actor: Some(target_actor.clone()),
                extend_deadline: Some(300),
            },
        );
        assert_eq!(
            finalize_push_hint(
                rr_tpl,
                &json!({
                    "turns": [
                        {"actor": target_actor.clone(), "status": "pending"},
                        {"actor": "bot-000", "status": "answered"}
                    ]
                })
            ),
            RpcPushHint::MembershipChanged {
                room: Some("bigroom".into()),
                actors: vec![target_actor],
            }
        );

        // R8B-2: Alarm delay stays None for authenticated-only /v1/events, schedules RPC_IDLE_TTL
        // for authenticated /v1/ws, and picks the earlier unauth TTL when both coexist.
        let authed_ev = vec![Some(EventSocketAttachment::authenticated(
            now,
            "bot-000".into(),
            "fp".into(),
            &[1u8; 32],
        ))];
        assert_eq!(next_sweep_alarm_delay_secs(&authed_ev, &[], now), None);

        let authed_rpc = vec![Some(RpcSocketAttachment::authenticated(
            "bot-000".into(),
            now,
        ))];
        assert_eq!(
            next_sweep_alarm_delay_secs(&authed_ev, &authed_rpc, now + 10),
            Some(171)
        );
        let mixed_ev = vec![Some(EventSocketAttachment::unauthenticated(now + 5))];
        assert_eq!(
            next_sweep_alarm_delay_secs(&mixed_ev, &authed_rpc, now + 10),
            Some(11)
        );

        // R11A-2: Overdue alarm (`ts <= now_ms` during DO alarm dispatch jitter) must sweep now
        // and reschedule instead of silently overwriting with a +181s delay.
        let now_ms = 1_700_001_016_200i64;
        assert_eq!(
            plan_sweep_alarm_update(Some(1_700_001_016_000), now_ms, 181),
            SweepAlarmDecision::SweepNowAndReschedule
        );
        assert_eq!(
            plan_sweep_alarm_update(Some(now_ms), now_ms, 181),
            SweepAlarmDecision::SweepNowAndReschedule
        );
        assert_eq!(
            plan_sweep_alarm_update(Some(now_ms + 5_000), now_ms, 181),
            SweepAlarmDecision::Keep
        );
        assert_eq!(
            plan_sweep_alarm_update(Some(now_ms + 181_000), now_ms, 16),
            SweepAlarmDecision::SetDelay(16)
        );
        assert_eq!(
            plan_sweep_alarm_update(None, now_ms, 181),
            SweepAlarmDecision::SetDelay(181)
        );

        // R12A-3: Clock-skewed Deferred /v1/ws RPC returns retryable == true (for 1013 close),
        // while invalid identity returns retryable == false (for 4003 close).
        let (skew_rpc, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(250),
            now - 500,
            Action::Rooms,
        );
        let (_, skew_ev, _, skew_retryable) =
            handle_rpc_packet_with_push(&store, &relay, &skew_rpc, now).unwrap();
        assert!(skew_ev.is_none());
        assert!(skew_retryable);

        let rogue = Identity::generate();
        let (bad_rpc, _) = signed_packet(
            &rogue,
            &relay.public(),
            "admin",
            &nonce(251),
            now,
            Action::Rooms,
        );
        let (_, bad_ev, _, bad_retryable) =
            handle_rpc_packet_with_push(&store, &relay, &bad_rpc, now).unwrap();
        assert!(bad_ev.is_none());
        assert!(!bad_retryable);
    }

    #[test]
    fn upgrade_header_token_list_and_sse_frame_helpers_work() {
        use horon_network_crypto::{decode_base64, open};

        // RFC 9110 Upgrade header token list parsing (case-insensitive, comma-separated).
        assert!(has_websocket_upgrade_header(Some("websocket")));
        assert!(has_websocket_upgrade_header(Some("WebSocket")));
        assert!(has_websocket_upgrade_header(Some("h2c, websocket")));
        assert!(!has_websocket_upgrade_header(Some("h2c")));
        assert!(!has_websocket_upgrade_header(None));

        // SSE ready, push, and AEAD-authenticated close frames decode cleanly.
        let push_key = [42u8; 32];
        let ready = format_sse_ready(b"sealed-ready");
        let ready_str = std::str::from_utf8(&ready).unwrap();
        assert!(ready_str.starts_with("event: ready\ndata: "));
        assert!(ready_str.ends_with("\n\n"));

        let push = seal_push_event(
            &push_key,
            &RelayPushEvent::Message {
                room: "live".into(),
                seq: 7,
                actor: "admin".into(),
            },
        )
        .unwrap();
        let push_frame = format_sse_push(&push);
        let push_str = std::str::from_utf8(&push_frame).unwrap();
        let push_b64 = push_str
            .strip_prefix("event: push\ndata: ")
            .unwrap()
            .trim_end();
        let push_raw = decode_base64(push_b64).unwrap();
        let opened: RelayPushEvent =
            serde_json::from_slice(&open(&push_key, EVENTS_PUSH_AAD, &push_raw).unwrap()).unwrap();
        assert_eq!(
            opened,
            RelayPushEvent::Message {
                room: "live".into(),
                seq: 7,
                actor: "admin".into(),
            }
        );

        let close_frame =
            format_sse_close(&push_key, WS_CLOSE_UNAUTHORIZED, "actor revoked").unwrap();
        let close_str = std::str::from_utf8(&close_frame).unwrap();
        let close_b64 = close_str
            .strip_prefix("event: close\ndata: ")
            .unwrap()
            .trim_end();
        let close_raw = decode_base64(close_b64).unwrap();
        let close_json: Value =
            serde_json::from_slice(&open(&push_key, EVENTS_PUSH_AAD, &close_raw).unwrap()).unwrap();
        assert_eq!(close_json["code"], WS_CLOSE_UNAUTHORIZED);
        assert_eq!(close_json["reason"], "actor revoked");
    }
}
