//! Wire-compatible `/v1/events` push encryption, hibernatable Durable Object WebSocket
//! attachment state, unauthenticated admission/eviction policy, and membership/fingerprint
//! routing helpers shared between `wasm32` (`edge.rs`) and native unit tests.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use horon_network_crypto::{Identity, Packet, accept, open, seal};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    protocol::{Action, AuditEvent, MAX_PACKET, Request},
    sql_db::{SqlDb, SqlVal},
    store::CloudflareStore,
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
/// Hibernation tag isolating `/v1/events` sockets from `/v1/ws` RPC sockets.
pub const EVENTS_WS_TAG: &str = "events";
/// Dedicated concurrent socket limit for `/v1/events` (separate from `/v1/ws`).
pub const MAX_EVENT_SOCKETS: usize = 256;
/// Cap on simultaneous unauthenticated `/v1/events` sockets waiting for handshake.
pub const MAX_UNAUTH_EVENT_SOCKETS: usize = 32;
/// Unauthenticated `/v1/events` sockets older than this many seconds are evicted.
pub const UNAUTH_EVENT_TTL_SECS: i64 = 15;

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

/// Persisted across Durable Object hibernation via `WebSocket::serialize_attachment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
        !self.authenticated && now_secs.saturating_sub(self.connected_at) > UNAUTH_EVENT_TTL_SECS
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

/// Seals a metadata wake notification using the session-derived push key and AAD.
pub fn seal_push_event(push_key: &[u8; 32], event: &RelayPushEvent) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(event)?);
    seal(push_key, EVENTS_PUSH_AAD, &plain)
}

/// Opens and parses a sealed metadata wake notification.
pub fn open_push_event(push_key: &[u8; 32], frame: &[u8]) -> Result<RelayPushEvent> {
    let plain = Zeroizing::new(open(push_key, EVENTS_PUSH_AAD, frame)?);
    serde_json::from_slice(&plain).context("invalid push event JSON")
}

/// Verifies the initial `Action::Rooms` sealed handshake packet on `/v1/events`.
///
/// Returns `(sealed_reply, Some(authenticated_attachment))` when authentication succeeds,
/// `(sealed_error_reply, None)` when the relay rejects authorization (caller should close with
/// `WS_CLOSE_UNAUTHORIZED`), or `Err` on malformed/non-`Rooms` packets (caller should close `1008`).
pub fn authenticate_event_packet<D: SqlDb>(
    store: &CloudflareStore<'_, D>,
    relay: &Identity,
    raw_packet: &[u8],
    now_secs: i64,
) -> Result<(Vec<u8>, Option<EventSocketAttachment>)> {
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
    let (response, attachment) = match out.result {
        Ok(v) if v.get("error").is_some() => (json!({"error": v}), None),
        Ok(v) => (
            json!({"result": v}),
            Some(EventSocketAttachment::authenticated(
                now_secs,
                actor,
                fingerprint,
                &push_key,
            )),
        ),
        Err(e) => (
            json!({"error": e.to_string(), "retryable": e.is::<crate::store::Deferred>()}),
            None,
        ),
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
    let reply = session.reply(&encoded)?;
    Ok((reply, attachment))
}

/// Returns `true` when an accepted `AuditEvent.action` can affect `/v1/events` subscribers.
#[must_use]
pub fn is_push_relevant_action(action: &str) -> bool {
    matches!(
        action,
        "send" | "create" | "dm" | "invite" | "join" | "role" | "rekey" | "revoke"
    )
}

/// Evaluates admission for a new `/v1/events` connection against dedicated event quotas.
///
/// Returns `(indices_to_evict, admit_new_socket)`. Any socket with a missing attachment or an
/// unauthenticated attachment older than [`UNAUTH_EVENT_TTL_SECS`] is scheduled for eviction
/// before checking [`MAX_EVENT_SOCKETS`] and [`MAX_UNAUTH_EVENT_SOCKETS`].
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

/// Concrete per-socket action returned by [`plan_event_directives`].
#[derive(Debug, PartialEq, Eq)]
pub enum SocketDirective {
    Send(Vec<u8>),
    Close { code: u16, reason: &'static str },
}

/// Computes per-socket push frames and revocation/eviction closes against authoritative SQLite
/// `actors` and `members` tables.
pub fn plan_event_directives<D: SqlDb>(
    db: &D,
    event: &AuditEvent,
    sockets: &[Option<EventSocketAttachment>],
    now_secs: i64,
) -> Result<Vec<(usize, SocketDirective)>> {
    if sockets.is_empty() || event.outcome != "ok" || !is_push_relevant_action(&event.action) {
        return Ok(Vec::new());
    }

    let actor_rows = db.exec("SELECT id, fingerprint FROM actors", &[])?.rows;
    let mut current_fps = HashMap::with_capacity(actor_rows.len());
    for row in actor_rows {
        current_fps.insert(
            row.col(0)?.as_str()?.to_owned(),
            row.col(1)?.as_str()?.to_owned(),
        );
    }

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
        if current_fps.get(actor).map(String::as_str) != Some(fp) {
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

    match event.action.as_str() {
        "send" => {
            let (Some(room), Some(seq)) = (event.room.as_deref(), event.seq) else {
                return Ok(directives);
            };
            let rows = db
                .exec(
                    "SELECT actor FROM members WHERE room = ?1 AND role != 'invited'",
                    &[SqlVal::from(room)],
                )?
                .rows;
            let mut joined = HashSet::with_capacity(rows.len());
            for row in rows {
                joined.insert(row.col(0)?.as_str()?.to_owned());
            }
            let push = RelayPushEvent::Message {
                room: room.to_owned(),
                seq,
                actor: event.actor.clone(),
            };
            for (idx, actor, key) in &active_sockets {
                if joined.contains(*actor)
                    && let Ok(frame) = seal_push_event(key, &push)
                {
                    directives.push((*idx, SocketDirective::Send(frame)));
                }
            }
        }
        "create" | "join" | "invite" => {
            let Some(room) = event.room.as_deref() else {
                return Ok(directives);
            };
            let rows = db
                .exec(
                    "SELECT actor FROM members WHERE room = ?1",
                    &[SqlVal::from(room)],
                )?
                .rows;
            let mut members = HashSet::with_capacity(rows.len());
            for row in rows {
                members.insert(row.col(0)?.as_str()?.to_owned());
            }
            let push = RelayPushEvent::RoomsChanged {
                room: Some(room.to_owned()),
            };
            for (idx, actor, key) in &active_sockets {
                if members.contains(*actor)
                    && let Ok(frame) = seal_push_event(key, &push)
                {
                    directives.push((*idx, SocketDirective::Send(frame)));
                }
            }
        }
        "role" | "dm" => {
            // Do not leak private room names to non-members on role removal or DM creation;
            // send an opaque RoomsChanged wake so authenticated subscribers refresh `Action::Rooms`.
            let push = RelayPushEvent::RoomsChanged { room: None };
            for (idx, _, key) in &active_sockets {
                if let Ok(frame) = seal_push_event(key, &push) {
                    directives.push((*idx, SocketDirective::Send(frame)));
                }
            }
        }
        "rekey" | "revoke" => {
            // Already handled by the fingerprint check above.
        }
        _ => {}
    }

    Ok(directives)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::sql_db::SqliteTestDb;
    use horon_network_crypto::{open as crypto_open, request};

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

        // Register bot, create room, invite and join.
        let (reg_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(1),
            now,
            Action::Register {
                id: "bot".into(),
                fingerprint: bot.public().fingerprint(),
                human: false,
                capability: "chat".into(),
            },
        );
        store.handle_packet(&relay, &reg_pkt, now).unwrap();

        let (create_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(2),
            now,
            Action::Create {
                room: "live".into(),
                e2ee: false,
            },
        );
        store.handle_packet(&relay, &create_pkt, now).unwrap();

        let (inv_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(3),
            now,
            Action::Invite {
                room: "live".into(),
                peer: "bot".into(),
            },
        );
        store.handle_packet(&relay, &inv_pkt, now).unwrap();

        let (join_pkt, _) = signed_packet(
            &bot,
            &relay.public(),
            "bot",
            &nonce(4),
            now,
            Action::Join {
                room: "live".into(),
            },
        );
        store.handle_packet(&relay, &join_pkt, now).unwrap();

        // Authenticate /v1/events handshake via Action::Rooms.
        let (hs_pkt, client_session) =
            signed_packet(&bot, &relay.public(), "bot", &nonce(5), now, Action::Rooms);
        let (reply_bytes, att) = authenticate_event_packet(&store, &relay, &hs_pkt, now).unwrap();
        let att = att.expect("authenticated attachment");
        assert!(att.authenticated);
        assert_eq!(att.actor.as_deref(), Some("bot"));
        assert_eq!(
            att.fingerprint.as_deref(),
            Some(bot.public().fingerprint().as_str())
        );

        // Attachment serializes and deserializes cleanly across DO hibernation.
        let att_json = serde_json::to_vec(&att).unwrap();
        let restored: EventSocketAttachment = serde_json::from_slice(&att_json).unwrap();
        assert_eq!(restored, att);

        // Client derives identical HKDF push key and decrypts handshake reply.
        let client_push_key = client_session.derive_key(EVENTS_PUSH_KEY_LABEL);
        assert_eq!(*restored.decode_push_key().unwrap(), *client_push_key);
        let mut reply_buf = reply_bytes;
        client_session.open_in_place(&mut reply_buf).unwrap();
        let reply_val: serde_json::Value = serde_json::from_slice(&reply_buf).unwrap();
        assert!(
            reply_val["result"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["room"] == "live")
        );

        // Sealed push frame round-trips and rejects wrong key or wrong AAD.
        let ev = RelayPushEvent::Message {
            room: "live".into(),
            seq: 1,
            actor: "admin".into(),
        };
        let sealed = seal_push_event(&client_push_key, &ev).unwrap();
        assert_eq!(open_push_event(&client_push_key, &sealed).unwrap(), ev);
        assert!(open_push_event(&[0u8; 32], &sealed).is_err());
        assert!(crypto_open(&client_push_key, b"wrong-aad", &sealed).is_err());

        // Quota admission: 32 fresh unauth sockets fill unauth cap, stale (>15s) gets evicted.
        let mut slots: Vec<Option<EventSocketAttachment>> = (0..MAX_UNAUTH_EVENT_SOCKETS)
            .map(|_| Some(EventSocketAttachment::unauthenticated(now)))
            .collect();
        let (evict_none, admit_full) = evaluate_event_admission(&slots, now + 5);
        assert!(evict_none.is_empty());
        assert!(
            !admit_full,
            "unauth quota cap must reject new unauth socket"
        );

        // Mark slot 0 stale (>15s old) -> evicted and frees capacity for new connection.
        slots[0] = Some(EventSocketAttachment::unauthenticated(now - 20));
        let (evict_stale, admit_after_evict) = evaluate_event_admission(&slots, now);
        assert_eq!(evict_stale, vec![0]);
        assert!(admit_after_evict);

        // Total cap MAX_EVENT_SOCKETS (256) blocks once all 256 are authenticated.
        let full_authed: Vec<Option<EventSocketAttachment>> = (0..MAX_EVENT_SOCKETS)
            .map(|_| Some(restored.clone()))
            .collect();
        let (evict_authed, admit_authed_full) = evaluate_event_admission(&full_authed, now + 60);
        assert!(evict_authed.is_empty());
        assert!(!admit_authed_full);
    }

    #[test]
    fn directives_enforce_invited_role_remove_rekey_revoke_and_non_rooms_handshake() {
        let db = SqliteTestDb::in_memory().unwrap();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bot = Identity::generate();
        let stranger = Identity::generate();
        let now = 1_700_000_000;
        let store = CloudflareStore::init(&db, [3u8; 32], &admin.public().fingerprint()).unwrap();

        // Non-Rooms handshake packet is rejected with Err (caller closes 1008).
        let (bad_hs, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(10),
            now,
            Action::Status { room: None },
        );
        assert!(authenticate_event_packet(&store, &relay, &bad_hs, now).is_err());

        // Unknown actor fails authorization (attachment == None -> caller closes 4003).
        let (stranger_hs, _) = signed_packet(
            &stranger,
            &relay.public(),
            "stranger",
            &nonce(11),
            now,
            Action::Rooms,
        );
        let (_, stranger_att) =
            authenticate_event_packet(&store, &relay, &stranger_hs, now).unwrap();
        assert!(stranger_att.is_none());

        // Register bot, create room, invite bot (do NOT join yet).
        for (idx, act) in [
            (
                12,
                Action::Register {
                    id: "bot".into(),
                    fingerprint: bot.public().fingerprint(),
                    human: false,
                    capability: "chat".into(),
                },
            ),
            (
                13,
                Action::Create {
                    room: "priv".into(),
                    e2ee: false,
                },
            ),
            (
                14,
                Action::Invite {
                    room: "priv".into(),
                    peer: "bot".into(),
                },
            ),
        ] {
            let (pkt, _) = signed_packet(&admin, &relay.public(), "admin", &nonce(idx), now, act);
            store.handle_packet(&relay, &pkt, now).unwrap();
        }

        let (bot_hs, bot_sess) =
            signed_packet(&bot, &relay.public(), "bot", &nonce(15), now, Action::Rooms);
        let (_, bot_att) = authenticate_event_packet(&store, &relay, &bot_hs, now).unwrap();
        let bot_att = bot_att.unwrap();
        let bot_key = bot_sess.derive_key(EVENTS_PUSH_KEY_LABEL);

        let unauth_stale = EventSocketAttachment::unauthenticated(now - 30);
        let sockets = vec![Some(bot_att.clone()), Some(unauth_stale), None];

        // Message in invited-only room must NOT push to bot, while stale/missing sockets close 1008.
        let send_ev = AuditEvent {
            stamp: now,
            actor: "admin".into(),
            action: "send".into(),
            outcome: "ok".into(),
            room: Some("priv".into()),
            seq: Some(1),
        };
        let dirs = plan_event_directives(&db, &send_ev, &sockets, now).unwrap();
        assert!(!dirs.iter().any(|(idx, _)| *idx == 0));
        assert!(dirs.contains(&(
            1,
            SocketDirective::Close {
                code: 1008,
                reason: "authentication timeout"
            }
        )));
        assert!(dirs.contains(&(
            2,
            SocketDirective::Close {
                code: 1008,
                reason: "invalid event attachment"
            }
        )));

        // Bot joins room -> receives Message push.
        let (join_pkt, _) = signed_packet(
            &bot,
            &relay.public(),
            "bot",
            &nonce(16),
            now,
            Action::Join {
                room: "priv".into(),
            },
        );
        store.handle_packet(&relay, &join_pkt, now).unwrap();
        let dirs = plan_event_directives(&db, &send_ev, &[Some(bot_att.clone())], now).unwrap();
        assert_eq!(dirs.len(), 1);
        match &dirs[0] {
            (0, SocketDirective::Send(frame)) => {
                assert_eq!(
                    open_push_event(&bot_key, frame).unwrap(),
                    RelayPushEvent::Message {
                        room: "priv".into(),
                        seq: 1,
                        actor: "admin".into(),
                    }
                );
            }
            other => panic!("expected Send directive, got {other:?}"),
        }

        // Role remove -> subsequent send must NOT push to bot.
        let (rm_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(17),
            now,
            Action::Role {
                room: "priv".into(),
                peer: "bot".into(),
                role: "remove".into(),
            },
        );
        store.handle_packet(&relay, &rm_pkt, now).unwrap();
        let dirs = plan_event_directives(&db, &send_ev, &[Some(bot_att.clone())], now).unwrap();
        assert!(dirs.is_empty(), "removed member must receive no push");

        // Rekey -> old fingerprint socket immediately closes with 4003.
        let rotated = Identity::generate();
        let (rekey_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(18),
            now,
            Action::Rekey {
                id: "bot".into(),
                fingerprint: rotated.public().fingerprint(),
            },
        );
        let (_, rekey_ev) = store.handle_packet(&relay, &rekey_pkt, now).unwrap();
        let dirs =
            plan_event_directives(&db, &rekey_ev.unwrap(), &[Some(bot_att.clone())], now).unwrap();
        assert_eq!(
            dirs,
            vec![(
                0,
                SocketDirective::Close {
                    code: WS_CLOSE_UNAUTHORIZED,
                    reason: "actor revoked or rekeyed",
                }
            )]
        );

        // Re-authenticate with rotated key, then Revoke -> immediately closes with 4003.
        let (rot_hs, _) = signed_packet(
            &rotated,
            &relay.public(),
            "bot",
            &nonce(19),
            now,
            Action::Rooms,
        );
        let (_, rot_att) = authenticate_event_packet(&store, &relay, &rot_hs, now).unwrap();
        let rot_att = rot_att.unwrap();
        let (rev_pkt, _) = signed_packet(
            &admin,
            &relay.public(),
            "admin",
            &nonce(20),
            now,
            Action::Revoke { id: "bot".into() },
        );
        let (_, rev_ev) = store.handle_packet(&relay, &rev_pkt, now).unwrap();
        let dirs = plan_event_directives(&db, &rev_ev.unwrap(), &[Some(rot_att)], now).unwrap();
        assert_eq!(
            dirs,
            vec![(
                0,
                SocketDirective::Close {
                    code: WS_CLOSE_UNAUTHORIZED,
                    reason: "actor revoked or rekeyed",
                }
            )]
        );
    }
}
