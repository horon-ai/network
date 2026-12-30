//! Full Horon Network relay state machine executing over [`SqlDb`]
//! (SQLite-backed Cloudflare Durable Objects in production, in-memory SQLite in tests).

use std::collections::HashSet;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64ct::{Base64, Encoding as _};
use horon_network_crypto::{
    Identity, Packet, Public, WrappedRoomKey, accept, derive, open, open_in_place, random_key, seal,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    protocol::{Action, AuditEvent, MAX_PACKET, PROTOCOL_VERSION, Request},
    skill::{Permission, Skill},
    sql_db::{SqlDb, SqlRow, SqlVal},
};

const REPLAY_RETENTION_SECS: i64 = 300;
const MAX_QUERY_BYTES: usize = 256;
const MAX_WRAPPED_KEY_BYTES: usize = 16 * 1024;
const CALL_TOKENS: i64 = 4096;
const CALL_MICROS: i64 = 10_000;
const BACKUP_DERIVE_LABEL: &[u8] = b"horon/cf/backup/v1";
const BACKUP_AAD: &[u8] = b"horon-cf-backup-v1";

/// Individual DDL statements compatible with Cloudflare Durable Objects SQLite
/// (which manages PRAGMAs at the runtime layer and executes one statement per call).
const SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS actors(id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, human INTEGER NOT NULL, capability TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline', seen INTEGER NOT NULL DEFAULT 0, public_key BLOB)",
    "CREATE TABLE IF NOT EXISTS rooms(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES actors, direct INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 1, e2ee INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS members(room TEXT REFERENCES rooms, actor TEXT REFERENCES actors, role TEXT NOT NULL, PRIMARY KEY(room,actor))",
    "CREATE INDEX IF NOT EXISTS actor_rooms ON members(actor,room,role)",
    "CREATE TABLE IF NOT EXISTS room_keys(room TEXT NOT NULL REFERENCES rooms, epoch INTEGER NOT NULL, recipient TEXT NOT NULL REFERENCES actors, sender TEXT NOT NULL REFERENCES actors, wrapped BLOB NOT NULL, PRIMARY KEY(room,epoch,recipient))",
    "CREATE TABLE IF NOT EXISTS filters(actor TEXT REFERENCES actors, peer TEXT REFERENCES actors, mode TEXT NOT NULL, PRIMARY KEY(actor,peer))",
    "CREATE INDEX IF NOT EXISTS filters_peer ON filters(peer,actor,mode)",
    "CREATE TABLE IF NOT EXISTS messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL REFERENCES rooms, actor TEXT NOT NULL REFERENCES actors, stamp INTEGER NOT NULL, root INTEGER NOT NULL, parent INTEGER, epoch INTEGER NOT NULL, payload BLOB NOT NULL, client_id TEXT NOT NULL, UNIQUE(actor,client_id))",
    "CREATE INDEX IF NOT EXISTS stream ON messages(room,seq)",
    "CREATE INDEX IF NOT EXISTS thread ON messages(root,seq)",
    "CREATE INDEX IF NOT EXISTS replies ON messages(parent,seq) WHERE parent IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS reads(seq INTEGER REFERENCES messages, actor TEXT REFERENCES actors, PRIMARY KEY(seq,actor))",
    "CREATE TABLE IF NOT EXISTS threads(root INTEGER PRIMARY KEY REFERENCES messages, expires INTEGER NOT NULL, budget INTEGER NOT NULL DEFAULT 8, depth INTEGER NOT NULL DEFAULT 4, auto INTEGER NOT NULL DEFAULT 0, stopped TEXT, failures INTEGER NOT NULL DEFAULT 0, tokens INTEGER NOT NULL DEFAULT 32768, micros INTEGER NOT NULL DEFAULT 80000)",
    "CREATE INDEX IF NOT EXISTS threads_stopped ON threads(root) WHERE stopped IS NOT NULL",
    "CREATE TABLE IF NOT EXISTS permits(id TEXT PRIMARY KEY, actor TEXT REFERENCES actors, root INTEGER REFERENCES threads, parent INTEGER REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(actor,parent,kind))",
    "CREATE INDEX IF NOT EXISTS spending ON permits(root,actor,stamp)",
    "CREATE INDEX IF NOT EXISTS open_permits ON permits(actor,status) WHERE status = 'open'",
    "CREATE TABLE IF NOT EXISTS packages(room TEXT REFERENCES rooms, name TEXT, version TEXT, author TEXT REFERENCES actors, digest TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(room,name,version))",
    "CREATE TABLE IF NOT EXISTS installed(actor TEXT REFERENCES actors, digest TEXT, PRIMARY KEY(actor,digest))",
    "CREATE TABLE IF NOT EXISTS replay(nonce TEXT PRIMARY KEY, stamp INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS expiry ON replay(stamp)",
    "CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS limiter ON audit(actor,stamp)",
    "CREATE INDEX IF NOT EXISTS audit_denied ON audit(outcome) WHERE outcome = 'denied'",
    "CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, value BLOB NOT NULL)",
];

/// Retryable deferral marker matching `horon-network-core::Deferred`.
#[derive(Debug)]
pub struct Deferred(&'static str);

impl std::fmt::Display for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Deferred {}

pub fn valid_id(id: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        "use 1-64 letters, digits, underscores or hyphens"
    );
    Ok(())
}

pub fn valid_hash(s: &str) -> Result<()> {
    ensure!(
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "expected a lowercase SHA-256 fingerprint"
    );
    Ok(())
}

/// Parses a 32-byte store key encoded as either 64 hex characters or standard base64.
pub fn parse_store_key(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    let trimmed = Zeroizing::new(raw.trim().to_owned());
    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Zeroizing::new(hex::decode(trimmed.as_str()).context("invalid hex store key")?)
    } else {
        Zeroizing::new(Base64::decode_vec(trimmed.as_str()).context("invalid base64 store key")?)
    };
    let arr: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("HORON_STORE_KEY must decode to exactly 32 bytes"))?;
    Ok(Zeroizing::new(arr))
}

struct NormalizedText {
    chars: Vec<char>,
    grams: Option<HashSet<[char; 3]>>,
    scratch_chars: Vec<char>,
    scratch_grams: HashSet<[char; 3]>,
}

impl NormalizedText {
    fn new(s: &str) -> Self {
        let chars: Vec<char> = s
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        let grams =
            (chars.len() >= 10).then(|| chars.windows(3).map(|w| [w[0], w[1], w[2]]).collect());
        Self {
            chars,
            grams,
            scratch_chars: Vec::new(),
            scratch_grams: HashSet::new(),
        }
    }

    fn matches(&mut self, other: &str) -> bool {
        self.scratch_chars.clear();
        self.scratch_chars.extend(
            other
                .chars()
                .filter(|c| c.is_alphanumeric())
                .flat_map(char::to_lowercase),
        );
        if self.chars == self.scratch_chars {
            return true;
        }
        let Some(x_grams) = &self.grams else {
            return false;
        };
        if self.scratch_chars.len() < 10 {
            return false;
        }
        self.scratch_grams.clear();
        self.scratch_grams
            .extend(self.scratch_chars.windows(3).map(|w| [w[0], w[1], w[2]]));
        10 * x_grams.intersection(&self.scratch_grams).count()
            >= 4 * (x_grams.len() + self.scratch_grams.len())
    }
}

struct MessageRow {
    seq: i64,
    actor: String,
    stamp: i64,
    parent: Option<i64>,
    root: i64,
    epoch: i64,
    payload: Vec<u8>,
    client_id: String,
}

fn parse_message_row(row: &SqlRow, offset: usize) -> Result<MessageRow> {
    Ok(MessageRow {
        seq: row.col(offset)?.as_i64()?,
        actor: row.col(offset + 1)?.as_str()?.to_owned(),
        stamp: row.col(offset + 2)?.as_i64()?,
        parent: row.col(offset + 3)?.as_opt_i64()?,
        root: row.col(offset + 4)?.as_i64()?,
        epoch: row.col(offset + 5)?.as_i64()?,
        payload: row.col(offset + 6)?.as_blob()?.to_vec(),
        client_id: row.col(offset + 7)?.as_str()?.to_owned(),
    })
}

fn message_aad<'a>(
    room: &str,
    seq: i64,
    actor: &str,
    parent: Option<i64>,
    root: i64,
    stack: &'a mut [u8; 256],
    heap: &'a mut Vec<u8>,
) -> &'a [u8] {
    use std::io::Write as _;
    let mut cursor = &mut stack[..];
    if write!(cursor, "message/{room}/{seq}/{actor}/{parent:?}/{root}").is_ok() {
        let len = 256 - cursor.len();
        return &stack[..len];
    }
    heap.clear();
    let _ = write!(heap, "message/{room}/{seq}/{actor}/{parent:?}/{root}");
    heap.as_slice()
}

pub struct ApplyOutput {
    pub result: Result<Value>,
    pub audit_event: Option<AuditEvent>,
}

pub struct CloudflareStore<'a, D: SqlDb> {
    db: &'a D,
    key: Zeroizing<[u8; 32]>,
}

impl<'a, D: SqlDb> CloudflareStore<'a, D> {
    pub fn init(db: &'a D, key: [u8; 32], admin_fingerprint: &str) -> Result<Self> {
        let key = Zeroizing::new(key);
        valid_hash(admin_fingerprint)?;
        for stmt in SCHEMA_STATEMENTS {
            db.exec(stmt, &[])?;
        }
        // Additive upgrades for existing Durable Object SQLite stores created before v3 E2EE.
        for alter in [
            "ALTER TABLE actors ADD COLUMN public_key BLOB",
            "ALTER TABLE rooms ADD COLUMN e2ee INTEGER NOT NULL DEFAULT 0",
        ] {
            if let Err(err) = db.exec(alter, &[])
                && !err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("duplicate column")
            {
                return Err(err);
            }
        }
        db.transaction(|| {
            db.exec(
                "INSERT OR IGNORE INTO actors(id,fingerprint,human,capability) VALUES ('admin',?1,1,'admin')",
                &[SqlVal::from(admin_fingerprint)],
            )?;
            let check = seal(&key, b"store", b"horon-v1")?;
            db.exec(
                "INSERT OR IGNORE INTO meta(name,value) VALUES('check',?1)",
                &[SqlVal::from(check)],
            )?;
            Ok(())
        })?;
        let check_row = db
            .exec("SELECT value FROM meta WHERE name='check'", &[])?
            .single()?;
        ensure!(
            open(&key, b"store", check_row.col(0)?.as_blob()?)? == b"horon-v1",
            "wrong store key"
        );
        Ok(Self { db, key })
    }

    /// Reuses an already-initialized and verified Durable Object SQLite database on warm requests.
    pub fn initialized(db: &'a D, key: [u8; 32]) -> Self {
        Self {
            db,
            key: Zeroizing::new(key),
        }
    }

    pub fn handle_packet(
        &self,
        relay: &Identity,
        raw_packet: &[u8],
        at: i64,
    ) -> Result<(Vec<u8>, Option<AuditEvent>)> {
        ensure!(raw_packet.len() <= MAX_PACKET, "request exceeds limit");
        let packet: Packet = serde_json::from_slice(raw_packet)?;
        let (public, plain, session) = accept(relay, packet)?;
        let plain = Zeroizing::new(plain);
        let req: Request = serde_json::from_slice(&plain)?;
        let out = self.apply_with_public(&public, req, at);
        let response = match out.result {
            Ok(v) if v.get("error").is_some() => json!({"error": v}),
            Ok(v) => json!({"result": v}),
            Err(e) => {
                json!({"error": e.to_string(), "retryable": e.is::<Deferred>()})
            }
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&response)?);
        let reply_bytes = session.reply(&encoded)?;
        Ok((reply_bytes, out.audit_event))
    }

    pub fn apply(&self, fingerprint: &str, req: Request, at: i64) -> ApplyOutput {
        self.apply_inner(fingerprint, None, req, at)
    }

    pub fn apply_with_public(&self, public: &Public, req: Request, at: i64) -> ApplyOutput {
        self.apply_inner(&public.fingerprint(), Some(public), req, at)
    }

    fn apply_inner(
        &self,
        fingerprint: &str,
        public: Option<&Public>,
        req: Request,
        at: i64,
    ) -> ApplyOutput {
        if let Err(err) = valid_id(&req.actor).and_then(|()| valid_hash(&req.nonce)) {
            return ApplyOutput {
                result: Err(err),
                audit_event: None,
            };
        }
        if at.abs_diff(req.time) > 90 {
            return ApplyOutput {
                result: Err(anyhow!(Deferred("clock outside the 90 second window"))),
                audit_event: None,
            };
        }

        let actor = req.actor.clone();
        let op_name = req.action.op_name();
        let read_only = req.action.is_read_only();
        let target_room = req.action.target_room().map(str::to_owned);

        let auth = self.db.transaction(|| {
            let row = self
                .db
                .exec(
                    "SELECT human, status, seen, public_key IS NOT NULL FROM actors WHERE id=?1 AND fingerprint=?2",
                    &[SqlVal::from(actor.as_str()), SqlVal::from(fingerprint)],
                )?
                .optional()
                .context("identity rejected")?;
            let human = row.col(0)?.as_bool()?;
            let current_status = row.col(1)?.as_str()?.to_owned();
            let seen = row.col(2)?.as_i64()?;
            let has_pub = row.col(3)?.as_bool()?;
            if !has_pub
                && let Some(pub_key) = public
            {
                let encoded = serde_json::to_vec(pub_key)?;
                self.db.exec(
                    "UPDATE actors SET public_key=?1 WHERE id=?2",
                    &[SqlVal::from(encoded), SqlVal::from(actor.as_str())],
                )?;
            }

            self.db.exec(
                "DELETE FROM replay WHERE stamp < ?1",
                &[SqlVal::from(at - REPLAY_RETENTION_SECS)],
            )?;
            let inserted = self
                .db
                .exec(
                    "INSERT OR IGNORE INTO replay(nonce,stamp) VALUES(?1,?2) RETURNING nonce",
                    &[
                        SqlVal::from(req.nonce.as_str()),
                        SqlVal::from(req.time.max(at)),
                    ],
                )?
                .optional()
                .is_some();
            ensure!(inserted, "replayed request");

            let rate = self
                .db
                .exec(
                    "SELECT count(*) FROM audit WHERE actor=?1 AND stamp>?2",
                    &[SqlVal::from(actor.as_str()), SqlVal::from(at - 60)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            ensure!(
                rate < 240,
                Deferred("request rate exceeded, wait one minute")
            );

            if seen < at || current_status == "offline" {
                self.db.exec(
                    "UPDATE actors SET seen=?1, status=CASE WHEN status='offline' THEN 'online' ELSE status END WHERE id=?2",
                    &[SqlVal::from(at), SqlVal::from(actor.as_str())],
                )?;
            }
            Ok(human)
        });

        let human = match auth {
            Ok(h) => h,
            Err(err) => {
                return ApplyOutput {
                    result: Err(err),
                    audit_event: None,
                };
            }
        };

        let ctx = ContextOp {
            db: self.db,
            actor: &actor,
            human,
            at,
            key: &self.key,
        };
        let result = if read_only {
            ctx.dispatch(req.action)
        } else {
            self.db.transaction(|| ctx.dispatch(req.action))
        };

        let outcome = match &result {
            Ok(v) if v.get("error").is_some() => "escalated",
            Ok(_) => "ok",
            Err(_) => "denied",
        };
        let seq = result
            .as_ref()
            .ok()
            .and_then(|v| v.get("seq"))
            .and_then(Value::as_i64);
        let _ = self.db.exec(
            "INSERT INTO audit(stamp,actor,action,outcome) VALUES(?1,?2,?3,?4)",
            &[
                SqlVal::from(at),
                SqlVal::from(actor.as_str()),
                SqlVal::from(op_name),
                SqlVal::from(outcome),
            ],
        );
        let audit_event = Some(AuditEvent {
            stamp: at,
            actor,
            action: op_name.to_owned(),
            outcome: outcome.to_owned(),
            room: target_room,
            seq,
        });
        ApplyOutput {
            result,
            audit_event,
        }
    }

    pub fn prune_expired_replays(&self, now_secs: i64) -> Result<usize> {
        let res = self.db.exec(
            "DELETE FROM replay WHERE stamp < ?1 RETURNING nonce",
            &[SqlVal::from(now_secs - REPLAY_RETENTION_SECS)],
        )?;
        Ok(res.rows.len())
    }

    /// Exports all Durable Object tables as an authenticated, ChaCha20-Poly1305 encrypted
    /// snapshot suitable for storage in Cloudflare R2. Message and package blobs remain
    /// double-encrypted (their inner room/store ciphertexts are never decrypted during export).
    pub fn export_encrypted_snapshot(&self, now_secs: i64) -> Result<Vec<u8>> {
        let actors = self
            .db
            .exec(
                "SELECT id,fingerprint,human,capability,status,seen,public_key FROM actors ORDER BY id",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                let public_key_b64 = match r.col(6)? {
                    SqlVal::Null => Value::Null,
                    SqlVal::Blob(b) => Value::String(Base64::encode_string(b)),
                    other => bail!("unexpected public_key type: {other:?}"),
                };
                Ok(json!({
                    "id": r.col(0)?.as_str()?,
                    "fingerprint": r.col(1)?.as_str()?,
                    "human": r.col(2)?.as_bool()?,
                    "capability": r.col(3)?.as_str()?,
                    "status": r.col(4)?.as_str()?,
                    "seen": r.col(5)?.as_i64()?,
                    "public_key_b64": public_key_b64,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let rooms = self
            .db
            .exec(
                "SELECT id,owner,direct,epoch,e2ee FROM rooms ORDER BY id",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "id": r.col(0)?.as_str()?,
                    "owner": r.col(1)?.as_str()?,
                    "direct": r.col(2)?.as_bool()?,
                    "epoch": r.col(3)?.as_i64()?,
                    "e2ee": r.col(4)?.as_bool()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let members = self
            .db
            .exec(
                "SELECT room,actor,role FROM members ORDER BY room,actor",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "room": r.col(0)?.as_str()?,
                    "actor": r.col(1)?.as_str()?,
                    "role": r.col(2)?.as_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let room_keys = self
            .db
            .exec(
                "SELECT room,epoch,recipient,sender,wrapped FROM room_keys ORDER BY room,epoch,recipient",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "room": r.col(0)?.as_str()?,
                    "epoch": r.col(1)?.as_i64()?,
                    "recipient": r.col(2)?.as_str()?,
                    "sender": r.col(3)?.as_str()?,
                    "wrapped_b64": Base64::encode_string(r.col(4)?.as_blob()?),
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let messages = self
            .db
            .exec(
                "SELECT seq,room,actor,stamp,root,parent,epoch,payload,client_id FROM messages ORDER BY seq",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "seq": r.col(0)?.as_i64()?,
                    "room": r.col(1)?.as_str()?,
                    "actor": r.col(2)?.as_str()?,
                    "stamp": r.col(3)?.as_i64()?,
                    "root": r.col(4)?.as_i64()?,
                    "parent": r.col(5)?.as_opt_i64()?,
                    "epoch": r.col(6)?.as_i64()?,
                    "payload_b64": Base64::encode_string(r.col(7)?.as_blob()?),
                    "client_id": r.col(8)?.as_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let threads = self
            .db
            .exec(
                "SELECT root,expires,budget,depth,auto,stopped,failures,tokens,micros FROM threads ORDER BY root",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "root": r.col(0)?.as_i64()?,
                    "expires": r.col(1)?.as_i64()?,
                    "budget": r.col(2)?.as_i64()?,
                    "depth": r.col(3)?.as_i64()?,
                    "auto": r.col(4)?.as_bool()?,
                    "stopped": r.col(5)?.as_opt_str()?,
                    "failures": r.col(6)?.as_i64()?,
                    "tokens": r.col(7)?.as_i64()?,
                    "micros": r.col(8)?.as_i64()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let filters = self
            .db
            .exec(
                "SELECT actor,peer,mode FROM filters ORDER BY actor,peer",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "actor": r.col(0)?.as_str()?,
                    "peer": r.col(1)?.as_str()?,
                    "mode": r.col(2)?.as_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let packages = self
            .db
            .exec(
                "SELECT room,name,version,author,digest,body FROM packages ORDER BY room,name,version",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "room": r.col(0)?.as_str()?,
                    "name": r.col(1)?.as_str()?,
                    "version": r.col(2)?.as_str()?,
                    "author": r.col(3)?.as_str()?,
                    "digest": r.col(4)?.as_str()?,
                    "body_b64": Base64::encode_string(r.col(5)?.as_blob()?),
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let installed = self
            .db
            .exec(
                "SELECT actor,digest FROM installed ORDER BY actor,digest",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "actor": r.col(0)?.as_str()?,
                    "digest": r.col(1)?.as_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let payload = json!({
            "format": "horon-cf-snapshot-v1",
            "exported_at": now_secs,
            "actors": actors,
            "rooms": rooms,
            "members": members,
            "room_keys": room_keys,
            "filters": filters,
            "messages": messages,
            "threads": threads,
            "packages": packages,
            "installed": installed,
        });
        let backup_key = Zeroizing::new(derive(&self.key, BACKUP_DERIVE_LABEL));
        let encoded = Zeroizing::new(serde_json::to_vec(&payload)?);
        seal(&backup_key, BACKUP_AAD, &encoded)
    }

    pub fn open_encrypted_snapshot(store_key: &[u8; 32], sealed: &[u8]) -> Result<Value> {
        let backup_key = Zeroizing::new(derive(store_key, BACKUP_DERIVE_LABEL));
        let plain = Zeroizing::new(open(&backup_key, BACKUP_AAD, sealed)?);
        Ok(serde_json::from_slice(&plain)?)
    }
}

struct RoomKeyCache<'a, 'b, D: SqlDb> {
    ctx: &'a ContextOp<'b, D>,
    room: &'a str,
    cached: Option<(i64, Zeroizing<[u8; 32]>)>,
}

impl<'a, 'b, D: SqlDb> RoomKeyCache<'a, 'b, D> {
    fn new(ctx: &'a ContextOp<'b, D>, room: &'a str) -> Self {
        Self {
            ctx,
            room,
            cached: None,
        }
    }

    fn get(&mut self, epoch: i64) -> &[u8; 32] {
        let hit = matches!(&self.cached, Some((e, _)) if *e == epoch);
        if !hit {
            self.cached = Some((epoch, self.ctx.room_key(self.room, epoch)));
        }
        &self.cached.as_ref().expect("room key cached").1
    }
}

fn decrypt_row<D: SqlDb>(
    keys: &mut RoomKeyCache<'_, '_, D>,
    room: &str,
    row: MessageRow,
) -> Result<Value> {
    let mut aad_stack = [0u8; 256];
    let mut aad_heap = Vec::new();
    let aad = message_aad(
        room,
        row.seq,
        &row.actor,
        row.parent,
        row.root,
        &mut aad_stack,
        &mut aad_heap,
    );
    let mut payload = Zeroizing::new(row.payload);
    open_in_place(keys.get(row.epoch), aad, &mut payload)?;
    let untrusted: Value = serde_json::from_slice(&payload)?;
    if untrusted.get("e2ee") == Some(&Value::Bool(true)) {
        return Ok(json!({
            "actor": row.actor,
            "seq": row.seq,
            "time": row.stamp,
            "parent": row.parent,
            "root": row.root,
            "epoch": row.epoch,
            "client_id": row.client_id,
            "e2ee": true,
            "untrusted": untrusted,
        }));
    }
    Ok(json!({
        "actor": row.actor,
        "seq": row.seq,
        "time": row.stamp,
        "parent": row.parent,
        "root": row.root,
        "untrusted": untrusted,
    }))
}

struct ContextOp<'a, D: SqlDb> {
    db: &'a D,
    actor: &'a str,
    human: bool,
    at: i64,
    key: &'a [u8; 32],
}

impl<D: SqlDb> ContextOp<'_, D> {
    fn admin(&self) -> Result<()> {
        ensure!(
            self.human && self.actor == "admin",
            "requires the administrator key"
        );
        Ok(())
    }

    fn person(&self) -> Result<()> {
        ensure!(self.human, "requires a human key");
        Ok(())
    }

    fn member(&self, room: &str, write: bool) -> Result<()> {
        let role = self
            .db
            .exec(
                "SELECT role FROM members WHERE actor=?1 AND room=?2",
                &[SqlVal::from(self.actor), SqlVal::from(room)],
            )?
            .optional()
            .map(|r| r.col(0)?.as_str().map(str::to_owned))
            .transpose()?;
        ensure!(
            matches!(role.as_deref(), Some("writer"))
                || (!write && role.as_deref() == Some("reader")),
            "room permission denied"
        );
        Ok(())
    }

    fn owner(&self, room: &str) -> Result<()> {
        self.person()?;
        let ok = self
            .db
            .exec(
                "SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?1 AND owner=?2)",
                &[SqlVal::from(room), SqlVal::from(self.actor)],
            )?
            .single()?
            .col(0)?
            .as_bool()?;
        ensure!(ok, "room owner required");
        Ok(())
    }

    fn blocked(&self, peer: &str) -> Result<bool> {
        self.db
            .exec(
                "SELECT EXISTS(SELECT 1 FROM filters WHERE mode='block' AND ((actor=?1 AND peer=?2) OR (peer=?1 AND actor=?2)))",
                &[SqlVal::from(self.actor), SqlVal::from(peer)],
            )?
            .single()?
            .col(0)?
            .as_bool()
    }

    fn room_key(&self, room: &str, epoch: i64) -> Zeroizing<[u8; 32]> {
        use std::io::Write as _;
        let mut stack = [0u8; 128];
        let mut cursor = &mut stack[..];
        if write!(cursor, "horon/room/{room}/{epoch}").is_ok() {
            let len = 128 - cursor.len();
            return Zeroizing::new(derive(self.key, &stack[..len]));
        }
        Zeroizing::new(derive(
            self.key,
            format!("horon/room/{room}/{epoch}").as_bytes(),
        ))
    }

    fn root_of(&self, room: &str, parent: i64) -> Result<(i64, String)> {
        let row = self
            .db
            .exec(
                "SELECT root, actor FROM messages WHERE seq=?1 AND room=?2",
                &[SqlVal::from(parent), SqlVal::from(room)],
            )?
            .optional()
            .context("unknown parent in this room")?;
        let root = row.col(0)?.as_i64()?;
        let actor = row.col(1)?.as_str()?.to_owned();
        ensure!(!self.blocked(&actor)?, "peer blocked");
        Ok((root, actor))
    }

    fn trip(&self, root: i64, reason: &str) -> Result<Value> {
        self.db.exec(
            "UPDATE threads SET stopped=coalesce(stopped,?1) WHERE root=?2",
            &[SqlVal::from(reason), SqlVal::from(root)],
        )?;
        self.db.exec(
            "UPDATE permits SET status='revoked' WHERE root=?1 AND status='open'",
            &[SqlVal::from(root)],
        )?;
        Ok(json!({"error": reason, "root": root, "escalate": "human"}))
    }

    fn claim(&self, room: &str, parent: i64, kind: &str) -> Result<Value> {
        self.member(room, true)?;
        ensure!(
            !self.human && matches!(kind, "reply" | "skill" | "tool"),
            "agent key and reply, skill or tool required"
        );
        let (root, peer) = self.root_of(room, parent)?;
        ensure!(peer != self.actor, "self response denied");
        let t = self
            .db
            .exec(
                "SELECT expires,budget,depth,auto,stopped,tokens,micros FROM threads WHERE root=?1",
                &[SqlVal::from(root)],
            )?
            .single()?;
        let expires = t.col(0)?.as_i64()?;
        let limit = t.col(1)?.as_i64()?;
        let depth = t.col(2)?.as_i64()?;
        let auto = t.col(3)?.as_bool()?;
        let stopped = t.col(4)?.as_opt_str()?.map(str::to_owned);
        let tokens = t.col(5)?.as_i64()?;
        let micros = t.col(6)?.as_i64()?;

        ensure!(stopped.is_none(), "thread stopped, hand off to a human");
        if self.at >= expires {
            return self.trip(root, "expired");
        }
        let from_human = self
            .db
            .exec(
                "SELECT human FROM actors WHERE id=?1",
                &[SqlVal::from(peer.as_str())],
            )?
            .single()?
            .col(0)?
            .as_bool()?;
        ensure!(
            auto || (from_human && kind == "reply"),
            "human approval required for this thread"
        );
        let hops = self
            .db
            .exec(
                "WITH RECURSIVE chain(seq,parent) AS (SELECT seq,parent FROM messages WHERE seq=?1 UNION ALL SELECT m.seq,m.parent FROM messages m JOIN chain c ON c.parent=m.seq LIMIT ?2) SELECT count(*) FROM chain",
                &[SqlVal::from(parent), SqlVal::from(depth + 1)],
            )?
            .single()?
            .col(0)?
            .as_i64()?;
        if hops > depth {
            return self.trip(root, "hop limit");
        }
        let p = self
            .db
            .exec(
                "SELECT count(*),count(*) FILTER(WHERE actor=?1),count(DISTINCT actor),count(*) FILTER(WHERE parent=?2),max(stamp) FILTER(WHERE actor=?1) FROM permits WHERE root=?3",
                &[
                    SqlVal::from(self.actor),
                    SqlVal::from(parent),
                    SqlVal::from(root),
                ],
            )?
            .single()?;
        let total = p.col(0)?.as_i64()?;
        let own = p.col(1)?.as_i64()?;
        let participants = p.col(2)?.as_i64()?;
        let fanout = p.col(3)?.as_i64()?;
        let last = p.col(4)?.as_opt_i64()?;

        if total >= limit || tokens < CALL_TOKENS || micros < CALL_MICROS {
            return self.trip(root, "conversation budget exhausted");
        }
        if own >= 3 || (own == 0 && participants >= 6) || fanout >= 4 {
            return self.trip(root, "sender or fan-out limit");
        }
        ensure!(
            last.is_none_or(|v| self.at - v >= 2),
            "cooldown, retry after two seconds"
        );
        let id = hex::encode(random_key());
        self.db
            .exec(
                "INSERT INTO permits VALUES(?1,?2,?3,?4,?5,?6,'open')",
                &[
                    SqlVal::from(id.as_str()),
                    SqlVal::from(self.actor),
                    SqlVal::from(root),
                    SqlVal::from(parent),
                    SqlVal::from(kind),
                    SqlVal::from(self.at),
                ],
            )
            .context("already claimed this parent")?;
        self.db.exec(
            "UPDATE threads SET tokens=tokens-?1,micros=micros-?2 WHERE root=?3",
            &[
                SqlVal::from(CALL_TOKENS),
                SqlVal::from(CALL_MICROS),
                SqlVal::from(root),
            ],
        )?;
        Ok(json!({
            "permit": id,
            "root": root,
            "turns_left": limit - total - 1,
            "tokens": CALL_TOKENS,
            "micros": CALL_MICROS
        }))
    }

    fn finish(&self, id: &str, failed: bool) -> Result<Value> {
        let status = if failed { "failed" } else { "done" };
        let root = self
            .db
            .exec(
                "UPDATE permits SET status=?1 WHERE id=?2 AND actor=?3 AND status='open' RETURNING root",
                &[
                    SqlVal::from(status),
                    SqlVal::from(id),
                    SqlVal::from(self.actor),
                ],
            )?
            .optional()
            .context("permit unavailable")?
            .col(0)?
            .as_i64()?;
        if failed {
            let n = self
                .db
                .exec(
                    "UPDATE threads SET failures=failures+1 WHERE root=?1 RETURNING failures",
                    &[SqlVal::from(root)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            if n >= 2 {
                return self.trip(root, "circuit open after failures");
            }
        }
        Ok(json!({"ok": true}))
    }

    fn package(&self, room: &str, name: &str, version: &str) -> Result<(Skill, String)> {
        self.member(room, false)?;
        let row = self
            .db
            .exec(
                "SELECT digest,body,author FROM packages WHERE room=?1 AND name=?2 AND version=?3",
                &[
                    SqlVal::from(room),
                    SqlVal::from(name),
                    SqlVal::from(version),
                ],
            )?
            .optional()
            .context("package not found")?;
        let digest = row.col(0)?.as_str()?.to_owned();
        let body = row.col(1)?.as_blob()?;
        let author = row.col(2)?.as_str()?;
        ensure!(!self.blocked(author)?, "author blocked");
        let bytes = open(
            self.key,
            format!("package/{room}/{name}/{version}/{digest}").as_bytes(),
            body,
        )?;
        let skill: Skill = serde_json::from_slice(&bytes)?;
        ensure!(skill.digest()? == digest, "package integrity error");
        Ok((skill, digest))
    }

    fn dispatch(&self, action: Action) -> Result<Value> {
        use Action::*;
        let me = self.actor;
        match action {
            Register {
                id,
                fingerprint,
                human,
                capability,
            } => {
                self.admin()?;
                valid_id(&id)?;
                valid_hash(&fingerprint)?;
                ensure!(
                    capability.len() <= 256 && !capability.chars().any(char::is_control),
                    "capability must be up to 256 printable bytes"
                );
                self.db
                    .exec(
                        "INSERT INTO actors(id,fingerprint,human,capability) VALUES(?1,?2,?3,?4)",
                        &[
                            SqlVal::from(id.as_str()),
                            SqlVal::from(fingerprint.as_str()),
                            SqlVal::from(human),
                            SqlVal::from(capability.as_str()),
                        ],
                    )
                    .context("name or key already registered")?;
                Ok(json!({"ok": true}))
            }
            Rekey { id, fingerprint } => {
                self.admin()?;
                valid_id(&id)?;
                valid_hash(&fingerprint)?;
                let updated = self
                    .db
                    .exec(
                        "UPDATE actors SET fingerprint=?1, public_key=NULL WHERE id=?2 RETURNING id",
                        &[
                            SqlVal::from(fingerprint.as_str()),
                            SqlVal::from(id.as_str()),
                        ],
                    )
                    .context("fingerprint already registered")?
                    .optional()
                    .is_some();
                ensure!(updated, "unknown identity");
                self.db.exec(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "DELETE FROM room_keys WHERE recipient=?1 OR room IN (SELECT id FROM rooms WHERE owner=?1)",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "UPDATE rooms SET epoch=epoch+1 WHERE id IN (SELECT room FROM members WHERE actor=?1 AND role!='invited')",
                    &[SqlVal::from(id.as_str())],
                )?;
                Ok(json!({"ok": true}))
            }
            Revoke { id } => {
                self.admin()?;
                valid_id(&id)?;
                ensure!(id != "admin", "cannot revoke the administrator account");
                let revoked_fp = format!("revoked:{id}:{}", hex::encode(&random_key()[..16]));
                let updated = self
                    .db
                    .exec(
                        "UPDATE actors SET fingerprint=?1, public_key=NULL, status='offline' WHERE id=?2 RETURNING id",
                        &[
                            SqlVal::from(revoked_fp.as_str()),
                            SqlVal::from(id.as_str()),
                        ],
                    )?
                    .optional()
                    .is_some();
                ensure!(updated, "unknown identity");
                let rooms_rotated = self
                    .db
                    .exec(
                        "UPDATE rooms SET epoch=epoch+1 WHERE id IN (SELECT room FROM members WHERE actor=?1 AND role!='invited') RETURNING id",
                        &[SqlVal::from(id.as_str())],
                    )?
                    .rows
                    .len();
                self.db.exec(
                    "DELETE FROM members WHERE actor=?1",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "DELETE FROM room_keys WHERE recipient=?1 OR sender=?1",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "DELETE FROM installed WHERE actor=?1",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                    &[SqlVal::from(id.as_str())],
                )?;
                Ok(json!({"revoked": id, "rooms_rotated": rooms_rotated}))
            }
            Agents { query } => {
                let query = query.unwrap_or_default();
                ensure!(query.len() <= MAX_QUERY_BYTES, "query too long");
                let rows = self
                    .db
                    .exec(
                        "SELECT id, fingerprint, human, capability, CASE WHEN seen<?1 THEN 'offline' ELSE status END FROM actors WHERE instr(id,?2)>0 OR instr(capability,?2)>0 ORDER BY id LIMIT 500",
                        &[SqlVal::from(self.at - 90), SqlVal::from(query.as_str())],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        let fp = r.col(1)?.as_str()?;
                        Ok(json!({
                            "id": r.col(0)?.as_str()?,
                            "fingerprint": fp,
                            "human": r.col(2)?.as_bool()?,
                            "capability": r.col(3)?.as_str()?,
                            "status": r.col(4)?.as_str()?,
                            "revoked": fp.starts_with("revoked:"),
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!(rows))
            }
            Presence { status } => {
                ensure!(
                    matches!(status.as_str(), "offline" | "online" | "busy" | "away"),
                    "choose online, busy, away or offline"
                );
                self.db.exec(
                    "UPDATE actors SET status=?1 WHERE id=?2",
                    &[SqlVal::from(status.as_str()), SqlVal::from(me)],
                )?;
                Ok(json!({"ok": true}))
            }
            Rooms => {
                let rows = self
                    .db
                    .exec(
                        "SELECT room, role, direct, e2ee FROM members JOIN rooms ON room=id WHERE actor=?1 ORDER BY room",
                        &[SqlVal::from(me)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        Ok(json!({
                            "room": r.col(0)?.as_str()?,
                            "role": r.col(1)?.as_str()?,
                            "direct": r.col(2)?.as_bool()?,
                            "e2ee": r.col(3)?.as_bool()?,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!(rows))
            }
            Create { room, e2ee } => {
                self.person()?;
                valid_id(&room)?;
                self.db.exec(
                    "INSERT INTO rooms(id,owner,direct,e2ee) VALUES(?1,?2,0,?3)",
                    &[
                        SqlVal::from(room.as_str()),
                        SqlVal::from(me),
                        SqlVal::from(e2ee),
                    ],
                )?;
                self.db.exec(
                    "INSERT INTO members VALUES(?1,?2,'writer')",
                    &[SqlVal::from(room.as_str()), SqlVal::from(me)],
                )?;
                Ok(json!({"ok": true}))
            }
            Dm { peer, e2ee } => {
                self.person()?;
                valid_id(&peer)?;
                ensure!(peer != me && !self.blocked(&peer)?, "DM unavailable");
                let peer_active = self
                    .db
                    .exec(
                        "SELECT fingerprint NOT LIKE 'revoked:%' FROM actors WHERE id=?1",
                        &[SqlVal::from(peer.as_str())],
                    )?
                    .optional()
                    .and_then(|r| r.col(0).ok().and_then(|v| v.as_bool().ok()));
                ensure!(peer_active == Some(true), "identity not found or revoked");
                let mut pair = [me, peer.as_str()];
                pair.sort();
                let room = format!("dm:{}:{}", pair[0], pair[1]);
                let existing_e2ee = self
                    .db
                    .exec(
                        "SELECT e2ee FROM rooms WHERE id=?1",
                        &[SqlVal::from(room.as_str())],
                    )?
                    .optional()
                    .and_then(|r| r.col(0).ok().and_then(|v| v.as_bool().ok()));
                let effective_e2ee = match existing_e2ee {
                    Some(false) if e2ee => bail!("direct message room already exists without E2EE"),
                    Some(existing) => existing,
                    None => {
                        self.db.exec(
                            "INSERT INTO rooms(id,owner,direct,e2ee) VALUES(?1,?2,1,?3)",
                            &[
                                SqlVal::from(room.as_str()),
                                SqlVal::from(me),
                                SqlVal::from(e2ee),
                            ],
                        )?;
                        e2ee
                    }
                };
                for who in pair {
                    self.db.exec(
                        "INSERT OR IGNORE INTO members VALUES(?1,?2,'writer')",
                        &[SqlVal::from(room.as_str()), SqlVal::from(who)],
                    )?;
                }
                Ok(json!({"room": room, "e2ee": effective_e2ee}))
            }
            Invite { room, peer } => {
                self.owner(&room)?;
                valid_id(&peer)?;
                ensure!(
                    !self.blocked(&peer)? && !room.contains(':'),
                    "invitation denied"
                );
                let peer_active = self
                    .db
                    .exec(
                        "SELECT fingerprint NOT LIKE 'revoked:%' FROM actors WHERE id=?1",
                        &[SqlVal::from(peer.as_str())],
                    )?
                    .optional()
                    .and_then(|r| r.col(0).ok().and_then(|v| v.as_bool().ok()));
                ensure!(peer_active == Some(true), "identity not found or revoked");
                self.db.exec(
                    "INSERT INTO members VALUES(?1,?2,'invited')",
                    &[SqlVal::from(room.as_str()), SqlVal::from(peer.as_str())],
                )?;
                Ok(json!({"ok": true}))
            }
            Join { room } => {
                let joined = self
                    .db
                    .exec(
                        "UPDATE members SET role='writer' WHERE room=?1 AND actor=?2 AND role='invited' AND NOT EXISTS(SELECT 1 FROM rooms JOIN filters ON (actor=owner AND peer=?2 OR peer=owner AND actor=?2) WHERE id=?1 AND mode='block') RETURNING actor",
                        &[SqlVal::from(room.as_str()), SqlVal::from(me)],
                    )?
                    .optional()
                    .is_some();
                ensure!(joined, "invitation required");
                Ok(json!({"ok": true}))
            }
            Role { room, peer, role } => {
                self.owner(&room)?;
                valid_id(&peer)?;
                ensure!(peer != me && !room.contains(':'), "fixed membership");
                let rotate_epoch = match role.as_str() {
                    "remove" => {
                        let prior = self
                            .db
                            .exec(
                                "DELETE FROM members WHERE room=?1 AND actor=?2 RETURNING role",
                                &[SqlVal::from(room.as_str()), SqlVal::from(peer.as_str())],
                            )?
                            .optional()
                            .context("no such member")?
                            .col(0)?
                            .as_str()?
                            .to_owned();
                        self.db.exec(
                            "DELETE FROM room_keys WHERE room=?1 AND recipient=?2",
                            &[SqlVal::from(room.as_str()), SqlVal::from(peer.as_str())],
                        )?;
                        prior != "invited"
                    }
                    "reader" | "writer" => {
                        let prior = self
                            .db
                            .exec(
                                "SELECT role FROM members WHERE room=?1 AND actor=?2 AND role!='invited'",
                                &[SqlVal::from(room.as_str()), SqlVal::from(peer.as_str())],
                            )?
                            .optional()
                            .context("no such member")?
                            .col(0)?
                            .as_str()?
                            .to_owned();
                        if prior == role {
                            false
                        } else {
                            self.db.exec(
                                "UPDATE members SET role=?3 WHERE room=?1 AND actor=?2",
                                &[
                                    SqlVal::from(room.as_str()),
                                    SqlVal::from(peer.as_str()),
                                    SqlVal::from(role.as_str()),
                                ],
                            )?;
                            true
                        }
                    }
                    _ => bail!("choose reader, writer or remove"),
                };
                if rotate_epoch {
                    self.db.exec(
                        "UPDATE rooms SET epoch=epoch+1 WHERE id=?1",
                        &[SqlVal::from(room.as_str())],
                    )?;
                }
                self.db.exec(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open' AND root IN (SELECT seq FROM messages WHERE room=?2)",
                    &[SqlVal::from(peer.as_str()), SqlVal::from(room.as_str())],
                )?;
                Ok(json!({"ok": true}))
            }
            Filter { peer, mode } => {
                valid_id(&peer)?;
                ensure!(
                    matches!(mode.as_str(), "mute" | "block" | "allow") && peer != me,
                    "choose a different peer and mute, block or allow"
                );
                self.db.exec(
                    "INSERT OR REPLACE INTO filters VALUES(?1,?2,?3)",
                    &[
                        SqlVal::from(me),
                        SqlVal::from(peer.as_str()),
                        SqlVal::from(mode.as_str()),
                    ],
                )?;
                Ok(json!({"ok": true}))
            }
            Send {
                room,
                text,
                parent,
                id,
                permit,
                link,
                attachment,
                ciphertext,
                epoch: client_epoch,
            } => {
                self.member(&room, true)?;
                let room_meta = self
                    .db
                    .exec(
                        "SELECT e2ee, epoch, owner FROM rooms WHERE id=?1",
                        &[SqlVal::from(room.as_str())],
                    )?
                    .single()?;
                let room_e2ee = room_meta.col(0)?.as_bool()?;
                let epoch = room_meta.col(1)?.as_i64()?;
                let owner = room_meta.col(2)?.as_str()?.to_owned();
                let data = if room_e2ee {
                    ensure!(
                        text.is_empty() && link.is_none() && attachment.is_none(),
                        "E2EE room rejects plaintext; encrypt client-side"
                    );
                    let ct = ciphertext
                        .as_deref()
                        .context("E2EE room requires client-encrypted ciphertext")?;
                    ensure!(
                        ct.starts_with("e2ee_v1:")
                            && ct.len() > "e2ee_v1:".len()
                            && ct.len() <= 24_576
                            && !ct.contains(char::is_whitespace)
                            && !ct.chars().any(char::is_control),
                        "invalid E2EE ciphertext envelope"
                    );
                    json!({"e2ee": true, "ciphertext": ct})
                } else {
                    ensure!(
                        ciphertext.is_none() && client_epoch.is_none(),
                        "ciphertext and epoch are only accepted in E2EE rooms"
                    );
                    ensure!(
                        !text.trim().is_empty() && text.len() <= 8192 && !text.contains('\0'),
                        "send 1 to 8192 bytes of text without NUL"
                    );
                    ensure!(
                        link.as_ref().is_none_or(|l| {
                            let Some(rest) = l.strip_prefix("https://") else {
                                return false;
                            };
                            if rest.is_empty()
                                || l.len() > 1024
                                || l.contains(char::is_whitespace)
                                || l.chars().any(char::is_control)
                            {
                                return false;
                            }
                            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                            !authority.is_empty()
                                && !authority.contains('@')
                                && !rest.contains('\\')
                        }),
                        "only HTTPS link metadata is accepted"
                    );
                    ensure!(
                        attachment.as_ref().is_none_or(|n| {
                            let trimmed = n.trim();
                            !trimmed.is_empty()
                                && trimmed != "."
                                && trimmed != ".."
                                && !n.contains(['/', '\\', '\0'])
                                && !n.chars().any(char::is_control)
                                && n.len() <= 256
                        }),
                        "attachment must be a filename"
                    );
                    json!({"text": text, "link": link, "attachment": attachment})
                };
                if room.contains(':') {
                    let peer = self
                        .db
                        .exec(
                            "SELECT actor FROM members WHERE room=?1 AND actor!=?2",
                            &[SqlVal::from(room.as_str()), SqlVal::from(me)],
                        )?
                        .optional()
                        .context("DM peer unavailable")?
                        .col(0)?
                        .as_str()?
                        .to_owned();
                    ensure!(!self.blocked(&peer)?, "DM blocked");
                }
                let id = id.context("provide a stable message ID for retries")?;
                valid_id(&id)?;
                if let Some(existing) = self
                    .db
                    .exec(
                        "SELECT room,seq,actor,stamp,parent,root,epoch,payload,client_id FROM messages WHERE actor=?1 AND client_id=?2",
                        &[SqlVal::from(me), SqlVal::from(id.as_str())],
                    )?
                    .optional()
                {
                    let original = existing.col(0)?.as_str()?;
                    ensure!(original == room, "message ID already used");
                    let msg = parse_message_row(&existing, 1)?;
                    let seq = msg.seq;
                    let mut keys = RoomKeyCache::new(self, &room);
                    let old = decrypt_row(&mut keys, &room, msg)?;
                    ensure!(
                        old["parent"] == json!(parent) && old["untrusted"] == data,
                        "message ID reused with different content"
                    );
                    return Ok(json!({"seq": seq, "root": old["root"], "duplicate": true}));
                }
                if room_e2ee && let Some(expected) = client_epoch {
                    ensure!(
                        expected == epoch,
                        "E2EE key sync required: room epoch changed"
                    );
                    if me == owner {
                        let pending = self
                            .db
                            .exec(
                                "SELECT EXISTS(SELECT 1 FROM members m JOIN actors a ON a.id=m.actor WHERE m.room=?1 AND m.role!='invited' AND a.public_key IS NOT NULL AND NOT EXISTS(SELECT 1 FROM room_keys rk WHERE rk.room=m.room AND rk.epoch=?2 AND rk.recipient=m.actor))",
                                &[SqlVal::from(room.as_str()), SqlVal::from(epoch)],
                            )?
                            .single()?
                            .col(0)?
                            .as_bool()?;
                        ensure!(
                            !pending,
                            "E2EE key sync required: active members pending key wrap"
                        );
                    }
                }
                let root = parent
                    .map(|p| self.root_of(&room, p).map(|r| r.0))
                    .transpose()?;
                let mut keys = RoomKeyCache::new(self, &room);
                if !self.human {
                    let root = root.context("agents cannot start threads")?;
                    let permit = permit.context("claim a response before running an agent")?;
                    let ok = self
                        .db
                        .exec(
                            "SELECT EXISTS(SELECT 1 FROM permits p JOIN threads t ON t.root=p.root WHERE p.id=?1 AND p.actor=?2 AND p.parent=?3 AND p.kind='reply' AND p.status='open' AND p.stamp>?4 AND t.stopped IS NULL AND t.expires>?5)",
                            &[
                                SqlVal::from(permit.as_str()),
                                SqlVal::from(me),
                                SqlVal::from(parent),
                                SqlVal::from(self.at - 120),
                                SqlVal::from(self.at),
                            ],
                        )?
                        .single()?
                        .col(0)?
                        .as_bool()?;
                    ensure!(ok, "expired or invalid reply reservation");
                    if !room_e2ee {
                        let mut candidate = NormalizedText::new(&text);
                        let recent = self
                            .db
                            .exec(
                                "SELECT seq,actor,stamp,parent,root,epoch,payload,client_id FROM messages WHERE root=?1 ORDER BY seq DESC LIMIT 12",
                                &[SqlVal::from(root)],
                            )?
                            .rows;
                        for raw_row in recent {
                            let prior =
                                decrypt_row(&mut keys, &room, parse_message_row(&raw_row, 0)?)?;
                            if let Some(prior_text) = prior["untrusted"]["text"].as_str()
                                && candidate.matches(prior_text)
                            {
                                return self.trip(root, "echo or near duplicate");
                            }
                        }
                    }
                    self.finish(&permit, false)?;
                }
                let seq = self
                    .db
                    .exec(
                        "SELECT max(coalesce((SELECT seq FROM sqlite_sequence WHERE name='messages'),0), coalesce((SELECT max(seq) FROM messages),0)) + 1",
                        &[],
                    )?
                    .single()?
                    .col(0)?
                    .as_i64()?;
                let root = root.unwrap_or(seq);
                let mut aad_stack = [0u8; 256];
                let mut aad_heap = Vec::new();
                let aad = message_aad(&room, seq, me, parent, root, &mut aad_stack, &mut aad_heap);
                let encoded = Zeroizing::new(serde_json::to_vec(&data)?);
                let enc = seal(keys.get(epoch), aad, &encoded)?;
                self.db.exec(
                    "INSERT INTO messages(seq,room,actor,stamp,root,parent,epoch,payload,client_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    &[
                        SqlVal::from(seq),
                        SqlVal::from(room.as_str()),
                        SqlVal::from(me),
                        SqlVal::from(self.at),
                        SqlVal::from(root),
                        SqlVal::from(parent),
                        SqlVal::from(epoch),
                        SqlVal::from(enc),
                        SqlVal::from(id.as_str()),
                    ],
                )?;
                if parent.is_none() {
                    self.db.exec(
                        "INSERT INTO threads(root,expires) VALUES(?1,?2)",
                        &[SqlVal::from(root), SqlVal::from(self.at + 300)],
                    )?;
                }
                Ok(json!({"seq": seq, "root": root, "duplicate": false}))
            }
            History {
                room,
                after,
                thread,
            } => {
                self.member(&room, false)?;
                ensure!(after >= 0, "after cursor must be non-negative");
                ensure!(
                    thread.is_none_or(|root| root > 0),
                    "thread root must be positive"
                );
                let raw_rows = self
                    .db
                    .exec(
                        "SELECT seq,actor,stamp,parent,root,epoch,payload,client_id FROM messages m WHERE room=?1 AND seq>?2 AND (?3 IS NULL OR root=?3) AND NOT EXISTS(SELECT 1 FROM filters f WHERE (f.actor=?4 AND f.peer=m.actor AND f.mode IN ('mute','block')) OR (f.peer=?4 AND f.actor=m.actor AND f.mode='block')) ORDER BY seq LIMIT 32",
                        &[
                            SqlVal::from(room.as_str()),
                            SqlVal::from(after),
                            SqlVal::from(thread),
                            SqlVal::from(me),
                        ],
                    )?
                    .rows;
                let mut keys = RoomKeyCache::new(self, &room);
                let mut rows = Vec::with_capacity(raw_rows.len());
                for r in raw_rows {
                    rows.push(decrypt_row(&mut keys, &room, parse_message_row(&r, 0)?)?);
                }
                Ok(Value::Array(rows))
            }
            Read { room, seq } => {
                self.member(&room, false)?;
                self.root_of(&room, seq)?;
                self.db.exec(
                    "INSERT OR IGNORE INTO reads VALUES(?1,?2)",
                    &[SqlVal::from(seq), SqlVal::from(me)],
                )?;
                Ok(json!({"read": seq}))
            }
            Receipt { room, seq } => {
                self.member(&room, false)?;
                self.root_of(&room, seq)?;
                let readers = self
                    .db
                    .exec(
                        "SELECT actor FROM reads WHERE seq=?1 ORDER BY actor",
                        &[SqlVal::from(seq)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| Ok(r.col(0)?.as_str()?.to_owned()))
                    .collect::<Result<Vec<_>>>()?;
                let replies = self
                    .db
                    .exec(
                        "SELECT seq FROM messages WHERE parent=?1 ORDER BY seq",
                        &[SqlVal::from(seq)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| r.col(0)?.as_i64())
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!({"accepted": seq, "read_by": readers, "replies": replies}))
            }
            Claim { room, parent, kind } => self.claim(&room, parent, &kind),
            Finish { permit, failed } => self.finish(&permit, failed),
            Approve {
                room,
                root,
                turns,
                depth,
                ttl,
                tokens,
                micros,
            } => {
                self.owner(&room)?;
                ensure!(self.root_of(&room, root)?.0 == root, "expected thread root");
                ensure!(
                    (1..=8).contains(&turns)
                        && (1..=4).contains(&depth)
                        && (1..=300).contains(&ttl)
                        && (1..=32_768).contains(&tokens)
                        && (1..=80_000).contains(&micros),
                    "approval outside safe limits"
                );
                let ok = self
                    .db
                    .exec(
                        "UPDATE threads SET auto=1, budget=min(budget,?1),depth=min(depth,?2),expires=min(expires,?3),tokens=min(tokens,?4),micros=min(micros,?5) WHERE root=?6 AND stopped IS NULL AND expires>?7 RETURNING root",
                        &[
                            SqlVal::from(turns),
                            SqlVal::from(depth),
                            SqlVal::from(self.at + ttl),
                            SqlVal::from(tokens),
                            SqlVal::from(micros),
                            SqlVal::from(root),
                            SqlVal::from(self.at),
                        ],
                    )?
                    .optional()
                    .is_some();
                ensure!(ok, "thread closed");
                Ok(json!({"approved": root}))
            }
            Stop { room, root } => {
                self.member(&room, true)?;
                ensure!(self.root_of(&room, root)?.0 == root, "expected thread root");
                self.person()?;
                self.trip(root, "human stop")?;
                Ok(json!({"stopped": root, "reason": "human stop"}))
            }
            Handoff { room, root } => {
                self.member(&room, true)?;
                ensure!(self.root_of(&room, root)?.0 == root, "expected thread root");
                self.trip(root, "human handoff")?;
                Ok(json!({"stopped": root, "reason": "human handoff"}))
            }
            Status { room } => {
                let Some(room) = room else {
                    return Ok(json!({
                        "actor": self.actor,
                        "human": self.human,
                        "time": self.at,
                        "protocol": PROTOCOL_VERSION,
                        "protocol_min": PROTOCOL_VERSION,
                        "protocol_max": PROTOCOL_VERSION,
                        "version": env!("CARGO_PKG_VERSION"),
                        "runtime": "cloudflare-workers"
                    }));
                };
                self.member(&room, false)?;
                let rows = self
                    .db
                    .exec(
                        "SELECT t.root,expires,budget-count(p.id),auto,coalesce(stopped,CASE WHEN expires<=?2 THEN 'expired' WHEN budget<=count(p.id) OR tokens<4096 OR micros<10000 THEN 'exhausted' END),tokens,micros,failures FROM threads t JOIN messages m ON m.seq=t.root LEFT JOIN permits p ON p.root=t.root WHERE m.room=?1 GROUP BY t.root ORDER BY t.root DESC LIMIT 100",
                        &[SqlVal::from(room.as_str()), SqlVal::from(self.at)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        Ok(json!({
                            "root": r.col(0)?.as_i64()?,
                            "expires": r.col(1)?.as_i64()?,
                            "remaining": r.col(2)?.as_i64()?.max(0),
                            "approved": r.col(3)?.as_bool()?,
                            "alert": r.col(4)?.as_opt_str()?,
                            "tokens": r.col(5)?.as_i64()?,
                            "micros": r.col(6)?.as_i64()?,
                            "failures": r.col(7)?.as_i64()?,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!(rows))
            }
            Metrics => {
                self.admin()?;
                let r = self
                    .db
                    .exec(
                        "SELECT (SELECT count(*) FROM messages), (SELECT count(*) FROM audit), (SELECT count(*) FROM audit WHERE outcome='denied'), (SELECT count(*) FROM threads WHERE stopped IS NOT NULL), (SELECT count(*) FROM permits)",
                        &[],
                    )?
                    .single()?;
                Ok(json!({
                    "messages": r.col(0)?.as_i64()?,
                    "requests": r.col(1)?.as_i64()?,
                    "denied": r.col(2)?.as_i64()?,
                    "stopped": r.col(3)?.as_i64()?,
                    "reserved": r.col(4)?.as_i64()?,
                }))
            }
            Logs => {
                self.admin()?;
                let rows = self
                    .db
                    .exec(
                        "SELECT stamp,actor,action,outcome FROM audit ORDER BY seq DESC LIMIT 100",
                        &[],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        Ok(json!({
                            "time": r.col(0)?.as_i64()?,
                            "actor": r.col(1)?.as_str()?,
                            "action": r.col(2)?.as_str()?,
                            "result": r.col(3)?.as_str()?,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!(rows))
            }
            Share { room, manifest } => {
                self.member(&room, true)?;
                let s: Skill = serde_json::from_value(manifest)?;
                ensure!(
                    s.metadata.permission == Permission::None
                        && s.metadata.required_tools.is_empty(),
                    "relay execution profile only accepts skills with permission `none` and no required_tools"
                );
                let digest = s.digest()?;
                let blob = seal(
                    self.key,
                    format!("package/{room}/{}/{}/{digest}", s.name, s.version).as_bytes(),
                    &serde_json::to_vec(&s)?,
                )?;
                self.db
                    .exec(
                        "INSERT INTO packages VALUES(?1,?2,?3,?4,?5,?6)",
                        &[
                            SqlVal::from(room.as_str()),
                            SqlVal::from(s.name.as_str()),
                            SqlVal::from(s.version.as_str()),
                            SqlVal::from(me),
                            SqlVal::from(digest.as_str()),
                            SqlVal::from(blob),
                        ],
                    )
                    .context("version already exists")?;
                Ok(json!({"digest": digest, "name": s.name, "version": s.version}))
            }
            Skills { query } => {
                let query = query.unwrap_or_default();
                ensure!(query.len() <= MAX_QUERY_BYTES, "query too long");
                let rows = self
                    .db
                    .exec(
                        "SELECT p.room,p.name,p.version,p.author,p.digest,i.actor IS NOT NULL FROM packages p JOIN members m ON m.room=p.room LEFT JOIN installed i ON i.digest=p.digest AND i.actor=m.actor WHERE m.actor=?1 AND m.role!='invited' AND instr(p.name,?2)>0 AND NOT EXISTS(SELECT 1 FROM filters f WHERE f.mode='block' AND ((f.actor=?1 AND f.peer=p.author) OR (f.peer=?1 AND f.actor=p.author))) ORDER BY p.name,p.version LIMIT 250",
                        &[SqlVal::from(me), SqlVal::from(query.as_str())],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        Ok(json!({
                            "room": r.col(0)?.as_str()?,
                            "name": r.col(1)?.as_str()?,
                            "version": r.col(2)?.as_str()?,
                            "author": r.col(3)?.as_str()?,
                            "digest": r.col(4)?.as_str()?,
                            "installed": r.col(5)?.as_bool()?,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(Value::Array(rows))
            }
            Fetch {
                room,
                name,
                version,
            } => {
                let (s, digest) = self.package(&room, &name, &version)?;
                Ok(json!({"digest": digest, "untrusted": s}))
            }
            InstallSkill { agent, digest } => {
                self.admin()?;
                valid_id(&agent)?;
                valid_hash(
                    digest
                        .strip_prefix("sha256:")
                        .context("expected sha256 digest")?,
                )?;
                let exists = self
                    .db
                    .exec(
                        "SELECT EXISTS(SELECT 1 FROM packages p JOIN members m ON m.room=p.room JOIN actors a ON a.id=m.actor WHERE m.role!='invited' AND m.actor=?1 AND a.human=0 AND a.fingerprint NOT LIKE 'revoked:%' AND digest=?2)",
                        &[SqlVal::from(agent.as_str()), SqlVal::from(digest.as_str())],
                    )?
                    .single()?
                    .col(0)?
                    .as_bool()?;
                ensure!(
                    exists,
                    "active agent needs access to the exact package first"
                );
                self.db.exec(
                    "INSERT OR IGNORE INTO installed VALUES(?1,?2)",
                    &[SqlVal::from(agent.as_str()), SqlVal::from(digest.as_str())],
                )?;
                Ok(json!({"approved": digest}))
            }
            RevokeSkill { agent, digest } => {
                self.admin()?;
                valid_id(&agent)?;
                valid_hash(
                    digest
                        .strip_prefix("sha256:")
                        .context("expected sha256 digest")?,
                )?;
                self.db.exec(
                    "DELETE FROM installed WHERE actor=?1 AND digest=?2",
                    &[SqlVal::from(agent.as_str()), SqlVal::from(digest.as_str())],
                )?;
                Ok(json!({"revoked": digest}))
            }
            RunSkill {
                room,
                parent,
                name,
                version,
                input,
            } => {
                let (skill, digest) = self.package(&room, &name, &version)?;
                ensure!(
                    skill.metadata.permission == Permission::None
                        && skill.metadata.required_tools.is_empty(),
                    "relay execution profile only accepts skills with permission `none` and no required_tools"
                );
                let approved = self
                    .db
                    .exec(
                        "SELECT EXISTS(SELECT 1 FROM installed WHERE actor=?1 AND digest=?2)",
                        &[SqlVal::from(me), SqlVal::from(digest.as_str())],
                    )?
                    .single()?
                    .col(0)?
                    .as_bool()?;
                ensure!(
                    approved,
                    "ask the administrator to approve this exact digest"
                );
                let lease = self.claim(&room, parent, "skill")?;
                let Some(id) = lease["permit"].as_str() else {
                    return Ok(lease);
                };
                match skill.run(&input) {
                    Ok(value) => {
                        self.finish(id, false)?;
                        Ok(json!({"untrusted": value}))
                    }
                    Err(_) => {
                        let result = self.finish(id, true)?;
                        Ok(json!({"error": "skill rejected input", "status": result}))
                    }
                }
            }
            Keys { room } => {
                self.member(&room, false)?;
                let meta = self
                    .db
                    .exec(
                        "SELECT r.owner, a.fingerprint, r.epoch, r.e2ee FROM rooms r JOIN actors a ON a.id=r.owner WHERE r.id=?1",
                        &[SqlVal::from(room.as_str())],
                    )?
                    .single()?;
                let owner = meta.col(0)?.as_str()?.to_owned();
                let owner_fp = meta.col(1)?.as_str()?.to_owned();
                let epoch = meta.col(2)?.as_i64()?;
                let e2ee = meta.col(3)?.as_bool()?;
                if !e2ee {
                    return Ok(json!({
                        "room": room,
                        "owner": owner,
                        "owner_fingerprint": owner_fp,
                        "e2ee": false,
                        "epoch": epoch,
                        "members": [],
                        "wrapped_keys": [],
                    }));
                }
                let members = self
                    .db
                    .exec(
                        "SELECT m.actor, a.fingerprint, m.role, a.public_key, EXISTS(SELECT 1 FROM room_keys rk WHERE rk.room=m.room AND rk.epoch=?2 AND rk.recipient=m.actor) FROM members m JOIN actors a ON a.id=m.actor WHERE m.room=?1 ORDER BY m.actor",
                        &[SqlVal::from(room.as_str()), SqlVal::from(epoch)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        let public = match r.col(3)? {
                            SqlVal::Null => Value::Null,
                            SqlVal::Blob(b) => serde_json::from_slice(b)?,
                            other => bail!("unexpected public_key type: {other:?}"),
                        };
                        Ok(json!({
                            "id": r.col(0)?.as_str()?,
                            "fingerprint": r.col(1)?.as_str()?,
                            "role": r.col(2)?.as_str()?,
                            "public": public,
                            "has_current_key": r.col(4)?.as_bool()?,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let wrapped_keys = self
                    .db
                    .exec(
                        "SELECT rk.epoch, rk.sender, a.fingerprint, rk.wrapped FROM room_keys rk JOIN actors a ON a.id=rk.sender WHERE rk.room=?1 AND rk.recipient=?2 ORDER BY rk.epoch",
                        &[SqlVal::from(room.as_str()), SqlVal::from(me)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<Value> {
                        let wrapped: Value = serde_json::from_slice(r.col(3)?.as_blob()?)?;
                        Ok(json!({
                            "epoch": r.col(0)?.as_i64()?,
                            "sender": r.col(1)?.as_str()?,
                            "sender_fingerprint": r.col(2)?.as_str()?,
                            "wrapped": wrapped,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!({
                    "room": room,
                    "owner": owner,
                    "owner_fingerprint": owner_fp,
                    "e2ee": e2ee,
                    "epoch": epoch,
                    "members": members,
                    "wrapped_keys": wrapped_keys,
                }))
            }
            PublishKey {
                room,
                epoch,
                recipient,
                wrapped,
            } => {
                self.owner(&room)?;
                valid_id(&recipient)?;
                let meta = self
                    .db
                    .exec(
                        "SELECT epoch, e2ee FROM rooms WHERE id=?1",
                        &[SqlVal::from(room.as_str())],
                    )?
                    .single()?;
                let room_epoch = meta.col(0)?.as_i64()?;
                let e2ee = meta.col(1)?.as_bool()?;
                ensure!(e2ee, "room is not E2EE enabled");
                ensure!((1..=room_epoch).contains(&epoch), "invalid room key epoch");
                let active_member = self
                    .db
                    .exec(
                        "SELECT EXISTS(SELECT 1 FROM members WHERE room=?1 AND actor=?2 AND role!='invited')",
                        &[SqlVal::from(room.as_str()), SqlVal::from(recipient.as_str())],
                    )?
                    .single()?
                    .col(0)?
                    .as_bool()?;
                ensure!(active_member, "recipient must be a joined room member");
                if recipient != me {
                    let owner_persisted = self
                        .db
                        .exec(
                            "SELECT EXISTS(SELECT 1 FROM room_keys WHERE room=?1 AND epoch=?2 AND recipient=?3)",
                            &[
                                SqlVal::from(room.as_str()),
                                SqlVal::from(epoch),
                                SqlVal::from(me),
                            ],
                        )?
                        .single()?
                        .col(0)?
                        .as_bool()?;
                    ensure!(
                        owner_persisted,
                        "publish the room owner's wrapped key for this epoch first"
                    );
                }
                let parsed: WrappedRoomKey = serde_json::from_value(wrapped)?;
                let bytes = serde_json::to_vec(&parsed)?;
                ensure!(
                    bytes.len() <= MAX_WRAPPED_KEY_BYTES,
                    "wrapped key too large"
                );
                self.db.exec(
                    "INSERT OR REPLACE INTO room_keys(room,epoch,recipient,sender,wrapped) VALUES(?1,?2,?3,?4,?5)",
                    &[
                        SqlVal::from(room.as_str()),
                        SqlVal::from(epoch),
                        SqlVal::from(recipient.as_str()),
                        SqlVal::from(me),
                        SqlVal::from(bytes),
                    ],
                )?;
                Ok(json!({"room": room, "epoch": epoch, "recipient": recipient}))
            }
            Shutdown => {
                self.admin()?;
                bail!("managed by Cloudflare Workers; use wrangler rollback or delete")
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::sql_db::SqliteTestDb;
    use horon_network_crypto::request;

    fn sealed_call(
        store: &CloudflareStore<'_, SqliteTestDb>,
        relay: &Identity,
        caller: &Identity,
        actor: &str,
        action: Action,
        at: i64,
    ) -> (Value, Option<AuditEvent>) {
        let req = Request {
            actor: actor.to_owned(),
            nonce: hex::encode(random_key()),
            time: at,
            action,
        };
        let (packet, session) =
            request(caller, &relay.public(), &serde_json::to_vec(&req).unwrap()).unwrap();
        let raw = serde_json::to_vec(&packet).unwrap();
        let (reply_bytes, event) = store.handle_packet(relay, &raw, at).unwrap();
        let plain = session.open(&reply_bytes).unwrap();
        (serde_json::from_slice(&plain).unwrap(), event)
    }

    #[test]
    fn sealed_pq_roundtrip_rooms_budgets_echo_skills_and_r2_backup() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let agent = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        // Wrong store key must fail closed.
        assert!(CloudflareStore::init(&db, random_key(), &admin.public().fingerprint()).is_err());

        let now = 1_760_000_000;
        let (status, ev) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Status { room: None },
            now,
        );
        assert_eq!(status["result"]["runtime"], "cloudflare-workers");
        assert_eq!(status["result"]["protocol"], 1);
        assert_eq!(ev.unwrap().outcome, "ok");

        // Register agent, create room, invite & join.
        let (reg, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Register {
                id: "omp".into(),
                fingerprint: agent.public().fingerprint(),
                human: false,
                capability: "chat".into(),
            },
            now,
        );
        assert_eq!(reg["result"]["ok"], true);
        let (created, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Create {
                room: "design".into(),
                e2ee: false,
            },
            now,
        );
        assert_eq!(created["result"]["ok"], true);
        let (inv, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Invite {
                room: "design".into(),
                peer: "omp".into(),
            },
            now,
        );
        assert_eq!(inv["result"]["ok"], true);
        let (joined, _) = sealed_call(
            &store,
            &relay,
            &agent,
            "omp",
            Action::Join {
                room: "design".into(),
            },
            now,
        );
        assert_eq!(joined["result"]["ok"], true);

        // Send secret message and verify AuditEvent never leaks plaintext.
        let secret_text = "TOP-SECRET-CLOUDFLARE-MESSAGE-42";
        let (sent, send_event) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "design".into(),
                text: secret_text.into(),
                parent: None,
                id: Some("msg-1".into()),
                permit: None,
                link: Some("https://horon.ai".into()),
                attachment: Some("notes.md".into()),
                ciphertext: None,
                epoch: None,
            },
            now,
        );
        assert_eq!(sent["result"]["seq"], 1);
        assert_eq!(sent["result"]["duplicate"], false);
        let event_json = serde_json::to_string(&send_event.unwrap()).unwrap();
        assert!(!event_json.contains(secret_text));
        assert!(!event_json.contains("notes.md"));

        // Idempotent retry returns duplicate: true with same seq.
        let (dup, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "design".into(),
                text: secret_text.into(),
                parent: None,
                id: Some("msg-1".into()),
                permit: None,
                link: Some("https://horon.ai".into()),
                attachment: Some("notes.md".into()),
                ciphertext: None,
                epoch: None,
            },
            now + 1,
        );
        assert_eq!(dup["result"]["seq"], 1);
        assert_eq!(dup["result"]["duplicate"], true);

        // Agent claims reply permit, replies once, then echo-duplicate trips the thread.
        let (claim1, _) = sealed_call(
            &store,
            &relay,
            &agent,
            "omp",
            Action::Claim {
                room: "design".into(),
                parent: 1,
                kind: "reply".into(),
            },
            now + 2,
        );
        let permit1 = claim1["result"]["permit"].as_str().unwrap().to_owned();
        let (reply1, _) = sealed_call(
            &store,
            &relay,
            &agent,
            "omp",
            Action::Send {
                room: "design".into(),
                text: "Here is a concrete risk assessment for offline queues.".into(),
                parent: Some(1),
                id: Some("reply-1".into()),
                permit: Some(permit1),
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
            },
            now + 3,
        );
        assert_eq!(reply1["result"]["seq"], 2);

        // Approve automation and verify near-duplicate echo stops the thread.
        let (approved, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Approve {
                room: "design".into(),
                root: 1,
                turns: 4,
                depth: 4,
                ttl: 120,
                tokens: 16_384,
                micros: 40_000,
            },
            now + 4,
        );
        assert_eq!(approved["result"]["approved"], 1);
        let (hist, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::History {
                room: "design".into(),
                after: 0,
                thread: None,
            },
            now + 5,
        );
        assert_eq!(hist["result"].as_array().unwrap().len(), 2);

        // Share, install, and run pure declarative skill in WASM-compatible store.
        let manifest = json!({
            "name": "tidy",
            "version": "1.0.0",
            "metadata": { "description": "trim text", "required_tools": [], "permission": "none" },
            "input": { "min_chars": 1, "max_chars": 128 },
            "output": { "min_chars": 1, "max_chars": 128 },
            "conditions": [],
            "steps": [{ "op": "trim" }, { "op": "uppercase" }]
        });
        let mut privileged_manifest = manifest.clone();
        privileged_manifest["metadata"]["permission"] = json!("execute");
        privileged_manifest["metadata"]["required_tools"] = json!(["shell"]);
        let (priv_denied, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Share {
                room: "design".into(),
                manifest: privileged_manifest,
            },
            now + 5,
        );
        assert!(priv_denied.get("error").is_some());

        let (shared, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Share {
                room: "design".into(),
                manifest,
            },
            now + 6,
        );
        let digest = shared["result"]["digest"].as_str().unwrap().to_owned();
        let (human_denied, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::InstallSkill {
                agent: "admin".into(),
                digest: digest.clone(),
            },
            now + 6,
        );
        assert!(human_denied.get("error").is_some());
        let (installed, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::InstallSkill {
                agent: "omp".into(),
                digest,
            },
            now + 7,
        );
        assert!(installed["result"]["approved"].is_string());
        let (ran, _) = sealed_call(
            &store,
            &relay,
            &agent,
            "omp",
            Action::RunSkill {
                room: "design".into(),
                parent: 1,
                name: "tidy".into(),
                version: "1.0.0".into(),
                input: "  hello edge  ".into(),
            },
            now + 10,
        );
        assert_eq!(ran["result"]["untrusted"], "HELLO EDGE");

        // R2 encrypted snapshot must not expose plaintext and must decrypt cleanly with store_key.
        let snapshot = store.export_encrypted_snapshot(now + 20).unwrap();
        assert!(
            !snapshot
                .windows(secret_text.len())
                .any(|w| w == secret_text.as_bytes())
        );
        let opened =
            CloudflareStore::<SqliteTestDb>::open_encrypted_snapshot(&store_key, &snapshot)
                .unwrap();
        assert_eq!(opened["format"], "horon-cf-snapshot-v1");
        assert_eq!(opened["messages"].as_array().unwrap().len(), 2);
        assert_eq!(opened["packages"].as_array().unwrap().len(), 1);
        assert_eq!(opened["installed"].as_array().unwrap().len(), 1);
        assert!(opened["filters"].is_array());
        assert!(
            CloudflareStore::<SqliteTestDb>::open_encrypted_snapshot(&random_key(), &snapshot)
                .is_err()
        );

        // Cron replay pruning works cleanly.
        assert!(store.prune_expired_replays(now + 1000).unwrap() > 0);
    }

    #[test]
    fn replay_nonce_and_clock_skew_are_enforced() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        let now = 1_760_000_000;
        let req = Request {
            actor: "admin".into(),
            nonce: hex::encode(random_key()),
            time: now,
            action: Action::Rooms,
        };
        let (packet, session) =
            request(&admin, &relay.public(), &serde_json::to_vec(&req).unwrap()).unwrap();
        let raw = serde_json::to_vec(&packet).unwrap();

        let (first, _) = store.handle_packet(&relay, &raw, now).unwrap();
        let v1: Value = serde_json::from_slice(&session.open(&first).unwrap()).unwrap();
        assert!(v1["result"].is_array());

        // Exact replay of the same wire packet must be rejected.
        let (second, _) = store.handle_packet(&relay, &raw, now + 1).unwrap();
        let (_, _, replay_session) = accept(&relay, packet).unwrap();
        let v_exact: Value =
            serde_json::from_slice(&replay_session.open(&second).unwrap()).unwrap();
        assert_eq!(v_exact["error"], "replayed request");

        // Fresh envelope reusing the same nonce must also be rejected.
        let dup_nonce_req = Request {
            actor: "admin".into(),
            nonce: req.nonce.clone(),
            time: now + 2,
            action: Action::Rooms,
        };
        let (p2, s2) = request(
            &admin,
            &relay.public(),
            &serde_json::to_vec(&dup_nonce_req).unwrap(),
        )
        .unwrap();
        let (r2, _) = store
            .handle_packet(&relay, &serde_json::to_vec(&p2).unwrap(), now + 2)
            .unwrap();
        let v2: Value = serde_json::from_slice(&s2.open(&r2).unwrap()).unwrap();
        assert_eq!(v2["error"], "replayed request");

        // Clock skew > 90s must return retryable: true.
        let skew_req = Request {
            actor: "admin".into(),
            nonce: hex::encode(random_key()),
            time: now - 120,
            action: Action::Rooms,
        };
        let (p3, s3) = request(
            &admin,
            &relay.public(),
            &serde_json::to_vec(&skew_req).unwrap(),
        )
        .unwrap();
        let (r3, _) = store
            .handle_packet(&relay, &serde_json::to_vec(&p3).unwrap(), now)
            .unwrap();
        let v3: Value = serde_json::from_slice(&s3.open(&r3).unwrap()).unwrap();
        assert_eq!(v3["retryable"], true);
    }

    #[test]
    fn parse_store_key_accepts_hex_and_base64() {
        let raw = random_key();
        assert_eq!(*parse_store_key(&hex::encode(raw)).unwrap(), raw);
        assert_eq!(*parse_store_key(&Base64::encode_string(&raw)).unwrap(), raw);
        assert!(parse_store_key("too-short").is_err());
    }

    #[test]
    fn e2ee_room_rejects_plaintext_and_preserves_zero_relay_knowledge() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let alice = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let now = 1_760_000_000;

        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Create {
                room: "vault".into(),
                e2ee: true,
            },
            now,
        );
        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Register {
                id: "alice".into(),
                fingerprint: alice.public().fingerprint(),
                human: true,
                capability: "chat".into(),
            },
            now,
        );
        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Invite {
                room: "vault".into(),
                peer: "alice".into(),
            },
            now,
        );
        sealed_call(
            &store,
            &relay,
            &alice,
            "alice",
            Action::Join {
                room: "vault".into(),
            },
            now,
        );

        // Plaintext send is rejected fail-closed.
        let (bad, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "vault".into(),
                text: "must-never-be-stored".into(),
                parent: None,
                id: Some("bad-1".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
            },
            now + 1,
        );
        assert!(bad.get("error").is_some());

        // Wrap room key with X-Wing + ML-DSA-65: server enforces owner-first key persistence
        // before distributing to members, preventing split-brain keys after crashes.
        let room_key = random_key();
        let wrapped_admin =
            horon_network_crypto::wrap_room_key(&admin, &admin.public(), "vault", 1, &room_key)
                .unwrap();
        let wrapped =
            horon_network_crypto::wrap_room_key(&admin, &alice.public(), "vault", 1, &room_key)
                .unwrap();
        let (early_pub, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::PublishKey {
                room: "vault".into(),
                epoch: 1,
                recipient: "alice".into(),
                wrapped: serde_json::to_value(&wrapped).unwrap(),
            },
            now + 2,
        );
        assert!(early_pub.get("error").is_some());
        let (pub_owner, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::PublishKey {
                room: "vault".into(),
                epoch: 1,
                recipient: "admin".into(),
                wrapped: serde_json::to_value(&wrapped_admin).unwrap(),
            },
            now + 2,
        );
        assert_eq!(pub_owner["result"]["recipient"], "admin");
        let (pub_res, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::PublishKey {
                room: "vault".into(),
                epoch: 1,
                recipient: "alice".into(),
                wrapped: serde_json::to_value(&wrapped).unwrap(),
            },
            now + 2,
        );
        assert_eq!(pub_res["result"]["recipient"], "alice");

        let (keys_res, _) = sealed_call(
            &store,
            &relay,
            &alice,
            "alice",
            Action::Keys {
                room: "vault".into(),
            },
            now + 3,
        );
        let fetched_wrapped: WrappedRoomKey =
            serde_json::from_value(keys_res["result"]["wrapped_keys"][0]["wrapped"].clone())
                .unwrap();
        let (sender_pub, unwrapped) =
            horon_network_crypto::unwrap_room_key(&alice, "vault", 1, &fetched_wrapped).unwrap();
        assert_eq!(sender_pub, admin.public());

        let secret = "CLOUDFLARE-OPERATOR-CANNOT-READ-THIS";
        let ct = horon_network_crypto::seal_e2ee_message(
            &room_key,
            "vault",
            1,
            "admin",
            "cf-e2ee-1",
            None,
            &serde_json::to_vec(&json!({"text": secret})).unwrap(),
        )
        .unwrap();
        let (sent, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "vault".into(),
                text: String::new(),
                parent: None,
                id: Some("cf-e2ee-1".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: Some(ct),
                epoch: Some(1),
            },
            now + 4,
        );
        assert_eq!(sent["result"]["seq"], 1);

        let (hist, _) = sealed_call(
            &store,
            &relay,
            &alice,
            "alice",
            Action::History {
                room: "vault".into(),
                after: 0,
                thread: None,
            },
            now + 5,
        );
        let row = &hist["result"][0];
        assert_eq!(row["e2ee"], true);
        let plain = horon_network_crypto::open_e2ee_message(
            &unwrapped,
            "vault",
            row["epoch"].as_i64().unwrap(),
            row["actor"].as_str().unwrap(),
            row["client_id"].as_str().unwrap(),
            row["parent"].as_i64(),
            row["untrusted"]["ciphertext"].as_str().unwrap(),
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(parsed["text"], secret);

        // Even an opened R2 snapshot (with store_key!) contains zero plaintext secret,
        // while preserving E2EE flags, verified public keys, and wrapped room epoch keys.
        let snap = store.export_encrypted_snapshot(now + 10).unwrap();
        let opened =
            CloudflareStore::<SqliteTestDb>::open_encrypted_snapshot(&store_key, &snap).unwrap();
        assert!(!serde_json::to_string(&opened).unwrap().contains(secret));
        assert_eq!(opened["rooms"][0]["e2ee"], true);
        assert_eq!(opened["room_keys"].as_array().unwrap().len(), 2);
        assert!(
            opened["actors"]
                .as_array()
                .unwrap()
                .iter()
                .all(|a| a["public_key_b64"].is_string())
        );

        // Pending invitation to a second room that Alice never joined must not rotate its epoch,
        // whether removed via `role remove` or cleared during `revoke`.
        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Create {
                room: "invited-only".into(),
                e2ee: true,
            },
            now + 10,
        );
        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Invite {
                room: "invited-only".into(),
                peer: "alice".into(),
            },
            now + 10,
        );
        let (removed_invite, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Role {
                room: "invited-only".into(),
                peer: "alice".into(),
                role: "remove".into(),
            },
            now + 10,
        );
        assert_eq!(removed_invite["result"]["ok"], true);
        let (after_role_remove, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Keys {
                room: "invited-only".into(),
            },
            now + 10,
        );
        assert_eq!(after_role_remove["result"]["epoch"], 1);
        assert_eq!(after_role_remove["result"]["e2ee"], true);
        // Non-E2EE rooms short-circuit `Keys` without fetching member public keys or room_keys.
        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Create {
                room: "plain-keys".into(),
                e2ee: false,
            },
            now + 10,
        );
        let (plain_keys, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Keys {
                room: "plain-keys".into(),
            },
            now + 10,
        );
        assert_eq!(plain_keys["result"]["e2ee"], false);
        assert_eq!(plain_keys["result"]["members"].as_array().unwrap().len(), 0);
        assert_eq!(
            plain_keys["result"]["wrapped_keys"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        // No-op role change (`writer` -> `writer`) does not spuriously bump the room epoch.
        let (noop_role, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Role {
                room: "vault".into(),
                peer: "alice".into(),
                role: "writer".into(),
            },
            now + 10,
        );
        assert_eq!(noop_role["result"]["ok"], true);
        let (vault_after_noop, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Keys {
                room: "vault".into(),
            },
            now + 10,
        );
        assert_eq!(vault_after_noop["result"]["epoch"], 1);
        sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Invite {
                room: "invited-only".into(),
                peer: "alice".into(),
            },
            now + 10,
        );

        // Revoking Alice removes her across all rooms, rotates epoch to 2 on joined rooms only, and blocks auth.
        let (rev, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Revoke { id: "alice".into() },
            now + 11,
        );
        assert_eq!(rev["result"]["revoked"], "alice");
        assert_eq!(rev["result"]["rooms_rotated"], 1);
        let (invited_keys, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Keys {
                room: "invited-only".into(),
            },
            now + 11,
        );
        assert_eq!(invited_keys["result"]["epoch"], 1);
        let (denied_alice, _) =
            sealed_call(&store, &relay, &alice, "alice", Action::Rooms, now + 12);
        assert!(denied_alice.get("error").is_some());
        let (keys_after, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Keys {
                room: "vault".into(),
            },
            now + 13,
        );
        assert_eq!(keys_after["result"]["epoch"], 2);

        // Stale client epoch is rejected fail-closed once room epoch advances to 2.
        let (stale_epoch_send, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "vault".into(),
                text: String::new(),
                parent: None,
                id: Some("cf-e2ee-stale".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: Some("e2ee_v1:AAAA".into()),
                epoch: Some(1),
            },
            now + 13,
        );
        assert!(
            stale_epoch_send["error"]
                .as_str()
                .unwrap_or("")
                .contains("E2EE key sync required"),
            "expected stale epoch rejection, got: {stale_epoch_send}"
        );

        // Revoked Alice cannot be re-invited or DMed, and is flagged revoked in roster.
        let (reinvite, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Invite {
                room: "vault".into(),
                peer: "alice".into(),
            },
            now + 14,
        );
        assert!(reinvite.get("error").is_some());
        let (dm_revoked, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Dm {
                peer: "alice".into(),
                e2ee: true,
            },
            now + 15,
        );
        assert!(dm_revoked.get("error").is_some());

        // Active human Bob can open an E2EE DM cleanly.
        let bob = Identity::generate();
        let (reg_bob, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Register {
                id: "bob".into(),
                fingerprint: bob.public().fingerprint(),
                human: true,
                capability: "chat".into(),
            },
            now + 16,
        );
        assert_eq!(reg_bob["result"]["ok"], true);
        let (e2ee_dm, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Dm {
                peer: "bob".into(),
                e2ee: true,
            },
            now + 17,
        );
        assert_eq!(e2ee_dm["result"]["room"], "dm:admin:bob");
        assert_eq!(e2ee_dm["result"]["e2ee"], true);

        // Sending to a DM after the peer is revoked fails cleanly instead of leaking SQL errors.
        let (rev_bob, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Revoke { id: "bob".into() },
            now + 18,
        );
        assert_eq!(rev_bob["result"]["revoked"], "bob");
        let (dm_send_after_rev, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "dm:admin:bob".into(),
                text: String::new(),
                parent: None,
                id: Some("dm-after-revoke".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: Some("e2ee_v1:AAAA".into()),
                epoch: None,
            },
            now + 19,
        );
        assert_eq!(dm_send_after_rev["error"], "DM peer unavailable");

        // HTTPS link metadata rejects backslashes anywhere in the URL.
        let (plain_room, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Create {
                room: "links".into(),
                e2ee: false,
            },
            now + 20,
        );
        assert_eq!(plain_room["result"]["ok"], true);
        let (bad_link, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Send {
                room: "links".into(),
                text: "check link".into(),
                parent: None,
                id: Some("bad-link-1".into()),
                permit: None,
                link: Some("https://horon.ai/docs\\escape".into()),
                attachment: None,
                ciphertext: None,
                epoch: None,
            },
            now + 21,
        );
        assert!(bad_link.get("error").is_some());

        // History rejects negative cursors and non-positive thread roots.
        let (neg_after, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::History {
                room: "links".into(),
                after: -1,
                thread: None,
            },
            now + 22,
        );
        assert!(neg_after.get("error").is_some());
        let (zero_thread, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::History {
                room: "links".into(),
                after: 0,
                thread: Some(0),
            },
            now + 23,
        );
        assert!(zero_thread.get("error").is_some());
    }
}
