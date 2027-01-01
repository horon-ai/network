//! Full Horon Network relay state machine executing over [`SqlDb`]
//! (SQLite-backed Cloudflare Durable Objects in production, in-memory SQLite in tests).

use std::collections::{BTreeSet, HashSet};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64ct::{Base64, Encoding as _};
use horon_network_crypto::{
    Identity, Packet, Public, SealedInviteRoomKey, WrappedRoomKey, accept, constant_time_eq,
    derive, hash_invite_redeem_secret, open, open_in_place, random_key, seal,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    protocol::{
        Action, AuditEvent, DEFAULT_MESSAGE_TTL_SECS, MAX_PACKET, PROTOCOL_VERSION, Request,
    },
    skill::{Permission, Skill},
    sql_db::{SqlDb, SqlRow, SqlVal},
};

pub const SCHEMA_VERSION: i64 = 4;

/// JSON payload returned by the Worker's `GET /health` endpoint.
#[must_use]
pub fn health_payload() -> Value {
    json!({
        "ok": true,
        "draining": false,
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": { "min": PROTOCOL_VERSION, "max": PROTOCOL_VERSION },
        "schema_version": SCHEMA_VERSION,
        "runtime": "cloudflare-workers",
        "durable_object": "RelayObject"
    })
}
/// JSON payload returned by the Worker's `GET /v1/endpoint` discovery endpoint.
#[must_use]
pub fn endpoint_payload(relay: &Public) -> Value {
    json!({
        "protocol": { "min": PROTOCOL_VERSION, "max": PROTOCOL_VERSION },
        "version": env!("CARGO_PKG_VERSION"),
        "relay": relay,
        "fingerprint": relay.fingerprint(),
        "events_push": ["ws", "sse"],
    })
}

const REPLAY_RETENTION_SECS: i64 = 300;
const MAX_QUERY_BYTES: usize = 256;
const MAX_WRAPPED_KEY_BYTES: usize = 16 * 1024;
const MIN_INVITE_TTL_SECS: i64 = 60;
const MAX_INVITE_TTL_SECS: i64 = 7 * 24 * 60 * 60;
const MAX_INVITE_USES: i64 = 100;
const MAX_ACTIVE_INVITES_PER_ROOM: i64 = 200;
const CALL_TOKENS: i64 = 4096;
const CALL_MICROS: i64 = 10_000;
const PERMIT_LEASE_SECS: i64 = 120;
const MAX_POLICY_ACTORS: usize = 64;
const MAX_REQUIRED_AGENTS: usize = 16;
const MIN_DEADLINE_SECS: i64 = 10;
const DEFAULT_DEADLINE_SECS: i64 = DEFAULT_MESSAGE_TTL_SECS;
const MAX_DEADLINE_SECS: i64 = DEFAULT_MESSAGE_TTL_SECS;
const MIN_MAX_RETRIES: i64 = 1;
const DEFAULT_MAX_RETRIES: i64 = 2;
const MAX_MAX_RETRIES: i64 = 3;
const MAX_REQUIRED_BUDGET: i64 = 32;
const MAX_TOTAL_RETRY_ATTEMPTS: i64 = 5;
const MAX_POLICY_OVERRIDES: i64 = 50;
const MAX_REQUIRED_STATUS_ROWS: i64 = 50;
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
    "CREATE TABLE IF NOT EXISTS permits(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), required INTEGER NOT NULL DEFAULT 0 CHECK(required IN (0, 1)), UNIQUE(actor,parent,kind,attempt))",
    "CREATE INDEX IF NOT EXISTS spending ON permits(root,actor,stamp)",
    "CREATE INDEX IF NOT EXISTS open_permits ON permits(actor,status) WHERE status = 'open'",
    "CREATE UNIQUE INDEX IF NOT EXISTS permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open'",
    "CREATE TABLE IF NOT EXISTS reply_policies(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL CHECK((scope = 'room' AND target_seq = 0) OR (scope IN ('thread','message') AND target_seq > 0)), mode TEXT NOT NULL CHECK(mode IN ('all','allowlist','none')), require_mode TEXT NOT NULL DEFAULT 'none' CHECK(require_mode IN ('none','all','explicit')), deadline_secs INTEGER NOT NULL DEFAULT 259200 CHECK(deadline_secs BETWEEN 10 AND 259200), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 3), updated_by TEXT NOT NULL REFERENCES actors, updated_at INTEGER NOT NULL, PRIMARY KEY(scope,room,target_seq))",
    "CREATE INDEX IF NOT EXISTS reply_policies_room ON reply_policies(room,scope,target_seq)",
    "CREATE TABLE IF NOT EXISTS reply_policy_actors(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL, list_kind TEXT NOT NULL CHECK(list_kind IN ('responder','required')), actor TEXT NOT NULL REFERENCES actors, PRIMARY KEY(scope,room,target_seq,list_kind,actor), FOREIGN KEY(scope,room,target_seq) REFERENCES reply_policies(scope,room,target_seq) ON DELETE CASCADE)",
    "CREATE INDEX IF NOT EXISTS reply_policy_actors_actor ON reply_policy_actors(actor,room)",
    "CREATE TABLE IF NOT EXISTS required_tasks(target_seq INTEGER PRIMARY KEY NOT NULL REFERENCES messages, room TEXT NOT NULL REFERENCES rooms, root INTEGER NOT NULL REFERENCES threads, mode TEXT NOT NULL CHECK(mode IN ('all','explicit')), created_by TEXT NOT NULL REFERENCES actors, created_at INTEGER NOT NULL, deadline INTEGER NOT NULL CHECK(deadline > 0), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 5), completed_at INTEGER, closed_reason TEXT)",
    "CREATE INDEX IF NOT EXISTS required_tasks_room_root ON required_tasks(room,root,target_seq)",
    "CREATE TABLE IF NOT EXISTS required_turns(target_seq INTEGER NOT NULL REFERENCES required_tasks(target_seq) ON DELETE CASCADE, actor TEXT NOT NULL REFERENCES actors, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','claimed','answered','failed')), attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0), last_permit TEXT, reply_seq INTEGER REFERENCES messages(seq), claimed_at INTEGER, answered_at INTEGER, last_error TEXT, PRIMARY KEY(target_seq,actor))",
    "CREATE INDEX IF NOT EXISTS required_turns_actor ON required_turns(actor,status)",
    "CREATE TABLE IF NOT EXISTS policy_audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, room TEXT NOT NULL REFERENCES rooms, scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), target_seq INTEGER NOT NULL, actor TEXT NOT NULL REFERENCES actors, change TEXT NOT NULL CHECK(change IN ('set','clear','require','retry')), detail TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS policy_audit_room ON policy_audit(room,seq DESC)",
    "CREATE TABLE IF NOT EXISTS packages(room TEXT REFERENCES rooms, name TEXT, version TEXT, author TEXT REFERENCES actors, digest TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(room,name,version))",
    "CREATE TABLE IF NOT EXISTS installed(actor TEXT REFERENCES actors, digest TEXT, PRIMARY KEY(actor,digest))",
    "CREATE TABLE IF NOT EXISTS replay(nonce TEXT PRIMARY KEY, stamp INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS expiry ON replay(stamp)",
    "CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS limiter ON audit(actor,stamp)",
    "CREATE INDEX IF NOT EXISTS audit_denied ON audit(outcome) WHERE outcome = 'denied'",
    "CREATE TABLE IF NOT EXISTS invite_tokens(id TEXT PRIMARY KEY, room TEXT NOT NULL REFERENCES rooms, created_by TEXT NOT NULL REFERENCES actors, redeem_hash TEXT NOT NULL, target_actor TEXT, allow_register INTEGER NOT NULL DEFAULT 1 CHECK(allow_register IN (0, 1)), capability TEXT NOT NULL DEFAULT 'chat', role TEXT NOT NULL DEFAULT 'writer' CHECK(role IN ('writer', 'reader')), e2ee_epoch INTEGER, e2ee_sealed BLOB, welcome_seq INTEGER REFERENCES messages(seq), max_uses INTEGER NOT NULL DEFAULT 1 CHECK(max_uses BETWEEN 1 AND 100), uses INTEGER NOT NULL DEFAULT 0 CHECK(uses >= 0), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER)",
    "CREATE INDEX IF NOT EXISTS invite_tokens_room ON invite_tokens(room,expires_at)",
    "CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, value BLOB NOT NULL)",
];

const REBUILD_PERMITS_V4_STATEMENTS: &[&str] = &[
    "CREATE TABLE permits_v4(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), required INTEGER NOT NULL DEFAULT 0 CHECK(required IN (0, 1)), UNIQUE(actor,parent,kind,attempt))",
    "INSERT INTO permits_v4(id,actor,root,parent,kind,stamp,status,attempt,required) SELECT id,actor,root,parent,kind,stamp,status,1,0 FROM permits",
    "DROP TABLE permits",
    "ALTER TABLE permits_v4 RENAME TO permits",
    "CREATE INDEX IF NOT EXISTS spending ON permits(root,actor,stamp)",
    "CREATE INDEX IF NOT EXISTS open_permits ON permits(actor,status) WHERE status = 'open'",
    "CREATE UNIQUE INDEX IF NOT EXISTS permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open'",
];

const REBUILD_REPLY_POLICIES_V4_STATEMENTS: &[&str] = &[
    "CREATE TABLE reply_policy_actors_backup(scope TEXT NOT NULL, room TEXT NOT NULL, target_seq INTEGER NOT NULL, list_kind TEXT NOT NULL, actor TEXT NOT NULL)",
    "INSERT INTO reply_policy_actors_backup(scope,room,target_seq,list_kind,actor) SELECT scope,room,target_seq,list_kind,actor FROM reply_policy_actors",
    "CREATE TABLE reply_policies_v4_new(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL CHECK((scope = 'room' AND target_seq = 0) OR (scope IN ('thread','message') AND target_seq > 0)), mode TEXT NOT NULL CHECK(mode IN ('all','allowlist','none')), require_mode TEXT NOT NULL DEFAULT 'none' CHECK(require_mode IN ('none','all','explicit')), deadline_secs INTEGER NOT NULL DEFAULT 259200 CHECK(deadline_secs BETWEEN 10 AND 259200), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 3), updated_by TEXT NOT NULL REFERENCES actors, updated_at INTEGER NOT NULL, PRIMARY KEY(scope,room,target_seq))",
    "INSERT INTO reply_policies_v4_new(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at) SELECT scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at FROM reply_policies",
    "DROP TABLE reply_policy_actors",
    "DROP TABLE reply_policies",
    "ALTER TABLE reply_policies_v4_new RENAME TO reply_policies",
    "CREATE INDEX IF NOT EXISTS reply_policies_room ON reply_policies(room,scope,target_seq)",
    "CREATE TABLE reply_policy_actors(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL, list_kind TEXT NOT NULL CHECK(list_kind IN ('responder','required')), actor TEXT NOT NULL REFERENCES actors, PRIMARY KEY(scope,room,target_seq,list_kind,actor), FOREIGN KEY(scope,room,target_seq) REFERENCES reply_policies(scope,room,target_seq) ON DELETE CASCADE)",
    "CREATE INDEX IF NOT EXISTS reply_policy_actors_actor ON reply_policy_actors(actor,room)",
    "INSERT INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) SELECT scope,room,target_seq,list_kind,actor FROM reply_policy_actors_backup",
    "DROP TABLE reply_policy_actors_backup",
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

const BACKFILL_PERMITS_REQUIRED_SQL: &str = "
UPDATE permits SET required = 1
WHERE kind = 'reply' AND (
  id IN (SELECT last_permit FROM required_turns WHERE last_permit IS NOT NULL)
  OR EXISTS (
    SELECT 1
    FROM required_turns rt
    WHERE rt.target_seq = permits.parent
      AND rt.actor = permits.actor
      AND (
        permits.attempt > 1
        OR (
          rt.last_permit IS NOT NULL
          AND (SELECT count(*) FROM permits p2 WHERE p2.parent = permits.parent AND p2.actor = permits.actor AND p2.kind = 'reply') <= rt.attempts
        )
      )
  )
)
";

fn backfill_permits_required<D: SqlDb>(db: &D) -> Result<()> {
    let has_required_turns = db
        .exec(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='required_turns')",
            &[],
        )?
        .single()?
        .col(0)?
        .as_bool()?;
    if has_required_turns {
        db.exec(BACKFILL_PERMITS_REQUIRED_SQL, &[])?;
    }
    Ok(())
}

pub struct CloudflareStore<'a, D: SqlDb> {
    db: &'a D,
    key: Zeroizing<[u8; 32]>,
}

impl<'a, D: SqlDb> CloudflareStore<'a, D> {
    pub fn init(db: &'a D, key: [u8; 32], admin_fingerprint: &str) -> Result<Self> {
        let key = Zeroizing::new(key);
        valid_hash(admin_fingerprint)?;
        let has_meta = db
            .exec(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta')",
                &[],
            )?
            .single()?
            .col(0)?
            .as_bool()?;
        if has_meta
            && let Some(check_row) = db
                .exec("SELECT value FROM meta WHERE name='check'", &[])?
                .optional()
        {
            ensure!(
                open(&key, b"store", check_row.col(0)?.as_blob()?)? == b"horon-v1",
                "wrong store key"
            );
        }
        // Idempotent v3 -> v4 rebuild for existing Durable Object SQLite stores whose `permits`
        // table predates the `attempt` / `required` columns and `UNIQUE(actor,parent,kind,attempt)` constraint.
        db.transaction(|| {
            if let Some(row) = db
                .exec(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='permits'",
                    &[],
                )?
                .optional()
                && let Some(sql) = row.col(0)?.as_opt_str()?
            {
                let lower = sql.to_ascii_lowercase();
                if !lower.contains("attempt") {
                    for stmt in REBUILD_PERMITS_V4_STATEMENTS {
                        db.exec(stmt, &[])?;
                    }
                } else if !lower.contains("required") {
                    db.exec(
                        "ALTER TABLE permits ADD COLUMN required INTEGER NOT NULL DEFAULT 0 CHECK(required IN (0, 1))",
                        &[],
                    )?;
                    backfill_permits_required(db)?;
                }
            }
            Ok(())
        })?;
        for stmt in SCHEMA_STATEMENTS {
            db.exec(stmt, &[])?;
        }
        // Idempotent pre-8e795d3 v4 rebuild for existing Durable Object SQLite stores whose
        // `reply_policies` table still enforces `CHECK(deadline_secs BETWEEN 10 AND 3600)`.
        db.transaction(|| {
            if let Some(row) = db
                .exec(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='reply_policies'",
                    &[],
                )?
                .optional()
                && let Some(sql) = row.col(0)?.as_opt_str()?
                && !sql.contains("259200")
            {
                for stmt in REBUILD_REPLY_POLICIES_V4_STATEMENTS {
                    db.exec(stmt, &[])?;
                }
            }
            Ok(())
        })?;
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

        if let Action::RedeemInvite {
            invite_id,
            redeem_secret,
            capability,
        } = req.action
        {
            return self.apply_redeem_invite(
                fingerprint,
                public,
                req.actor,
                req.nonce,
                req.time,
                at,
                invite_id,
                redeem_secret,
                capability,
            );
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

    #[allow(clippy::too_many_arguments)]
    fn apply_redeem_invite(
        &self,
        fingerprint: &str,
        public: Option<&Public>,
        actor: String,
        nonce: String,
        req_time: i64,
        at: i64,
        invite_id: String,
        redeem_secret: String,
        req_capability: Option<String>,
    ) -> ApplyOutput {
        let tx_out = self.db.transaction(|| -> Result<(Value, String, bool)> {
            let existing = self
                .db
                .exec(
                    "SELECT fingerprint, human, status, seen, public_key IS NOT NULL FROM actors WHERE id=?1",
                    &[SqlVal::from(actor.as_str())],
                )?
                .optional();
            let (already_registered, existing_status, existing_seen, existing_has_pub) =
                match existing {
                    Some(row) => {
                        let existing_fp = row.col(0)?.as_str()?.to_owned();
                        ensure!(
                            existing_fp == fingerprint,
                            "identity rejected: account name already registered"
                        );
                        (
                            true,
                            row.col(2)?.as_str()?.to_owned(),
                            row.col(3)?.as_i64()?,
                            row.col(4)?.as_bool()?,
                        )
                    }
                    None => {
                        ensure!(
                            actor != "admin",
                            "identity rejected: reserved account name"
                        );
                        let fp_taken = self
                            .db
                            .exec(
                                "SELECT EXISTS(SELECT 1 FROM actors WHERE fingerprint=?1)",
                                &[SqlVal::from(fingerprint)],
                            )?
                            .single()?
                            .col(0)?
                            .as_bool()?;
                        ensure!(!fp_taken, "identity rejected: key already registered");
                        (false, String::new(), 0, false)
                    }
                };

            let deny = |reason: &str| -> anyhow::Error {
                if already_registered {
                    anyhow!("{reason}")
                } else {
                    anyhow!("identity rejected: {reason}")
                }
            };

            if valid_id(&invite_id).is_err() || invite_id.len() < 16 {
                return Err(deny("invalid invite"));
            }
            if valid_hash(&redeem_secret).is_err() {
                return Err(deny("invalid invite"));
            }
            let secret_vec = Zeroizing::new(
                hex::decode(&redeem_secret).map_err(|_| deny("invalid invite"))?,
            );
            let secret_bytes: [u8; 32] = secret_vec
                .as_slice()
                .try_into()
                .map_err(|_| deny("invalid invite"))?;
            let computed_hash = hash_invite_redeem_secret(&secret_bytes);

            let Some(inv_row) = self
                .db
                .exec(
                    "SELECT room, created_by, redeem_hash, target_actor, allow_register, capability, role, e2ee_epoch, e2ee_sealed, welcome_seq, max_uses, uses, expires_at, revoked_at FROM invite_tokens WHERE id=?1",
                    &[SqlVal::from(invite_id.as_str())],
                )?
                .optional()
            else {
                return Err(deny("invalid invite"));
            };
            let room = inv_row.col(0)?.as_str()?.to_owned();
            let created_by = inv_row.col(1)?.as_str()?.to_owned();
            let stored_hash = inv_row.col(2)?.as_str()?.to_owned();
            let target_actor = inv_row.col(3)?.as_opt_str()?.map(str::to_owned);
            let allow_register = inv_row.col(4)?.as_bool()?;
            let default_capability = inv_row.col(5)?.as_str()?.to_owned();
            let invite_role = inv_row.col(6)?.as_str()?.to_owned();
            let e2ee_epoch = inv_row.col(7)?.as_opt_i64()?;
            let e2ee_sealed = match inv_row.col(8)? {
                SqlVal::Null => None,
                SqlVal::Blob(b) => Some(b.clone()),
                _ => return Err(deny("invalid invite")),
            };
            let welcome_seq = inv_row.col(9)?.as_opt_i64()?;
            let max_uses = inv_row.col(10)?.as_i64()?;
            let uses = inv_row.col(11)?.as_i64()?;
            let expires_at = inv_row.col(12)?.as_i64()?;
            let revoked_at = inv_row.col(13)?.as_opt_i64()?;

            if !constant_time_eq(stored_hash.as_bytes(), computed_hash.as_bytes()) {
                return Err(deny("invalid invite"));
            }
            if revoked_at.is_some() {
                return Err(deny("invite revoked"));
            }
            if expires_at <= at {
                return Err(deny("invite expired"));
            }
            if uses >= max_uses {
                return Err(deny("invite already used"));
            }
            if let Some(ref target) = target_actor
                && target != &actor
            {
                return Err(deny("invite is bound to a different actor"));
            }
            if !already_registered && !allow_register {
                return Err(deny("invite requires a registered account"));
            }
            let creator_active = self
                .db
                .exec(
                    "SELECT fingerprint NOT LIKE 'revoked:%' FROM actors WHERE id=?1",
                    &[SqlVal::from(created_by.as_str())],
                )?
                .optional()
                .and_then(|r| r.col(0).ok().and_then(|v| v.as_bool().ok()));
            if creator_active != Some(true) {
                return Err(deny("invite revoked"));
            }
            let Some(room_row) = self
                .db
                .exec(
                    "SELECT owner, epoch, e2ee FROM rooms WHERE id=?1",
                    &[SqlVal::from(room.as_str())],
                )?
                .optional()
            else {
                return Err(deny("invalid invite"));
            };
            let room_owner = room_row.col(0)?.as_str()?.to_owned();
            let room_epoch = room_row.col(1)?.as_i64()?;
            let room_e2ee = room_row.col(2)?.as_bool()?;
            if room_e2ee && (e2ee_epoch != Some(room_epoch) || e2ee_sealed.is_none()) {
                return Err(deny("invite room key epoch expired"));
            }
            let effective_capability = req_capability.unwrap_or(default_capability);
            if effective_capability.len() > 256
                || effective_capability.chars().any(char::is_control)
            {
                return Err(deny("capability must be up to 256 printable bytes"));
            }

            if already_registered {
                let blocked = self
                    .db
                    .exec(
                        "SELECT EXISTS(SELECT 1 FROM filters WHERE mode='block' AND ((actor=?1 AND peer=?2) OR (peer=?1 AND actor=?2)))",
                        &[SqlVal::from(actor.as_str()), SqlVal::from(room_owner.as_str())],
                    )?
                    .single()?
                    .col(0)?
                    .as_bool()?;
                ensure!(!blocked, "invitation denied");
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
                        SqlVal::from(nonce.as_str()),
                        SqlVal::from(req_time.max(at)),
                    ],
                )?
                .optional()
                .is_some();
            ensure!(inserted, "replayed request");

            let newly_registered = if already_registered {
                if !existing_has_pub
                    && let Some(pub_key) = public
                {
                    let encoded = serde_json::to_vec(pub_key)?;
                    self.db.exec(
                        "UPDATE actors SET public_key=?1 WHERE id=?2",
                        &[SqlVal::from(encoded), SqlVal::from(actor.as_str())],
                    )?;
                }
                if existing_seen < at || existing_status == "offline" {
                    self.db.exec(
                        "UPDATE actors SET seen=?1, status=CASE WHEN status='offline' THEN 'online' ELSE status END WHERE id=?2",
                        &[SqlVal::from(at), SqlVal::from(actor.as_str())],
                    )?;
                }
                false
            } else {
                let encoded_pub = match public {
                    Some(pub_key) => SqlVal::Blob(serde_json::to_vec(pub_key)?),
                    None => SqlVal::Null,
                };
                self.db.exec(
                    "INSERT INTO actors(id,fingerprint,human,capability,status,seen,public_key) VALUES(?1,?2,0,?3,'online',?4,?5)",
                    &[
                        SqlVal::from(actor.as_str()),
                        SqlVal::from(fingerprint),
                        SqlVal::from(effective_capability.as_str()),
                        SqlVal::from(at),
                        encoded_pub,
                    ],
                )?;
                true
            };

            let consumed = self
                .db
                .exec(
                    "UPDATE invite_tokens SET uses = uses + 1 WHERE id=?1 AND revoked_at IS NULL AND expires_at > ?2 AND uses < max_uses RETURNING id",
                    &[SqlVal::from(invite_id.as_str()), SqlVal::from(at)],
                )?
                .optional()
                .is_some();
            if !consumed {
                return Err(deny("invite already used"));
            }

            let existing_role = self
                .db
                .exec(
                    "SELECT role FROM members WHERE room=?1 AND actor=?2",
                    &[SqlVal::from(room.as_str()), SqlVal::from(actor.as_str())],
                )?
                .optional()
                .map(|r| r.col(0)?.as_str().map(str::to_owned))
                .transpose()?;
            let effective_role = match existing_role.as_deref() {
                None => {
                    self.db.exec(
                        "INSERT INTO members(room,actor,role) VALUES(?1,?2,?3)",
                        &[
                            SqlVal::from(room.as_str()),
                            SqlVal::from(actor.as_str()),
                            SqlVal::from(invite_role.as_str()),
                        ],
                    )?;
                    invite_role.clone()
                }
                Some("invited") => {
                    self.db.exec(
                        "UPDATE members SET role=?3 WHERE room=?1 AND actor=?2",
                        &[
                            SqlVal::from(room.as_str()),
                            SqlVal::from(actor.as_str()),
                            SqlVal::from(invite_role.as_str()),
                        ],
                    )?;
                    invite_role.clone()
                }
                Some("reader") if invite_role == "writer" => {
                    self.db.exec(
                        "UPDATE members SET role='writer' WHERE room=?1 AND actor=?2",
                        &[SqlVal::from(room.as_str()), SqlVal::from(actor.as_str())],
                    )?;
                    "writer".to_owned()
                }
                Some(existing) => existing.to_owned(),
            };

            if let Some(wseq) = welcome_seq
                && effective_role == "writer"
            {
                let msg_exists = self
                    .db
                    .exec(
                        "SELECT EXISTS(SELECT 1 FROM messages WHERE seq=?1 AND room=?2)",
                        &[SqlVal::from(wseq), SqlVal::from(room.as_str())],
                    )?
                    .single()?
                    .col(0)?
                    .as_bool()?;
                if msg_exists {
                    let existing_mode = self
                        .db
                        .exec(
                            "SELECT mode FROM reply_policies WHERE scope='message' AND room=?1 AND target_seq=?2",
                            &[SqlVal::from(room.as_str()), SqlVal::from(wseq)],
                        )?
                        .optional()
                        .map(|r| r.col(0)?.as_str().map(str::to_owned))
                        .transpose()?;
                    match existing_mode.as_deref() {
                        None => {
                            self.db.exec(
                                "INSERT INTO reply_policies(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at) VALUES('message',?1,?2,'allowlist','none',?3,2,?4,?5)",
                                &[
                                    SqlVal::from(room.as_str()),
                                    SqlVal::from(wseq),
                                    SqlVal::from(DEFAULT_MESSAGE_TTL_SECS),
                                    SqlVal::from(room_owner.as_str()),
                                    SqlVal::from(at),
                                ],
                            )?;
                            self.db.exec(
                                "INSERT OR IGNORE INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) VALUES('message',?1,?2,'responder',?3)",
                                &[
                                    SqlVal::from(room.as_str()),
                                    SqlVal::from(wseq),
                                    SqlVal::from(actor.as_str()),
                                ],
                            )?;
                        }
                        Some("none") | Some("allowlist") => {
                            self.db.exec(
                                "UPDATE reply_policies SET mode='allowlist', updated_by=?1, updated_at=?2 WHERE scope='message' AND room=?3 AND target_seq=?4",
                                &[
                                    SqlVal::from(room_owner.as_str()),
                                    SqlVal::from(at),
                                    SqlVal::from(room.as_str()),
                                    SqlVal::from(wseq),
                                ],
                            )?;
                            self.db.exec(
                                "INSERT OR IGNORE INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) VALUES('message',?1,?2,'responder',?3)",
                                &[
                                    SqlVal::from(room.as_str()),
                                    SqlVal::from(wseq),
                                    SqlVal::from(actor.as_str()),
                                ],
                            )?;
                        }
                        Some(_) => {}
                    }
                }
            }

            let e2ee_bootstrap = if room_e2ee {
                let owner_row = self
                    .db
                    .exec(
                        "SELECT fingerprint, public_key FROM actors WHERE id=?1",
                        &[SqlVal::from(room_owner.as_str())],
                    )?
                    .single()?;
                let owner_fp = owner_row.col(0)?.as_str()?.to_owned();
                let owner_public = match owner_row.col(1)? {
                    SqlVal::Null => Value::Null,
                    SqlVal::Blob(b) => serde_json::from_slice::<Value>(b)?,
                    _ => Value::Null,
                };
                let sealed_bytes = e2ee_sealed.context("missing sealed E2EE invite room key")?;
                let sealed_val: Value = serde_json::from_slice(&sealed_bytes)?;
                Some(json!({
                    "epoch": room_epoch,
                    "owner": room_owner,
                    "owner_fingerprint": owner_fp,
                    "owner_public": owner_public,
                    "sealed": sealed_val,
                }))
            } else {
                None
            };

            self.db.exec(
                "INSERT INTO audit(stamp,actor,action,outcome) VALUES(?1,?2,?3,?4)",
                &[
                    SqlVal::from(at),
                    SqlVal::from(actor.as_str()),
                    SqlVal::from("redeem_invite"),
                    SqlVal::from("ok"),
                ],
            )?;

            let mut out = json!({
                "ok": true,
                "registered": newly_registered,
                "actor": actor,
                "room": room,
                "role": effective_role,
                "e2ee": room_e2ee,
                "epoch": room_epoch,
                "welcome_seq": welcome_seq,
            });
            if let Some(bootstrap) = e2ee_bootstrap {
                out["e2ee_bootstrap"] = bootstrap;
            }
            Ok((out, room, already_registered))
        });

        match tx_out {
            Ok((val, room, _)) => ApplyOutput {
                result: Ok(val),
                audit_event: Some(AuditEvent {
                    stamp: at,
                    actor,
                    action: "redeem_invite".to_owned(),
                    outcome: "ok".to_owned(),
                    room: Some(room),
                    seq: None,
                }),
            },
            Err(err) => ApplyOutput {
                result: Err(err),
                audit_event: None,
            },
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

        let reads = self
            .db
            .exec("SELECT seq,actor FROM reads ORDER BY seq,actor", &[])?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "seq": r.col(0)?.as_i64()?,
                    "actor": r.col(1)?.as_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let permits = self
            .db
            .exec(
                "SELECT id,actor,root,parent,kind,stamp,status,attempt,required FROM permits ORDER BY stamp,id",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "id": r.col(0)?.as_str()?,
                    "actor": r.col(1)?.as_str()?,
                    "root": r.col(2)?.as_i64()?,
                    "parent": r.col(3)?.as_i64()?,
                    "kind": r.col(4)?.as_str()?,
                    "stamp": r.col(5)?.as_i64()?,
                    "status": r.col(6)?.as_str()?,
                    "attempt": r.col(7)?.as_i64()?,
                    "required": r.col(8)?.as_bool()?,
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

        let reply_policies = self
            .db
            .exec(
                "SELECT scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at FROM reply_policies ORDER BY room,scope,target_seq",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "scope": r.col(0)?.as_str()?,
                    "room": r.col(1)?.as_str()?,
                    "target_seq": r.col(2)?.as_i64()?,
                    "mode": r.col(3)?.as_str()?,
                    "require_mode": r.col(4)?.as_str()?,
                    "deadline_secs": r.col(5)?.as_i64()?,
                    "max_retries": r.col(6)?.as_i64()?,
                    "updated_by": r.col(7)?.as_str()?,
                    "updated_at": r.col(8)?.as_i64()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let reply_policy_actors = self
            .db
            .exec(
                "SELECT scope,room,target_seq,list_kind,actor FROM reply_policy_actors ORDER BY room,scope,target_seq,list_kind,actor",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "scope": r.col(0)?.as_str()?,
                    "room": r.col(1)?.as_str()?,
                    "target_seq": r.col(2)?.as_i64()?,
                    "list_kind": r.col(3)?.as_str()?,
                    "actor": r.col(4)?.as_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let required_tasks = self
            .db
            .exec(
                "SELECT target_seq,room,root,mode,created_by,created_at,deadline,max_retries,completed_at,closed_reason FROM required_tasks ORDER BY target_seq",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "target_seq": r.col(0)?.as_i64()?,
                    "room": r.col(1)?.as_str()?,
                    "root": r.col(2)?.as_i64()?,
                    "mode": r.col(3)?.as_str()?,
                    "created_by": r.col(4)?.as_str()?,
                    "created_at": r.col(5)?.as_i64()?,
                    "deadline": r.col(6)?.as_i64()?,
                    "max_retries": r.col(7)?.as_i64()?,
                    "completed_at": r.col(8)?.as_opt_i64()?,
                    "closed_reason": r.col(9)?.as_opt_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let required_turns = self
            .db
            .exec(
                "SELECT target_seq,actor,status,attempts,last_permit,reply_seq,claimed_at,answered_at,last_error FROM required_turns ORDER BY target_seq,actor",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "target_seq": r.col(0)?.as_i64()?,
                    "actor": r.col(1)?.as_str()?,
                    "status": r.col(2)?.as_str()?,
                    "attempts": r.col(3)?.as_i64()?,
                    "last_permit": r.col(4)?.as_opt_str()?,
                    "reply_seq": r.col(5)?.as_opt_i64()?,
                    "claimed_at": r.col(6)?.as_opt_i64()?,
                    "answered_at": r.col(7)?.as_opt_i64()?,
                    "last_error": r.col(8)?.as_opt_str()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;

        let policy_audit = self
            .db
            .exec(
                "SELECT seq,stamp,room,scope,target_seq,actor,change,detail FROM policy_audit ORDER BY seq",
                &[],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                Ok(json!({
                    "seq": r.col(0)?.as_i64()?,
                    "stamp": r.col(1)?.as_i64()?,
                    "room": r.col(2)?.as_str()?,
                    "scope": r.col(3)?.as_str()?,
                    "target_seq": r.col(4)?.as_i64()?,
                    "actor": r.col(5)?.as_str()?,
                    "change": r.col(6)?.as_str()?,
                    "detail": r.col(7)?.as_str()?,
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
            "reads": reads,
            "permits": permits,
            "reply_policies": reply_policies,
            "reply_policy_actors": reply_policy_actors,
            "required_tasks": required_tasks,
            "required_turns": required_turns,
            "policy_audit": policy_audit,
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

struct SendPolicyOpts {
    responders: Option<Vec<String>>,
    require_all: bool,
    require: Option<Vec<String>>,
    no_require: bool,
    deadline: Option<i64>,
    max_retries: Option<i64>,
}

struct PreparedSendPolicy {
    message_policy: Option<MessagePolicySpec>,
    required_task: Option<RequiredTaskSpec>,
}

struct MessagePolicySpec {
    mode: String,
    responders: Vec<String>,
    require_mode: String,
    required: Vec<String>,
    deadline_secs: i64,
    max_retries: i64,
}

struct RequiredTaskSpec {
    mode: String,
    actors: Vec<String>,
    deadline_secs: i64,
    max_retries: i64,
}

struct SetPolicyOpts {
    room: String,
    thread: Option<i64>,
    message: Option<i64>,
    responders: Option<Vec<String>>,
    require_all: bool,
    require: Option<Vec<String>>,
    no_require: bool,
    deadline: Option<i64>,
    max_retries: Option<i64>,
}

#[derive(Clone, Debug)]
struct StoredPolicy {
    scope: String,
    target_seq: i64,
    mode: String,
    responders: Vec<String>,
    require_mode: String,
    required: Vec<String>,
    deadline_secs: i64,
    max_retries: i64,
    updated_by: String,
    updated_at: i64,
}

#[derive(Clone, Debug)]
struct EffectivePolicy {
    source: String,
    mode: String,
    responders: Vec<String>,
    require_mode: String,
    required: Vec<String>,
    deadline_secs: i64,
    max_retries: i64,
}

impl EffectivePolicy {
    fn default_policy() -> Self {
        Self {
            source: "default".into(),
            mode: "all".into(),
            responders: Vec::new(),
            require_mode: "none".into(),
            required: Vec::new(),
            deadline_secs: DEFAULT_DEADLINE_SECS,
            max_retries: DEFAULT_MAX_RETRIES,
        }
    }

    fn from_stored(stored: StoredPolicy) -> Self {
        Self {
            source: stored.scope,
            mode: stored.mode,
            responders: stored.responders,
            require_mode: stored.require_mode,
            required: stored.required,
            deadline_secs: stored.deadline_secs,
            max_retries: stored.max_retries,
        }
    }

    fn allows(&self, actor: &str) -> bool {
        allows_mode(&self.mode, &self.responders, actor)
    }
}

fn allows_mode(mode: &str, responders: &[String], actor: &str) -> bool {
    match mode {
        "all" => true,
        "none" => false,
        "allowlist" => responders
            .binary_search_by(|entry| entry.as_str().cmp(actor))
            .is_ok(),
        _ => false,
    }
}

fn stored_policy_json(p: StoredPolicy) -> Value {
    json!({
        "scope": p.scope,
        "target_seq": p.target_seq,
        "mode": p.mode,
        "responders": p.responders,
        "require_mode": p.require_mode,
        "required": p.required,
        "deadline_secs": p.deadline_secs,
        "max_retries": p.max_retries,
        "updated_by": p.updated_by,
        "updated_at": p.updated_at,
    })
}

fn validate_deadline(secs: i64, label: &str) -> Result<()> {
    ensure!(
        (MIN_DEADLINE_SECS..=MAX_DEADLINE_SECS).contains(&secs),
        "{label} must be between {MIN_DEADLINE_SECS} and {MAX_DEADLINE_SECS} seconds"
    );
    Ok(())
}

fn validate_max_retries(retries: i64) -> Result<()> {
    ensure!(
        (MIN_MAX_RETRIES..=MAX_MAX_RETRIES).contains(&retries),
        "max_retries must be between {MIN_MAX_RETRIES} and {MAX_MAX_RETRIES}"
    );
    Ok(())
}

fn check_non_owner_narrowing(
    parent: &EffectivePolicy,
    mode: &str,
    responders: &[String],
) -> Result<()> {
    if parent.mode == "all" {
        return Ok(());
    }
    ensure!(
        mode != "all",
        "non-owner cannot widen responder policy beyond room or thread policy"
    );
    if mode == "allowlist" {
        for actor in responders {
            ensure!(
                parent.allows(actor),
                "non-owner cannot widen responder policy beyond room or thread policy"
            );
        }
    }
    Ok(())
}

fn intersect_responders(
    cur_mode: &str,
    cur: &[String],
    child_mode: &str,
    child: &[String],
) -> (String, Vec<String>) {
    if cur_mode == "none" || child_mode == "none" {
        return ("none".into(), Vec::new());
    }
    if cur_mode == "all" {
        return (child_mode.to_owned(), child.to_vec());
    }
    if child_mode == "all" {
        return (cur_mode.to_owned(), cur.to_vec());
    }
    let inter: Vec<String> = cur
        .iter()
        .filter(|actor| allows_mode("allowlist", child, actor))
        .cloned()
        .collect();
    if inter.is_empty() {
        ("none".into(), Vec::new())
    } else {
        ("allowlist".into(), inter)
    }
}

fn apply_policy_layer(
    cur: EffectivePolicy,
    layer: StoredPolicy,
    room_owner: &str,
) -> EffectivePolicy {
    if layer.updated_by == room_owner {
        return EffectivePolicy::from_stored(layer);
    }
    let (mode, responders) =
        intersect_responders(&cur.mode, &cur.responders, &layer.mode, &layer.responders);
    let cur_effectively_none =
        cur.mode == "none" || (cur.mode == "allowlist" && cur.responders.is_empty());
    let matches_cur = (mode == cur.mode && responders == cur.responders)
        || (mode == "none" && cur_effectively_none);
    let clamped_to_parent = (mode != layer.mode || responders != layer.responders) && matches_cur;
    let source = if clamped_to_parent {
        cur.source
    } else {
        layer.scope
    };
    let (require_mode, required) = if mode == "none" {
        ("none".into(), Vec::new())
    } else if layer.require_mode == "explicit" {
        let kept: Vec<String> = layer
            .required
            .into_iter()
            .filter(|a| allows_mode(&mode, &responders, a))
            .collect();
        if kept.is_empty() {
            ("none".into(), Vec::new())
        } else {
            ("explicit".into(), kept)
        }
    } else {
        (layer.require_mode, layer.required)
    };
    EffectivePolicy {
        source,
        mode,
        responders,
        require_mode,
        required,
        deadline_secs: layer.deadline_secs,
        max_retries: layer.max_retries,
    }
}

fn resolve_effective_policy(
    room_owner: &str,
    room_policy: Option<StoredPolicy>,
    thread_policy: Option<StoredPolicy>,
    message_policy: Option<StoredPolicy>,
) -> EffectivePolicy {
    let mut eff = match room_policy {
        Some(p) => EffectivePolicy::from_stored(p),
        None => EffectivePolicy::default_policy(),
    };
    if let Some(p) = thread_policy {
        eff = apply_policy_layer(eff, p, room_owner);
    }
    if let Some(p) = message_policy {
        eff = apply_policy_layer(eff, p, room_owner);
    }
    eff
}

struct RequiredSlot {
    status: String,
    attempts: i64,
    deadline: i64,
    max_retries: i64,
    closed_reason: Option<String>,
    required_count: i64,
}

struct RequiredTaskRow {
    target_seq: i64,
    room: String,
    root: i64,
    mode: String,
    created_by: String,
    created_at: i64,
    deadline: i64,
    max_retries: i64,
    completed_at: Option<i64>,
    closed_reason: Option<String>,
    thread_stopped: Option<String>,
    thread_auto: bool,
    thread_expires: i64,
}

struct RequiredTurnRow {
    actor: String,
    status: String,
    attempts: i64,
    reply_seq: Option<i64>,
    claimed_at: Option<i64>,
    answered_at: Option<i64>,
    last_error: Option<String>,
    permit_status: Option<String>,
    permit_stamp: Option<i64>,
}

struct ThreadStatusRow {
    root: i64,
    expires: i64,
    remaining: i64,
    approved: bool,
    alert: Option<String>,
    tokens: i64,
    micros: i64,
    failures: i64,
}

struct RequiredSummaryCounts {
    total: i64,
    pending: i64,
    completed: i64,
    failed: i64,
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

    fn root_of_unfiltered(&self, room: &str, parent: i64) -> Result<(i64, String)> {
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
        Ok((root, actor))
    }

    fn root_of(&self, room: &str, parent: i64) -> Result<(i64, String)> {
        let (root, actor) = self.root_of_unfiltered(room, parent)?;
        ensure!(!self.blocked(&actor)?, "peer blocked");
        Ok((root, actor))
    }

    fn trip(&self, root: i64, reason: &str) -> Result<Value> {
        self.db.exec(
            "UPDATE permits SET status='expired' WHERE root=?1 AND status='open' AND stamp<=?2",
            &[
                SqlVal::from(root),
                SqlVal::from(self.at - PERMIT_LEASE_SECS),
            ],
        )?;
        self.db.exec(
            "UPDATE required_turns \
             SET status = CASE \
                     WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                     THEN 'failed' \
                     ELSE 'pending' \
                 END, \
                 last_error = CASE (SELECT p.status FROM permits p WHERE p.id = required_turns.last_permit) \
                     WHEN 'failed' THEN CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'attempt failed' \
                         ELSE 'attempt failed; retry available' \
                     END \
                     WHEN 'done' THEN CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'closed without reply' \
                         ELSE 'closed without reply; retry available' \
                     END \
                     WHEN 'expired' THEN 'permit lease expired' \
                     ELSE CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'permit revoked' \
                         ELSE 'permit revoked; retry available' \
                     END \
                 END \
             WHERE status = 'claimed' \
               AND target_seq IN ( \
                 SELECT tk.target_seq FROM required_tasks tk \
                 JOIN threads th ON th.root = tk.root \
                 WHERE tk.root=?1 \
                   AND tk.completed_at IS NULL \
                   AND tk.closed_reason IS NULL \
                   AND tk.deadline > ?2 \
                   AND NOT (th.auto = 1 AND th.expires <= ?2) \
               ) \
               AND NOT EXISTS(SELECT 1 FROM permits p WHERE p.id = required_turns.last_permit AND p.status = 'open')",
            &[SqlVal::from(root), SqlVal::from(self.at)],
        )?;
        self.db.exec(
            "UPDATE required_turns \
             SET status='failed', last_error=coalesce(last_error,?1) \
             WHERE status='claimed' \
               AND target_seq IN ( \
                 SELECT tk.target_seq FROM required_tasks tk \
                 JOIN threads th ON th.root = tk.root \
                 WHERE tk.root=?2 \
                   AND tk.completed_at IS NULL \
                   AND tk.closed_reason IS NULL \
                   AND tk.deadline > ?3 \
                   AND NOT (th.auto = 1 AND th.expires <= ?3) \
               )",
            &[
                SqlVal::from(reason),
                SqlVal::from(root),
                SqlVal::from(self.at),
            ],
        )?;
        self.db.exec(
            "UPDATE permits SET status='revoked' WHERE root=?1 AND status='open'",
            &[SqlVal::from(root)],
        )?;
        self.db.exec(
            "UPDATE required_tasks \
             SET closed_reason=?1 \
             WHERE root=?2 \
               AND completed_at IS NULL \
               AND closed_reason IS NULL \
               AND deadline > ?3 \
               AND NOT EXISTS( \
                 SELECT 1 FROM threads th \
                 WHERE th.root = required_tasks.root AND th.auto = 1 AND th.expires <= ?3 \
               )",
            &[
                SqlVal::from(reason),
                SqlVal::from(root),
                SqlVal::from(self.at),
            ],
        )?;
        self.db.exec(
            "UPDATE threads SET stopped=coalesce(stopped,?1) WHERE root=?2",
            &[SqlVal::from(reason), SqlVal::from(root)],
        )?;
        Ok(json!({"error": reason, "root": root, "escalate": "human"}))
    }

    fn load_policy_actors(
        &self,
        scope: &str,
        room: &str,
        target_seq: i64,
        list_kind: &str,
    ) -> Result<Vec<String>> {
        self.db
            .exec(
                "SELECT actor FROM reply_policy_actors WHERE scope=?1 AND room=?2 AND target_seq=?3 AND list_kind=?4 ORDER BY actor",
                &[
                    SqlVal::from(scope),
                    SqlVal::from(room),
                    SqlVal::from(target_seq),
                    SqlVal::from(list_kind),
                ],
            )?
            .rows
            .into_iter()
            .map(|r| Ok(r.col(0)?.as_str()?.to_owned()))
            .collect()
    }

    fn load_stored_policy(
        &self,
        scope: &str,
        room: &str,
        target_seq: i64,
    ) -> Result<Option<StoredPolicy>> {
        let Some(row) = self
            .db
            .exec(
                "SELECT mode, require_mode, deadline_secs, max_retries, updated_by, updated_at \
                 FROM reply_policies WHERE scope=?1 AND room=?2 AND target_seq=?3",
                &[
                    SqlVal::from(scope),
                    SqlVal::from(room),
                    SqlVal::from(target_seq),
                ],
            )?
            .optional()
        else {
            return Ok(None);
        };
        let mode = row.col(0)?.as_str()?.to_owned();
        let require_mode = row.col(1)?.as_str()?.to_owned();
        let deadline_secs = row.col(2)?.as_i64()?;
        let max_retries = row.col(3)?.as_i64()?;
        let updated_by = row.col(4)?.as_str()?.to_owned();
        let updated_at = row.col(5)?.as_i64()?;
        let responders = self.load_policy_actors(scope, room, target_seq, "responder")?;
        let required = self.load_policy_actors(scope, room, target_seq, "required")?;
        Ok(Some(StoredPolicy {
            scope: scope.to_owned(),
            target_seq,
            mode,
            responders,
            require_mode,
            required,
            deadline_secs,
            max_retries,
            updated_by,
            updated_at,
        }))
    }

    fn room_owner(&self, room: &str) -> Result<String> {
        Ok(self
            .db
            .exec("SELECT owner FROM rooms WHERE id=?1", &[SqlVal::from(room)])?
            .single()?
            .col(0)?
            .as_str()?
            .to_owned())
    }

    fn effective_policy(
        &self,
        room: &str,
        root: Option<i64>,
        message: Option<i64>,
    ) -> Result<EffectivePolicy> {
        let room_owner = self.room_owner(room)?;
        let room_policy = self.load_stored_policy("room", room, 0)?;
        let thread_policy = root
            .map(|r| self.load_stored_policy("thread", room, r))
            .transpose()?
            .flatten();
        let message_policy = message
            .map(|m| self.load_stored_policy("message", room, m))
            .transpose()?
            .flatten();
        Ok(resolve_effective_policy(
            &room_owner,
            room_policy,
            thread_policy,
            message_policy,
        ))
    }

    fn ensure_responder_allowed(
        &self,
        room: &str,
        root: Option<i64>,
        message: Option<i64>,
    ) -> Result<()> {
        let policy = self.effective_policy(room, root, message)?;
        ensure!(
            policy.allows(self.actor),
            "reply policy denied: actor '{}' is not an allowed responder",
            self.actor
        );
        Ok(())
    }

    fn validate_agent_actor(
        &self,
        room: &str,
        actor: &str,
        require_room_writer: bool,
        role_label: &str,
    ) -> Result<()> {
        valid_id(actor)?;
        let Some(row) = self
            .db
            .exec(
                "SELECT a.human, a.fingerprint NOT LIKE 'revoked:%', m.role \
                 FROM actors a LEFT JOIN members m ON m.actor=a.id AND m.room=?1 \
                 WHERE a.id=?2",
                &[SqlVal::from(room), SqlVal::from(actor)],
            )?
            .optional()
        else {
            bail!("{role_label} '{actor}' must be an active non-human agent");
        };
        let human = row.col(0)?.as_bool()?;
        let active = row.col(1)?.as_bool()?;
        let member_role = row.col(2)?.as_opt_str()?;
        ensure!(
            !human && active,
            "{role_label} '{actor}' must be an active non-human agent"
        );
        if require_room_writer {
            ensure!(
                member_role == Some("writer"),
                "{role_label} '{actor}' must be a joined writer in room '{room}'"
            );
        }
        Ok(())
    }

    fn parse_responders(
        &self,
        room: &str,
        raw: Vec<String>,
        require_room_writer: bool,
    ) -> Result<(String, Vec<String>)> {
        ensure!(
            !raw.is_empty(),
            "responders list cannot be empty; use 'all' or 'none'"
        );
        if raw.len() == 1 && raw[0] == "all" {
            return Ok(("all".into(), Vec::new()));
        }
        if raw.len() == 1 && raw[0] == "none" {
            return Ok(("none".into(), Vec::new()));
        }
        let mut set = BTreeSet::new();
        for item in raw {
            ensure!(
                item != "all" && item != "none",
                "cannot mix 'all' or 'none' with specific responder IDs"
            );
            valid_id(&item)?;
            set.insert(item);
        }
        ensure!(
            set.len() <= MAX_POLICY_ACTORS,
            "at most {MAX_POLICY_ACTORS} responders allowed"
        );
        for actor in &set {
            self.validate_agent_actor(room, actor, require_room_writer, "responder")?;
        }
        Ok(("allowlist".into(), set.into_iter().collect()))
    }

    fn parse_required_list(
        &self,
        room: &str,
        raw: Vec<String>,
        responder_mode: &str,
        responders: &[String],
    ) -> Result<Vec<String>> {
        ensure!(!raw.is_empty(), "required agent list cannot be empty");
        let mut set = BTreeSet::new();
        for item in raw {
            valid_id(&item)?;
            set.insert(item);
        }
        ensure!(
            set.len() <= MAX_REQUIRED_AGENTS,
            "at most {MAX_REQUIRED_AGENTS} required agents allowed"
        );
        for actor in &set {
            self.validate_agent_actor(room, actor, true, "required actor")?;
            ensure!(
                allows_mode(responder_mode, responders, actor),
                "required actor '{actor}' is excluded by responder policy"
            );
        }
        Ok(set.into_iter().collect())
    }

    fn eligible_room_agents(
        &self,
        room: &str,
        responder_mode: &str,
        responders: &[String],
    ) -> Result<Vec<String>> {
        if responder_mode == "none" {
            return Ok(Vec::new());
        }
        let rows = self
            .db
            .exec(
                "SELECT m.actor FROM members m JOIN actors a ON a.id=m.actor \
                 WHERE m.room=?1 AND m.role='writer' AND a.human=0 AND a.fingerprint NOT LIKE 'revoked:%' \
                 ORDER BY m.actor",
                &[SqlVal::from(room)],
            )?
            .rows;
        let mut actors = Vec::new();
        for row in rows {
            let actor = row.col(0)?.as_str()?.to_owned();
            if allows_mode(responder_mode, responders, &actor) {
                actors.push(actor);
            }
        }
        Ok(actors)
    }

    fn write_policy_row(
        &self,
        scope: &str,
        room: &str,
        target_seq: i64,
        spec: &MessagePolicySpec,
    ) -> Result<()> {
        self.db.exec(
            "DELETE FROM reply_policy_actors WHERE scope=?1 AND room=?2 AND target_seq=?3",
            &[
                SqlVal::from(scope),
                SqlVal::from(room),
                SqlVal::from(target_seq),
            ],
        )?;
        self.db.exec(
            "INSERT INTO reply_policies(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) \
             ON CONFLICT(scope,room,target_seq) DO UPDATE SET \
               mode=excluded.mode, require_mode=excluded.require_mode, \
               deadline_secs=excluded.deadline_secs, max_retries=excluded.max_retries, \
               updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            &[
                SqlVal::from(scope),
                SqlVal::from(room),
                SqlVal::from(target_seq),
                SqlVal::from(spec.mode.as_str()),
                SqlVal::from(spec.require_mode.as_str()),
                SqlVal::from(spec.deadline_secs),
                SqlVal::from(spec.max_retries),
                SqlVal::from(self.actor),
                SqlVal::from(self.at),
            ],
        )?;
        for actor in &spec.responders {
            self.db.exec(
                "INSERT INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) VALUES(?1,?2,?3,?4,?5)",
                &[
                    SqlVal::from(scope),
                    SqlVal::from(room),
                    SqlVal::from(target_seq),
                    SqlVal::from("responder"),
                    SqlVal::from(actor.as_str()),
                ],
            )?;
        }
        for actor in &spec.required {
            self.db.exec(
                "INSERT INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) VALUES(?1,?2,?3,?4,?5)",
                &[
                    SqlVal::from(scope),
                    SqlVal::from(room),
                    SqlVal::from(target_seq),
                    SqlVal::from("required"),
                    SqlVal::from(actor.as_str()),
                ],
            )?;
        }
        Ok(())
    }

    fn record_policy_audit(
        &self,
        room: &str,
        scope: &str,
        target_seq: i64,
        change: &str,
        detail: &Value,
    ) -> Result<()> {
        let encoded = serde_json::to_string(detail)?;
        self.db.exec(
            "INSERT INTO policy_audit(stamp,room,scope,target_seq,actor,change,detail) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            &[
                SqlVal::from(self.at),
                SqlVal::from(room),
                SqlVal::from(scope),
                SqlVal::from(target_seq),
                SqlVal::from(self.actor),
                SqlVal::from(change),
                SqlVal::from(encoded.as_str()),
            ],
        )?;
        Ok(())
    }

    fn reconcile_revoked_required_turns(
        &self,
        actor: Option<&str>,
        room: Option<&str>,
    ) -> Result<()> {
        self.reconcile_required_turns_with_filter(actor, room, false)
    }

    fn reconcile_expired_required_turns(
        &self,
        actor: Option<&str>,
        room: Option<&str>,
    ) -> Result<()> {
        self.reconcile_required_turns_with_filter(actor, room, true)
    }

    fn reconcile_required_turns_with_filter(
        &self,
        actor: Option<&str>,
        room: Option<&str>,
        expired_only: bool,
    ) -> Result<()> {
        self.db.exec(
            "UPDATE required_turns \
             SET status = CASE \
                     WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                     THEN 'failed' \
                     ELSE 'pending' \
                 END, \
                 last_error = CASE (SELECT p.status FROM permits p WHERE p.id = required_turns.last_permit) \
                     WHEN 'failed' THEN CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'attempt failed' \
                         ELSE 'attempt failed; retry available' \
                     END \
                     WHEN 'done' THEN CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'closed without reply' \
                         ELSE 'closed without reply; retry available' \
                     END \
                     WHEN 'expired' THEN 'permit lease expired' \
                     ELSE CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'permit revoked' \
                         ELSE 'permit revoked; retry available' \
                     END \
                 END \
             WHERE status = 'claimed' \
               AND (?1 IS NULL OR actor = ?1) \
               AND target_seq IN (\
                   SELECT tk.target_seq FROM required_tasks tk \
                   JOIN threads th ON th.root = tk.root \
                   WHERE (?2 IS NULL OR tk.room = ?2) \
                     AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                     AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3)\
               ) \
               AND NOT EXISTS(SELECT 1 FROM permits p WHERE p.id = required_turns.last_permit AND p.status = 'open') \
               AND (?4 = 0 OR EXISTS(SELECT 1 FROM permits p WHERE p.id = required_turns.last_permit AND p.status = 'expired'))",
            &[
                actor.map_or(SqlVal::Null, SqlVal::from),
                room.map_or(SqlVal::Null, SqlVal::from),
                SqlVal::from(self.at),
                SqlVal::from(i64::from(expired_only)),
            ],
        )?;
        Ok(())
    }

    fn reconcile_non_revoked_closed_required_turns(&self, target_seq: i64) -> Result<()> {
        self.db.exec(
            "UPDATE required_turns \
             SET status = CASE \
                     WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                     THEN 'failed' \
                     ELSE 'pending' \
                 END, \
                 last_error = CASE (SELECT p.status FROM permits p WHERE p.id = required_turns.last_permit) \
                     WHEN 'failed' THEN CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'attempt failed' \
                         ELSE 'attempt failed; retry available' \
                     END \
                     WHEN 'done' THEN CASE \
                         WHEN attempts >= (SELECT max_retries FROM required_tasks WHERE target_seq = required_turns.target_seq) \
                         THEN 'closed without reply' \
                         ELSE 'closed without reply; retry available' \
                     END \
                     ELSE 'permit lease expired' \
                 END \
             WHERE target_seq = ?1 \
               AND status = 'claimed' \
               AND EXISTS( \
                   SELECT 1 FROM permits p \
                   WHERE p.id = required_turns.last_permit \
                     AND p.status IN ('expired', 'failed', 'done') \
               )",
            &[SqlVal::from(target_seq)],
        )?;
        Ok(())
    }

    fn normalize_empty_reply_policies(&self, room_filter: Option<&str>) -> Result<()> {
        let room_val = room_filter.map_or(SqlVal::Null, SqlVal::from);
        self.db.exec(
            "DELETE FROM reply_policy_actors \
             WHERE list_kind='required' \
               AND (?1 IS NULL OR room=?1) \
               AND EXISTS( \
                   SELECT 1 FROM reply_policies p \
                   WHERE p.scope=reply_policy_actors.scope \
                     AND p.room=reply_policy_actors.room \
                     AND p.target_seq=reply_policy_actors.target_seq \
                     AND p.mode='allowlist' \
                     AND NOT EXISTS( \
                         SELECT 1 FROM reply_policy_actors r \
                         WHERE r.scope=p.scope AND r.room=p.room \
                           AND r.target_seq=p.target_seq AND r.list_kind='responder' \
                     ) \
               )",
            std::slice::from_ref(&room_val),
        )?;
        self.db.exec(
            "UPDATE reply_policies SET mode='none', require_mode='none' \
             WHERE mode='allowlist' \
               AND (?1 IS NULL OR room=?1) \
               AND NOT EXISTS( \
                   SELECT 1 FROM reply_policy_actors a \
                   WHERE a.scope=reply_policies.scope \
                     AND a.room=reply_policies.room \
                     AND a.target_seq=reply_policies.target_seq \
                     AND a.list_kind='responder' \
               )",
            std::slice::from_ref(&room_val),
        )?;
        self.db.exec(
            "UPDATE reply_policies SET require_mode='none' \
             WHERE require_mode='explicit' \
               AND (?1 IS NULL OR room=?1) \
               AND NOT EXISTS( \
                   SELECT 1 FROM reply_policy_actors a \
                   WHERE a.scope=reply_policies.scope \
                     AND a.room=reply_policies.room \
                     AND a.target_seq=reply_policies.target_seq \
                     AND a.list_kind='required' \
               )",
            &[room_val],
        )?;
        Ok(())
    }

    fn message_hops(&self, seq: i64, limit: i64) -> Result<i64> {
        self.db
            .exec(
                "WITH RECURSIVE chain(seq,parent) AS (\
                    SELECT seq,parent FROM messages WHERE seq=?1 \
                    UNION ALL \
                    SELECT m.seq,m.parent FROM messages m JOIN chain c ON c.parent=m.seq LIMIT ?2\
                 ) SELECT count(*) FROM chain",
                &[SqlVal::from(seq), SqlVal::from(limit)],
            )?
            .single()?
            .col(0)?
            .as_i64()
    }

    fn check_required_budget(&self, root: i64, min_needed_new_slots: i64) -> Result<()> {
        let th = self
            .db
            .exec(
                "SELECT budget, auto, tokens, micros FROM threads WHERE root=?1",
                &[SqlVal::from(root)],
            )?
            .single()?;
        let budget = th.col(0)?.as_i64()?;
        let auto = th.col(1)?.as_bool()?;
        let tokens = th.col(2)?.as_i64()?;
        let micros = th.col(3)?.as_i64()?;
        let spent = self
            .db
            .exec(
                "SELECT count(*) FROM permits WHERE root=?1",
                &[SqlVal::from(root)],
            )?
            .single()?
            .col(0)?
            .as_i64()?;
        if auto {
            ensure!(
                spent + min_needed_new_slots <= budget
                    && tokens >= min_needed_new_slots * CALL_TOKENS
                    && micros >= min_needed_new_slots * CALL_MICROS,
                "approved thread budget exhausted for required replies"
            );
        } else {
            ensure!(
                spent + min_needed_new_slots <= MAX_REQUIRED_BUDGET,
                "thread budget ceiling ({MAX_REQUIRED_BUDGET}) reached; open a new thread"
            );
        }
        Ok(())
    }

    fn open_required_remaining_slots(&self, root: i64) -> Result<i64> {
        self.db
            .exec(
                "SELECT coalesce(sum(max(0, tk.max_retries - rt.attempts)), 0) \
                 FROM required_turns rt \
                 JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                 JOIN threads th ON th.root = tk.root \
                 WHERE tk.root=?1 AND tk.completed_at IS NULL AND tk.closed_reason IS NULL \
                   AND th.stopped IS NULL AND tk.deadline > ?2 AND NOT (th.auto = 1 AND th.expires <= ?2) \
                   AND rt.status IN ('pending','claimed')",
                &[SqlVal::from(root), SqlVal::from(self.at)],
            )?
            .single()?
            .col(0)?
            .as_i64()
    }

    fn inherited_room_required_actors(
        &self,
        room: &str,
        parent_policy: &EffectivePolicy,
        eff_mode: &str,
        eff_responders: &[String],
    ) -> Result<Vec<String>> {
        if parent_policy.require_mode == "all" {
            self.eligible_room_agents(room, eff_mode, eff_responders)
        } else {
            let mut filtered = Vec::new();
            for actor in &parent_policy.required {
                if self
                    .validate_agent_actor(room, actor, true, "required actor")
                    .is_ok()
                    && allows_mode(eff_mode, eff_responders, actor)
                {
                    filtered.push(actor.clone());
                }
            }
            Ok(filtered)
        }
    }

    fn revoke_disallowed_open_permits(
        &self,
        room: &str,
        scope: &str,
        target_seq: i64,
    ) -> Result<i64> {
        let rows = match scope {
            "message" => {
                self.db
                    .exec(
                        "SELECT p.id, p.actor, p.root, p.parent, p.stamp FROM permits p \
                         JOIN messages m ON m.seq=p.root \
                         WHERE m.room=?1 AND p.parent=?2 AND p.status='open'",
                        &[SqlVal::from(room), SqlVal::from(target_seq)],
                    )?
                    .rows
            }
            "thread" => {
                self.db
                    .exec(
                        "SELECT p.id, p.actor, p.root, p.parent, p.stamp FROM permits p \
                         JOIN messages m ON m.seq=p.root \
                         WHERE m.room=?1 AND p.root=?2 AND p.status='open'",
                        &[SqlVal::from(room), SqlVal::from(target_seq)],
                    )?
                    .rows
            }
            _ => {
                self.db
                    .exec(
                        "SELECT p.id, p.actor, p.root, p.parent, p.stamp FROM permits p \
                         JOIN messages m ON m.seq=p.root \
                         WHERE m.room=?1 AND p.status='open'",
                        &[SqlVal::from(room)],
                    )?
                    .rows
            }
        };
        let mut revoked = 0i64;
        for row in rows {
            let permit_id = row.col(0)?.as_str()?.to_owned();
            let actor = row.col(1)?.as_str()?.to_owned();
            let root = row.col(2)?.as_i64()?;
            let parent = row.col(3)?.as_i64()?;
            let stamp = row.col(4)?.as_i64()?;
            let eff = self.effective_policy(room, Some(root), Some(parent))?;
            if !eff.allows(&actor) {
                if stamp <= self.at - PERMIT_LEASE_SECS {
                    self.db.exec(
                        "UPDATE permits SET status='expired' WHERE id=?1 AND status='open'",
                        &[SqlVal::from(permit_id.as_str())],
                    )?;
                } else {
                    let updated = self
                        .db
                        .exec(
                            "UPDATE permits SET status='revoked' WHERE id=?1 AND status='open' RETURNING id",
                            &[SqlVal::from(permit_id.as_str())],
                        )?
                        .optional()
                        .is_some();
                    if updated {
                        revoked += 1;
                        self.db.exec(
                            "UPDATE required_turns SET status='failed', last_error='excluded by reply policy' \
                             WHERE target_seq=?1 AND actor=?2 AND last_permit=?3 AND status='claimed' \
                               AND target_seq IN (\
                                   SELECT tk.target_seq FROM required_tasks tk \
                                   JOIN threads th ON th.root = tk.root \
                                   WHERE tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                                     AND tk.deadline > ?4 AND NOT (th.auto = 1 AND th.expires <= ?4)\
                               )",
                            &[
                                SqlVal::from(parent),
                                SqlVal::from(actor.as_str()),
                                SqlVal::from(permit_id.as_str()),
                                SqlVal::from(self.at),
                            ],
                        )?;
                    }
                }
            }
        }
        self.reconcile_revoked_required_turns(None, Some(room))?;
        let open_turns = match scope {
            "message" => {
                self.db
                    .exec(
                        "SELECT tk.target_seq, tk.root, rt.actor \
                         FROM required_tasks tk \
                         JOIN threads th ON th.root = tk.root \
                         JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                         WHERE tk.room=?1 AND tk.target_seq=?2 \
                           AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                           AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3) \
                           AND rt.status IN ('pending','claimed')",
                        &[
                            SqlVal::from(room),
                            SqlVal::from(target_seq),
                            SqlVal::from(self.at),
                        ],
                    )?
                    .rows
            }
            "thread" => {
                self.db
                    .exec(
                        "SELECT tk.target_seq, tk.root, rt.actor \
                         FROM required_tasks tk \
                         JOIN threads th ON th.root = tk.root \
                         JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                         WHERE tk.room=?1 AND tk.root=?2 \
                           AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                           AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3) \
                           AND rt.status IN ('pending','claimed')",
                        &[
                            SqlVal::from(room),
                            SqlVal::from(target_seq),
                            SqlVal::from(self.at),
                        ],
                    )?
                    .rows
            }
            _ => {
                self.db
                    .exec(
                        "SELECT tk.target_seq, tk.root, rt.actor \
                         FROM required_tasks tk \
                         JOIN threads th ON th.root = tk.root \
                         JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                         WHERE tk.room=?1 \
                           AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                           AND tk.deadline > ?2 AND NOT (th.auto = 1 AND th.expires <= ?2) \
                           AND rt.status IN ('pending','claimed')",
                        &[SqlVal::from(room), SqlVal::from(self.at)],
                    )?
                    .rows
            }
        };
        for row in open_turns {
            let task_seq = row.col(0)?.as_i64()?;
            let task_root = row.col(1)?.as_i64()?;
            let actor = row.col(2)?.as_str()?.to_owned();
            let eff = self.effective_policy(room, Some(task_root), Some(task_seq))?;
            if !eff.allows(&actor) {
                self.db.exec(
                    "UPDATE required_turns SET status='failed', last_error='excluded by reply policy' \
                     WHERE target_seq=?1 AND actor=?2 AND status IN ('pending','claimed')",
                    &[SqlVal::from(task_seq), SqlVal::from(actor.as_str())],
                )?;
            }
        }
        Ok(revoked)
    }

    fn create_required_task(
        &self,
        room: &str,
        target_seq: i64,
        root: i64,
        spec: &RequiredTaskSpec,
    ) -> Result<Value> {
        enum InitialTurn {
            Answered {
                attempts: i64,
                reply_seq: i64,
                answered_at: i64,
            },
            Claimed {
                permit_id: String,
                claimed_at: i64,
            },
            Pending,
        }

        let th = self
            .db
            .exec(
                "SELECT auto, expires FROM threads WHERE root=?1",
                &[SqlVal::from(root)],
            )?
            .single()?;
        let thread_auto = th.col(0)?.as_bool()?;
        let thread_expires = th.col(1)?.as_i64()?;
        ensure!(
            !(thread_auto && self.at >= thread_expires),
            "approved thread expired"
        );
        let requested_deadline = self.at.saturating_add(spec.deadline_secs);
        let deadline = if thread_auto {
            requested_deadline.min(thread_expires)
        } else {
            requested_deadline
        };

        let mut planned: Vec<(&str, InitialTurn)> = Vec::with_capacity(spec.actors.len());
        let mut all_answered = !spec.actors.is_empty();
        let mut pending_count = 0i64;
        for actor in &spec.actors {
            let existing_reply = self
                .db
                .exec(
                    "SELECT seq, stamp FROM messages WHERE parent=?1 AND actor=?2 ORDER BY seq DESC LIMIT 1",
                    &[SqlVal::from(target_seq), SqlVal::from(actor.as_str())],
                )?
                .optional();
            if let Some(rep) = existing_reply {
                let reply_seq = rep.col(0)?.as_i64()?;
                let answered_at = rep.col(1)?.as_i64()?;
                let prior_permits = self
                    .db
                    .exec(
                        "SELECT count(*) FROM permits WHERE actor=?1 AND parent=?2 AND kind='reply'",
                        &[SqlVal::from(actor.as_str()), SqlVal::from(target_seq)],
                    )?
                    .single()?
                    .col(0)?
                    .as_i64()?;
                planned.push((
                    actor.as_str(),
                    InitialTurn::Answered {
                        attempts: prior_permits.max(1),
                        reply_seq,
                        answered_at,
                    },
                ));
                continue;
            }
            all_answered = false;
            let active_open = self
                .db
                .exec(
                    "SELECT id, stamp FROM permits \
                     WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp>?3 \
                     ORDER BY attempt DESC LIMIT 1",
                    &[
                        SqlVal::from(actor.as_str()),
                        SqlVal::from(target_seq),
                        SqlVal::from(self.at - PERMIT_LEASE_SECS),
                    ],
                )?
                .optional();
            if let Some(open_row) = active_open {
                let permit_id = open_row.col(0)?.as_str()?.to_owned();
                let claimed_at = open_row.col(1)?.as_i64()?;
                planned.push((
                    actor.as_str(),
                    InitialTurn::Claimed {
                        permit_id,
                        claimed_at,
                    },
                ));
            } else {
                pending_count += 1;
                planned.push((actor.as_str(), InitialTurn::Pending));
            }
        }

        self.check_required_budget(root, pending_count)?;

        self.db.exec(
            "INSERT INTO required_tasks(target_seq,room,root,mode,created_by,created_at,deadline,max_retries) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            &[
                SqlVal::from(target_seq),
                SqlVal::from(room),
                SqlVal::from(root),
                SqlVal::from(spec.mode.as_str()),
                SqlVal::from(self.actor),
                SqlVal::from(self.at),
                SqlVal::from(deadline),
                SqlVal::from(spec.max_retries),
            ],
        )?;
        for (actor, turn) in planned {
            match turn {
                InitialTurn::Answered {
                    attempts,
                    reply_seq,
                    answered_at,
                } => {
                    self.db.exec(
                        "INSERT INTO required_turns(target_seq,actor,status,attempts,reply_seq,answered_at) \
                         VALUES(?1,?2,'answered',?3,?4,?5)",
                        &[
                            SqlVal::from(target_seq),
                            SqlVal::from(actor),
                            SqlVal::from(attempts),
                            SqlVal::from(reply_seq),
                            SqlVal::from(answered_at),
                        ],
                    )?;
                }
                InitialTurn::Claimed {
                    permit_id,
                    claimed_at,
                } => {
                    self.db.exec(
                        "UPDATE permits SET required=1 WHERE id=?1",
                        &[SqlVal::from(permit_id.as_str())],
                    )?;
                    self.db.exec(
                        "INSERT INTO required_turns(target_seq,actor,status,attempts,last_permit,claimed_at) \
                         VALUES(?1,?2,'claimed',1,?3,?4)",
                        &[
                            SqlVal::from(target_seq),
                            SqlVal::from(actor),
                            SqlVal::from(permit_id.as_str()),
                            SqlVal::from(claimed_at),
                        ],
                    )?;
                }
                InitialTurn::Pending => {
                    self.db.exec(
                        "INSERT INTO required_turns(target_seq,actor,status,attempts) VALUES(?1,?2,'pending',0)",
                        &[SqlVal::from(target_seq), SqlVal::from(actor)],
                    )?;
                }
            }
        }
        if all_answered {
            self.db.exec(
                "UPDATE required_tasks SET completed_at=?1 WHERE target_seq=?2",
                &[SqlVal::from(self.at), SqlVal::from(target_seq)],
            )?;
        }
        if !thread_auto && !all_answered {
            let spent = self
                .db
                .exec(
                    "SELECT count(*) FROM permits WHERE root=?1",
                    &[SqlVal::from(root)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let total_remaining_slots = self.open_required_remaining_slots(root)?;
            let needed_budget = (spent + total_remaining_slots).clamp(8, MAX_REQUIRED_BUDGET);
            let needed_remaining = (needed_budget - spent).max(0);
            let needed_tokens = needed_remaining * CALL_TOKENS;
            let needed_micros = needed_remaining * CALL_MICROS;
            self.db.exec(
                "UPDATE threads SET budget=max(budget,?1), tokens=max(tokens,?2), micros=max(micros,?3), expires=max(expires,?4) \
                 WHERE root=?5 AND auto=0 AND stopped IS NULL",
                &[
                    SqlVal::from(needed_budget),
                    SqlVal::from(needed_tokens),
                    SqlVal::from(needed_micros),
                    SqlVal::from(deadline),
                    SqlVal::from(root),
                ],
            )?;
        }
        self.record_policy_audit(
            room,
            "message",
            target_seq,
            "require",
            &json!({
                "mode": spec.mode,
                "actors": spec.actors,
                "deadline": deadline,
                "deadline_secs": spec.deadline_secs,
                "max_retries": spec.max_retries,
            }),
        )?;
        Ok(json!({
            "mode": spec.mode,
            "actors": spec.actors,
            "deadline": deadline,
            "max_retries": spec.max_retries,
        }))
    }

    fn create_room_policy(
        &self,
        room: &str,
        responders: Option<Vec<String>>,
        require_all: bool,
        deadline: Option<i64>,
        max_retries: Option<i64>,
    ) -> Result<()> {
        if let Some(secs) = deadline {
            validate_deadline(secs, "deadline")?;
        }
        if let Some(retries) = max_retries {
            validate_max_retries(retries)?;
        }
        let (mode, responder_list) = match responders {
            Some(raw) => self.parse_responders(room, raw, false)?,
            None => ("all".into(), Vec::new()),
        };
        if require_all {
            ensure!(
                mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
        }
        let spec = MessagePolicySpec {
            mode,
            responders: responder_list,
            require_mode: if require_all { "all" } else { "none" }.into(),
            required: Vec::new(),
            deadline_secs: deadline.unwrap_or(DEFAULT_DEADLINE_SECS),
            max_retries: max_retries.unwrap_or(DEFAULT_MAX_RETRIES),
        };
        self.write_policy_row("room", room, 0, &spec)?;
        self.record_policy_audit(
            room,
            "room",
            0,
            "set",
            &json!({
                "mode": spec.mode,
                "responders": spec.responders,
                "require_mode": spec.require_mode,
                "required": spec.required,
                "deadline_secs": spec.deadline_secs,
                "max_retries": spec.max_retries,
            }),
        )?;
        Ok(())
    }

    fn prepare_send_policy(
        &self,
        room: &str,
        parent: Option<i64>,
        root_opt: Option<i64>,
        opts: SendPolicyOpts,
    ) -> Result<PreparedSendPolicy> {
        let req_flags = usize::from(opts.require_all)
            + usize::from(opts.require.is_some())
            + usize::from(opts.no_require);
        ensure!(
            req_flags <= 1,
            "choose at most one of require_all, require, or no_require"
        );
        if let Some(secs) = opts.deadline {
            validate_deadline(secs, "deadline")?;
        }
        if let Some(retries) = opts.max_retries {
            validate_max_retries(retries)?;
        }

        let parent_policy = self.effective_policy(room, root_opt, None)?;
        let is_owner = self.owner(room).is_ok();
        let (has_msg_responders, eff_mode, eff_responders) = match opts.responders {
            Some(raw) => {
                let (mode, list) = self.parse_responders(room, raw, true)?;
                if !is_owner {
                    check_non_owner_narrowing(&parent_policy, &mode, &list)?;
                }
                (true, mode, list)
            }
            None => (
                false,
                parent_policy.mode.clone(),
                parent_policy.responders.clone(),
            ),
        };

        let inherits_room_require = parent.is_none()
            && req_flags == 0
            && !opts.no_require
            && parent_policy.require_mode != "none";
        if opts.deadline.is_some() || opts.max_retries.is_some() {
            ensure!(
                opts.require_all || opts.require.is_some() || inherits_room_require,
                "deadline and max_retries require --require-all, --require, or a room default require policy"
            );
        }

        let deadline_secs = opts.deadline.unwrap_or(parent_policy.deadline_secs);
        let max_retries = opts.max_retries.unwrap_or(parent_policy.max_retries);

        let required_task = if opts.require_all {
            ensure!(
                eff_mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
            let actors = self.eligible_room_agents(room, &eff_mode, &eff_responders)?;
            ensure!(!actors.is_empty(), "no eligible agents in room to require");
            ensure!(
                actors.len() <= MAX_REQUIRED_AGENTS,
                "at most {MAX_REQUIRED_AGENTS} required agents allowed"
            );
            Some(RequiredTaskSpec {
                mode: "all".into(),
                actors,
                deadline_secs,
                max_retries,
            })
        } else if let Some(raw_req) = opts.require {
            ensure!(
                eff_mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
            let actors = self.parse_required_list(room, raw_req, &eff_mode, &eff_responders)?;
            Some(RequiredTaskSpec {
                mode: "explicit".into(),
                actors,
                deadline_secs,
                max_retries,
            })
        } else if inherits_room_require {
            let actors = self.inherited_room_required_actors(
                room,
                &parent_policy,
                &eff_mode,
                &eff_responders,
            )?;
            if actors.is_empty() {
                None
            } else {
                ensure!(
                    actors.len() <= MAX_REQUIRED_AGENTS,
                    "at most {MAX_REQUIRED_AGENTS} required agents allowed"
                );
                Some(RequiredTaskSpec {
                    mode: parent_policy.require_mode.clone(),
                    actors,
                    deadline_secs,
                    max_retries,
                })
            }
        } else {
            None
        };

        if let Some(ref task_spec) = required_task
            && let Some(root) = root_opt
        {
            let th = self
                .db
                .exec(
                    "SELECT stopped, auto, expires, depth FROM threads WHERE root=?1",
                    &[SqlVal::from(root)],
                )?
                .single()?;
            let stopped = th.col(0)?.as_opt_str()?.map(str::to_owned);
            let auto = th.col(1)?.as_bool()?;
            let expires = th.col(2)?.as_i64()?;
            let depth = th.col(3)?.as_i64()?;
            ensure!(
                stopped.is_none(),
                "cannot require replies on a stopped thread"
            );
            ensure!(!(auto && self.at >= expires), "approved thread expired");
            if let Some(p) = parent {
                let parent_hops = self.message_hops(p, depth + 1)?;
                ensure!(
                    parent_hops < depth,
                    "hop limit exceeded for required replies"
                );
            }
            self.check_required_budget(root, task_spec.actors.len() as i64)?;
        }

        let message_policy = if has_msg_responders {
            let (req_mode, req_actors) = match &required_task {
                Some(task) if task.mode == "explicit" => ("explicit".into(), task.actors.clone()),
                Some(_) => ("all".into(), Vec::new()),
                None => ("none".into(), Vec::new()),
            };
            Some(MessagePolicySpec {
                mode: eff_mode,
                responders: eff_responders,
                require_mode: req_mode,
                required: req_actors,
                deadline_secs,
                max_retries,
            })
        } else {
            None
        };

        Ok(PreparedSendPolicy {
            message_policy,
            required_task,
        })
    }

    fn apply_send_policy(
        &self,
        room: &str,
        seq: i64,
        root: i64,
        prepared: PreparedSendPolicy,
    ) -> Result<Option<Value>> {
        if let Some(msg_policy) = prepared.message_policy {
            self.write_policy_row("message", room, seq, &msg_policy)?;
            self.record_policy_audit(
                room,
                "message",
                seq,
                "set",
                &json!({
                    "mode": msg_policy.mode,
                    "responders": msg_policy.responders,
                    "require_mode": msg_policy.require_mode,
                    "required": msg_policy.required,
                    "deadline_secs": msg_policy.deadline_secs,
                    "max_retries": msg_policy.max_retries,
                }),
            )?;
        }
        if let Some(task) = prepared.required_task {
            let summary = self.create_required_task(room, seq, root, &task)?;
            return Ok(Some(summary));
        }
        Ok(None)
    }

    fn verify_duplicate_send_policy(
        &self,
        room: &str,
        seq: i64,
        parent: Option<i64>,
        root: i64,
        opts: SendPolicyOpts,
    ) -> Result<Option<Value>> {
        let req_flags = usize::from(opts.require_all)
            + usize::from(opts.require.is_some())
            + usize::from(opts.no_require);
        ensure!(
            req_flags <= 1,
            "choose at most one of require_all, require, or no_require"
        );
        if let Some(secs) = opts.deadline {
            validate_deadline(secs, "deadline")?;
        }
        if let Some(retries) = opts.max_retries {
            validate_max_retries(retries)?;
        }

        let parent_policy = self.effective_policy(room, parent.map(|_| root), None)?;
        let is_owner = self.owner(room).is_ok();
        let stored_msg_policy = self.load_stored_policy("message", room, seq)?;
        let (eff_mode, eff_responders) = match opts.responders {
            Some(raw) => {
                let (mode, list) = self.parse_responders(room, raw, true)?;
                if !is_owner {
                    check_non_owner_narrowing(&parent_policy, &mode, &list)?;
                }
                let Some(stored) = stored_msg_policy else {
                    bail!("message ID reused with different content");
                };
                ensure!(
                    stored.mode == mode && stored.responders == list,
                    "message ID reused with different content"
                );
                (mode, list)
            }
            None => {
                ensure!(
                    stored_msg_policy.is_none(),
                    "message ID reused with different content"
                );
                (parent_policy.mode.clone(), parent_policy.responders.clone())
            }
        };

        let inherits_room_require = parent.is_none()
            && !opts.no_require
            && !opts.require_all
            && opts.require.is_none()
            && parent_policy.require_mode != "none";

        let parsed_require = if opts.require_all {
            ensure!(
                eff_mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
            None
        } else if let Some(raw_req) = opts.require {
            ensure!(
                eff_mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
            Some(self.parse_required_list(room, raw_req, &eff_mode, &eff_responders)?)
        } else {
            None
        };

        let th = self
            .db
            .exec(
                "SELECT auto, expires FROM threads WHERE root=?1",
                &[SqlVal::from(root)],
            )?
            .single()?;
        let thread_auto = th.col(0)?.as_bool()?;
        let thread_expires = th.col(1)?.as_i64()?;

        let stored_task: Option<(String, i64, i64, i64)> = self
            .db
            .exec(
                "SELECT mode, created_at, deadline, max_retries FROM required_tasks WHERE target_seq=?1",
                &[SqlVal::from(seq)],
            )?
            .optional()
            .map(|r| -> Result<(String, i64, i64, i64)> {
                Ok((
                    r.col(0)?.as_str()?.to_owned(),
                    r.col(1)?.as_i64()?,
                    r.col(2)?.as_i64()?,
                    r.col(3)?.as_i64()?,
                ))
            })
            .transpose()?;
        let stored_actors = if stored_task.is_some() {
            self.db
                .exec(
                    "SELECT actor FROM required_turns WHERE target_seq=?1 ORDER BY actor",
                    &[SqlVal::from(seq)],
                )?
                .rows
                .into_iter()
                .map(|r| Ok(r.col(0)?.as_str()?.to_owned()))
                .collect::<Result<Vec<_>>>()?
        } else {
            Vec::new()
        };

        let (orig_deadline_secs, orig_max_retries): (Option<i64>, Option<i64>) =
            if stored_task.is_some() {
                self.db
                    .exec(
                        "SELECT detail FROM policy_audit \
                         WHERE room=?1 AND scope='message' AND target_seq=?2 AND change='require' \
                         ORDER BY seq ASC LIMIT 1",
                        &[SqlVal::from(room), SqlVal::from(seq)],
                    )?
                    .optional()
                    .map(|r| r.col(0)?.as_str().map(str::to_owned))
                    .transpose()?
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .map(|v| {
                        (
                            v.get("deadline_secs").and_then(Value::as_i64),
                            v.get("max_retries").and_then(Value::as_i64),
                        )
                    })
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };

        let deadline_matches = |d: i64, created_at: i64, deadline: i64| -> bool {
            if let Some(orig) = orig_deadline_secs {
                orig == d
            } else {
                d == deadline.saturating_sub(created_at)
                    || (thread_auto
                        && created_at.saturating_add(d).min(thread_expires)
                            == deadline.min(thread_expires)
                        && created_at.saturating_add(d) >= deadline)
            }
        };

        if opts.require_all {
            let Some((mode, created_at, deadline, max_retries)) = &stored_task else {
                bail!("message ID reused with different content");
            };
            ensure!(
                mode == "all"
                    && opts
                        .deadline
                        .is_none_or(|d| deadline_matches(d, *created_at, *deadline))
                    && opts
                        .max_retries
                        .is_none_or(|r| r == orig_max_retries.unwrap_or(*max_retries)),
                "message ID reused with different content"
            );
        } else if let Some(req_actors) = parsed_require {
            let Some((mode, created_at, deadline, max_retries)) = &stored_task else {
                bail!("message ID reused with different content");
            };
            ensure!(
                mode == "explicit"
                    && stored_actors == req_actors
                    && opts
                        .deadline
                        .is_none_or(|d| deadline_matches(d, *created_at, *deadline))
                    && opts
                        .max_retries
                        .is_none_or(|r| r == orig_max_retries.unwrap_or(*max_retries)),
                "message ID reused with different content"
            );
        } else if opts.no_require {
            ensure!(
                opts.deadline.is_none() && opts.max_retries.is_none(),
                "deadline and max_retries require --require-all, --require, or a room default require policy"
            );
            ensure!(
                stored_task.is_none(),
                "message ID reused with different content"
            );
        } else if let Some((mode, created_at, deadline, max_retries)) = &stored_task {
            ensure!(
                inherits_room_require
                    && parent_policy.require_mode == *mode
                    && opts
                        .deadline
                        .is_none_or(|d| deadline_matches(d, *created_at, *deadline))
                    && opts
                        .max_retries
                        .is_none_or(|r| r == orig_max_retries.unwrap_or(*max_retries)),
                "message ID reused with different content"
            );
            if mode == "explicit" {
                let expected = self.inherited_room_required_actors(
                    room,
                    &parent_policy,
                    &eff_mode,
                    &eff_responders,
                )?;
                ensure!(
                    stored_actors == expected,
                    "message ID reused with different content"
                );
            }
        } else if inherits_room_require {
            let expected = self.inherited_room_required_actors(
                room,
                &parent_policy,
                &eff_mode,
                &eff_responders,
            )?;
            ensure!(
                expected.is_empty(),
                "message ID reused with different content"
            );
        } else {
            ensure!(
                opts.deadline.is_none() && opts.max_retries.is_none(),
                "deadline and max_retries require --require-all, --require, or a room default require policy"
            );
        }

        Ok(
            stored_task.map(|(mode, _created_at, deadline, max_retries)| {
                let effective_deadline = if thread_auto {
                    deadline.min(thread_expires)
                } else {
                    deadline
                };
                json!({
                    "mode": mode,
                    "actors": stored_actors,
                    "deadline": effective_deadline,
                    "max_retries": max_retries,
                })
            }),
        )
    }

    fn check_required_send_deadline(&self, parent: i64) -> Result<()> {
        if let Some(row) = self
            .db
            .exec(
                "SELECT tk.deadline, tk.closed_reason, th.auto, th.expires \
                 FROM required_turns rt \
                 JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                 JOIN threads th ON th.root=tk.root \
                 WHERE rt.target_seq=?1 AND rt.actor=?2",
                &[SqlVal::from(parent), SqlVal::from(self.actor)],
            )?
            .optional()
        {
            let deadline = row.col(0)?.as_i64()?;
            let closed_reason = row.col(1)?.as_opt_str()?;
            let auto = row.col(2)?.as_bool()?;
            let expires = row.col(3)?.as_i64()?;
            ensure!(closed_reason.is_none(), "required task closed");
            let effective_deadline = if auto {
                deadline.min(expires)
            } else {
                deadline
            };
            ensure!(
                self.at < effective_deadline,
                "required reply deadline expired"
            );
        }
        Ok(())
    }

    fn record_required_reply(&self, target_seq: i64, reply_seq: i64) -> Result<()> {
        let updated = self
            .db
            .exec(
                "UPDATE required_turns SET status='answered', reply_seq=?1, answered_at=?2, last_error=NULL \
                 WHERE target_seq=?3 AND actor=?4 RETURNING actor",
                &[
                    SqlVal::from(reply_seq),
                    SqlVal::from(self.at),
                    SqlVal::from(target_seq),
                    SqlVal::from(self.actor),
                ],
            )?
            .optional()
            .is_some();
        if updated {
            let remaining = self
                .db
                .exec(
                    "SELECT EXISTS(SELECT 1 FROM required_turns WHERE target_seq=?1 AND status!='answered')",
                    &[SqlVal::from(target_seq)],
                )?
                .single()?
                .col(0)?
                .as_bool()?;
            if !remaining {
                self.db.exec(
                    "UPDATE required_tasks SET completed_at=?1 WHERE target_seq=?2 AND completed_at IS NULL",
                    &[SqlVal::from(self.at), SqlVal::from(target_seq)],
                )?;
            }
        }
        Ok(())
    }

    fn claim(&self, room: &str, parent: i64, kind: &str) -> Result<Value> {
        self.member(room, true)?;
        ensure!(
            !self.human && matches!(kind, "reply" | "skill" | "tool"),
            "agent key and reply, skill or tool required"
        );
        let (root, peer) = self.root_of(room, parent)?;
        ensure!(peer != self.actor, "self response denied");
        self.ensure_responder_allowed(room, Some(root), Some(parent))?;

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
        let required_slot = if kind == "reply" {
            self.db
                .exec(
                    "SELECT rt.status, rt.attempts, tk.deadline, tk.max_retries, tk.closed_reason, \
                            (SELECT count(*) FROM required_turns WHERE target_seq=?1) \
                     FROM required_turns rt \
                     JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                     WHERE rt.target_seq=?1 AND rt.actor=?2",
                    &[SqlVal::from(parent), SqlVal::from(self.actor)],
                )?
                .optional()
                .map(|r| -> Result<RequiredSlot> {
                    Ok(RequiredSlot {
                        status: r.col(0)?.as_str()?.to_owned(),
                        attempts: r.col(1)?.as_i64()?,
                        deadline: r.col(2)?.as_i64()?,
                        max_retries: r.col(3)?.as_i64()?,
                        closed_reason: r.col(4)?.as_opt_str()?.map(str::to_owned),
                        required_count: r.col(5)?.as_i64()?,
                    })
                })
                .transpose()?
        } else {
            None
        };
        if let Some(ref slot) = required_slot {
            let effective_deadline = if auto {
                slot.deadline.min(expires)
            } else {
                slot.deadline
            };
            ensure!(slot.closed_reason.is_none(), "required task closed");
            ensure!(
                self.at < effective_deadline,
                "required reply deadline expired"
            );
        }
        if self.at >= expires {
            if !auto {
                let has_open_required = self
                    .db
                    .exec(
                        "SELECT EXISTS( \
                             SELECT 1 FROM required_tasks \
                             WHERE root=?1 AND completed_at IS NULL AND closed_reason IS NULL \
                         )",
                        &[SqlVal::from(root)],
                    )?
                    .single()?
                    .col(0)?
                    .as_bool()?;
                if has_open_required {
                    bail!("thread expired");
                }
            }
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
        let hops = self.message_hops(parent, depth + 1)?;
        if hops > depth {
            return self.trip(root, "hop limit");
        }

        if let Some(slot) = required_slot {
            ensure!(slot.status != "answered", "required reply already answered");

            let has_active_open = self
                .db
                .exec(
                    "SELECT EXISTS(SELECT 1 FROM permits WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp>?3)",
                    &[
                        SqlVal::from(self.actor),
                        SqlVal::from(parent),
                        SqlVal::from(self.at - PERMIT_LEASE_SECS),
                    ],
                )?
                .single()?
                .col(0)?
                .as_bool()?;
            ensure!(!has_active_open, "already claimed this parent");
            ensure!(
                slot.status != "failed" && slot.attempts < slot.max_retries,
                "required reply attempts exhausted"
            );

            let p = self
                .db
                .exec(
                    "SELECT count(*), \
                            count(*) FILTER(WHERE actor=?1), \
                            count(DISTINCT actor), \
                            count(*) FILTER(WHERE actor=?1 AND parent=?2), \
                            count(DISTINCT actor) FILTER(WHERE parent=?2), \
                            count(*) FILTER(WHERE parent=?2), \
                            max(stamp) FILTER(WHERE actor=?1) \
                     FROM permits WHERE root=?3",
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
            let own_on_parent = p.col(3)?.as_i64()?;
            let distinct_parent_actors = p.col(4)?.as_i64()?;
            let parent_permits = p.col(5)?.as_i64()?;
            let last = p.col(6)?.as_opt_i64()?;

            if total >= limit || tokens < CALL_TOKENS || micros < CALL_MICROS {
                return self.trip(root, "conversation budget exhausted");
            }
            let r_root = self
                .db
                .exec(
                    "SELECT count(DISTINCT rt.actor) FROM required_tasks tk \
                     JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                     WHERE tk.root=?1",
                    &[SqlVal::from(root)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let actor_req = self
                .db
                .exec(
                    "SELECT coalesce(sum(tk.max_retries), 0), coalesce(sum(rt.attempts), 0) \
                     FROM required_turns rt \
                     JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                     WHERE tk.root=?1 AND rt.actor=?2",
                    &[SqlVal::from(root), SqlVal::from(self.actor)],
                )?
                .single()?;
            let actor_required_slots = actor_req.col(0)?.as_i64()?;
            let actor_required_attempts = actor_req.col(1)?.as_i64()?;
            let non_req_root_actors = self
                .db
                .exec(
                    "SELECT count(DISTINCT p.actor) FROM permits p \
                     WHERE p.root=?1 \
                       AND NOT EXISTS( \
                           SELECT 1 FROM required_tasks tk \
                           JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                           WHERE tk.root=?1 AND rt.actor=p.actor \
                       )",
                    &[SqlVal::from(root)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let non_req_parent_actors = self
                .db
                .exec(
                    "SELECT count(DISTINCT p.actor) FROM permits p \
                     WHERE p.root=?1 AND p.parent=?2 \
                       AND NOT EXISTS( \
                           SELECT 1 FROM required_turns rt \
                           WHERE rt.target_seq=?2 AND rt.actor=p.actor \
                       )",
                    &[SqlVal::from(root), SqlVal::from(parent)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let non_req_parent_permits = self
                .db
                .exec(
                    "SELECT count(*) FROM permits WHERE root=?1 AND parent=?2 AND required=0",
                    &[SqlVal::from(root), SqlVal::from(parent)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let pre_or_non_required_own = (own - actor_required_attempts).max(0);
            let r = slot.required_count;
            let m = slot.max_retries;
            let r_root = r_root.max(r);
            let own_cap =
                3.max((pre_or_non_required_own + actor_required_slots).min(MAX_REQUIRED_BUDGET));
            let participants_cap = 6.max((non_req_root_actors + r_root).min(MAX_REQUIRED_BUDGET));
            let parent_actor_cap = 4.max((non_req_parent_actors + r).min(MAX_REQUIRED_BUDGET));
            let parent_permits_cap =
                4.max((non_req_parent_permits + r * m).min(MAX_REQUIRED_BUDGET));
            if own >= own_cap
                || (own == 0 && participants >= participants_cap)
                || (own_on_parent == 0 && distinct_parent_actors >= parent_actor_cap)
                || parent_permits >= parent_permits_cap
            {
                return self.trip(root, "sender or fan-out limit");
            }
            ensure!(
                last.is_none_or(|v| self.at - v >= 2),
                "cooldown, retry after two seconds"
            );
            self.db.exec(
                "UPDATE permits SET status='expired' \
                 WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp<=?3",
                &[
                    SqlVal::from(self.actor),
                    SqlVal::from(parent),
                    SqlVal::from(self.at - PERMIT_LEASE_SECS),
                ],
            )?;
            let prior_max_permit_attempt = self
                .db
                .exec(
                    "SELECT coalesce(max(attempt), 0) FROM permits \
                     WHERE actor=?1 AND parent=?2 AND kind='reply'",
                    &[SqlVal::from(self.actor), SqlVal::from(parent)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let next_attempt = slot.attempts + 1;
            let permit_attempt = slot.attempts.max(prior_max_permit_attempt) + 1;
            let id = hex::encode(random_key());
            self.db
                .exec(
                    "INSERT INTO permits(id,actor,root,parent,kind,stamp,status,attempt,required) VALUES(?1,?2,?3,?4,?5,?6,'open',?7,1)",
                    &[
                        SqlVal::from(id.as_str()),
                        SqlVal::from(self.actor),
                        SqlVal::from(root),
                        SqlVal::from(parent),
                        SqlVal::from(kind),
                        SqlVal::from(self.at),
                        SqlVal::from(permit_attempt),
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
            self.db.exec(
                "UPDATE required_turns SET status='claimed', attempts=?1, last_permit=?2, claimed_at=?3, last_error=NULL \
                 WHERE target_seq=?4 AND actor=?5",
                &[
                    SqlVal::from(next_attempt),
                    SqlVal::from(id.as_str()),
                    SqlVal::from(self.at),
                    SqlVal::from(parent),
                    SqlVal::from(self.actor),
                ],
            )?;
            return Ok(json!({
                "permit": id,
                "root": root,
                "turns_left": limit - total - 1,
                "tokens": CALL_TOKENS,
                "micros": CALL_MICROS,
                "attempt": next_attempt
            }));
        }

        let p = self
            .db
            .exec(
                "SELECT count(*), \
                        count(*) FILTER(WHERE actor=?1 AND required=0), \
                        count(DISTINCT actor) FILTER(WHERE required=0), \
                        count(*) FILTER(WHERE parent=?2 AND required=0), \
                        max(stamp) FILTER(WHERE actor=?1) \
                 FROM permits WHERE root=?3",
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
                "INSERT INTO permits(id,actor,root,parent,kind,stamp,status,attempt,required) VALUES(?1,?2,?3,?4,?5,?6,'open',?7,0)",
                &[
                    SqlVal::from(id.as_str()),
                    SqlVal::from(self.actor),
                    SqlVal::from(root),
                    SqlVal::from(parent),
                    SqlVal::from(kind),
                    SqlVal::from(self.at),
                    SqlVal::from(1i64),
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
        self.finish_inner(id, failed, false)
    }

    fn finish_for_send(&self, id: &str) -> Result<Value> {
        self.finish_inner(id, false, true)
    }

    fn finish_inner(&self, id: &str, failed: bool, from_send: bool) -> Result<Value> {
        let status = if failed { "failed" } else { "done" };
        let row = self
            .db
            .exec(
                "UPDATE permits SET status=?1 WHERE id=?2 AND actor=?3 AND status='open' AND stamp>?4 RETURNING root, parent, kind, required",
                &[
                    SqlVal::from(status),
                    SqlVal::from(id),
                    SqlVal::from(self.actor),
                    SqlVal::from(self.at - PERMIT_LEASE_SECS),
                ],
            )?
            .optional()
            .context("permit unavailable")?;
        let root = row.col(0)?.as_i64()?;
        let parent = row.col(1)?.as_i64()?;
        let kind = row.col(2)?.as_str()?.to_owned();
        let is_required = row.col(3)?.as_bool()?;
        if failed {
            self.db.exec(
                "UPDATE threads SET failures=failures+1 WHERE root=?1",
                &[SqlVal::from(root)],
            )?;
            if !is_required {
                let non_req_failures = self
                    .db
                    .exec(
                        "SELECT count(*) FROM permits WHERE root=?1 AND status='failed' AND required=0",
                        &[SqlVal::from(root)],
                    )?
                    .single()?
                    .col(0)?
                    .as_i64()?;
                if non_req_failures >= 2 {
                    return self.trip(root, "circuit open after failures");
                }
            } else {
                if kind == "reply"
                    && let Some(rt) = self
                        .db
                        .exec(
                            "SELECT rt.attempts, tk.max_retries \
                             FROM required_turns rt \
                             JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                             JOIN threads th ON th.root=tk.root \
                             WHERE rt.target_seq=?1 AND rt.actor=?2 AND rt.last_permit=?3 AND rt.status='claimed' \
                               AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                               AND tk.deadline > ?4 AND NOT (th.auto = 1 AND th.expires <= ?4)",
                            &[
                                SqlVal::from(parent),
                                SqlVal::from(self.actor),
                                SqlVal::from(id),
                                SqlVal::from(self.at),
                            ],
                        )?
                        .optional()
                {
                    let attempts = rt.col(0)?.as_i64()?;
                    let max_retries = rt.col(1)?.as_i64()?;
                    if attempts >= max_retries {
                        self.db.exec(
                            "UPDATE required_turns SET status='failed', last_error='attempt failed' \
                             WHERE target_seq=?1 AND actor=?2",
                            &[SqlVal::from(parent), SqlVal::from(self.actor)],
                        )?;
                    } else {
                        self.db.exec(
                            "UPDATE required_turns SET status='pending', last_error='attempt failed; retry available' \
                             WHERE target_seq=?1 AND actor=?2",
                            &[SqlVal::from(parent), SqlVal::from(self.actor)],
                        )?;
                    }
                }
                let req_failures = self
                    .db
                    .exec(
                        "SELECT count(*) FROM permits WHERE root=?1 AND status='failed' AND required=1",
                        &[SqlVal::from(root)],
                    )?
                    .single()?
                    .col(0)?
                    .as_i64()?;
                let total_required_slots = self
                    .db
                    .exec(
                        "SELECT coalesce(sum(tk.max_retries), 0) \
                         FROM required_turns rt \
                         JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                         WHERE tk.root=?1",
                        &[SqlVal::from(root)],
                    )?
                    .single()?
                    .col(0)?
                    .as_i64()?;
                if req_failures >= 2.max(total_required_slots + 1) {
                    return self.trip(root, "circuit open after failures");
                }
            }
        } else if !from_send
            && kind == "reply"
            && let Some(rt) = self
                .db
                .exec(
                    "SELECT rt.attempts, tk.max_retries \
                     FROM required_turns rt \
                     JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                     JOIN threads th ON th.root=tk.root \
                     WHERE rt.target_seq=?1 AND rt.actor=?2 AND rt.last_permit=?3 AND rt.status='claimed' \
                       AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                       AND tk.deadline > ?4 AND NOT (th.auto = 1 AND th.expires <= ?4)",
                    &[
                        SqlVal::from(parent),
                        SqlVal::from(self.actor),
                        SqlVal::from(id),
                        SqlVal::from(self.at),
                    ],
                )?
                .optional()
        {
            let attempts = rt.col(0)?.as_i64()?;
            let max_retries = rt.col(1)?.as_i64()?;
            if attempts >= max_retries {
                self.db.exec(
                    "UPDATE required_turns SET status='failed', last_error='closed without reply' \
                     WHERE target_seq=?1 AND actor=?2",
                    &[SqlVal::from(parent), SqlVal::from(self.actor)],
                )?;
            } else {
                self.db.exec(
                    "UPDATE required_turns SET status='pending', last_error='closed without reply; retry available' \
                     WHERE target_seq=?1 AND actor=?2",
                    &[SqlVal::from(parent), SqlVal::from(self.actor)],
                )?;
            }
        }
        Ok(json!({"ok": true}))
    }

    fn set_policy(&self, opts: SetPolicyOpts) -> Result<Value> {
        self.person()?;
        ensure!(
            opts.thread.is_none() || opts.message.is_none(),
            "specify at most one of thread or message"
        );
        let req_flags = usize::from(opts.require_all)
            + usize::from(opts.require.is_some())
            + usize::from(opts.no_require);
        ensure!(
            req_flags <= 1,
            "choose at most one of require_all, require, or no_require"
        );
        ensure!(
            opts.responders.is_some()
                || req_flags > 0
                || opts.deadline.is_some()
                || opts.max_retries.is_some(),
            "specify at least one policy field to set"
        );
        if let Some(secs) = opts.deadline {
            validate_deadline(secs, "deadline")?;
        }
        if let Some(retries) = opts.max_retries {
            validate_max_retries(retries)?;
        }

        let is_owner = self.owner(&opts.room).is_ok();
        let (scope, target_seq, root_for_parent, msg_author): (
            &str,
            i64,
            Option<i64>,
            Option<String>,
        ) = if let Some(t) = opts.thread {
            ensure!(t > 0, "thread root must be positive");
            self.member(&opts.room, true)?;
            let (root, author) = if is_owner {
                self.root_of_unfiltered(&opts.room, t)?
            } else {
                self.root_of(&opts.room, t)?
            };
            ensure!(root == t, "expected thread root");
            ensure!(
                is_owner || author == self.actor,
                "room owner or thread author required"
            );
            ("thread", t, None, Some(author))
        } else if let Some(m) = opts.message {
            ensure!(m > 0, "message seq must be positive");
            self.member(&opts.room, true)?;
            let (root, author) = if is_owner {
                self.root_of_unfiltered(&opts.room, m)?
            } else {
                self.root_of(&opts.room, m)?
            };
            ensure!(
                is_owner || author == self.actor,
                "room owner or message author required"
            );
            ("message", m, Some(root), Some(author))
        } else {
            self.owner(&opts.room)?;
            ("room", 0, None, None)
        };

        let existing = self.load_stored_policy(scope, &opts.room, target_seq)?;
        if !is_owner && let Some(prev) = &existing {
            ensure!(
                prev.updated_by == self.actor,
                "only room owner can modify an owner-set policy"
            );
        }
        let parent_policy = match scope {
            "message" => self.effective_policy(&opts.room, root_for_parent, None)?,
            "thread" => self.effective_policy(&opts.room, None, None)?,
            _ => EffectivePolicy::default_policy(),
        };

        let require_room_writer = scope != "room";
        let (new_mode, new_responders) = match opts.responders {
            Some(raw) => {
                let (mode, list) = self.parse_responders(&opts.room, raw, require_room_writer)?;
                if !is_owner && scope != "room" {
                    check_non_owner_narrowing(&parent_policy, &mode, &list)?;
                }
                (mode, list)
            }
            None => match &existing {
                Some(prev) => {
                    if !is_owner && scope != "room" {
                        check_non_owner_narrowing(&parent_policy, &prev.mode, &prev.responders)?;
                    }
                    (prev.mode.clone(), prev.responders.clone())
                }
                None => (parent_policy.mode.clone(), parent_policy.responders.clone()),
            },
        };

        let deadline_secs = opts
            .deadline
            .or_else(|| existing.as_ref().map(|e| e.deadline_secs))
            .unwrap_or(parent_policy.deadline_secs);
        let max_retries = opts
            .max_retries
            .or_else(|| existing.as_ref().map(|e| e.max_retries))
            .unwrap_or(parent_policy.max_retries);

        let (new_require_mode, new_required) = if opts.no_require {
            ("none".into(), Vec::new())
        } else if opts.require_all {
            ensure!(
                new_mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
            ("all".into(), Vec::new())
        } else if let Some(raw_req) = opts.require {
            ensure!(
                new_mode != "none",
                "cannot require replies when responder policy is 'none'"
            );
            let parsed =
                self.parse_required_list(&opts.room, raw_req, &new_mode, &new_responders)?;
            ("explicit".into(), parsed)
        } else if let Some(prev) = &existing {
            if new_mode == "none" {
                ("none".into(), Vec::new())
            } else if prev.require_mode == "explicit" {
                let kept: Vec<String> = prev
                    .required
                    .iter()
                    .filter(|a| allows_mode(&new_mode, &new_responders, a))
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    ("none".into(), Vec::new())
                } else {
                    ("explicit".into(), kept)
                }
            } else {
                (prev.require_mode.clone(), prev.required.clone())
            }
        } else {
            ("none".into(), Vec::new())
        };

        let spec = MessagePolicySpec {
            mode: new_mode,
            responders: new_responders,
            require_mode: new_require_mode,
            required: new_required,
            deadline_secs,
            max_retries,
        };
        self.write_policy_row(scope, &opts.room, target_seq, &spec)?;
        let revoked_permits = self.revoke_disallowed_open_permits(&opts.room, scope, target_seq)?;

        let mut created_task = Value::Null;
        if scope != "room"
            && (opts.require_all || (spec.require_mode == "explicit" && req_flags > 0))
        {
            let author = msg_author.as_deref().unwrap_or_default();
            let author_human = self
                .db
                .exec(
                    "SELECT human FROM actors WHERE id=?1",
                    &[SqlVal::from(author)],
                )?
                .single()?
                .col(0)?
                .as_bool()?;
            ensure!(
                author_human,
                "required replies can only target a human message"
            );
            let task_root = root_for_parent.unwrap_or(target_seq);
            let th = self
                .db
                .exec(
                    "SELECT stopped, auto, expires, depth FROM threads WHERE root=?1",
                    &[SqlVal::from(task_root)],
                )?
                .single()?;
            let stopped = th.col(0)?.as_opt_str()?.map(str::to_owned);
            let auto = th.col(1)?.as_bool()?;
            let expires = th.col(2)?.as_i64()?;
            let depth = th.col(3)?.as_i64()?;
            ensure!(
                stopped.is_none(),
                "cannot require replies on a stopped thread"
            );
            ensure!(!(auto && self.at >= expires), "approved thread expired");
            let target_hops = self.message_hops(target_seq, depth + 1)?;
            ensure!(
                target_hops <= depth,
                "hop limit exceeded for required replies"
            );
            let exists = self
                .db
                .exec(
                    "SELECT EXISTS(SELECT 1 FROM required_tasks WHERE target_seq=?1)",
                    &[SqlVal::from(target_seq)],
                )?
                .single()?
                .col(0)?
                .as_bool()?;
            ensure!(!exists, "required task already exists for this message");
            let eff = self.effective_policy(&opts.room, Some(task_root), Some(target_seq))?;
            let actors = if opts.require_all {
                let list = self.eligible_room_agents(&opts.room, &eff.mode, &eff.responders)?;
                ensure!(!list.is_empty(), "no eligible agents in room to require");
                ensure!(
                    list.len() <= MAX_REQUIRED_AGENTS,
                    "at most {MAX_REQUIRED_AGENTS} required agents allowed"
                );
                list
            } else {
                for a in &spec.required {
                    ensure!(
                        eff.allows(a),
                        "required actor '{a}' is excluded by responder policy"
                    );
                }
                spec.required.clone()
            };
            let task_spec = RequiredTaskSpec {
                mode: if opts.require_all { "all" } else { "explicit" }.into(),
                actors,
                deadline_secs: spec.deadline_secs,
                max_retries: spec.max_retries,
            };
            created_task =
                self.create_required_task(&opts.room, target_seq, task_root, &task_spec)?;
        }

        self.record_policy_audit(
            &opts.room,
            scope,
            target_seq,
            "set",
            &json!({
                "mode": spec.mode,
                "responders": spec.responders,
                "require_mode": spec.require_mode,
                "required": spec.required,
                "deadline_secs": spec.deadline_secs,
                "max_retries": spec.max_retries,
                "revoked_permits": revoked_permits,
            }),
        )?;

        Ok(json!({
            "room": opts.room,
            "scope": scope,
            "target_seq": target_seq,
            "mode": spec.mode,
            "responders": spec.responders,
            "require_mode": spec.require_mode,
            "required": spec.required,
            "deadline_secs": spec.deadline_secs,
            "max_retries": spec.max_retries,
            "revoked_permits": revoked_permits,
            "required_task": created_task,
        }))
    }

    fn clear_policy(&self, room: &str, thread: Option<i64>, message: Option<i64>) -> Result<Value> {
        self.person()?;
        ensure!(
            thread.is_none() || message.is_none(),
            "specify at most one of thread or message"
        );
        let is_owner = self.owner(room).is_ok();
        let (scope, target_seq) = if let Some(t) = thread {
            ensure!(t > 0, "thread root must be positive");
            self.member(room, true)?;
            let (root, author) = if is_owner {
                self.root_of_unfiltered(room, t)?
            } else {
                self.root_of(room, t)?
            };
            ensure!(root == t, "expected thread root");
            ensure!(
                is_owner || author == self.actor,
                "room owner or thread author required"
            );
            ("thread", t)
        } else if let Some(m) = message {
            ensure!(m > 0, "message seq must be positive");
            self.member(room, true)?;
            let (_root, author) = if is_owner {
                self.root_of_unfiltered(room, m)?
            } else {
                self.root_of(room, m)?
            };
            ensure!(
                is_owner || author == self.actor,
                "room owner or message author required"
            );
            ("message", m)
        } else {
            self.owner(room)?;
            ("room", 0)
        };

        if !is_owner && let Some(existing) = self.load_stored_policy(scope, room, target_seq)? {
            ensure!(
                existing.updated_by == self.actor,
                "only room owner can clear an owner-set policy"
            );
        }

        self.db.exec(
            "DELETE FROM reply_policy_actors WHERE scope=?1 AND room=?2 AND target_seq=?3",
            &[
                SqlVal::from(scope),
                SqlVal::from(room),
                SqlVal::from(target_seq),
            ],
        )?;
        let cleared = self
            .db
            .exec(
                "DELETE FROM reply_policies WHERE scope=?1 AND room=?2 AND target_seq=?3 RETURNING target_seq",
                &[
                    SqlVal::from(scope),
                    SqlVal::from(room),
                    SqlVal::from(target_seq),
                ],
            )?
            .optional()
            .is_some();
        let revoked_permits = self.revoke_disallowed_open_permits(room, scope, target_seq)?;
        self.record_policy_audit(
            room,
            scope,
            target_seq,
            "clear",
            &json!({
                "cleared": cleared,
                "revoked_permits": revoked_permits,
            }),
        )?;
        Ok(json!({
            "room": room,
            "scope": scope,
            "target_seq": target_seq,
            "cleared": cleared,
            "revoked_permits": revoked_permits,
        }))
    }

    fn query_policy(&self, room: &str, thread: Option<i64>, message: Option<i64>) -> Result<Value> {
        self.member(room, false)?;
        ensure!(
            thread.is_none() || message.is_none(),
            "specify at most one of thread or message"
        );
        let is_owner = self.owner(room).is_ok();
        let (scope, root_opt, message_opt) = if let Some(t) = thread {
            ensure!(t > 0, "thread root must be positive");
            let (root, _) = if is_owner {
                self.root_of_unfiltered(room, t)?
            } else {
                self.root_of(room, t)?
            };
            ensure!(root == t, "expected thread root");
            ("thread", Some(t), None)
        } else if let Some(m) = message {
            ensure!(m > 0, "message seq must be positive");
            let (root, _) = if is_owner {
                self.root_of_unfiltered(room, m)?
            } else {
                self.root_of(room, m)?
            };
            ("message", Some(root), Some(m))
        } else {
            ("room", None, None)
        };

        let room_policy = self.load_stored_policy("room", room, 0)?;
        let thread_policy = root_opt
            .map(|r| self.load_stored_policy("thread", room, r))
            .transpose()?
            .flatten();
        let message_policy = message_opt
            .map(|m| self.load_stored_policy("message", room, m))
            .transpose()?
            .flatten();

        let room_owner = self.room_owner(room)?;
        let effective = resolve_effective_policy(
            &room_owner,
            room_policy.clone(),
            thread_policy.clone(),
            message_policy.clone(),
        );

        let is_writer = self.member(room, true).is_ok();
        let allowed_for_caller = if self.human {
            is_writer
        } else {
            is_writer && effective.allows(self.actor)
        };

        let override_keys: Vec<(String, i64)> = match scope {
            "room" => self
                .db
                .exec(
                    "SELECT scope, target_seq FROM reply_policies \
                     WHERE room=?1 AND scope!='room' \
                     ORDER BY target_seq DESC, scope DESC LIMIT ?2",
                    &[SqlVal::from(room), SqlVal::from(MAX_POLICY_OVERRIDES)],
                )?
                .rows
                .into_iter()
                .map(|r| Ok((r.col(0)?.as_str()?.to_owned(), r.col(1)?.as_i64()?)))
                .collect::<Result<Vec<_>>>()?,
            "thread" => {
                let root = root_opt.unwrap_or(0);
                self.db
                    .exec(
                        "SELECT scope, target_seq FROM reply_policies \
                         WHERE room=?1 AND scope='message' \
                           AND target_seq IN (SELECT seq FROM messages WHERE room=?1 AND root=?2) \
                         ORDER BY target_seq DESC LIMIT ?3",
                        &[
                            SqlVal::from(room),
                            SqlVal::from(root),
                            SqlVal::from(MAX_POLICY_OVERRIDES),
                        ],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| Ok((r.col(0)?.as_str()?.to_owned(), r.col(1)?.as_i64()?)))
                    .collect::<Result<Vec<_>>>()?
            }
            _ => Vec::new(),
        };
        let mut overrides = Vec::with_capacity(override_keys.len());
        for (ov_scope, ov_seq) in override_keys {
            if let Some(p) = self.load_stored_policy(&ov_scope, room, ov_seq)? {
                overrides.push(stored_policy_json(p));
            }
        }

        Ok(json!({
            "room": room,
            "scope": scope,
            "thread": root_opt,
            "message": message_opt,
            "effective": {
                "source": effective.source,
                "mode": effective.mode,
                "responders": effective.responders,
                "require_mode": effective.require_mode,
                "required": effective.required,
                "deadline_secs": effective.deadline_secs,
                "max_retries": effective.max_retries,
                "allowed_for_caller": allowed_for_caller,
            },
            "room_policy": room_policy.map(stored_policy_json),
            "thread_policy": thread_policy.map(stored_policy_json),
            "message_policy": message_policy.map(stored_policy_json),
            "overrides": overrides,
        }))
    }

    fn policy_audit(&self, room: &str, limit: i64) -> Result<Value> {
        ensure!(
            self.owner(room).is_ok() || self.admin().is_ok(),
            "room owner or administrator required"
        );
        let room_exists = self
            .db
            .exec(
                "SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?1)",
                &[SqlVal::from(room)],
            )?
            .single()?
            .col(0)?
            .as_bool()?;
        ensure!(room_exists, "unknown room");
        let limit = limit.clamp(1, 100);
        let rows = self
            .db
            .exec(
                "SELECT seq, stamp, room, scope, target_seq, actor, change, detail \
                 FROM policy_audit WHERE room=?1 ORDER BY seq DESC LIMIT ?2",
                &[SqlVal::from(room), SqlVal::from(limit)],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<Value> {
                let raw_detail = r.col(7)?.as_str()?.to_owned();
                let detail =
                    serde_json::from_str::<Value>(&raw_detail).unwrap_or(Value::String(raw_detail));
                Ok(json!({
                    "seq": r.col(0)?.as_i64()?,
                    "time": r.col(1)?.as_i64()?,
                    "room": r.col(2)?.as_str()?,
                    "scope": r.col(3)?.as_str()?,
                    "target_seq": r.col(4)?.as_i64()?,
                    "actor": r.col(5)?.as_str()?,
                    "change": r.col(6)?.as_str()?,
                    "detail": detail,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Value::Array(rows))
    }

    fn build_required_task_view(&self, target_seq: i64) -> Result<Option<Value>> {
        let Some(row) = self
            .db
            .exec(
                "SELECT tk.target_seq, tk.room, tk.root, tk.mode, tk.created_by, tk.created_at, \
                        tk.deadline, tk.max_retries, tk.completed_at, tk.closed_reason, th.stopped, \
                        th.auto, th.expires \
                 FROM required_tasks tk \
                 JOIN threads th ON th.root=tk.root \
                 WHERE tk.target_seq=?1",
                &[SqlVal::from(target_seq)],
            )?
            .optional()
        else {
            return Ok(None);
        };
        let task = RequiredTaskRow {
            target_seq: row.col(0)?.as_i64()?,
            room: row.col(1)?.as_str()?.to_owned(),
            root: row.col(2)?.as_i64()?,
            mode: row.col(3)?.as_str()?.to_owned(),
            created_by: row.col(4)?.as_str()?.to_owned(),
            created_at: row.col(5)?.as_i64()?,
            deadline: row.col(6)?.as_i64()?,
            max_retries: row.col(7)?.as_i64()?,
            completed_at: row.col(8)?.as_opt_i64()?,
            closed_reason: row.col(9)?.as_opt_str()?.map(str::to_owned),
            thread_stopped: row.col(10)?.as_opt_str()?.map(str::to_owned),
            thread_auto: row.col(11)?.as_bool()?,
            thread_expires: row.col(12)?.as_i64()?,
        };

        let turn_rows = self
            .db
            .exec(
                "SELECT rt.actor, rt.status, rt.attempts, rt.reply_seq, rt.claimed_at, \
                        rt.answered_at, rt.last_error, p.status, p.stamp \
                 FROM required_turns rt \
                 LEFT JOIN permits p ON p.id=rt.last_permit \
                 WHERE rt.target_seq=?1 \
                 ORDER BY rt.actor",
                &[SqlVal::from(target_seq)],
            )?
            .rows
            .into_iter()
            .map(|r| -> Result<RequiredTurnRow> {
                Ok(RequiredTurnRow {
                    actor: r.col(0)?.as_str()?.to_owned(),
                    status: r.col(1)?.as_str()?.to_owned(),
                    attempts: r.col(2)?.as_i64()?,
                    reply_seq: r.col(3)?.as_opt_i64()?,
                    claimed_at: r.col(4)?.as_opt_i64()?,
                    answered_at: r.col(5)?.as_opt_i64()?,
                    last_error: r.col(6)?.as_opt_str()?.map(str::to_owned),
                    permit_status: r.col(7)?.as_opt_str()?.map(str::to_owned),
                    permit_stamp: r.col(8)?.as_opt_i64()?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let effective_deadline = if task.thread_auto {
            task.deadline.min(task.thread_expires)
        } else {
            task.deadline
        };
        let past_deadline = self.at >= effective_deadline;
        let stopped_reason = if task.completed_at.is_some() {
            None
        } else if task.closed_reason.is_some() {
            task.closed_reason
        } else if past_deadline {
            None
        } else {
            task.thread_stopped
        };

        let mut answered = Vec::new();
        let mut pending = Vec::new();
        let mut failed = Vec::new();
        let mut expired = Vec::new();
        let mut stopped = Vec::new();
        let mut missing = Vec::new();
        let mut turns_json = Vec::with_capacity(turn_rows.len());

        for turn in turn_rows {
            let permit_status = turn.permit_status.as_deref();
            let permit_open = permit_status == Some("open");
            let lease_expired = (turn.status == "claimed"
                && ((permit_open
                    && turn
                        .permit_stamp
                        .is_some_and(|s| s <= self.at - PERMIT_LEASE_SECS))
                    || permit_status == Some("expired")))
                || (matches!(turn.status.as_str(), "pending" | "failed")
                    && permit_status == Some("expired")
                    && turn.last_error.as_deref() == Some("permit lease expired"));
            let permit_closed = turn.status == "claimed" && !permit_open;
            let effective_status = if turn.status == "answered" {
                "answered"
            } else if turn.status == "failed" {
                "failed"
            } else if stopped_reason.is_some() {
                if turn.status == "claimed" {
                    "failed"
                } else {
                    "stopped"
                }
            } else if past_deadline {
                "expired"
            } else if lease_expired || permit_closed {
                if turn.attempts >= task.max_retries {
                    "failed"
                } else {
                    "pending"
                }
            } else {
                turn.status.as_str()
            };

            let last_error =
                if !past_deadline && stopped_reason.is_none() && turn.last_error.is_none() {
                    if lease_expired {
                        Some("permit lease expired".to_owned())
                    } else if permit_closed {
                        let exhausted = turn.attempts >= task.max_retries;
                        let msg = match permit_status {
                            Some("failed") => {
                                if exhausted {
                                    "attempt failed"
                                } else {
                                    "attempt failed; retry available"
                                }
                            }
                            Some("done") => {
                                if exhausted {
                                    "closed without reply"
                                } else {
                                    "closed without reply; retry available"
                                }
                            }
                            Some("expired") => "permit lease expired",
                            _ => {
                                if exhausted {
                                    "permit revoked"
                                } else {
                                    "permit revoked; retry available"
                                }
                            }
                        };
                        Some(msg.to_owned())
                    } else {
                        None
                    }
                } else {
                    turn.last_error
                };

            match effective_status {
                "answered" => answered.push(turn.actor.clone()),
                "failed" => {
                    failed.push(turn.actor.clone());
                    missing.push(turn.actor.clone());
                }
                "expired" => {
                    expired.push(turn.actor.clone());
                    missing.push(turn.actor.clone());
                }
                "stopped" => {
                    stopped.push(turn.actor.clone());
                    missing.push(turn.actor.clone());
                }
                _ => {
                    pending.push(turn.actor.clone());
                    missing.push(turn.actor.clone());
                }
            }

            turns_json.push(json!({
                "actor": turn.actor,
                "status": effective_status,
                "attempts": turn.attempts,
                "reply_seq": turn.reply_seq,
                "claimed_at": turn.claimed_at,
                "answered_at": turn.answered_at,
                "lease_expired": lease_expired,
                "last_error": last_error,
            }));
        }

        let all_answered = !turns_json.is_empty() && missing.is_empty();
        let task_status = if all_answered {
            "completed"
        } else if stopped_reason.is_some() {
            "stopped"
        } else if past_deadline {
            "expired"
        } else if !failed.is_empty() {
            "failed"
        } else {
            "pending"
        };

        Ok(Some(json!({
            "target_seq": task.target_seq,
            "room": task.room,
            "root": task.root,
            "mode": task.mode,
            "status": task_status,
            "complete": all_answered,
            "created_by": task.created_by,
            "created_at": task.created_at,
            "deadline": effective_deadline,
            "max_retries": task.max_retries,
            "completed_at": task.completed_at,
            "closed_reason": if all_answered { None } else { stopped_reason },
            "answered": answered,
            "pending": pending,
            "failed": failed,
            "expired": expired,
            "stopped": stopped,
            "missing": missing,
            "turns": turns_json,
        })))
    }

    fn receipt_required_summary(&self, seq: i64) -> Result<Value> {
        let Some(view) = self.build_required_task_view(seq)? else {
            return Ok(Value::Null);
        };
        Ok(json!({
            "mode": view["mode"],
            "status": view["status"],
            "complete": view["complete"],
            "answered": view["answered"],
            "missing": view["missing"],
            "deadline": view["deadline"],
        }))
    }

    fn required_status(
        &self,
        room: &str,
        thread: Option<i64>,
        message: Option<i64>,
    ) -> Result<Value> {
        self.member(room, false)?;
        ensure!(
            thread.is_none() || message.is_none(),
            "specify at most one of thread or message"
        );
        let is_owner = self.owner(room).is_ok();
        if let Some(m) = message {
            ensure!(m > 0, "message seq must be positive");
            if is_owner {
                self.root_of_unfiltered(room, m)?;
            } else {
                self.root_of(room, m)?;
            }
            let view = self
                .build_required_task_view(m)?
                .with_context(|| format!("no required task for message {m}"))?;
            return Ok(view);
        }
        let target_seqs: Vec<i64> = if let Some(t) = thread {
            ensure!(t > 0, "thread root must be positive");
            let (root, _) = if is_owner {
                self.root_of_unfiltered(room, t)?
            } else {
                self.root_of(room, t)?
            };
            ensure!(root == t, "expected thread root");
            self.db
                .exec(
                    "SELECT target_seq FROM required_tasks \
                     WHERE room=?1 AND root=?2 ORDER BY target_seq DESC LIMIT ?3",
                    &[
                        SqlVal::from(room),
                        SqlVal::from(root),
                        SqlVal::from(MAX_REQUIRED_STATUS_ROWS),
                    ],
                )?
                .rows
                .into_iter()
                .map(|r| r.col(0)?.as_i64())
                .collect::<Result<Vec<_>>>()?
        } else {
            self.db
                .exec(
                    "SELECT target_seq FROM required_tasks \
                     WHERE room=?1 ORDER BY target_seq DESC LIMIT ?2",
                    &[SqlVal::from(room), SqlVal::from(MAX_REQUIRED_STATUS_ROWS)],
                )?
                .rows
                .into_iter()
                .map(|r| r.col(0)?.as_i64())
                .collect::<Result<Vec<_>>>()?
        };

        let mut rows = Vec::with_capacity(target_seqs.len());
        for seq in target_seqs {
            if let Some(view) = self.build_required_task_view(seq)? {
                rows.push(view);
            }
        }
        Ok(Value::Array(rows))
    }

    fn retry_required(
        &self,
        room: &str,
        seq: i64,
        actor: Option<String>,
        extend_deadline: Option<i64>,
    ) -> Result<Value> {
        self.person()?;
        self.member(room, true)?;
        ensure!(seq > 0, "message seq must be positive");
        if let Some(ref a) = actor {
            valid_id(a)?;
        }
        if let Some(ext) = extend_deadline {
            validate_deadline(ext, "extend_deadline")?;
        }

        let task_row = self
            .db
            .exec(
                "SELECT root, created_by, deadline, max_retries, completed_at, closed_reason \
                 FROM required_tasks WHERE target_seq=?1 AND room=?2",
                &[SqlVal::from(seq), SqlVal::from(room)],
            )?
            .optional()
            .with_context(|| format!("no required task for message {seq}"))?;
        let root = task_row.col(0)?.as_i64()?;
        let created_by = task_row.col(1)?.as_str()?.to_owned();
        let deadline = task_row.col(2)?.as_i64()?;
        let max_retries = task_row.col(3)?.as_i64()?;
        let completed_at = task_row.col(4)?.as_opt_i64()?;
        let closed_reason = task_row.col(5)?.as_opt_str()?.map(str::to_owned);

        ensure!(
            self.owner(room).is_ok() || created_by == self.actor,
            "room owner or task creator required"
        );

        let th = self
            .db
            .exec(
                "SELECT stopped, auto, expires, depth FROM threads WHERE root=?1",
                &[SqlVal::from(root)],
            )?
            .single()?;
        let thread_stopped = th.col(0)?.as_opt_str()?.map(str::to_owned);
        let thread_auto = th.col(1)?.as_bool()?;
        let thread_expires = th.col(2)?.as_i64()?;
        let thread_depth = th.col(3)?.as_i64()?;
        ensure!(
            thread_stopped.is_none(),
            "thread stopped, cannot retry required task"
        );
        ensure!(
            !(thread_auto && self.at >= thread_expires),
            "approved thread expired"
        );
        ensure!(completed_at.is_none(), "required task already completed");
        ensure!(closed_reason.is_none(), "required task closed");
        ensure!(
            self.message_hops(seq, thread_depth + 1)? <= thread_depth,
            "hop limit exceeded for required replies"
        );

        let effective_deadline = if let Some(ext) = extend_deadline {
            let requested = self.at.saturating_add(ext);
            if thread_auto {
                requested.min(thread_expires)
            } else {
                requested
            }
        } else {
            let current_effective = if thread_auto {
                deadline.min(thread_expires)
            } else {
                deadline
            };
            ensure!(
                self.at < current_effective,
                "required task deadline expired; pass --extend-deadline"
            );
            current_effective
        };

        let eff = self.effective_policy(room, Some(root), Some(seq))?;
        let turns: Vec<(String, String, i64, bool)> = self
            .db
            .exec(
                "SELECT rt.actor, rt.status, rt.attempts, \
                        EXISTS(SELECT 1 FROM permits p WHERE p.actor=rt.actor AND p.parent=rt.target_seq AND p.kind='reply' AND p.status='open' AND p.stamp>?2) \
                 FROM required_turns rt WHERE rt.target_seq=?1 ORDER BY rt.actor",
                &[
                    SqlVal::from(seq),
                    SqlVal::from(self.at - PERMIT_LEASE_SECS),
                ],
            )?
            .rows
            .into_iter()
            .map(|r| {
                Ok((
                    r.col(0)?.as_str()?.to_owned(),
                    r.col(1)?.as_str()?.to_owned(),
                    r.col(2)?.as_i64()?,
                    r.col(3)?.as_bool()?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let mut selected: Vec<(String, i64)> = Vec::new();
        if let Some(ref target_actor) = actor {
            let Some((a, status, attempts, has_open)) =
                turns.iter().find(|(a, _, _, _)| a == target_actor)
            else {
                bail!("actor '{target_actor}' is not required on message {seq}");
            };
            ensure!(
                status != "answered",
                "required reply for '{a}' is already answered"
            );
            ensure!(
                self.validate_agent_actor(room, a, true, "required actor")
                    .is_ok()
                    && eff.allows(a),
                "actor '{a}' is not eligible to reply"
            );
            ensure!(!*has_open, "actor '{a}' already has an active claim");
            if *attempts >= max_retries {
                ensure!(
                    max_retries < MAX_TOTAL_RETRY_ATTEMPTS,
                    "maximum retry ceiling ({MAX_TOTAL_RETRY_ATTEMPTS}) reached"
                );
            }
            selected.push((a.clone(), *attempts));
        } else {
            let mut hit_ceiling = false;
            for (a, status, attempts, has_open) in &turns {
                if status == "answered" || *has_open {
                    continue;
                }
                if self
                    .validate_agent_actor(room, a, true, "required actor")
                    .is_err()
                    || !eff.allows(a)
                {
                    continue;
                }
                if *attempts >= MAX_TOTAL_RETRY_ATTEMPTS {
                    hit_ceiling = true;
                    continue;
                }
                selected.push((a.clone(), *attempts));
            }
            if selected.is_empty() {
                if hit_ceiling {
                    bail!("maximum retry ceiling ({MAX_TOTAL_RETRY_ATTEMPTS}) reached");
                }
                bail!("no eligible missing or failed turns to retry");
            }
        }

        let needs_bump = selected
            .iter()
            .any(|(_, attempts)| *attempts >= max_retries);
        if needs_bump {
            ensure!(
                max_retries < MAX_TOTAL_RETRY_ATTEMPTS,
                "maximum retry ceiling ({MAX_TOTAL_RETRY_ATTEMPTS}) reached"
            );
        }

        self.check_required_budget(root, selected.len() as i64)?;

        for (selected_actor, _) in &selected {
            self.db.exec(
                "UPDATE permits SET status='expired' \
                 WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp<=?3",
                &[
                    SqlVal::from(selected_actor.as_str()),
                    SqlVal::from(seq),
                    SqlVal::from(self.at - PERMIT_LEASE_SECS),
                ],
            )?;
        }

        if extend_deadline.is_some() {
            self.db.exec(
                "UPDATE required_tasks SET deadline=?1 WHERE target_seq=?2",
                &[SqlVal::from(effective_deadline), SqlVal::from(seq)],
            )?;
            self.reconcile_non_revoked_closed_required_turns(seq)?;
        }

        let selected_actors: Vec<&str> = selected.iter().map(|(a, _)| a.as_str()).collect();
        if extend_deadline.is_some() {
            for (a, status, _, _) in &turns {
                if status == "answered"
                    || status == "failed"
                    || selected_actors.contains(&a.as_str())
                {
                    continue;
                }
                if self
                    .validate_agent_actor(room, a, true, "required actor")
                    .is_err()
                {
                    self.db.exec(
                        "UPDATE required_turns SET status='failed', last_error='actor removed or revoked' \
                         WHERE target_seq=?1 AND actor=?2 AND status IN ('pending','claimed')",
                        &[SqlVal::from(seq), SqlVal::from(a.as_str())],
                    )?;
                } else if !eff.allows(a) {
                    self.db.exec(
                        "UPDATE required_turns SET status='failed', last_error='excluded by reply policy' \
                         WHERE target_seq=?1 AND actor=?2 AND status IN ('pending','claimed')",
                        &[SqlVal::from(seq), SqlVal::from(a.as_str())],
                    )?;
                }
            }
        }
        if needs_bump {
            for (a, status, attempts, has_open) in &turns {
                if status == "claimed"
                    && !*has_open
                    && *attempts >= max_retries
                    && !selected_actors.contains(&a.as_str())
                {
                    self.db.exec(
                        "UPDATE permits SET status='expired' \
                         WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp<=?3",
                        &[
                            SqlVal::from(a.as_str()),
                            SqlVal::from(seq),
                            SqlVal::from(self.at - PERMIT_LEASE_SECS),
                        ],
                    )?;
                }
            }
        }
        if extend_deadline.is_some() || needs_bump {
            self.reconcile_revoked_required_turns(None, Some(room))?;
        }

        let new_max_retries = if needs_bump {
            let bumped = (max_retries + 1).min(MAX_TOTAL_RETRY_ATTEMPTS);
            self.db.exec(
                "UPDATE required_tasks SET max_retries=?1 WHERE target_seq=?2",
                &[SqlVal::from(bumped), SqlVal::from(seq)],
            )?;
            bumped
        } else {
            max_retries
        };

        let mut reset_actors = Vec::with_capacity(selected.len());
        for (a, _) in selected {
            self.db.exec(
                "UPDATE required_turns SET status='pending', last_error=NULL WHERE target_seq=?1 AND actor=?2",
                &[SqlVal::from(seq), SqlVal::from(a.as_str())],
            )?;
            reset_actors.push(a);
        }

        if !thread_auto {
            let spent = self
                .db
                .exec(
                    "SELECT count(*) FROM permits WHERE root=?1",
                    &[SqlVal::from(root)],
                )?
                .single()?
                .col(0)?
                .as_i64()?;
            let total_remaining_slots = self.open_required_remaining_slots(root)?;
            let needed_budget = (spent + total_remaining_slots).clamp(8, MAX_REQUIRED_BUDGET);
            let needed_remaining = (needed_budget - spent).max(0);
            self.db.exec(
                "UPDATE threads SET budget=max(budget,?1), tokens=max(tokens,?2), micros=max(micros,?3), expires=max(expires,?4) \
                 WHERE root=?5 AND auto=0 AND stopped IS NULL",
                &[
                    SqlVal::from(needed_budget),
                    SqlVal::from(needed_remaining * CALL_TOKENS),
                    SqlVal::from(needed_remaining * CALL_MICROS),
                    SqlVal::from(effective_deadline),
                    SqlVal::from(root),
                ],
            )?;
        }

        self.record_policy_audit(
            room,
            "message",
            seq,
            "retry",
            &json!({
                "actors": reset_actors,
                "max_retries": new_max_retries,
                "deadline": effective_deadline,
                "extended": extend_deadline.is_some(),
            }),
        )?;

        self.build_required_task_view(seq)?
            .context("required task missing")
    }

    fn summarize_thread_required_tasks(
        &self,
        room: &str,
        root: i64,
    ) -> Result<RequiredSummaryCounts> {
        let seqs = self
            .db
            .exec(
                "SELECT target_seq FROM required_tasks WHERE room=?1 AND root=?2",
                &[SqlVal::from(room), SqlVal::from(root)],
            )?
            .rows
            .into_iter()
            .map(|r| r.col(0)?.as_i64())
            .collect::<Result<Vec<_>>>()?;
        let mut counts = RequiredSummaryCounts {
            total: seqs.len() as i64,
            pending: 0,
            completed: 0,
            failed: 0,
        };
        for seq in seqs {
            if let Some(view) = self.build_required_task_view(seq)? {
                match view["status"].as_str() {
                    Some("completed") => counts.completed += 1,
                    Some("pending") => counts.pending += 1,
                    _ => counts.failed += 1,
                }
            }
        }
        Ok(counts)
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
                    "UPDATE permits SET status='expired' WHERE actor=?1 AND status='open' AND stamp<=?2",
                    &[
                        SqlVal::from(id.as_str()),
                        SqlVal::from(self.at - PERMIT_LEASE_SECS),
                    ],
                )?;
                self.db.exec(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.reconcile_revoked_required_turns(Some(&id), None)?;
                self.db.exec(
                    "DELETE FROM room_keys WHERE recipient=?1 OR room IN (SELECT id FROM rooms WHERE owner=?1)",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "UPDATE invite_tokens SET revoked_at=?1 WHERE revoked_at IS NULL AND (created_by=?2 OR target_actor=?2 OR room IN (SELECT room FROM members WHERE actor=?2 AND role!='invited'))",
                    &[SqlVal::from(self.at), SqlVal::from(id.as_str())],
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
                self.db.exec(
                    "UPDATE invite_tokens SET revoked_at=?1 WHERE revoked_at IS NULL AND (created_by=?2 OR target_actor=?2 OR room IN (SELECT room FROM members WHERE actor=?2 AND role!='invited'))",
                    &[SqlVal::from(self.at), SqlVal::from(id.as_str())],
                )?;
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
                    "DELETE FROM filters WHERE actor=?1",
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
                    "UPDATE permits SET status='expired' WHERE actor=?1 AND status='open' AND stamp<=?2",
                    &[
                        SqlVal::from(id.as_str()),
                        SqlVal::from(self.at - PERMIT_LEASE_SECS),
                    ],
                )?;
                self.reconcile_expired_required_turns(Some(&id), None)?;
                self.db.exec(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.db.exec(
                    "DELETE FROM reply_policy_actors WHERE actor=?1",
                    &[SqlVal::from(id.as_str())],
                )?;
                self.normalize_empty_reply_policies(None)?;
                self.db.exec(
                    "UPDATE required_turns SET status='failed', last_error='actor removed or revoked' \
                     WHERE actor=?1 AND status IN ('pending','claimed') \
                       AND target_seq IN (\
                         SELECT tk.target_seq FROM required_tasks tk \
                         JOIN threads th ON th.root = tk.root \
                         WHERE tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                           AND tk.deadline > ?2 AND NOT (th.auto = 1 AND th.expires <= ?2)\
                       )",
                    &[SqlVal::from(id.as_str()), SqlVal::from(self.at)],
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
            Create {
                room,
                e2ee,
                responders,
                require_all,
                deadline,
                max_retries,
            } => {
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
                if responders.is_some()
                    || require_all
                    || deadline.is_some()
                    || max_retries.is_some()
                {
                    self.create_room_policy(&room, responders, require_all, deadline, max_retries)?;
                }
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
            CreateInvite {
                room,
                invite_id,
                redeem_hash,
                target_actor,
                allow_register,
                capability,
                role,
                ttl,
                max_uses,
                e2ee_epoch,
                e2ee_sealed,
                welcome_seq,
            } => {
                self.owner(&room)?;
                ensure!(!room.contains(':'), "invitation denied");
                if allow_register {
                    self.admin()?;
                }
                valid_id(&invite_id)?;
                ensure!(
                    invite_id.len() >= 16,
                    "invite_id must be at least 16 characters"
                );
                valid_hash(&redeem_hash)?;
                if let Some(ref target) = target_actor {
                    valid_id(target)?;
                    ensure!(target != "admin", "cannot target the administrator account");
                }
                ensure!(
                    capability.len() <= 256 && !capability.chars().any(char::is_control),
                    "capability must be up to 256 printable bytes"
                );
                ensure!(
                    matches!(role.as_str(), "writer" | "reader"),
                    "choose writer or reader"
                );
                ensure!(
                    (MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(&ttl),
                    "invite ttl must be between {MIN_INVITE_TTL_SECS} and {MAX_INVITE_TTL_SECS} seconds"
                );
                ensure!(
                    (1..=MAX_INVITE_USES).contains(&max_uses),
                    "invite max_uses must be between 1 and {MAX_INVITE_USES}"
                );
                let active_count = self
                    .db
                    .exec(
                        "SELECT count(*) FROM invite_tokens WHERE room=?1 AND revoked_at IS NULL AND expires_at > ?2 AND uses < max_uses",
                        &[SqlVal::from(room.as_str()), SqlVal::from(self.at)],
                    )?
                    .single()?
                    .col(0)?
                    .as_i64()?;
                ensure!(
                    active_count < MAX_ACTIVE_INVITES_PER_ROOM,
                    "too many active invites for this room"
                );
                let room_row = self
                    .db
                    .exec(
                        "SELECT epoch, e2ee FROM rooms WHERE id=?1",
                        &[SqlVal::from(room.as_str())],
                    )?
                    .single()?;
                let room_epoch = room_row.col(0)?.as_i64()?;
                let room_e2ee = room_row.col(1)?.as_bool()?;
                let sealed_val = if room_e2ee {
                    ensure!(
                        e2ee_epoch == Some(room_epoch),
                        "invite E2EE epoch does not match current room epoch"
                    );
                    let raw_sealed =
                        e2ee_sealed.context("E2EE room invite requires sealed room key")?;
                    let parsed: SealedInviteRoomKey = serde_json::from_value(raw_sealed)?;
                    let bytes = serde_json::to_vec(&parsed)?;
                    ensure!(
                        bytes.len() <= MAX_WRAPPED_KEY_BYTES,
                        "sealed invite key too large"
                    );
                    SqlVal::Blob(bytes)
                } else {
                    ensure!(
                        e2ee_epoch.is_none() && e2ee_sealed.is_none(),
                        "room is not E2EE enabled"
                    );
                    SqlVal::Null
                };
                if let Some(wseq) = welcome_seq {
                    ensure!(wseq > 0, "welcome_seq must be positive");
                    let exists = self
                        .db
                        .exec(
                            "SELECT EXISTS(SELECT 1 FROM messages WHERE seq=?1 AND room=?2)",
                            &[SqlVal::from(wseq), SqlVal::from(room.as_str())],
                        )?
                        .single()?
                        .col(0)?
                        .as_bool()?;
                    ensure!(exists, "welcome message not found in room");
                }
                let expires_at = self.at.saturating_add(ttl);
                let target_sql = target_actor.as_deref().map_or(SqlVal::Null, SqlVal::from);
                let epoch_sql = e2ee_epoch.map_or(SqlVal::Null, SqlVal::from);
                let welcome_sql = welcome_seq.map_or(SqlVal::Null, SqlVal::from);
                self.db
                    .exec(
                        "INSERT INTO invite_tokens(id,room,created_by,redeem_hash,target_actor,allow_register,capability,role,e2ee_epoch,e2ee_sealed,welcome_seq,max_uses,uses,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,?13,?14)",
                        &[
                            SqlVal::from(invite_id.as_str()),
                            SqlVal::from(room.as_str()),
                            SqlVal::from(me),
                            SqlVal::from(redeem_hash.as_str()),
                            target_sql,
                            SqlVal::from(allow_register),
                            SqlVal::from(capability.as_str()),
                            SqlVal::from(role.as_str()),
                            epoch_sql,
                            sealed_val,
                            welcome_sql,
                            SqlVal::from(max_uses),
                            SqlVal::from(self.at),
                            SqlVal::from(expires_at),
                        ],
                    )
                    .context("invite ID already exists")?;
                Ok(json!({
                    "invite_id": invite_id,
                    "room": room,
                    "target_actor": target_actor,
                    "allow_register": allow_register,
                    "role": role,
                    "e2ee": room_e2ee,
                    "e2ee_epoch": e2ee_epoch,
                    "welcome_seq": welcome_seq,
                    "max_uses": max_uses,
                    "expires_at": expires_at,
                }))
            }
            RedeemInvite { .. } => {
                unreachable!("RedeemInvite is handled directly in CloudflareStore::apply_inner")
            }
            Invites { room } => {
                self.person()?;
                let is_admin = self.admin().is_ok();
                let rows = if let Some(room) = room {
                    valid_id(&room)?;
                    if !is_admin {
                        self.owner(&room)?;
                    }
                    self.db
                        .exec(
                            "SELECT id, room, created_by, target_actor, allow_register, capability, role, e2ee_epoch, welcome_seq, max_uses, uses, created_at, expires_at, revoked_at FROM invite_tokens WHERE room=?1 ORDER BY created_at DESC LIMIT 200",
                            &[SqlVal::from(room.as_str())],
                        )?
                        .rows
                } else if is_admin {
                    self.db
                        .exec(
                            "SELECT id, room, created_by, target_actor, allow_register, capability, role, e2ee_epoch, welcome_seq, max_uses, uses, created_at, expires_at, revoked_at FROM invite_tokens ORDER BY created_at DESC LIMIT 200",
                            &[],
                        )?
                        .rows
                } else {
                    self.db
                        .exec(
                            "SELECT id, room, created_by, target_actor, allow_register, capability, role, e2ee_epoch, welcome_seq, max_uses, uses, created_at, expires_at, revoked_at FROM invite_tokens WHERE created_by=?1 ORDER BY created_at DESC LIMIT 200",
                            &[SqlVal::from(me)],
                        )?
                        .rows
                };
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    let max_uses = r.col(9)?.as_i64()?;
                    let uses = r.col(10)?.as_i64()?;
                    let expires_at = r.col(12)?.as_i64()?;
                    let revoked_at = r.col(13)?.as_opt_i64()?;
                    let active = revoked_at.is_none() && expires_at > self.at && uses < max_uses;
                    out.push(json!({
                        "invite_id": r.col(0)?.as_str()?,
                        "room": r.col(1)?.as_str()?,
                        "created_by": r.col(2)?.as_str()?,
                        "target_actor": r.col(3)?.as_opt_str()?,
                        "allow_register": r.col(4)?.as_bool()?,
                        "capability": r.col(5)?.as_str()?,
                        "role": r.col(6)?.as_str()?,
                        "e2ee_epoch": r.col(7)?.as_opt_i64()?,
                        "welcome_seq": r.col(8)?.as_opt_i64()?,
                        "max_uses": max_uses,
                        "uses": uses,
                        "created_at": r.col(11)?.as_i64()?,
                        "expires_at": expires_at,
                        "revoked_at": revoked_at,
                        "active": active,
                    }));
                }
                Ok(json!(out))
            }
            RevokeInvite { invite_id } => {
                self.person()?;
                valid_id(&invite_id)?;
                let row = self
                    .db
                    .exec(
                        "SELECT room, created_by FROM invite_tokens WHERE id=?1",
                        &[SqlVal::from(invite_id.as_str())],
                    )?
                    .optional()
                    .context("invite not found")?;
                let room = row.col(0)?.as_str()?.to_owned();
                let created_by = row.col(1)?.as_str()?.to_owned();
                if self.admin().is_err() && self.owner(&room).is_err() && created_by != me {
                    bail!("room owner or administrator required");
                }
                self.db.exec(
                    "UPDATE invite_tokens SET revoked_at=?1 WHERE id=?2 AND revoked_at IS NULL",
                    &[SqlVal::from(self.at), SqlVal::from(invite_id.as_str())],
                )?;
                Ok(json!({
                    "invite_id": invite_id,
                    "room": room,
                    "revoked": true,
                }))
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
                    self.db.exec(
                        "UPDATE invite_tokens SET revoked_at=?1 WHERE revoked_at IS NULL AND room=?2 AND e2ee_epoch IS NOT NULL AND e2ee_epoch < (SELECT epoch FROM rooms WHERE id=?2)",
                        &[SqlVal::from(self.at), SqlVal::from(room.as_str())],
                    )?;
                }
                if role == "remove" {
                    self.db.exec(
                        "UPDATE invite_tokens SET revoked_at=?1 WHERE revoked_at IS NULL AND room=?2 AND target_actor=?3",
                        &[
                            SqlVal::from(self.at),
                            SqlVal::from(room.as_str()),
                            SqlVal::from(peer.as_str()),
                        ],
                    )?;
                }
                self.db.exec(
                    "UPDATE permits SET status='expired' WHERE actor=?1 AND status='open' AND stamp<=?3 AND root IN (SELECT seq FROM messages WHERE room=?2)",
                    &[
                        SqlVal::from(peer.as_str()),
                        SqlVal::from(room.as_str()),
                        SqlVal::from(self.at - PERMIT_LEASE_SECS),
                    ],
                )?;
                if matches!(role.as_str(), "remove" | "reader") {
                    self.reconcile_expired_required_turns(Some(&peer), Some(&room))?;
                    self.db.exec(
                        "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open' AND root IN (SELECT seq FROM messages WHERE room=?2)",
                        &[SqlVal::from(peer.as_str()), SqlVal::from(room.as_str())],
                    )?;
                    self.db.exec(
                        "DELETE FROM reply_policy_actors WHERE room=?1 AND actor=?2",
                        &[SqlVal::from(room.as_str()), SqlVal::from(peer.as_str())],
                    )?;
                    self.normalize_empty_reply_policies(Some(&room))?;
                    self.db.exec(
                        "UPDATE required_turns SET status='failed', last_error='actor removed or revoked' \
                         WHERE actor=?1 AND status IN ('pending','claimed') \
                           AND target_seq IN (\
                             SELECT tk.target_seq FROM required_tasks tk \
                             JOIN threads th ON th.root = tk.root \
                             WHERE tk.room=?2 AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                               AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3)\
                           )",
                        &[
                            SqlVal::from(peer.as_str()),
                            SqlVal::from(room.as_str()),
                            SqlVal::from(self.at),
                        ],
                    )?;
                } else {
                    self.db.exec(
                        "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open' AND root IN (SELECT seq FROM messages WHERE room=?2)",
                        &[SqlVal::from(peer.as_str()), SqlVal::from(room.as_str())],
                    )?;
                    self.reconcile_revoked_required_turns(Some(&peer), Some(&room))?;
                }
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
                responders,
                require_all,
                require,
                no_require,
                deadline,
                max_retries,
            } => {
                self.member(&room, true)?;
                if !self.human {
                    ensure!(
                        responders.is_none()
                            && !require_all
                            && require.is_none()
                            && !no_require
                            && deadline.is_none()
                            && max_retries.is_none(),
                        "requires a human key"
                    );
                }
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
                    let msg_root = msg.root;
                    let old_epoch = msg.epoch;
                    let mut keys = RoomKeyCache::new(self, &room);
                    let old = decrypt_row(&mut keys, &room, msg)?;
                    ensure!(
                        old["parent"] == json!(parent),
                        "message ID reused with different content"
                    );
                    if room_e2ee
                        && let Some(req_epoch) = client_epoch
                        && req_epoch != old_epoch
                    {
                        bail!("message ID already committed at epoch {old_epoch}");
                    }
                    ensure!(
                        old["untrusted"] == data,
                        "message ID reused with different content"
                    );
                    let dup_required = if self.human {
                        self.verify_duplicate_send_policy(
                            &room,
                            seq,
                            parent,
                            msg_root,
                            SendPolicyOpts {
                                responders,
                                require_all,
                                require,
                                no_require,
                                deadline,
                                max_retries,
                            },
                        )?
                    } else {
                        None
                    };
                    let mut response = json!({"seq": seq, "root": old["root"], "duplicate": true});
                    if let Some(req_summary) = dup_required {
                        response["required"] = req_summary;
                    }
                    return Ok(response);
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
                let prepared_policy = if self.human {
                    Some(self.prepare_send_policy(
                        &room,
                        parent,
                        root,
                        SendPolicyOpts {
                            responders,
                            require_all,
                            require,
                            no_require,
                            deadline,
                            max_retries,
                        },
                    )?)
                } else {
                    None
                };
                if !self.human {
                    let parent_seq = parent.context("agents cannot start threads")?;
                    let root = root.context("agents cannot start threads")?;
                    self.ensure_responder_allowed(&room, Some(root), Some(parent_seq))?;
                    self.check_required_send_deadline(parent_seq)?;
                    let permit = permit.context("claim a response before running an agent")?;
                    let ok = self
                        .db
                        .exec(
                            "SELECT EXISTS(SELECT 1 FROM permits p JOIN threads t ON t.root=p.root WHERE p.id=?1 AND p.actor=?2 AND p.parent=?3 AND p.kind='reply' AND p.status='open' AND p.stamp>?4 AND t.stopped IS NULL AND t.expires>?5)",
                            &[
                                SqlVal::from(permit.as_str()),
                                SqlVal::from(me),
                                SqlVal::from(parent_seq),
                                SqlVal::from(self.at - PERMIT_LEASE_SECS),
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
                    self.finish_for_send(&permit)?;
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
                        &[
                            SqlVal::from(root),
                            SqlVal::from(self.at.saturating_add(DEFAULT_MESSAGE_TTL_SECS)),
                        ],
                    )?;
                } else {
                    self.db.exec(
                        "UPDATE threads SET expires = max(expires, ?1) \
                         WHERE root = ?2 AND auto = 0 AND stopped IS NULL AND expires > ?3",
                        &[
                            SqlVal::from(self.at.saturating_add(DEFAULT_MESSAGE_TTL_SECS)),
                            SqlVal::from(root),
                            SqlVal::from(self.at),
                        ],
                    )?;
                }
                if !self.human
                    && let Some(parent_seq) = parent
                {
                    self.record_required_reply(parent_seq, seq)?;
                }
                let created_required = if let Some(prepared) = prepared_policy {
                    self.apply_send_policy(&room, seq, root, prepared)?
                } else {
                    None
                };
                let mut response = json!({"seq": seq, "root": root, "duplicate": false});
                if let Some(req_summary) = created_required {
                    response["required"] = req_summary;
                }
                Ok(response)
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
                let required = self.receipt_required_summary(seq)?;
                Ok(
                    json!({"accepted": seq, "read_by": readers, "replies": replies, "required": required}),
                )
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
                ensure!(
                    self.root_of_unfiltered(&room, root)?.0 == root,
                    "expected thread root"
                );
                ensure!(
                    (1..=8).contains(&turns)
                        && (1..=4).contains(&depth)
                        && (1..=DEFAULT_MESSAGE_TTL_SECS).contains(&ttl)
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
                            SqlVal::from(self.at.saturating_add(ttl)),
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
                let (resolved_root, _) = if self.owner(&room).is_ok() {
                    self.root_of_unfiltered(&room, root)?
                } else {
                    self.root_of(&room, root)?
                };
                ensure!(resolved_root == root, "expected thread root");
                self.person()?;
                self.trip(root, "human stop")?;
                Ok(json!({"stopped": root, "reason": "human stop"}))
            }
            Handoff { room, root } => {
                self.member(&room, true)?;
                let (resolved_root, _) = if self.owner(&room).is_ok() {
                    self.root_of_unfiltered(&room, root)?
                } else {
                    self.root_of(&room, root)?
                };
                ensure!(resolved_root == root, "expected thread root");
                if !self.human {
                    let has_active_open = self
                        .db
                        .exec(
                            "SELECT EXISTS(SELECT 1 FROM permits WHERE actor=?1 AND root=?2 AND status='open' AND stamp>?3)",
                            &[
                                SqlVal::from(self.actor),
                                SqlVal::from(root),
                                SqlVal::from(self.at - PERMIT_LEASE_SECS),
                            ],
                        )?
                        .single()?
                        .col(0)?
                        .as_bool()?;
                    if !has_active_open {
                        self.ensure_responder_allowed(&room, Some(root), Some(root))?;
                    }
                }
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
                        "schema_version": SCHEMA_VERSION,
                        "version": env!("CARGO_PKG_VERSION"),
                        "runtime": "cloudflare-workers"
                    }));
                };
                self.member(&room, false)?;
                let raw_rows = self
                    .db
                    .exec(
                        "SELECT t.root,expires,budget-count(p.id),auto,coalesce(stopped,CASE WHEN expires<=?2 THEN 'expired' WHEN budget<=count(p.id) OR tokens<4096 OR micros<10000 THEN 'exhausted' END),tokens,micros,failures FROM threads t JOIN messages m ON m.seq=t.root LEFT JOIN permits p ON p.root=t.root WHERE m.room=?1 GROUP BY t.root ORDER BY t.root DESC LIMIT 100",
                        &[SqlVal::from(room.as_str()), SqlVal::from(self.at)],
                    )?
                    .rows
                    .into_iter()
                    .map(|r| -> Result<ThreadStatusRow> {
                        Ok(ThreadStatusRow {
                            root: r.col(0)?.as_i64()?,
                            expires: r.col(1)?.as_i64()?,
                            remaining: r.col(2)?.as_i64()?,
                            approved: r.col(3)?.as_bool()?,
                            alert: r.col(4)?.as_opt_str()?.map(str::to_owned),
                            tokens: r.col(5)?.as_i64()?,
                            micros: r.col(6)?.as_i64()?,
                            failures: r.col(7)?.as_i64()?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let mut rows = Vec::with_capacity(raw_rows.len());
                for row in raw_rows {
                    let policy_mode = self.effective_policy(&room, Some(row.root), None)?.mode;
                    let req = self.summarize_thread_required_tasks(&room, row.root)?;
                    rows.push(json!({
                        "root": row.root,
                        "expires": row.expires,
                        "remaining": row.remaining.max(0),
                        "approved": row.approved,
                        "alert": row.alert,
                        "tokens": row.tokens,
                        "micros": row.micros,
                        "failures": row.failures,
                        "policy_mode": policy_mode,
                        "required_tasks_total": req.total,
                        "required_tasks_pending": req.pending,
                        "required_tasks_completed": req.completed,
                        "required_tasks_failed": req.failed,
                    }));
                }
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
                if !self.human {
                    self.ensure_responder_allowed(&room, None, None)?;
                }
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
            SetPolicy {
                room,
                thread,
                message,
                responders,
                require_all,
                require,
                no_require,
                deadline,
                max_retries,
            } => self.set_policy(SetPolicyOpts {
                room,
                thread,
                message,
                responders,
                require_all,
                require,
                no_require,
                deadline,
                max_retries,
            }),
            ClearPolicy {
                room,
                thread,
                message,
            } => self.clear_policy(&room, thread, message),
            Policy {
                room,
                thread,
                message,
            } => self.query_policy(&room, thread, message),
            PolicyAudit { room, limit } => self.policy_audit(&room, limit),
            RequiredStatus {
                room,
                thread,
                message,
            } => self.required_status(&room, thread, message),
            RetryRequired {
                room,
                seq,
                actor,
                extend_deadline,
            } => self.retry_required(&room, seq, actor, extend_deadline),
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
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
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
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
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

    fn sealed_json(
        store: &CloudflareStore<'_, SqliteTestDb>,
        relay: &Identity,
        caller: &Identity,
        actor: &str,
        action_json: Value,
        at: i64,
    ) -> (Value, Option<AuditEvent>) {
        let action: Action = serde_json::from_value(action_json).unwrap();
        sealed_call(store, relay, caller, actor, action, at)
    }

    #[test]
    fn reply_policy_and_require_all_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bots: Vec<Identity> = (0..5).map(|_| Identity::generate()).collect();
        let now = 1_760_000_000;

        // Seed an explicit v3 Durable Object SQLite schema (permits WITHOUT `attempt` column
        // and with legacy UNIQUE(actor,parent,kind)) plus an existing permit row.
        for stmt in [
            "CREATE TABLE actors(id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, human INTEGER NOT NULL, capability TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline', seen INTEGER NOT NULL DEFAULT 0, public_key BLOB)",
            "CREATE TABLE rooms(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES actors, direct INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 1, e2ee INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE members(room TEXT REFERENCES rooms, actor TEXT REFERENCES actors, role TEXT NOT NULL, PRIMARY KEY(room,actor))",
            "CREATE INDEX actor_rooms ON members(actor,room,role)",
            "CREATE TABLE room_keys(room TEXT NOT NULL REFERENCES rooms, epoch INTEGER NOT NULL, recipient TEXT NOT NULL REFERENCES actors, sender TEXT NOT NULL REFERENCES actors, wrapped BLOB NOT NULL, PRIMARY KEY(room,epoch,recipient))",
            "CREATE TABLE filters(actor TEXT REFERENCES actors, peer TEXT REFERENCES actors, mode TEXT NOT NULL, PRIMARY KEY(actor,peer))",
            "CREATE INDEX filters_peer ON filters(peer,actor,mode)",
            "CREATE TABLE messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL REFERENCES rooms, actor TEXT NOT NULL REFERENCES actors, stamp INTEGER NOT NULL, root INTEGER NOT NULL, parent INTEGER, epoch INTEGER NOT NULL, payload BLOB NOT NULL, client_id TEXT NOT NULL, UNIQUE(actor,client_id))",
            "CREATE INDEX stream ON messages(room,seq)",
            "CREATE INDEX thread ON messages(root,seq)",
            "CREATE INDEX replies ON messages(parent,seq) WHERE parent IS NOT NULL",
            "CREATE TABLE reads(seq INTEGER REFERENCES messages, actor TEXT REFERENCES actors, PRIMARY KEY(seq,actor))",
            "CREATE TABLE threads(root INTEGER PRIMARY KEY REFERENCES messages, expires INTEGER NOT NULL, budget INTEGER NOT NULL DEFAULT 8, depth INTEGER NOT NULL DEFAULT 4, auto INTEGER NOT NULL DEFAULT 0, stopped TEXT, failures INTEGER NOT NULL DEFAULT 0, tokens INTEGER NOT NULL DEFAULT 32768, micros INTEGER NOT NULL DEFAULT 80000)",
            "CREATE INDEX threads_stopped ON threads(root) WHERE stopped IS NOT NULL",
            "CREATE TABLE permits(id TEXT PRIMARY KEY, actor TEXT REFERENCES actors, root INTEGER REFERENCES threads, parent INTEGER REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(actor,parent,kind))",
            "CREATE INDEX spending ON permits(root,actor,stamp)",
            "CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open'",
            "CREATE TABLE packages(room TEXT REFERENCES rooms, name TEXT, version TEXT, author TEXT REFERENCES actors, digest TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(room,name,version))",
            "CREATE TABLE installed(actor TEXT REFERENCES actors, digest TEXT, PRIMARY KEY(actor,digest))",
            "CREATE TABLE replay(nonce TEXT PRIMARY KEY, stamp INTEGER NOT NULL)",
            "CREATE INDEX expiry ON replay(stamp)",
            "CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL)",
            "CREATE INDEX limiter ON audit(actor,stamp)",
            "CREATE INDEX audit_denied ON audit(outcome) WHERE outcome = 'denied'",
            "CREATE TABLE meta(name TEXT PRIMARY KEY, value BLOB NOT NULL)",
        ] {
            db.exec(stmt, &[]).unwrap();
        }
        db.exec(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('admin',?1,1,'admin')",
            &[SqlVal::from(admin.public().fingerprint().as_str())],
        )
        .unwrap();
        db.exec(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('bot0',?1,0,'chat')",
            &[SqlVal::from(bots[0].public().fingerprint().as_str())],
        )
        .unwrap();
        let check_blob = seal(&store_key, b"store", b"horon-v1").unwrap();
        db.exec(
            "INSERT INTO meta(name,value) VALUES('check',?1)",
            &[SqlVal::from(check_blob)],
        )
        .unwrap();
        db.exec(
            "INSERT INTO rooms(id,owner,direct,epoch,e2ee) VALUES('legacy','admin',0,1,0)",
            &[],
        )
        .unwrap();
        db.exec("INSERT INTO members VALUES('legacy','admin','writer')", &[])
            .unwrap();
        db.exec("INSERT INTO members VALUES('legacy','bot0','writer')", &[])
            .unwrap();
        db.exec(
            "INSERT INTO messages(seq,room,actor,stamp,root,parent,epoch,payload,client_id) VALUES(1,'legacy','admin',?1,1,NULL,1,?2,'legacy-1')",
            &[SqlVal::from(now), SqlVal::from(vec![0u8])],
        )
        .unwrap();
        db.exec(
            "INSERT INTO threads(root,expires) VALUES(1,?1)",
            &[SqlVal::from(now + 300)],
        )
        .unwrap();
        db.exec(
            "INSERT INTO permits(id,actor,root,parent,kind,stamp,status) VALUES('legacy-v3-permit','bot0',1,1,'reply',?1,'done')",
            &[SqlVal::from(now + 1)],
        )
        .unwrap();

        // First init upgrades permits v3 -> v4; second init is a clean idempotent no-op.
        let _ = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let legacy_attempt = db
            .exec(
                "SELECT attempt FROM permits WHERE id='legacy-v3-permit'",
                &[],
            )
            .unwrap()
            .single()
            .unwrap()
            .col(0)
            .unwrap()
            .as_i64()
            .unwrap();
        assert_eq!(legacy_attempt, 1);

        // Register remaining 4 agents (bot1..bot4).
        for (i, bot) in bots.iter().enumerate().skip(1) {
            let (reg, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":format!("bot{i}"),"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                now,
            );
            assert_eq!(reg["result"]["ok"], true);
        }

        // 3-scope precedence (room -> thread -> owner message override -> clear) + AuditEvent.room checks.
        let (created, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"design","responders":["bot0","bot1"]}),
            now,
        );
        assert_eq!(created["result"]["ok"], true);
        for (i, bot) in bots.iter().enumerate().take(3) {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"design","peer":id}),
                now,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"design"}),
                now,
            );
        }

        let (p_bot0, ev_pol) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"policy","room":"design"}),
            now + 1,
        );
        assert_eq!(p_bot0["result"]["effective"]["source"], "room");
        assert_eq!(p_bot0["result"]["effective"]["allowed_for_caller"], true);
        assert_eq!(ev_pol.unwrap().room.as_deref(), Some("design"));

        let secret_body = "CF-SECRET-POLICY-BODY-NEVER-AUDIT";
        let (m1_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"design","text":secret_body,"id":"m1"}),
            now + 2,
        );
        let m1 = m1_res["result"]["seq"].as_i64().unwrap();

        let (set_t, ev_set) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"design","thread":m1,"responders":["bot0"]}),
            now + 3,
        );
        assert_eq!(set_t["result"]["scope"], "thread");
        assert_eq!(ev_set.unwrap().room.as_deref(), Some("design"));

        // bot1 is excluded by thread policy on m1.
        let (b1_denied, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"design","parent":m1,"kind":"reply"}),
            now + 4,
        );
        assert!(
            b1_denied["error"]
                .as_str()
                .unwrap()
                .contains("reply policy denied")
        );

        // Owner message-level override explicitly permits bot2 on m2 inside thread m1.
        let (m2_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"design","parent":m1,"text":"ask bot2 once","id":"m2","responders":["bot2"]}),
            now + 5,
        );
        let m2 = m2_res["result"]["seq"].as_i64().unwrap();
        let (b2_lease, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"claim","room":"design","parent":m2,"kind":"reply"}),
            now + 6,
        );
        let (b2_reply, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"send","room":"design","parent":m2,"permit":b2_lease["result"]["permit"],"text":"bot2 owner override answer","id":"b2-m2"}),
            now + 6,
        );
        assert!(b2_reply["result"]["seq"].is_i64());

        let (cleared_m2, ev_clear) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"clear_policy","room":"design","message":m2}),
            now + 7,
        );
        assert_eq!(cleared_m2["result"]["cleared"], true);
        assert_eq!(ev_clear.unwrap().room.as_deref(), Some("design"));
        let (m2_pol_after, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"policy","room":"design","message":m2}),
            now + 7,
        );
        assert_eq!(m2_pol_after["result"]["effective"]["source"], "thread");
        assert_eq!(
            m2_pol_after["result"]["effective"]["allowed_for_caller"],
            false
        );

        // PolicyAudit defaults limit to 50, maps target_room, and never leaks message text.
        let (audit_res, ev_audit) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy_audit","room":"design"}),
            now + 8,
        );
        assert!(audit_res["result"].as_array().unwrap().len() >= 4);
        assert!(!audit_res.to_string().contains(secret_body));
        assert_eq!(ev_audit.unwrap().room.as_deref(), Some("design"));

        // 5-agent --require-all lifecycle with Status, Receipt, and auto=0 invariant.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"five","require_all":true,"deadline":180,"max_retries":2}),
            now + 10,
        );
        for (i, bot) in bots.iter().enumerate() {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"five","peer":id}),
                now + 10,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"five"}),
                now + 10,
            );
        }
        let (five_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"five","text":"all five report","id":"five-root"}),
            now + 11,
        );
        let five_seq = five_root["result"]["seq"].as_i64().unwrap();
        assert_eq!(
            five_root["result"]["required"]["actors"]
                .as_array()
                .unwrap()
                .len(),
            5
        );

        let distinct_five = [
            "alpha edge queue verification done",
            "bravo storage latency measured",
            "charlie policy audit checked",
            "delta backup encryption tested",
            "echo websocket hibernation verified",
        ];
        let mut first_reply = 0i64;
        for (i, body) in distinct_five.iter().enumerate() {
            let id = format!("bot{i}");
            let (lease, _) = sealed_json(
                &store,
                &relay,
                &bots[i],
                &id,
                json!({"op":"claim","room":"five","parent":five_seq,"kind":"reply"}),
                now + 12,
            );
            let (sent, _) = sealed_json(
                &store,
                &relay,
                &bots[i],
                &id,
                json!({"op":"send","room":"five","parent":five_seq,"permit":lease["result"]["permit"],"text":body,"id":format!("five-{i}")}),
                now + 12,
            );
            if i == 0 {
                first_reply = sent["result"]["seq"].as_i64().unwrap();
            }
        }
        // auto=0 stays enforced: agents cannot reply to another agent's message.
        let (a2a_denied, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"five","parent":first_reply,"kind":"reply"}),
            now + 15,
        );
        assert!(a2a_denied.get("error").is_some());

        let (five_req_status, ev_req) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"five","message":five_seq}),
            now + 15,
        );
        assert_eq!(five_req_status["result"]["status"], "completed");
        assert_eq!(five_req_status["result"]["complete"], true);
        assert_eq!(ev_req.unwrap().room.as_deref(), Some("five"));

        let (five_receipt, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"receipt","room":"five","seq":five_seq}),
            now + 15,
        );
        assert_eq!(five_receipt["result"]["required"]["complete"], true);
        let (five_status, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"five"}),
            now + 15,
        );
        let five_row = five_status["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == five_seq)
            .unwrap();
        assert_eq!(five_row["approved"], false);
        assert_eq!(five_row["required_tasks_completed"], 1);

        // 2-agent mutual failure retry completes without tripping circuit.
        let (mut_msg, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"five","text":"mutual fail retry","id":"mut-1","require":["bot0","bot1"],"max_retries":2}),
            now + 20,
        );
        let mut_seq = mut_msg["result"]["seq"].as_i64().unwrap();
        let (p0, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":mut_seq,"kind":"reply"}),
            now + 21,
        );
        let (p1, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"five","parent":mut_seq,"kind":"reply"}),
            now + 21,
        );
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":p0["result"]["permit"],"failed":true}),
            now + 21,
        );
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"finish","permit":p1["result"]["permit"],"failed":true}),
            now + 21,
        );
        let (p0_2, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":mut_seq,"kind":"reply"}),
            now + 23,
        );
        let (p1_2, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"five","parent":mut_seq,"kind":"reply"}),
            now + 23,
        );
        assert_eq!(p0_2["result"]["attempt"], 2);
        assert_eq!(p1_2["result"]["attempt"], 2);
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"send","room":"five","parent":mut_seq,"permit":p0_2["result"]["permit"],"text":"quartz retry ok","id":"mut-b0"}),
            now + 23,
        );
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"send","room":"five","parent":mut_seq,"permit":p1_2["result"]["permit"],"text":"cobalt retry ok","id":"mut-b1"}),
            now + 23,
        );
        let (mut_done, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"five","message":mut_seq}),
            now + 24,
        );
        assert_eq!(mut_done["result"]["complete"], true);

        // 120s lease-expiry retry: Finish rejected on stale permit, RequiredStatus read-only, claim retries lazily.
        let (lease_msg, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"five","text":"lease expiry check","id":"lease-1","require":["bot0"],"deadline":300,"max_retries":2}),
            now + 100,
        );
        let lease_seq = lease_msg["result"]["seq"].as_i64().unwrap();
        let (stale_p, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":lease_seq,"kind":"reply"}),
            now + 100,
        );
        let (too_early, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":lease_seq,"kind":"reply"}),
            now + 219,
        );
        assert!(too_early.get("error").is_some());
        let (stale_finish, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":stale_p["result"]["permit"],"failed":true}),
            now + 220,
        );
        assert!(stale_finish.get("error").is_some());
        let (ro_view, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"five","message":lease_seq}),
            now + 220,
        );
        assert_eq!(ro_view["result"]["turns"][0]["lease_expired"], true);
        assert_eq!(ro_view["result"]["turns"][0]["status"], "pending");
        let (retry_p, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":lease_seq,"kind":"reply"}),
            now + 220,
        );
        assert_eq!(retry_p["result"]["attempt"], 2);
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"send","room":"five","parent":lease_seq,"permit":retry_p["result"]["permit"],"text":"answered after lease expiry","id":"lease-ok"}),
            now + 220,
        );
        let (lease_done, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"five","message":lease_seq}),
            now + 221,
        );
        assert_eq!(lease_done["result"]["complete"], true);

        // RetryRequired recovers an expired + exhausted turn with --extend-deadline and maps target_room.
        let (ext_msg, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"five","text":"retry required check","id":"ext-1","require":["bot0"],"deadline":20,"max_retries":1}),
            now + 500,
        );
        let ext_seq = ext_msg["result"]["seq"].as_i64().unwrap();
        let (ep1, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":ext_seq,"kind":"reply"}),
            now + 501,
        );
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":ep1["result"]["permit"],"failed":true}),
            now + 501,
        );
        let (retried, ev_retry) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"five","seq":ext_seq,"actor":"bot0","extend_deadline":60}),
            now + 525,
        );
        assert_eq!(retried["result"]["status"], "pending");
        assert_eq!(retried["result"]["max_retries"], 2);
        assert_eq!(ev_retry.unwrap().room.as_deref(), Some("five"));
        let (ep2, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"five","parent":ext_seq,"kind":"reply"}),
            now + 526,
        );
        assert_eq!(ep2["result"]["attempt"], 2);
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"send","room":"five","parent":ext_seq,"permit":ep2["result"]["permit"],"text":"recovered via retry_required","id":"ext-ok"}),
            now + 526,
        );
        let (ext_done, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"five","message":ext_seq}),
            now + 527,
        );
        assert_eq!(ext_done["result"]["complete"], true);

        // Encrypted R2 snapshot exports all 5 new v4 tables with zero plaintext message leaks.
        let snapshot = store.export_encrypted_snapshot(now + 600).unwrap();
        let opened =
            CloudflareStore::<SqliteTestDb>::open_encrypted_snapshot(&store_key, &snapshot)
                .unwrap();
        assert!(
            !serde_json::to_string(&opened)
                .unwrap()
                .contains(secret_body)
        );
        assert!(!opened["reply_policies"].as_array().unwrap().is_empty());
        assert!(!opened["reply_policy_actors"].as_array().unwrap().is_empty());
        assert!(!opened["required_tasks"].as_array().unwrap().is_empty());
        assert!(!opened["required_turns"].as_array().unwrap().is_empty());
        assert!(!opened["policy_audit"].as_array().unwrap().is_empty());
    }

    #[test]
    fn reply_policy_denials_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let alice = Identity::generate();
        let bots: Vec<Identity> = (0..16).map(|_| Identity::generate()).collect();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let now = 1_760_000_000;

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"register","id":"alice","fingerprint":alice.public().fingerprint(),"human":true,"capability":"human"}),
            now,
        );
        for (i, bot) in bots.iter().enumerate() {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":format!("bot{i}"),"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                now,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"ops"}),
            now,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"ops","peer":"alice"}),
            now,
        );
        sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"join","room":"ops"}),
            now,
        );
        for (i, bot) in bots.iter().enumerate().take(3) {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"ops","peer":id}),
                now,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"ops"}),
                now,
            );
        }

        // Seed root message, approve automation, and share/install a pure skill for bot1.
        let (root_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"ops","text":"ops root","id":"ops-1"}),
            now + 1,
        );
        let root_seq = root_res["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"ops","root":root_seq}),
            now + 1,
        );
        let skill_manifest = json!({
            "name": "trimmer",
            "version": "1.0.0",
            "metadata": { "description": "trim", "required_tools": [], "permission": "none" },
            "input": { "min_chars": 1, "max_chars": 64 },
            "output": { "min_chars": 1, "max_chars": 64 },
            "conditions": [],
            "steps": [{ "op": "trim" }]
        });
        let (shared, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"share","room":"ops","manifest":skill_manifest}),
            now + 1,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"install_skill","agent":"bot1","digest":shared["result"]["digest"]}),
            now + 1,
        );

        // bot2 claims before policy restriction; set_policy revokes its open permit.
        let (b2_open, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"claim","room":"ops","parent":root_seq,"kind":"reply"}),
            now + 2,
        );
        let (pol_set, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"ops","responders":["bot0","bot1"]}),
            now + 3,
        );
        assert_eq!(pol_set["result"]["revoked_permits"], 1);

        // Excluded bot2 is denied on Send (even with prior permit), Claim, Handoff, Share;
        // allowed on read operations (History, Policy, RequiredStatus).
        let (late_send, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"send","room":"ops","parent":root_seq,"permit":b2_open["result"]["permit"],"text":"late","id":"b2-late"}),
            now + 4,
        );
        assert!(
            late_send["error"]
                .as_str()
                .unwrap()
                .contains("reply policy denied")
        );
        for kind in ["reply", "skill", "tool"] {
            let (c_err, _) = sealed_json(
                &store,
                &relay,
                &bots[2],
                "bot2",
                json!({"op":"claim","room":"ops","parent":root_seq,"kind":kind}),
                now + 5,
            );
            assert!(
                c_err["error"]
                    .as_str()
                    .unwrap()
                    .contains("reply policy denied")
            );
        }
        let (h_err, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"handoff","room":"ops","root":root_seq}),
            now + 5,
        );
        assert!(
            h_err["error"]
                .as_str()
                .unwrap()
                .contains("reply policy denied")
        );
        let (s_err, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"share","room":"ops","manifest":{
                "name": "blocked-skill",
                "version": "1.0.0",
                "metadata": { "description": "x", "required_tools": [], "permission": "none" },
                "input": { "min_chars": 1, "max_chars": 64 },
                "output": { "min_chars": 1, "max_chars": 64 },
                "conditions": [],
                "steps": [{ "op": "trim" }]
            }}),
            now + 5,
        );
        assert!(
            s_err["error"]
                .as_str()
                .unwrap()
                .contains("reply policy denied")
        );

        // Excluded bot2 retains read access.
        let (hist_ok, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"history","room":"ops"}),
            now + 6,
        );
        assert!(hist_ok["result"].is_array());
        let (pol_ok, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"policy","room":"ops"}),
            now + 6,
        );
        assert_eq!(pol_ok["result"]["effective"]["allowed_for_caller"], false);
        let (req_ok, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"required_status","room":"ops"}),
            now + 6,
        );
        assert!(req_ok["result"].is_array());

        // Narrow thread to bot0 only and verify bot1 is denied RunSkill.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"ops","thread":root_seq,"responders":["bot0"]}),
            now + 7,
        );
        let (rs_err, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"run_skill","room":"ops","parent":root_seq,"name":"trimmer","version":"1.0.0","input":" hi "}),
            now + 8,
        );
        assert!(
            rs_err["error"]
                .as_str()
                .unwrap()
                .contains("reply policy denied")
        );

        // Non-owner widening & owner-set policy overwrite/clear denials.
        let (widen_all, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"ops","text":"widen","id":"a-w1","responders":["all"]}),
            now + 10,
        );
        assert!(
            widen_all["error"]
                .as_str()
                .unwrap()
                .contains("cannot widen")
        );
        let (widen_bot2, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"ops","text":"widen b2","id":"a-w2","responders":["bot0","bot2"]}),
            now + 10,
        );
        assert!(
            widen_bot2["error"]
                .as_str()
                .unwrap()
                .contains("cannot widen")
        );

        let (alice_msg, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"ops","text":"alice owned","id":"a-msg"}),
            now + 11,
        );
        let alice_seq = alice_msg["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"ops","message":alice_seq,"responders":["none"]}),
            now + 12,
        );
        let (overwrite_err, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"set_policy","room":"ops","message":alice_seq,"responders":["bot0"]}),
            now + 13,
        );
        assert!(
            overwrite_err["error"]
                .as_str()
                .unwrap()
                .contains("only room owner can modify an owner-set policy")
        );
        let (clear_err, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"clear_policy","room":"ops","message":alice_seq}),
            now + 13,
        );
        assert!(
            clear_err["error"]
                .as_str()
                .unwrap()
                .contains("only room owner can clear an owner-set policy")
        );

        // Agent policy mutation and PolicyAudit denials.
        for op in [
            json!({"op":"set_policy","room":"ops","responders":["all"]}),
            json!({"op":"clear_policy","room":"ops"}),
            json!({"op":"policy_audit","room":"ops"}),
            json!({"op":"retry_required","room":"ops","seq":root_seq}),
            json!({"op":"send","room":"ops","parent":root_seq,"text":"x","id":"ag-pol","responders":["bot0"]}),
        ] {
            let (denied, _) = sealed_json(&store, &relay, &bots[0], "bot0", op, now + 14);
            assert!(denied.get("error").is_some());
        }

        // Stop closes active required tasks and fails claimed turns cleanly.
        let (stop_msg, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"ops","text":"stop required","id":"stop-req","require":["bot0","bot1"]}),
            now + 20,
        );
        let stop_seq = stop_msg["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"ops","parent":stop_seq,"kind":"reply"}),
            now + 21,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"ops","root":stop_seq}),
            now + 22,
        );
        let (after_stop, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"ops","message":stop_seq}),
            now + 22,
        );
        assert_eq!(after_stop["result"]["status"], "stopped");
        assert_eq!(after_stop["result"]["closed_reason"], "human stop");
        let b0_turn = after_stop["result"]["turns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["actor"] == "bot0")
            .unwrap();
        assert_eq!(b0_turn["status"], "failed");

        // auto=1 thread budget/tokens/micros/expires are NOT widened by follow-up --require.
        let (auto_before_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"ops"}),
            now + 23,
        );
        let before_auto = auto_before_res["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == root_seq)
            .unwrap()
            .clone();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"ops","parent":root_seq,"text":"auto follow-up","id":"auto-fu","require":["bot0"],"deadline":300,"max_retries":3}),
            now + 24,
        );
        let (auto_after_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"ops"}),
            now + 24,
        );
        let after_auto = auto_after_res["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == root_seq)
            .unwrap()
            .clone();
        assert_eq!(after_auto["remaining"], before_auto["remaining"]);
        assert_eq!(after_auto["tokens"], before_auto["tokens"]);
        assert_eq!(after_auto["micros"], before_auto["micros"]);
        assert_eq!(after_auto["expires"], before_auto["expires"]);

        // Role demotion to reader and Revoke clean up policy actors and fail pending required turns.
        let (clean_msg, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"ops","text":"cleanup check","id":"clean-1","require":["bot0","bot1"]}),
            now + 25,
        );
        let clean_seq = clean_msg["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"ops","peer":"bot1","role":"reader"}),
            now + 26,
        );
        let (pol_after_role, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"ops"}),
            now + 26,
        );
        assert_eq!(
            pol_after_role["result"]["room_policy"]["responders"],
            json!(["bot0"])
        );
        let (clean_after_role, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"ops","message":clean_seq}),
            now + 26,
        );
        assert_eq!(clean_after_role["result"]["failed"], json!(["bot1"]));

        // Default 16-bot non-required room still enforces fanout=4 (5th bot claim trips thread).
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"crowd"}),
            now + 30,
        );
        for (i, bot) in bots.iter().enumerate() {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"crowd","peer":id}),
                now + 30,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"crowd"}),
                now + 30,
            );
        }
        let (crowd_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"crowd","text":"normal message","id":"crowd-1"}),
            now + 31,
        );
        let crowd_seq = crowd_root["result"]["seq"].as_i64().unwrap();
        for (i, bot) in bots.iter().enumerate().take(4) {
            let (ok_claim, _) = sealed_json(
                &store,
                &relay,
                bot,
                &format!("bot{i}"),
                json!({"op":"claim","room":"crowd","parent":crowd_seq,"kind":"reply"}),
                now + 32,
            );
            assert!(ok_claim["result"]["permit"].is_string());
        }
        let (fifth_claim, _) = sealed_json(
            &store,
            &relay,
            &bots[4],
            "bot4",
            json!({"op":"claim","room":"crowd","parent":crowd_seq,"kind":"reply"}),
            now + 32,
        );
        assert_eq!(fifth_claim["error"]["error"], "sender or fan-out limit");

        // Revoking bot0 removes it from reply_policy_actors and fails its pending required turn.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot0"}),
            now + 33,
        );
        let (pol_after_rev, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"ops"}),
            now + 33,
        );
        assert_eq!(
            pol_after_rev["result"]["room_policy"]["responders"],
            json!([])
        );
        let (clean_after_rev, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"ops","message":clean_seq}),
            now + 33,
        );
        assert_eq!(clean_after_rev["result"]["failed"], json!(["bot0", "bot1"]));
    }

    #[test]
    fn round1_bug_a1_to_a10_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let alice = Identity::generate();
        let bots: Vec<Identity> = (0..4).map(|_| Identity::generate()).collect();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let now = 1_760_000_000i64;

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"register","id":"alice","fingerprint":alice.public().fingerprint(),"human":true,"capability":"human"}),
            now,
        );
        for (i, bot) in bots.iter().enumerate() {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":format!("bot{i}"),"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                now,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            now,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"r","peer":"alice"}),
            now,
        );
        sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"join","room":"r"}),
            now,
        );
        for (i, bot) in bots.iter().enumerate() {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                now,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"r"}),
                now,
            );
        }

        // BUG-A1: retroactive SetPolicy --require with prior failed permit, open permit, and reply.
        let (r1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"retro root","id":"a1-root"}),
            now + 1,
        );
        let r1_seq = r1["result"]["seq"].as_i64().unwrap();
        let (p0_pre, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":r1_seq,"kind":"reply"}),
            now + 2,
        );
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":p0_pre["result"]["permit"],"failed":true}),
            now + 2,
        );
        let (p1_pre, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":r1_seq,"kind":"reply"}),
            now + 2,
        );
        let (p2_pre, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"claim","room":"r","parent":r1_seq,"kind":"reply"}),
            now + 2,
        );
        sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"send","room":"r","parent":r1_seq,"permit":p2_pre["result"]["permit"],"text":"early bot2 reply","id":"a1-b2"}),
            now + 2,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":r1_seq,"require":["bot0","bot1","bot2"],"max_retries":2}),
            now + 5,
        );
        let (a1_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":r1_seq}),
            now + 5,
        );
        assert_eq!(a1_st["result"]["answered"], json!(["bot2"]));
        let (p0_req, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":r1_seq,"kind":"reply"}),
            now + 6,
        );
        assert_eq!(p0_req["result"]["attempt"], 1);
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"send","room":"r","parent":r1_seq,"permit":p0_req["result"]["permit"],"text":"bot0 retro ok","id":"a1-b0"}),
            now + 6,
        );
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"finish","permit":p1_pre["result"]["permit"],"failed":true}),
            now + 6,
        );
        let (p1_retry, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":r1_seq,"kind":"reply"}),
            now + 9,
        );
        assert_eq!(p1_retry["result"]["attempt"], 2);
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"send","room":"r","parent":r1_seq,"permit":p1_retry["result"]["permit"],"text":"bot1 retro retry ok","id":"a1-b1"}),
            now + 9,
        );
        let (a1_done, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":r1_seq}),
            now + 10,
        );
        assert_eq!(a1_done["result"]["complete"], true);

        // BUG-A2: owner room lock clamps non-owner thread/message policy and revokes open permits.
        let (at1, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"r","text":"alice thread","id":"a2-t1"}),
            now + 20,
        );
        let at1_seq = at1["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"set_policy","room":"r","thread":at1_seq,"responders":["bot0","bot1"]}),
            now + 20,
        );
        let (am2, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"r","parent":at1_seq,"text":"alice child","id":"a2-m2","responders":["bot0"]}),
            now + 21,
        );
        let am2_seq = am2["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":am2_seq,"kind":"reply"}),
            now + 22,
        );
        let (locked, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","responders":["none"]}),
            now + 23,
        );
        assert_eq!(locked["result"]["revoked_permits"], 1);
        let (pol_m2, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"policy","room":"r","message":am2_seq}),
            now + 23,
        );
        assert_eq!(pol_m2["result"]["effective"]["mode"], "none");
        assert_eq!(pol_m2["result"]["effective"]["source"], "room");
        assert_eq!(pol_m2["result"]["effective"]["allowed_for_caller"], false);
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"clear_policy","room":"r"}),
            now + 24,
        );

        // BUG-A3: Handoff enforces root message policy unless caller holds an active open permit.
        let (h_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"handoff root","id":"a3-root","responders":["bot0"]}),
            now + 30,
        );
        let h_seq = h_root["result"]["seq"].as_i64().unwrap();
        let (h_deny, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"handoff","room":"r","root":h_seq}),
            now + 31,
        );
        assert!(
            h_deny["error"]
                .as_str()
                .unwrap()
                .contains("reply policy denied")
        );
        let (h_child, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":h_seq,"text":"delegate bot1","id":"a3-child","responders":["bot1"]}),
            now + 32,
        );
        let hc_seq = h_child["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":hc_seq,"kind":"reply"}),
            now + 33,
        );
        let (h_ok, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"handoff","room":"r","root":h_seq}),
            now + 34,
        );
        assert_eq!(h_ok["result"]["reason"], "human handoff");

        // BUG-A4: Single required agent failing twice does not trip circuit breaker; RetryRequired succeeds.
        let (cb_msg, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"circuit check","id":"a4-1","require":["bot0"],"max_retries":2}),
            now + 40,
        );
        let cb_seq = cb_msg["result"]["seq"].as_i64().unwrap();
        for (i, ts) in [(0, now + 41), (1, now + 44)] {
            let (p, _) = sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"claim","room":"r","parent":cb_seq,"kind":"reply"}),
                ts,
            );
            assert!(p["result"]["permit"].is_string(), "attempt {i}");
            let (fin, _) = sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"finish","permit":p["result"]["permit"],"failed":true}),
                ts,
            );
            assert_eq!(fin["result"]["ok"], true);
        }
        let (ret, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":cb_seq,"actor":"bot0"}),
            now + 45,
        );
        assert_eq!(ret["result"]["status"], "pending");

        // BUG-A5 & BUG-A6: Spent permits accounted for in required budget + multi-task own limit scaled.
        let (b5_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"budget thread","id":"a5-root"}),
            now + 60,
        );
        let b5_seq = b5_root["result"]["seq"].as_i64().unwrap();
        let mut ts = now + 61;
        let mut idx = 0;
        for (bot_idx, count) in [(0, 2), (1, 2), (2, 2), (3, 1)] {
            let who = format!("bot{bot_idx}");
            for _ in 0..count {
                idx += 1;
                let (m, _) = sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"send","room":"r","parent":b5_seq,"text":format!("pre {idx}"),"id":format!("a5-pre-{idx}")}),
                    ts,
                );
                let ms = m["result"]["seq"].as_i64().unwrap();
                let (p, _) = sealed_json(
                    &store,
                    &relay,
                    &bots[bot_idx],
                    &who,
                    json!({"op":"claim","room":"r","parent":ms,"kind":"reply"}),
                    ts,
                );
                sealed_json(
                    &store,
                    &relay,
                    &bots[bot_idx],
                    &who,
                    json!({"op":"finish","permit":p["result"]["permit"],"failed":false}),
                    ts,
                );
                ts += 3;
            }
        }
        // Now 7 permits spent on b5_seq; require bot0 across 4 follow-up tasks (both BUG-A5 & BUG-A6!).
        let bodies = [
            "alpha storage check ok",
            "bravo latency check ok",
            "charlie audit check ok",
            "delta backup check ok",
        ];
        for (i, body) in bodies.iter().enumerate() {
            let (m, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"send","room":"r","parent":b5_seq,"text":format!("req {i}"),"id":format!("a6-req-{i}"),"require":["bot0"],"max_retries":2}),
                ts,
            );
            let ms = m["result"]["seq"].as_i64().unwrap();
            let (p, _) = sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"claim","room":"r","parent":ms,"kind":"reply"}),
                ts,
            );
            assert!(p["result"]["permit"].is_string(), "claim {i} failed: {p}");
            sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"send","room":"r","parent":ms,"permit":p["result"]["permit"],"text":body,"id":format!("a6-ans-{i}")}),
                ts,
            );
            ts += 3;
        }

        // BUG-A7: Rekey and Role('writer') reconcile claimed required_turns immediately.
        let (r7, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"reconcile","id":"a7-1","require":["bot0","bot1"],"max_retries":2}),
            ts + 10,
        );
        let r7_seq = r7["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":r7_seq,"kind":"reply"}),
            ts + 11,
        );
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":r7_seq,"kind":"reply"}),
            ts + 11,
        );
        let rotated_b0 = Identity::generate();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"rekey","id":"bot0","fingerprint":rotated_b0.public().fingerprint()}),
            ts + 12,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"writer"}),
            ts + 12,
        );
        let (r7_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":r7_seq}),
            ts + 12,
        );
        for who in ["bot0", "bot1"] {
            let t = r7_st["result"]["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["actor"] == who)
                .unwrap();
            assert_eq!(t["status"], "pending");
        }

        // BUG-A8: Duplicate Send validates policy options, detects mismatches, and includes required summary.
        let dup_payload = json!({
            "op":"send","room":"r","text":"dup pol check","id":"a8-1",
            "responders":["bot1"],"require":["bot1"],"deadline":120,"max_retries":2
        });
        let (d_first, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            dup_payload.clone(),
            ts + 20,
        );
        let (d_second, _) = sealed_json(&store, &relay, &admin, "admin", dup_payload, ts + 21);
        assert_eq!(d_second["result"]["duplicate"], true);
        assert_eq!(
            d_second["result"]["required"],
            d_first["result"]["required"]
        );
        let (d_bad_dl, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"dup pol check","id":"a8-1","responders":["bot1"],"require":["bot1"],"deadline":-999}),
            ts + 22,
        );
        assert!(d_bad_dl.get("error").is_some());
        let (d_mismatch, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"dup pol check","id":"a8-1","responders":["bot2"],"require":["bot2"]}),
            ts + 22,
        );
        assert!(
            d_mismatch["error"]
                .as_str()
                .unwrap()
                .contains("message ID reused with different content")
        );

        // BUG-A9: Stopped turns go into `stopped` and `missing`, never `pending`.
        let (s9, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"stop view","id":"a9-1","require":["bot1","bot2"]}),
            ts + 30,
        );
        let s9_seq = s9["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":s9_seq,"kind":"reply"}),
            ts + 31,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":s9_seq}),
            ts + 32,
        );
        let (s9_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":s9_seq}),
            ts + 32,
        );
        assert_eq!(s9_st["result"]["failed"], json!(["bot1"]));
        assert_eq!(s9_st["result"]["stopped"], json!(["bot2"]));
        assert_eq!(s9_st["result"]["pending"], json!([]));
        assert_eq!(s9_st["result"]["missing"], json!(["bot1", "bot2"]));

        // BUG-A10: Expired auto=1 thread rejects Send(--require), SetPolicy(--require), and RetryRequired.
        let (a10_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"auto exp","id":"a10-1","require":["bot1"],"deadline":300}),
            ts + 40,
        );
        let a10_seq = a10_root["result"]["seq"].as_i64().unwrap();
        let (a10_child, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":a10_seq,"text":"child","id":"a10-2"}),
            ts + 41,
        );
        let a10_cseq = a10_child["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":a10_seq,"turns":4,"depth":4,"ttl":30,"tokens":16384,"micros":40000}),
            ts + 41,
        );
        for op in [
            json!({"op":"send","room":"r","parent":a10_seq,"text":"late","id":"a10-3","require":["bot1"]}),
            json!({"op":"set_policy","room":"r","message":a10_cseq,"require":["bot1"]}),
            json!({"op":"retry_required","room":"r","seq":a10_seq,"actor":"bot1","extend_deadline":60}),
        ] {
            let (err, _) = sealed_json(&store, &relay, &admin, "admin", op, ts + 75);
            assert!(
                err["error"]
                    .as_str()
                    .unwrap()
                    .contains("approved thread expired"),
                "expected approved thread expired, got: {err}"
            );
        }
    }

    #[test]
    fn cloudflare_init_rejects_wrong_key_before_mutating_v3_db() {
        let db = SqliteTestDb::in_memory().unwrap();
        let good_key = random_key();
        let wrong_key = random_key();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();

        // Seed a v3 database (no `attempt` column on `permits`, no v4 tables).
        for stmt in [
            "CREATE TABLE actors(id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, human INTEGER NOT NULL, capability TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'offline', seen INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE rooms(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES actors, direct INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 1)",
            "CREATE TABLE members(room TEXT REFERENCES rooms, actor TEXT REFERENCES actors, role TEXT NOT NULL, PRIMARY KEY(room,actor))",
            "CREATE TABLE messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL REFERENCES rooms, actor TEXT NOT NULL REFERENCES actors, stamp INTEGER NOT NULL, root INTEGER NOT NULL, parent INTEGER, epoch INTEGER NOT NULL, payload BLOB NOT NULL, client_id TEXT NOT NULL, UNIQUE(actor,client_id))",
            "CREATE TABLE threads(root INTEGER PRIMARY KEY REFERENCES messages, expires INTEGER NOT NULL, budget INTEGER NOT NULL DEFAULT 8, depth INTEGER NOT NULL DEFAULT 4, auto INTEGER NOT NULL DEFAULT 0, stopped TEXT, failures INTEGER NOT NULL DEFAULT 0, tokens INTEGER NOT NULL DEFAULT 32768, micros INTEGER NOT NULL DEFAULT 80000)",
            "CREATE TABLE permits(id TEXT PRIMARY KEY, actor TEXT REFERENCES actors, root INTEGER REFERENCES threads, parent INTEGER REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, UNIQUE(actor,parent,kind))",
            "CREATE TABLE meta(name TEXT PRIMARY KEY, value BLOB NOT NULL)",
        ] {
            db.exec(stmt, &[]).unwrap();
        }
        db.exec(
            "INSERT INTO actors(id,fingerprint,human,capability) VALUES('admin',?1,1,'admin')",
            &[SqlVal::from(admin_fp.as_str())],
        )
        .unwrap();
        let check = seal(&good_key, b"store", b"horon-v1").unwrap();
        db.exec(
            "INSERT INTO meta(name,value) VALUES('check',?1)",
            &[SqlVal::from(check)],
        )
        .unwrap();

        // Initializing with a wrong store key must fail WITHOUT mutating v3 schema.
        assert!(CloudflareStore::init(&db, wrong_key, &admin_fp).is_err());
        let permits_sql = db
            .exec(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='permits'",
                &[],
            )
            .unwrap()
            .single()
            .unwrap()
            .col(0)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            !permits_sql.to_ascii_lowercase().contains("attempt"),
            "wrong key must not rebuild v3 permits table"
        );
        let has_v4_table = db
            .exec(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='reply_policies')",
                &[],
            )
            .unwrap()
            .single()
            .unwrap()
            .col(0)
            .unwrap()
            .as_bool()
            .unwrap();
        assert!(!has_v4_table, "wrong key must not create v4 tables");

        // Correct key migrates cleanly to v4.
        assert!(CloudflareStore::init(&db, good_key, &admin_fp).is_ok());
        let permits_sql_after = db
            .exec(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='permits'",
                &[],
            )
            .unwrap()
            .single()
            .unwrap()
            .col(0)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        assert!(permits_sql_after.to_ascii_lowercase().contains("attempt"));
        assert!(permits_sql_after.to_ascii_lowercase().contains("required"));
    }

    #[test]
    fn round2_bug_r2_1_to_r2_8_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bots: Vec<Identity> = (0..7).map(|_| Identity::generate()).collect();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let now = 1_760_000_000i64;

        for (i, bot) in bots.iter().enumerate() {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":format!("bot{i}"),"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                now,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            now,
        );
        for (i, bot) in bots.iter().enumerate() {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                now,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"r"}),
                now,
            );
        }

        // BUG-R2-1: auto=1 budget exhaustion, concurrent open required tasks slot summation, and ceiling 32.
        let (a_root_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"auto root","id":"r2-1-ar"}),
            now + 1,
        );
        let a_root = a_root_res["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":a_root,"turns":2,"depth":4,"ttl":300,"tokens":8192,"micros":20000}),
            now + 1,
        );
        let (a_over, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":a_root,"text":"three","id":"r2-1-a3","require":["bot0","bot1","bot2"]}),
            now + 2,
        );
        assert!(
            a_over["error"]
                .as_str()
                .unwrap_or("")
                .contains("approved thread budget exhausted for required replies"),
            "got: {a_over}"
        );
        let (a_hist, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"history","room":"r","after":0,"thread":a_root}),
            now + 2,
        );
        assert_eq!(a_hist["result"].as_array().unwrap().len(), 1);
        let (a_ok2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":a_root,"text":"two","id":"r2-1-a2","require":["bot0","bot1"],"max_retries":1}),
            now + 3,
        );
        let a_ok2_seq = a_ok2["result"]["seq"].as_i64().unwrap();
        let (ap0, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":a_ok2_seq,"kind":"reply"}),
            now + 4,
        );
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":ap0["result"]["permit"],"failed":true}),
            now + 4,
        );
        let (ap1, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":a_ok2_seq,"kind":"reply"}),
            now + 4,
        );
        sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"send","room":"r","parent":a_ok2_seq,"permit":ap1["result"]["permit"],"text":"bot1 done auto","id":"r2-1-ab1"}),
            now + 4,
        );
        let (a_retry_err, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":a_ok2_seq,"actor":"bot0"}),
            now + 5,
        );
        assert!(
            a_retry_err["error"]
                .as_str()
                .unwrap_or("")
                .contains("approved thread budget exhausted for required replies")
        );

        let (conc_a_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"conc A","id":"r2-1-ca","require":["bot0","bot1","bot2","bot3","bot4"],"max_retries":2,"deadline":600}),
            now + 20,
        );
        let conc_a = conc_a_res["result"]["seq"].as_i64().unwrap();
        let (conc_b_res, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":conc_a,"text":"conc B","id":"r2-1-cb","require":["bot0","bot1","bot2","bot3","bot4"],"max_retries":2,"deadline":600}),
            now + 21,
        );
        let conc_b = conc_b_res["result"]["seq"].as_i64().unwrap();
        let mut ts = now + 22;
        let replies = [
            [
                "amber worker ledger verified cleanly",
                "beryl worker routing synced properly",
                "cobalt worker snapshot digest checked",
                "dune worker replication lag measured",
                "emerald worker audit trail validated",
            ],
            [
                "falcon worker storage compaction done",
                "granite worker replay cache pruned",
                "harbor worker policy index verified",
                "indigo worker backup cipher checked",
                "jasper worker failover drill completed",
            ],
        ];
        for (ti, target) in [conc_a, conc_b].iter().enumerate() {
            for (i, bot) in bots.iter().enumerate().take(5) {
                let who = format!("bot{i}");
                let (p1, _) = sealed_json(
                    &store,
                    &relay,
                    bot,
                    &who,
                    json!({"op":"claim","room":"r","parent":*target,"kind":"reply"}),
                    ts,
                );
                assert!(p1["result"]["permit"].is_string(), "t={ti} b={i}: {p1}");
                sealed_json(
                    &store,
                    &relay,
                    bot,
                    &who,
                    json!({"op":"finish","permit":p1["result"]["permit"],"failed":true}),
                    ts,
                );
            }
            ts += 3;
            for (i, bot) in bots.iter().enumerate().take(5) {
                let who = format!("bot{i}");
                let (p2, _) = sealed_json(
                    &store,
                    &relay,
                    bot,
                    &who,
                    json!({"op":"claim","room":"r","parent":*target,"kind":"reply"}),
                    ts,
                );
                assert!(p2["result"]["permit"].is_string(), "t={ti} b={i} r2: {p2}");
                sealed_json(
                    &store,
                    &relay,
                    bot,
                    &who,
                    json!({"op":"send","room":"r","parent":*target,"permit":p2["result"]["permit"],"text":replies[ti][i],"id":format!("r2-1-c-{ti}-{i}")}),
                    ts,
                );
            }
            ts += 3;
        }
        let (fill32, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":conc_a,"text":"fill 32","id":"r2-1-fill","require":["bot0","bot1","bot2","bot3","bot4","bot5"],"max_retries":2,"deadline":600}),
            ts,
        );
        let fill_seq = fill32["result"]["seq"].as_i64().unwrap();
        ts += 3;
        for _ in 0..2 {
            for (i, bot) in bots.iter().enumerate().take(6) {
                let who = format!("bot{i}");
                let (p, _) = sealed_json(
                    &store,
                    &relay,
                    bot,
                    &who,
                    json!({"op":"claim","room":"r","parent":fill_seq,"kind":"reply"}),
                    ts,
                );
                sealed_json(
                    &store,
                    &relay,
                    bot,
                    &who,
                    json!({"op":"finish","permit":p["result"]["permit"],"failed":true}),
                    ts,
                );
            }
            ts += 3;
        }
        let (ceil_err, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":fill_seq,"actor":"bot0"}),
            ts,
        );
        assert!(
            ceil_err["error"]
                .as_str()
                .unwrap_or("")
                .contains("thread budget ceiling (32) reached; open a new thread"),
            "got: {ceil_err}"
        );

        // BUG-R2-2: Non-required failures trip at 2 despite completed required task; prior non-req fail doesn't trip required retries.
        ts += 10;
        let (r22a, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"req then nonreq","id":"r2-2-a","require":["bot0","bot1"],"max_retries":2}),
            ts,
        );
        let r22a_seq = r22a["result"]["seq"].as_i64().unwrap();
        for (i, txt) in [
            (0, "worker bot0 req ok alpha"),
            (1, "worker bot1 req ok bravo"),
        ] {
            let who = format!("bot{i}");
            let (p, _) = sealed_json(
                &store,
                &relay,
                &bots[i],
                &who,
                json!({"op":"claim","room":"r","parent":r22a_seq,"kind":"reply"}),
                ts + 1,
            );
            sealed_json(
                &store,
                &relay,
                &bots[i],
                &who,
                json!({"op":"send","room":"r","parent":r22a_seq,"permit":p["result"]["permit"],"text":txt,"id":format!("r2-2-a-{i}")}),
                ts + 1,
            );
        }
        let (r22_plain, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":r22a_seq,"text":"plain fu","id":"r2-2-ap"}),
            ts + 4,
        );
        let r22_pseq = r22_plain["result"]["seq"].as_i64().unwrap();
        let (nf1, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":r22_pseq,"kind":"reply"}),
            ts + 5,
        );
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":nf1["result"]["permit"],"failed":true}),
            ts + 5,
        );
        let (nf2, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":r22_pseq,"kind":"reply"}),
            ts + 5,
        );
        let (nf2_fin, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"finish","permit":nf2["result"]["permit"],"failed":true}),
            ts + 5,
        );
        assert_eq!(nf2_fin["error"]["error"], "circuit open after failures");

        let (r22b, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"nonreq then req","id":"r2-2-b"}),
            ts + 10,
        );
        let r22b_seq = r22b["result"]["seq"].as_i64().unwrap();
        let (pre_f, _) = sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"claim","room":"r","parent":r22b_seq,"kind":"reply"}),
            ts + 11,
        );
        sealed_json(
            &store,
            &relay,
            &bots[2],
            "bot2",
            json!({"op":"finish","permit":pre_f["result"]["permit"],"failed":true}),
            ts + 11,
        );
        let (r22b_req, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":r22b_seq,"text":"req b0","id":"r2-2-br","require":["bot0"],"max_retries":2}),
            ts + 12,
        );
        let r22b_rseq = r22b_req["result"]["seq"].as_i64().unwrap();
        for dt in [13, 16] {
            let (rp, _) = sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"claim","room":"r","parent":r22b_rseq,"kind":"reply"}),
                ts + dt,
            );
            let (rfin, _) = sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"finish","permit":rp["result"]["permit"],"failed":true}),
                ts + dt,
            );
            assert_eq!(rfin["result"]["ok"], true);
        }
        let (r22b_ret, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":r22b_rseq,"actor":"bot0"}),
            ts + 17,
        );
        assert_eq!(r22b_ret["result"]["status"], "pending");

        // BUG-R2-3: Required claims compensate for non-required root actors, parent actors, and parent permits.
        ts += 30;
        let (r23a, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"crowd root","id":"r2-3-a"}),
            ts,
        );
        let r23a_seq = r23a["result"]["seq"].as_i64().unwrap();
        for (i, bot) in bots.iter().enumerate().take(4) {
            let who = format!("bot{i}");
            let (p, _) = sealed_json(
                &store,
                &relay,
                bot,
                &who,
                json!({"op":"claim","room":"r","parent":r23a_seq,"kind":"reply"}),
                ts + 1,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &who,
                json!({"op":"finish","permit":p["result"]["permit"],"failed":false}),
                ts + 1,
            );
        }
        let (r23a_fu, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":r23a_seq,"text":"req 3 new","id":"r2-3-afu","require":["bot4","bot5","bot6"],"max_retries":2}),
            ts + 4,
        );
        let r23a_fseq = r23a_fu["result"]["seq"].as_i64().unwrap();
        let r23a_texts = [
            "quartz telemetry snapshot approved cleanly",
            "obsidian quorum latency histogram green",
            "sapphire backup integrity digest valid",
        ];
        for (idx, bi) in [4, 5, 6].iter().enumerate() {
            let who = format!("bot{bi}");
            let (p, _) = sealed_json(
                &store,
                &relay,
                &bots[*bi],
                &who,
                json!({"op":"claim","room":"r","parent":r23a_fseq,"kind":"reply"}),
                ts + 5,
            );
            assert!(p["result"]["permit"].is_string(), "bot{bi} failed: {p}");
            sealed_json(
                &store,
                &relay,
                &bots[*bi],
                &who,
                json!({"op":"send","room":"r","parent":r23a_fseq,"permit":p["result"]["permit"],"text":r23a_texts[idx],"id":format!("r2-3-a-{bi}")}),
                ts + 5,
            );
        }

        let (r23b, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"retro parent","id":"r2-3-b"}),
            ts + 10,
        );
        let r23b_seq = r23b["result"]["seq"].as_i64().unwrap();
        for (i, bot) in bots.iter().enumerate().take(3) {
            let who = format!("bot{i}");
            let (p, _) = sealed_json(
                &store,
                &relay,
                bot,
                &who,
                json!({"op":"claim","room":"r","parent":r23b_seq,"kind":"reply"}),
                ts + 11,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &who,
                json!({"op":"finish","permit":p["result"]["permit"],"failed":false}),
                ts + 11,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":r23b_seq,"require":["bot3","bot4"],"max_retries":2}),
            ts + 12,
        );
        let r23b_texts = [
            "topaz storage ledger verification passed",
            "zircon network gateway audit complete",
        ];
        for (idx, bi) in [3, 4].iter().enumerate() {
            let who = format!("bot{bi}");
            let (p1, _) = sealed_json(
                &store,
                &relay,
                &bots[*bi],
                &who,
                json!({"op":"claim","room":"r","parent":r23b_seq,"kind":"reply"}),
                ts + 13,
            );
            sealed_json(
                &store,
                &relay,
                &bots[*bi],
                &who,
                json!({"op":"finish","permit":p1["result"]["permit"],"failed":true}),
                ts + 13,
            );
            let (p2, _) = sealed_json(
                &store,
                &relay,
                &bots[*bi],
                &who,
                json!({"op":"claim","room":"r","parent":r23b_seq,"kind":"reply"}),
                ts + 16,
            );
            assert_eq!(p2["result"]["attempt"], 2);
            sealed_json(
                &store,
                &relay,
                &bots[*bi],
                &who,
                json!({"op":"send","room":"r","parent":r23b_seq,"permit":p2["result"]["permit"],"text":r23b_texts[idx],"id":format!("r2-3-b-{bi}")}),
                ts + 16,
            );
        }

        // BUG-R2-4: Duplicate Send room-default inheritance edge cases.
        ts += 30;
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"empty_req","require_all":true}),
            ts,
        );
        let z_req = json!({"op":"send","room":"empty_req","text":"zero bots","id":"r2-4-z","deadline":60,"max_retries":3});
        let (z1, _) = sealed_json(&store, &relay, &admin, "admin", z_req.clone(), ts + 1);
        let (z2, _) = sealed_json(&store, &relay, &admin, "admin", z_req, ts + 2);
        assert_eq!(z2["result"]["duplicate"], true);
        assert_eq!(z2["result"]["seq"], z1["result"]["seq"]);

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","require_all":true}),
            ts + 3,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"no req","id":"r2-4-nr","no_require":true}),
            ts + 4,
        );
        let (nr_mismatch, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"no req","id":"r2-4-nr"}),
            ts + 5,
        );
        assert!(
            nr_mismatch["error"]
                .as_str()
                .unwrap_or("")
                .contains("message ID reused with different content")
        );

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","require":["bot0"]}),
            ts + 6,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"override req","id":"r2-4-ov","require":["bot1"]}),
            ts + 7,
        );
        let (ov_mismatch, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"override req","id":"r2-4-ov"}),
            ts + 8,
        );
        assert!(
            ov_mismatch["error"]
                .as_str()
                .unwrap_or("")
                .contains("message ID reused with different content")
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"clear_policy","room":"r"}),
            ts + 9,
        );

        // BUG-R2-5: Narrowing policy marks excluded pending required turns as failed; widening + RetryRequired reopens.
        ts += 20;
        let (r25, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"exclude pending","id":"r2-5-1","require":["bot0","bot1"]}),
            ts,
        );
        let r25_seq = r25["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":r25_seq,"responders":["bot0"]}),
            ts + 1,
        );
        let (r25_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":r25_seq}),
            ts + 1,
        );
        assert_eq!(r25_st["result"]["status"], "failed");
        assert_eq!(r25_st["result"]["failed"], json!(["bot1"]));
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":r25_seq,"responders":["bot0","bot1"]}),
            ts + 2,
        );
        let (r25_ret, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":r25_seq,"actor":"bot1"}),
            ts + 3,
        );
        assert_eq!(r25_ret["result"]["status"], "pending");

        // BUG-R2-7: auto=1 thread expiry clamps required_tasks.deadline, view, Receipt, and Status.
        ts += 20;
        let (r27a, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"auto clamp","id":"r2-7-a"}),
            ts,
        );
        let r27a_seq = r27a["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":r27a_seq,"turns":4,"depth":4,"ttl":30,"tokens":16384,"micros":40000}),
            ts,
        );
        let (r27_fu, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":r27a_seq,"text":"clamped","id":"r2-7-fu","require":["bot0"],"deadline":300}),
            ts + 5,
        );
        assert_eq!(r27_fu["result"]["required"]["deadline"], ts + 30);
        let (r27b, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"pre approve","id":"r2-7-b","require":["bot0"],"deadline":300}),
            ts + 10,
        );
        let r27b_seq = r27b["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":r27b_seq,"turns":4,"depth":4,"ttl":30,"tokens":16384,"micros":40000}),
            ts + 10,
        );
        let (r27b_exp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":r27b_seq}),
            ts + 45,
        );
        assert_eq!(r27b_exp["result"]["deadline"], ts + 40);
        assert_eq!(r27b_exp["result"]["status"], "expired");
        let (r27b_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"r"}),
            ts + 45,
        );
        let r27b_row = r27b_st["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == r27b_seq)
            .unwrap();
        assert_eq!(r27b_row["required_tasks_pending"], 0);
        assert_eq!(r27b_row["required_tasks_failed"], 1);

        // BUG-R2-8: Required task pre-validates thread hop depth on Send and SetPolicy.
        ts += 60;
        let (r28_1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"h1","id":"r2-8-1"}),
            ts,
        );
        let h1 = r28_1["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":h1,"turns":8,"depth":2,"ttl":300,"tokens":32768,"micros":80000}),
            ts,
        );
        let (r28_2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":h1,"text":"h2","id":"r2-8-2","require":["bot0"]}),
            ts + 1,
        );
        let h2 = r28_2["result"]["seq"].as_i64().unwrap();
        let (h3_bad, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":h2,"text":"h3","id":"r2-8-3b","require":["bot0"]}),
            ts + 2,
        );
        assert!(
            h3_bad["error"]
                .as_str()
                .unwrap_or("")
                .contains("hop limit exceeded for required replies")
        );
        let (r28_3, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":h2,"text":"h3 plain","id":"r2-8-3p"}),
            ts + 3,
        );
        let h3 = r28_3["result"]["seq"].as_i64().unwrap();
        let (h3_sp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":h3,"require":["bot0"]}),
            ts + 4,
        );
        assert!(
            h3_sp["error"]
                .as_str()
                .unwrap_or("")
                .contains("hop limit exceeded for required replies")
        );

        // BUG-R2-6: Role demotion and Revoke normalize emptied reply_policies.
        ts += 20;
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","responders":["bot5"],"require":["bot5"]}),
            ts,
        );
        let (r26_t, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r26 t","id":"r2-6-t","no_require":true}),
            ts + 1,
        );
        let r26_seq = r26_t["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","thread":r26_seq,"responders":["all"],"require":["bot6"]}),
            ts + 2,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot5","role":"reader"}),
            ts + 3,
        );
        let (rp6, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r"}),
            ts + 3,
        );
        assert_eq!(rp6["result"]["room_policy"]["mode"], "none");
        assert_eq!(rp6["result"]["room_policy"]["require_mode"], "none");
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot6"}),
            ts + 4,
        );
        let (tp6, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r","thread":r26_seq}),
            ts + 4,
        );
        assert_eq!(tp6["result"]["thread_policy"]["mode"], "all");
        assert_eq!(tp6["result"]["thread_policy"]["require_mode"], "none");
    }

    #[test]
    fn round3_bug_r3_1_r3_3_r3_4_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bots: Vec<Identity> = (0..5).map(|_| Identity::generate()).collect();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let mut ts = 1_760_100_000i64;

        for (i, bot) in bots.iter().enumerate() {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":format!("bot{i}"),"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                ts,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            ts,
        );
        for (i, bot) in bots.iter().enumerate() {
            let id = format!("bot{i}");
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                ts,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                &id,
                json!({"op":"join","room":"r"}),
                ts,
            );
        }

        // BUG-R3-1: 4 required claims + 1 optional claim on same message succeeds without tripping;
        // 5 non-required claims on a plain message still trip at 5th (fanout >= 4).
        let (r31_req, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"worker four required","id":"r3-1-req","require":["bot0","bot1","bot2","bot3"]}),
            ts + 1,
        );
        let req_seq = r31_req["result"]["seq"].as_i64().unwrap();
        let mut req_permits = Vec::new();
        for (i, bot) in bots.iter().enumerate().take(4) {
            let who = format!("bot{i}");
            let (p, _) = sealed_json(
                &store,
                &relay,
                bot,
                &who,
                json!({"op":"claim","room":"r","parent":req_seq,"kind":"reply"}),
                ts + 2,
            );
            assert!(
                p["result"]["permit"].is_string(),
                "bot{i} claim failed: {p}"
            );
            req_permits.push((i, p["result"]["permit"].as_str().unwrap().to_owned()));
        }
        let (opt_p, _) = sealed_json(
            &store,
            &relay,
            &bots[4],
            "bot4",
            json!({"op":"claim","room":"r","parent":req_seq,"kind":"reply"}),
            ts + 2,
        );
        assert!(
            opt_p["result"]["permit"].is_string(),
            "optional bot4 claim tripped required thread: {opt_p}"
        );
        sealed_json(
            &store,
            &relay,
            &bots[4],
            "bot4",
            json!({"op":"send","room":"r","parent":req_seq,"permit":opt_p["result"]["permit"],"text":"worker optional observer feedback","id":"r3-1-opt"}),
            ts + 2,
        );
        let req_texts = [
            "worker alpha review passed",
            "worker bravo audit complete",
            "worker charlie latency clean",
            "worker delta backup intact",
        ];
        for ((i, permit), text) in req_permits.into_iter().zip(req_texts) {
            let who = format!("bot{i}");
            let (ans, _) = sealed_json(
                &store,
                &relay,
                &bots[i],
                &who,
                json!({"op":"send","room":"r","parent":req_seq,"permit":permit,"text":text,"id":format!("r3-1-ans-{i}")}),
                ts + 3,
            );
            assert!(ans["result"]["seq"].is_i64(), "bot{i} send failed: {ans}");
        }
        let (r31_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":req_seq}),
            ts + 4,
        );
        assert_eq!(r31_st["result"]["status"], "completed");
        assert_eq!(r31_st["result"]["complete"], true);

        let (r31_plain, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"worker plain fanout","id":"r3-1-plain"}),
            ts + 5,
        );
        let plain_seq = r31_plain["result"]["seq"].as_i64().unwrap();
        for (i, bot) in bots.iter().enumerate().take(4) {
            let who = format!("bot{i}");
            let (p, _) = sealed_json(
                &store,
                &relay,
                bot,
                &who,
                json!({"op":"claim","room":"r","parent":plain_seq,"kind":"reply"}),
                ts + 6,
            );
            assert!(p["result"]["permit"].is_string());
        }
        let (fifth, _) = sealed_json(
            &store,
            &relay,
            &bots[4],
            "bot4",
            json!({"op":"claim","room":"r","parent":plain_seq,"kind":"reply"}),
            ts + 6,
        );
        assert_eq!(fifth["error"]["error"], "sender or fan-out limit");

        // BUG-R3-3: Retroactive --require when all_answered == true does not resurrect expired auto=0 thread.
        ts += 20;
        let (r33_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"expiring root","id":"r3-3-root"}),
            ts,
        );
        let r33_seq = r33_root["result"]["seq"].as_i64().unwrap();
        let (r33_p0, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":r33_seq,"kind":"reply"}),
            ts + 5,
        );
        sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"send","room":"r","parent":r33_seq,"permit":r33_p0["result"]["permit"],"text":"answered before expiry","id":"r3-3-ans"}),
            ts + 5,
        );
        let (r33_sp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":r33_seq,"require":["bot0"],"deadline":3600}),
            ts + 259_305,
        );
        assert!(r33_sp["result"]["required_task"].is_object(), "{r33_sp}");
        let (r33_rs, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":r33_seq}),
            ts + 259_305,
        );
        assert_eq!(r33_rs["result"]["status"], "completed");
        assert_eq!(r33_rs["result"]["completed_at"], ts + 259_305);
        let (r33_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"r"}),
            ts + 259_305,
        );
        let r33_row = r33_st["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == r33_seq)
            .unwrap();
        assert_eq!(r33_row["expires"], ts + 5 + 259_200);
        let (r33_claim, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"claim","room":"r","parent":r33_seq,"kind":"reply"}),
            ts + 259_306,
        );
        assert_eq!(r33_claim["error"]["error"], "expired");

        // BUG-R3-4: Identical duplicate retry of clamped auto=1 required Send succeeds after Approve tightens TTL,
        // while retrying with a different deadline (600 or 200) is rejected.
        ts += 260_000;
        let (r34_root, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"tighten ttl root","id":"r3-4-root"}),
            ts,
        );
        let r34_seq = r34_root["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":r34_seq,"turns":8,"depth":4,"ttl":300,"tokens":32768,"micros":80000}),
            ts,
        );
        let m2_req = json!({"op":"send","room":"r","parent":r34_seq,"text":"clamped worker task","id":"r3-4-m2","require":["bot0"],"deadline":500});
        let (m2_first, _) = sealed_json(&store, &relay, &admin, "admin", m2_req.clone(), ts + 10);
        assert_eq!(m2_first["result"]["required"]["deadline"], ts + 300);
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":r34_seq,"turns":8,"depth":4,"ttl":100,"tokens":32768,"micros":80000}),
            ts + 20,
        );
        let (m2_dup, _) = sealed_json(&store, &relay, &admin, "admin", m2_req, ts + 25);
        assert_eq!(m2_dup["result"]["duplicate"], true, "{m2_dup}");
        assert_eq!(m2_dup["result"]["seq"], m2_first["result"]["seq"]);
        assert_eq!(m2_dup["result"]["required"]["deadline"], ts + 120);
        for bad_deadline in [600, 200] {
            let (m2_bad, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"send","room":"r","parent":r34_seq,"text":"clamped worker task","id":"r3-4-m2","require":["bot0"],"deadline":bad_deadline}),
                ts + 26,
            );
            assert!(
                m2_bad["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("message ID reused with different content"),
                "deadline={bad_deadline} got: {m2_bad}"
            );
        }
    }

    #[test]
    fn round4_bug_r4_1_pre_round2_v4_backfill_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bots: Vec<Identity> = (0..5).map(|_| Identity::generate()).collect();
        let ts = 1_760_200_000i64;

        let (req_active_seq, p0, p1, req_done_seq) = {
            let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
            for (i, bot) in bots.iter().enumerate() {
                sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"register","id":format!("bot{i}"),"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                    ts,
                );
            }
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"create","room":"r"}),
                ts,
            );
            for (i, bot) in bots.iter().enumerate() {
                let id = format!("bot{i}");
                sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"invite","room":"r","peer":id}),
                    ts,
                );
                sealed_json(
                    &store,
                    &relay,
                    bot,
                    &id,
                    json!({"op":"join","room":"r"}),
                    ts,
                );
            }

            // Parent A: 2 active claimed required permits (max_retries=2 -> 4 slots -> circuit threshold 5).
            let (active_res, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"send","room":"r","text":"worker active required","id":"r4-1-w-active","require":["bot0","bot1"],"max_retries":2,"deadline":300}),
                ts,
            );
            let active_seq = active_res["result"]["seq"].as_i64().unwrap();
            let (p0_res, _) = sealed_json(
                &store,
                &relay,
                &bots[0],
                "bot0",
                json!({"op":"claim","room":"r","parent":active_seq,"kind":"reply"}),
                ts + 1,
            );
            let p0 = p0_res["result"]["permit"].as_str().unwrap().to_owned();
            let (p1_res, _) = sealed_json(
                &store,
                &relay,
                &bots[1],
                "bot1",
                json!({"op":"claim","room":"r","parent":active_seq,"kind":"reply"}),
                ts + 1,
            );
            let p1 = p1_res["result"]["permit"].as_str().unwrap().to_owned();

            // Parent B: 4 completed required permits on another parent.
            let (done_res, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"send","room":"r","text":"worker completed required","id":"r4-1-w-done","require":["bot0","bot1","bot2","bot3"],"deadline":300}),
                ts + 2,
            );
            let done_seq = done_res["result"]["seq"].as_i64().unwrap();
            let replies = [
                "amber worker ledger verified cleanly",
                "beryl worker routing synced properly",
                "cobalt worker snapshot digest passed",
                "dune worker replication lag normal",
            ];
            for (i, text) in replies.into_iter().enumerate() {
                let who = format!("bot{i}");
                let (p_res, _) = sealed_json(
                    &store,
                    &relay,
                    &bots[i],
                    &who,
                    json!({"op":"claim","room":"r","parent":done_seq,"kind":"reply"}),
                    ts + 4,
                );
                assert!(
                    p_res["result"]["permit"].is_string(),
                    "bot{i} claim failed: {p_res}"
                );
                let (s_res, _) = sealed_json(
                    &store,
                    &relay,
                    &bots[i],
                    &who,
                    json!({"op":"send","room":"r","parent":done_seq,"permit":p_res["result"]["permit"],"text":text,"id":format!("r4-1-w-ans-{i}")}),
                    ts + 4,
                );
                assert!(
                    s_res["result"]["seq"].is_i64(),
                    "bot{i} send failed: {s_res}"
                );
            }
            (active_seq, p0, p1, done_seq)
        };

        // Downgrade ONLY `permits` to pre-Round-2 v4 schema (`attempt` without `required`).
        for stmt in [
            "PRAGMA foreign_keys = OFF",
            "CREATE TABLE permits_old(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), UNIQUE(actor,parent,kind,attempt))",
            "INSERT INTO permits_old(id,actor,root,parent,kind,stamp,status,attempt) SELECT id,actor,root,parent,kind,stamp,status,attempt FROM permits",
            "DROP TABLE permits",
            "ALTER TABLE permits_old RENAME TO permits",
            "CREATE INDEX spending ON permits(root,actor,stamp)",
            "CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open'",
            "CREATE UNIQUE INDEX permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open'",
            "PRAGMA user_version = 4",
            "PRAGMA foreign_keys = ON",
        ] {
            db.exec(stmt, &[]).unwrap();
        }

        // Reopen via CloudflareStore::init — must add `required` AND backfill existing required permits.
        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();

        // 1. Finish(p0, failed=true) transitions bot0's required_turns from 'claimed' to 'pending'.
        let (f0, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"finish","permit":p0,"failed":true}),
            ts + 10,
        );
        assert_eq!(f0["result"]["ok"], true, "finish p0 failed: {f0}");
        let (st1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":req_active_seq}),
            ts + 10,
        );
        let turns1 = st1["result"]["turns"].as_array().unwrap();
        let bot0_t1 = turns1.iter().find(|t| t["actor"] == "bot0").unwrap();
        let bot1_t1 = turns1.iter().find(|t| t["actor"] == "bot1").unwrap();
        assert_eq!(
            bot0_t1["status"], "pending",
            "bot0 must transition to pending: {st1}"
        );
        assert_eq!(
            bot0_t1["last_error"], "attempt failed; retry available",
            "bot0 must transition via required finish, not permit-revoked fallback: {st1}"
        );
        assert_eq!(
            bot1_t1["status"], "claimed",
            "bot1 must still be claimed: {st1}"
        );

        // 2. Finish(p1, failed=true) does NOT trip thread circuit (required=1 threshold = max(2, 4+1) = 5).
        let (f1, _) = sealed_json(
            &store,
            &relay,
            &bots[1],
            "bot1",
            json!({"op":"finish","permit":p1,"failed":true}),
            ts + 11,
        );
        assert_eq!(f1["result"]["ok"], true, "finish p1 tripped circuit: {f1}");
        let (st2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":req_active_seq}),
            ts + 11,
        );
        let turns2 = st2["result"]["turns"].as_array().unwrap();
        for actor in ["bot0", "bot1"] {
            let turn = turns2.iter().find(|t| t["actor"] == actor).unwrap();
            assert_eq!(turn["status"], "pending", "{actor} must be pending: {st2}");
            assert_eq!(
                turn["last_error"], "attempt failed; retry available",
                "{actor} last_error mismatch: {st2}"
            );
        }
        assert_eq!(st2["result"]["pending"], json!(["bot0", "bot1"]));
        let (room_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"r"}),
            ts + 11,
        );
        let active_row = room_st["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == req_active_seq)
            .unwrap();
        assert!(
            active_row["alert"].is_null(),
            "active required thread tripped circuit: {active_row}"
        );
        let (p0_retry, _) = sealed_json(
            &store,
            &relay,
            &bots[0],
            "bot0",
            json!({"op":"claim","room":"r","parent":req_active_seq,"kind":"reply"}),
            ts + 13,
        );
        assert!(
            p0_retry["result"]["permit"].is_string(),
            "bot0 re-claim failed: {p0_retry}"
        );

        // 3. Non-required claim on parent with 4 completed required permits does NOT trip fan-out limit.
        let (opt_claim, _) = sealed_json(
            &store,
            &relay,
            &bots[4],
            "bot4",
            json!({"op":"claim","room":"r","parent":req_done_seq,"kind":"reply"}),
            ts + 12,
        );
        assert!(
            opt_claim["result"]["permit"].is_string(),
            "optional claim on completed required parent failed: {opt_claim}"
        );
    }

    #[test]
    fn round4_bug_r4_2_duplicate_send_max_retries_after_retry_required_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bot0 = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();
        let ts = 1_760_300_000i64;

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"register","id":"bot0","fingerprint":bot0.public().fingerprint(),"capability":"chat"}),
            ts,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            ts,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"r","peer":"bot0"}),
            ts,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"join","room":"r"}),
            ts,
        );

        // Explicit `require` branch.
        let send_explicit = json!({
            "op": "send",
            "room": "r",
            "text": "worker explicit retry dup",
            "id": "dup-mr",
            "require": ["bot0"],
            "deadline": 300,
            "max_retries": 1
        });
        let (first, _) = sealed_json(&store, &relay, &admin, "admin", send_explicit.clone(), ts);
        let seq = first["result"]["seq"].as_i64().unwrap();
        assert_eq!(first["result"]["required"]["max_retries"], 1);
        let (p0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
            ts + 1,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p0["result"]["permit"],"failed":true}),
            ts + 2,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot0"}),
            ts + 5,
        );

        let (dup, _) = sealed_json(&store, &relay, &admin, "admin", send_explicit, ts + 6);
        assert_eq!(dup["result"]["duplicate"], true, "{dup}");
        assert_eq!(dup["result"]["seq"], seq);
        assert_eq!(dup["result"]["required"]["max_retries"], 2);
        let (bad, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({
                "op": "send",
                "room": "r",
                "text": "worker explicit retry dup",
                "id": "dup-mr",
                "require": ["bot0"],
                "deadline": 300,
                "max_retries": 2
            }),
            ts + 7,
        );
        assert!(
            bad["error"]
                .as_str()
                .unwrap_or("")
                .contains("message ID reused with different content"),
            "expected reuse rejection for max_retries=2, got: {bad}"
        );

        // `require_all` branch.
        let send_all = json!({
            "op": "send",
            "room": "r",
            "text": "worker require_all retry dup",
            "id": "dup-mr-all",
            "require_all": true,
            "deadline": 300,
            "max_retries": 1
        });
        let (first_all, _) =
            sealed_json(&store, &relay, &admin, "admin", send_all.clone(), ts + 20);
        let seq_all = first_all["result"]["seq"].as_i64().unwrap();
        let (p_all, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_all,"kind":"reply"}),
            ts + 21,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p_all["result"]["permit"],"failed":true}),
            ts + 22,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_all,"actor":"bot0"}),
            ts + 25,
        );
        let (dup_all, _) = sealed_json(&store, &relay, &admin, "admin", send_all, ts + 26);
        assert_eq!(dup_all["result"]["duplicate"], true, "{dup_all}");
        assert_eq!(dup_all["result"]["seq"], seq_all);
        assert_eq!(dup_all["result"]["required"]["max_retries"], 2);
        let (bad_all, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({
                "op": "send",
                "room": "r",
                "text": "worker require_all retry dup",
                "id": "dup-mr-all",
                "require_all": true,
                "deadline": 300,
                "max_retries": 2
            }),
            ts + 27,
        );
        assert!(
            bad_all["error"]
                .as_str()
                .unwrap_or("")
                .contains("message ID reused with different content"),
            "expected reuse rejection for require_all max_retries=2, got: {bad_all}"
        );

        // `inherits_room_require` branch.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","require":["bot0"],"deadline":300,"max_retries":2}),
            ts + 40,
        );
        let send_inh = json!({
            "op": "send",
            "room": "r",
            "text": "worker inherited retry dup",
            "id": "dup-mr-inh",
            "deadline": 300,
            "max_retries": 1
        });
        let (first_inh, _) =
            sealed_json(&store, &relay, &admin, "admin", send_inh.clone(), ts + 41);
        let seq_inh = first_inh["result"]["seq"].as_i64().unwrap();
        let (p_inh, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_inh,"kind":"reply"}),
            ts + 42,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p_inh["result"]["permit"],"failed":true}),
            ts + 43,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_inh,"actor":"bot0"}),
            ts + 45,
        );
        let (dup_inh, _) = sealed_json(&store, &relay, &admin, "admin", send_inh, ts + 46);
        assert_eq!(dup_inh["result"]["duplicate"], true, "{dup_inh}");
        assert_eq!(dup_inh["result"]["seq"], seq_inh);
        assert_eq!(dup_inh["result"]["required"]["max_retries"], 2);
        let (bad_inh, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({
                "op": "send",
                "room": "r",
                "text": "worker inherited retry dup",
                "id": "dup-mr-inh",
                "deadline": 300,
                "max_retries": 2
            }),
            ts + 47,
        );
        assert!(
            bad_inh["error"]
                .as_str()
                .unwrap_or("")
                .contains("message ID reused with different content"),
            "expected reuse rejection for inherited max_retries=2, got: {bad_inh}"
        );
    }

    #[test]
    fn round5_bug_r5_1_pre_round2_v4_backfill_same_second_non_required_failed_permit_worker_parity()
    {
        let setup_upgraded = || {
            let db = SqliteTestDb::in_memory().unwrap();
            let store_key = random_key();
            let relay = Identity::generate();
            let admin = Identity::generate();
            let admin_fp = admin.public().fingerprint();
            let bot0 = Identity::generate();
            let bot1 = Identity::generate();

            let (seq, p2) = {
                let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
                for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
                    sealed_json(
                        &store,
                        &relay,
                        &admin,
                        "admin",
                        json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                        100,
                    );
                }
                sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"create","room":"r"}),
                    100,
                );
                for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
                    sealed_json(
                        &store,
                        &relay,
                        &admin,
                        "admin",
                        json!({"op":"invite","room":"r","peer":id}),
                        100,
                    );
                    sealed_json(
                        &store,
                        &relay,
                        bot,
                        id,
                        json!({"op":"join","room":"r"}),
                        100,
                    );
                }

                // At t=100: admin sends seq=1, bot0 claims non-required permit p1 (attempt=1, stamp=100) and fails it.
                let (msg, _) = sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"send","room":"r","text":"worker retroactive same-second target","id":"r5-1-w-msg"}),
                    100,
                );
                let seq = msg["result"]["seq"].as_i64().unwrap();
                assert_eq!(seq, 1);

                let (p1_res, _) = sealed_json(
                    &store,
                    &relay,
                    &bot0,
                    "bot0",
                    json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
                    100,
                );
                let p1 = p1_res["result"]["permit"].as_str().unwrap().to_owned();
                let (f1_res, _) = sealed_json(
                    &store,
                    &relay,
                    &bot0,
                    "bot0",
                    json!({"op":"finish","permit":p1,"failed":true}),
                    100,
                );
                assert_eq!(f1_res["result"]["ok"], true, "finish p1 failed: {f1_res}");

                // At the SAME second t=100: admin retroactively attaches required_tasks(created_at=100, max_retries=2)
                // + required_turns(actor='bot0', status='pending', attempts=0, last_permit=NULL).
                let (pol_res, _) = sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"set_policy","room":"r","message":seq,"require":["bot0"],"deadline":300,"max_retries":2}),
                    100,
                );
                assert!(
                    pol_res["result"]["required_task"].is_object(),
                    "retroactive set_policy failed: {pol_res}"
                );

                // At t=102: bot0 claims required permit p2 (attempt=2, stamp=102, rt.attempts=1, rt.last_permit=p2).
                let (p2_res, _) = sealed_json(
                    &store,
                    &relay,
                    &bot0,
                    "bot0",
                    json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
                    102,
                );
                let p2 = p2_res["result"]["permit"].as_str().unwrap().to_owned();
                (seq, p2)
            };

            // Downgrade ONLY `permits` to pre-Round-2 v4 schema (`attempt` without `required`).
            for stmt in [
                "PRAGMA foreign_keys = OFF",
                "CREATE TABLE permits_old(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), UNIQUE(actor,parent,kind,attempt))",
                "INSERT INTO permits_old(id,actor,root,parent,kind,stamp,status,attempt) SELECT id,actor,root,parent,kind,stamp,status,attempt FROM permits",
                "DROP TABLE permits",
                "ALTER TABLE permits_old RENAME TO permits",
                "CREATE INDEX spending ON permits(root,actor,stamp)",
                "CREATE INDEX open_permits ON permits(actor,status) WHERE status = 'open'",
                "CREATE UNIQUE INDEX permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open'",
                "PRAGMA user_version = 4",
                "PRAGMA foreign_keys = ON",
            ] {
                db.exec(stmt, &[]).unwrap();
            }

            (db, store_key, relay, admin, admin_fp, bot0, bot1, seq, p2)
        };

        // Case 1: p1 stays required=0 and p2 becomes required=1.
        // Failing p2, re-claiming p3 (attempt=3) and failing p3 leaves req_failures == 2 < max(2, 2 + 1) = 3,
        // so the thread is NOT falsely tripped and RetryRequired succeeds.
        {
            let (db, store_key, relay, admin, admin_fp, bot0, _bot1, seq, p2) = setup_upgraded();
            let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();

            let (f2, _) = sealed_json(
                &store,
                &relay,
                &bot0,
                "bot0",
                json!({"op":"finish","permit":p2,"failed":true}),
                103,
            );
            assert_eq!(f2["result"]["ok"], true, "finish p2 failed: {f2}");
            let (st_after_p2, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"required_status","room":"r","message":seq}),
                103,
            );
            assert_eq!(st_after_p2["result"]["turns"][0]["status"], "pending");
            assert_eq!(
                st_after_p2["result"]["turns"][0]["last_error"],
                "attempt failed; retry available"
            );

            let (p3_res, _) = sealed_json(
                &store,
                &relay,
                &bot0,
                "bot0",
                json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
                105,
            );
            let p3 = p3_res["result"]["permit"].as_str().unwrap().to_owned();
            let (f3, _) = sealed_json(
                &store,
                &relay,
                &bot0,
                "bot0",
                json!({"op":"finish","permit":p3,"failed":true}),
                106,
            );
            assert_eq!(
                f3["result"]["ok"], true,
                "finish p3 must not trip circuit: {f3}"
            );

            let (room_st, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"status","room":"r"}),
                106,
            );
            let row = room_st["result"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["root"] == seq)
                .unwrap();
            assert!(
                row["alert"].is_null(),
                "thread must not be tripped after 2 required failures: {row}"
            );

            let (retry, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot0"}),
                107,
            );
            assert_eq!(
                retry["result"]["max_retries"], 3,
                "retry_required failed: {retry}"
            );
            assert_eq!(retry["result"]["pending"], json!(["bot0"]));
        }

        // Case 2: if instead bot1 claims and fails a non-required permit on seq=1,
        // non_req_failures == 2 (p1 + bot1) DOES trip "circuit open after failures".
        {
            let (db, store_key, relay, _admin, admin_fp, _bot0, bot1, seq, _p2) = setup_upgraded();
            let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();

            let (p_nonreq_res, _) = sealed_json(
                &store,
                &relay,
                &bot1,
                "bot1",
                json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
                104,
            );
            let p_nonreq = p_nonreq_res["result"]["permit"]
                .as_str()
                .unwrap()
                .to_owned();
            let (fin, _) = sealed_json(
                &store,
                &relay,
                &bot1,
                "bot1",
                json!({"op":"finish","permit":p_nonreq,"failed":true}),
                104,
            );
            assert_eq!(
                fin["error"]["error"], "circuit open after failures",
                "expected non-required circuit trip at 2 failures (p1 + bot1), got: {fin}"
            );
        }
    }

    #[test]
    fn round6_bug_r6_1_stopped_required_turns_stay_stopped_after_role_or_revoke_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let assert_stopped_bot1 = |seq: i64, t: i64, label: &str| {
            let (st, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"required_status","room":"r","message":seq}),
                t,
            );
            assert_eq!(st["result"]["status"], "stopped", "{label}: {st}");
            assert_eq!(st["result"]["stopped"], json!(["bot1"]), "{label}: {st}");
            assert_eq!(st["result"]["failed"], json!([]), "{label}: {st}");
            let b1 = st["result"]["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|turn| turn["actor"] == "bot1")
                .unwrap();
            assert_eq!(b1["status"], "stopped", "{label}: {b1}");
            assert!(b1["last_error"].is_null(), "{label}: {b1}");
        };

        let assert_open_failed_bot1 = |seq: i64, t: i64, label: &str| {
            let (st, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"required_status","room":"r","message":seq}),
                t,
            );
            assert_eq!(st["result"]["failed"], json!(["bot1"]), "{label}: {st}");
            let b1 = st["result"]["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|turn| turn["actor"] == "bot1")
                .unwrap();
            assert_eq!(b1["status"], "failed", "{label}: {b1}");
            assert_eq!(
                b1["last_error"], "actor removed or revoked",
                "{label}: {b1}"
            );
        };

        // Case 1: seq=1 stopped while bot1 is pending, then role(r, "bot1", "remove").
        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"thread 1","id":"r6-1-w-t1","require":["bot0","bot1"]}),
            101,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();
        assert_eq!(seq1, 1);
        let (p1, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            102,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq1,"text":"bot0 done 1","permit":p1["result"]["permit"],"id":"r6-1-w-a1"}),
            102,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq1}),
            103,
        );
        assert_stopped_bot1(seq1, 103, "before remove");

        let (m_open_rm, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"open before remove","id":"r6-1-w-open-rm","require":["bot1"]}),
            104,
        );
        let seq_open_rm = m_open_rm["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"remove"}),
            105,
        );
        assert_stopped_bot1(seq1, 105, "after role(remove)");
        assert_open_failed_bot1(seq_open_rm, 105, "open task after role(remove)");

        // Case 2: re-join bot1, stop thread 2 while bot1 is pending, then role(r, "bot1", "reader").
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"r","peer":"bot1"}),
            106,
        );
        sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"join","room":"r"}),
            106,
        );
        let (m2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"thread 2","id":"r6-1-w-t2","require":["bot0","bot1"]}),
            107,
        );
        let seq2 = m2["result"]["seq"].as_i64().unwrap();
        let (p2, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq2,"kind":"reply"}),
            108,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq2,"text":"bot0 done 2","permit":p2["result"]["permit"],"id":"r6-1-w-a2"}),
            108,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq2}),
            109,
        );
        assert_stopped_bot1(seq2, 109, "before role(reader)");

        let (m_open_rd, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"open before reader","id":"r6-1-w-open-rd","require":["bot1"]}),
            110,
        );
        let seq_open_rd = m_open_rd["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
            111,
        );
        assert_stopped_bot1(seq2, 111, "after role(reader)");
        assert_stopped_bot1(seq1, 111, "seq1 still stopped after role(reader)");
        assert_open_failed_bot1(seq_open_rd, 111, "open task after role(reader)");

        // Case 3: restore writer, stop thread 3 while bot1 is pending, then revoke("bot1").
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"writer"}),
            112,
        );
        let (m3, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"thread 3","id":"r6-1-w-t3","require":["bot0","bot1"]}),
            113,
        );
        let seq3 = m3["result"]["seq"].as_i64().unwrap();
        let (p3, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq3,"kind":"reply"}),
            114,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq3,"text":"bot0 done 3","permit":p3["result"]["permit"],"id":"r6-1-w-a3"}),
            114,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq3}),
            115,
        );
        assert_stopped_bot1(seq3, 115, "before revoke");

        let (m_open_rev, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"open before revoke","id":"r6-1-w-open-rev","require":["bot1"]}),
            116,
        );
        let seq_open_rev = m_open_rev["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot1"}),
            117,
        );
        assert_stopped_bot1(seq3, 117, "after revoke");
        assert_stopped_bot1(seq2, 117, "seq2 still stopped after revoke");
        assert_stopped_bot1(seq1, 117, "seq1 still stopped after revoke");
        assert_open_failed_bot1(seq_open_rev, 117, "open task after revoke");
    }

    #[test]
    fn round6_bug_r6_2_completed_required_task_keeps_null_closed_reason_after_stop_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"register","id":"bot0","fingerprint":bot0.public().fingerprint(),"capability":"chat"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"r","peer":"bot0"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"join","room":"r"}),
            100,
        );

        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"need answer","id":"r6-2-w-m1","require":["bot0"]}),
            101,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();
        assert_eq!(seq1, 1);

        let (p, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            102,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq1,"text":"answered","permit":p["result"]["permit"],"id":"r6-2-w-a1"}),
            102,
        );

        let (before_stop, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            102,
        );
        assert_eq!(before_stop["result"]["status"], "completed");
        assert_eq!(before_stop["result"]["complete"], true);
        assert!(before_stop["result"]["completed_at"].is_i64());
        assert!(before_stop["result"]["closed_reason"].is_null());

        let (m_open, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":seq1,"text":"follow up","id":"r6-2-w-m2","require":["bot0"]}),
            103,
        );
        let seq_open = m_open["result"]["seq"].as_i64().unwrap();

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq1}),
            104,
        );

        let (after_stop, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            104,
        );
        assert_eq!(after_stop["result"]["status"], "completed", "{after_stop}");
        assert_eq!(after_stop["result"]["complete"], true, "{after_stop}");
        assert!(
            after_stop["result"]["completed_at"].is_i64(),
            "{after_stop}"
        );
        assert!(
            after_stop["result"]["closed_reason"].is_null(),
            "{after_stop}"
        );

        let (open_after_stop, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_open}),
            104,
        );
        assert_eq!(
            open_after_stop["result"]["status"], "stopped",
            "{open_after_stop}"
        );
        assert_eq!(
            open_after_stop["result"]["complete"], false,
            "{open_after_stop}"
        );
        assert_eq!(
            open_after_stop["result"]["closed_reason"], "human stop",
            "{open_after_stop}"
        );
    }

    #[test]
    fn round7_bug_r7_1_expired_required_tasks_preserve_historical_status_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        // Task 1: auto=1 approved thread where th.expires (121) < tk.deadline (401).
        let (m_auto, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"auto expired task","id":"r7-1-w-auto","require":["bot0","bot1"],"deadline":300,"max_retries":2}),
            101,
        );
        let seq_auto = m_auto["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":seq_auto,"turns":4,"depth":2,"ttl":20,"tokens":16384,"micros":40000}),
            101,
        );
        let (p_auto_b0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_auto,"kind":"reply"}),
            102,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq_auto,"text":"bot0 auto answer","permit":p_auto_b0["result"]["permit"],"id":"r7-1-w-auto-a0"}),
            102,
        );

        // Task 2: auto=0 required task where bot2 claims (max_retries=1) and never replies, bot1 stays pending.
        let (m_manual, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"manual expired task","id":"r7-1-w-manual","require":["bot1","bot2"],"deadline":20,"max_retries":1}),
            103,
        );
        let seq_manual = m_manual["result"]["seq"].as_i64().unwrap();
        let (p_bot2_res, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq_manual,"kind":"reply"}),
            104,
        );
        let p_bot2 = p_bot2_res["result"]["permit"].as_str().unwrap().to_owned();

        let assert_preserved = |t: i64, label: &str| {
            let (st_auto, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"required_status","room":"r","message":seq_auto}),
                t,
            );
            assert_eq!(
                st_auto["result"]["status"], "expired",
                "{label} auto: {st_auto}"
            );
            assert_eq!(
                st_auto["result"]["answered"],
                json!(["bot0"]),
                "{label} auto: {st_auto}"
            );
            assert_eq!(
                st_auto["result"]["expired"],
                json!(["bot1"]),
                "{label} auto: {st_auto}"
            );
            assert_eq!(
                st_auto["result"]["failed"],
                json!([]),
                "{label} auto: {st_auto}"
            );
            let auto_b1 = st_auto["result"]["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|turn| turn["actor"] == "bot1")
                .unwrap();
            assert_eq!(auto_b1["status"], "expired", "{label} auto b1: {auto_b1}");
            assert!(
                auto_b1["last_error"].is_null(),
                "{label} auto b1: {auto_b1}"
            );

            let (st_manual, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"required_status","room":"r","message":seq_manual}),
                t,
            );
            assert_eq!(
                st_manual["result"]["status"], "expired",
                "{label} manual: {st_manual}"
            );
            assert_eq!(
                st_manual["result"]["expired"],
                json!(["bot1", "bot2"]),
                "{label} manual: {st_manual}"
            );
            assert_eq!(
                st_manual["result"]["failed"],
                json!([]),
                "{label} manual: {st_manual}"
            );
            for who in ["bot1", "bot2"] {
                let turn = st_manual["result"]["turns"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|tr| tr["actor"] == who)
                    .unwrap();
                assert_eq!(turn["status"], "expired", "{label} manual {who}: {turn}");
                assert!(turn["last_error"].is_null(), "{label} manual {who}: {turn}");
            }
        };

        assert_preserved(150, "baseline after expiry");

        // 1. SetPolicy excluding bot1 across message, thread, and room scopes.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","message":seq_auto,"responders":["bot0"]}),
            151,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","thread":seq_auto,"responders":["bot0"]}),
            151,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","responders":["bot0","bot2"]}),
            151,
        );
        assert_preserved(151, "after set_policy");

        // 2. Role(reader) on bot1.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
            152,
        );
        assert_preserved(152, "after role(reader)");

        // 3. Role(remove) on bot1.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"remove"}),
            153,
        );
        assert_preserved(153, "after role(remove)");

        // 4. Revoke on bot1.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot1"}),
            154,
        );
        assert_preserved(154, "after revoke");

        // 5. Rekey on bot2 while p_bot2's lease (104 + 120 = 224) is still valid.
        let bot2_new = Identity::generate();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"rekey","id":"bot2","fingerprint":bot2_new.public().fingerprint()}),
            155,
        );
        let (use_revoked, _) = sealed_json(
            &store,
            &relay,
            &bot2_new,
            "bot2",
            json!({"op":"finish","permit":p_bot2,"failed":false}),
            155,
        );
        assert_eq!(
            use_revoked["error"], "permit unavailable",
            "rekey must still revoke open permit on expired task: {use_revoked}"
        );
        assert_preserved(155, "after rekey");
    }

    #[test]
    fn round7_bug_r7_1_expired_auto0_reopen_reconciles_non_selected_turns_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();
        let bot3 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [
            ("bot0", &bot0),
            ("bot1", &bot1),
            ("bot2", &bot2),
            ("bot3", &bot3),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [
            ("bot0", &bot0),
            ("bot1", &bot1),
            ("bot2", &bot2),
            ("bot3", &bot3),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let (m, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"reopen target","id":"r7-1-w-reopen","require":["bot0","bot1","bot2","bot3"],"deadline":20,"max_retries":1}),
            101,
        );
        let seq = m["result"]["seq"].as_i64().unwrap();
        let (p_bot2_res, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
            102,
        );
        let p_bot2 = p_bot2_res["result"]["permit"].as_str().unwrap().to_owned();
        sealed_json(
            &store,
            &relay,
            &bot3,
            "bot3",
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
            102,
        );

        // Mutate bot1 (removed/revoked), bot2 (excluded by policy), and bot3 (rekeyed) AFTER expiry (121).
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"remove"}),
            151,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot1"}),
            151,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","responders":["bot0","bot3"]}),
            152,
        );
        let (use_excluded_permit, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"finish","permit":p_bot2,"failed":false}),
            152,
        );
        assert_eq!(
            use_excluded_permit["error"], "permit unavailable",
            "set_policy must revoke open permit on expired task: {use_excluded_permit}"
        );

        // At t=225, bot3's permit lease (102 + 120 = 222) has also elapsed while task is expired.
        let (st_lease_past, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq}),
            225,
        );
        assert_eq!(
            st_lease_past["result"]["status"], "expired",
            "{st_lease_past}"
        );
        assert_eq!(
            st_lease_past["result"]["expired"],
            json!(["bot0", "bot1", "bot2", "bot3"]),
            "{st_lease_past}"
        );
        assert_eq!(
            st_lease_past["result"]["failed"],
            json!([]),
            "{st_lease_past}"
        );
        for turn in st_lease_past["result"]["turns"].as_array().unwrap() {
            assert_eq!(turn["status"], "expired", "{turn}");
            assert!(turn["last_error"].is_null(), "{turn}");
        }

        let bot3_new = Identity::generate();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"rekey","id":"bot3","fingerprint":bot3_new.public().fingerprint()}),
            226,
        );

        let (before_reopen, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq}),
            227,
        );
        assert_eq!(
            before_reopen["result"]["status"], "expired",
            "{before_reopen}"
        );
        assert_eq!(
            before_reopen["result"]["expired"],
            json!(["bot0", "bot1", "bot2", "bot3"]),
            "{before_reopen}"
        );
        assert_eq!(
            before_reopen["result"]["failed"],
            json!([]),
            "{before_reopen}"
        );
        for turn in before_reopen["result"]["turns"].as_array().unwrap() {
            assert_eq!(turn["status"], "expired", "{turn}");
            assert!(turn["last_error"].is_null(), "{turn}");
        }

        let (reopened_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot0","extend_deadline":60}),
            228,
        );
        let reopened = &reopened_resp["result"];
        assert_eq!(reopened["status"], "failed", "{reopened_resp}");
        assert_eq!(reopened["pending"], json!(["bot0"]), "{reopened_resp}");
        assert_eq!(
            reopened["failed"],
            json!(["bot1", "bot2", "bot3"]),
            "{reopened_resp}"
        );
        assert_eq!(reopened["expired"], json!([]), "{reopened_resp}");

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };
        assert_eq!(turn_of(reopened, "bot0")["status"], "pending");
        assert!(turn_of(reopened, "bot0")["last_error"].is_null());
        assert_eq!(turn_of(reopened, "bot1")["status"], "failed");
        assert_eq!(
            turn_of(reopened, "bot1")["last_error"],
            "actor removed or revoked"
        );
        assert_eq!(turn_of(reopened, "bot2")["status"], "failed");
        assert_eq!(
            turn_of(reopened, "bot2")["last_error"],
            "excluded by reply policy"
        );
        assert_eq!(turn_of(reopened, "bot3")["status"], "failed");
        assert_eq!(
            turn_of(reopened, "bot3")["last_error"],
            "permit lease expired"
        );
        assert_eq!(turn_of(reopened, "bot3")["lease_expired"], true);

        let (p_bot0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
            229,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq,"text":"bot0 reopened answer","permit":p_bot0["result"]["permit"],"id":"r7-1-w-reopen-a0"}),
            229,
        );
        let (after_reply, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq}),
            229,
        );
        assert_eq!(
            after_reply["result"]["answered"],
            json!(["bot0"]),
            "{after_reply}"
        );
        assert_eq!(
            after_reply["result"]["failed"],
            json!(["bot1", "bot2", "bot3"]),
            "{after_reply}"
        );
    }

    #[test]
    fn round7_bug_r7_1_expired_required_tasks_do_not_inflate_budget_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"first task","id":"r7-1-w-b1","require":["bot0","bot1","bot2"],"deadline":20,"max_retries":2}),
            101,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":seq1,"text":"follow up task","id":"r7-1-w-b2","require":["bot0","bot1","bot2"],"deadline":60,"max_retries":2}),
            130,
        );

        let (st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"status","room":"r"}),
            130,
        );
        let row = st["result"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["root"] == seq1)
            .unwrap();
        assert_eq!(
            row["remaining"], 8,
            "expired task must not inflate thread budget: {row}"
        );
        assert_eq!(
            row["tokens"], 32768,
            "expired task must not inflate thread tokens: {row}"
        );
        assert_eq!(
            row["micros"], 80000,
            "expired task must not inflate thread micros: {row}"
        );
    }

    #[test]
    fn round8_bug_r8_1_post_expiry_finish_preserves_expired_status_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        // Task 1: auto=0, max_retries=1, deadline=121.
        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r8-1 max1","id":"r8-1-w-m1","require":["bot0","bot1","bot2"],"deadline":20,"max_retries":1}),
            101,
        );
        let seq_r1 = m1["result"]["seq"].as_i64().unwrap();
        let (c1_0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_r1,"kind":"reply"}),
            102,
        );
        let p1_bot0 = c1_0["result"]["permit"].as_str().unwrap().to_owned();
        let (c1_2, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq_r1,"kind":"reply"}),
            102,
        );
        let p1_bot2 = c1_2["result"]["permit"].as_str().unwrap().to_owned();

        // Task 2: auto=0, max_retries=2, deadline=121.
        let (m2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r8-1 max2","id":"r8-1-w-m2","require":["bot0","bot1","bot2"],"deadline":20,"max_retries":2}),
            101,
        );
        let seq_r2 = m2["result"]["seq"].as_i64().unwrap();
        let (c2_0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_r2,"kind":"reply"}),
            105,
        );
        let p2_bot0 = c2_0["result"]["permit"].as_str().unwrap().to_owned();
        let (c2_2, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq_r2,"kind":"reply"}),
            105,
        );
        let p2_bot2 = c2_2["result"]["permit"].as_str().unwrap().to_owned();

        // Task 3: auto=1 approved thread where th.expires (121) < tk.deadline (401), max_retries=2.
        let (ma, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r8-1 auto","id":"r8-1-w-auto","require":["bot0","bot1","bot2"],"deadline":300,"max_retries":2}),
            101,
        );
        let seq_auto = ma["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":seq_auto,"turns":6,"depth":2,"ttl":20,"tokens":24576,"micros":60000}),
            101,
        );
        let (ca_0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_auto,"kind":"reply"}),
            108,
        );
        let pa_bot0 = ca_0["result"]["permit"].as_str().unwrap().to_owned();
        let (ca_2, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq_auto,"kind":"reply"}),
            108,
        );
        let pa_bot2 = ca_2["result"]["permit"].as_str().unwrap().to_owned();

        // Post-expiry finishes on Task 1 (max_retries=1).
        let (f1_0, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p1_bot0,"failed":true}),
            130,
        );
        assert_eq!(f1_0["result"]["ok"], true, "{f1_0}");
        let (st_r1_fail_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_r1}),
            130,
        );
        let st_r1_fail = &st_r1_fail_resp["result"];
        assert_eq!(st_r1_fail["status"], "expired", "{st_r1_fail_resp}");
        assert_eq!(
            st_r1_fail["expired"],
            json!(["bot0", "bot1", "bot2"]),
            "{st_r1_fail_resp}"
        );
        assert_eq!(st_r1_fail["failed"], json!([]), "{st_r1_fail_resp}");
        assert_eq!(turn_of(st_r1_fail, "bot0")["status"], "expired");
        assert!(turn_of(st_r1_fail, "bot0")["last_error"].is_null());

        let (f1_2, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"finish","permit":p1_bot2,"failed":false}),
            130,
        );
        assert_eq!(f1_2["result"]["ok"], true, "{f1_2}");
        let (st_r1_done_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_r1}),
            130,
        );
        let st_r1_done = &st_r1_done_resp["result"];
        assert_eq!(st_r1_done["status"], "expired", "{st_r1_done_resp}");
        assert_eq!(
            st_r1_done["expired"],
            json!(["bot0", "bot1", "bot2"]),
            "{st_r1_done_resp}"
        );
        assert_eq!(st_r1_done["failed"], json!([]), "{st_r1_done_resp}");
        for who in ["bot0", "bot1", "bot2"] {
            let tr = turn_of(st_r1_done, who);
            assert_eq!(tr["status"], "expired", "{tr}");
            assert!(tr["last_error"].is_null(), "{tr}");
        }

        // Post-expiry finishes on Task 2 (max_retries=2).
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p2_bot0,"failed":true}),
            131,
        );
        sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"finish","permit":p2_bot2,"failed":false}),
            131,
        );
        let (st_r2_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_r2}),
            131,
        );
        let st_r2 = &st_r2_resp["result"];
        assert_eq!(st_r2["status"], "expired", "{st_r2_resp}");
        assert_eq!(
            st_r2["expired"],
            json!(["bot0", "bot1", "bot2"]),
            "{st_r2_resp}"
        );
        assert_eq!(st_r2["failed"], json!([]), "{st_r2_resp}");
        for who in ["bot0", "bot1", "bot2"] {
            let tr = turn_of(st_r2, who);
            assert_eq!(tr["status"], "expired", "{tr}");
            assert!(tr["last_error"].is_null(), "{tr}");
        }

        // Post-expiry finishes on Task 3 (permanently expired auto=1 thread).
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":pa_bot0,"failed":true}),
            132,
        );
        sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"finish","permit":pa_bot2,"failed":false}),
            132,
        );
        let (st_auto_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_auto}),
            132,
        );
        let st_auto = &st_auto_resp["result"];
        assert_eq!(st_auto["status"], "expired", "{st_auto_resp}");
        assert_eq!(
            st_auto["expired"],
            json!(["bot0", "bot1", "bot2"]),
            "{st_auto_resp}"
        );
        assert_eq!(st_auto["failed"], json!([]), "{st_auto_resp}");
        for who in ["bot0", "bot1", "bot2"] {
            let tr = turn_of(st_auto, who);
            assert_eq!(tr["status"], "expired", "{tr}");
            assert!(tr["last_error"].is_null(), "{tr}");
        }

        // Reopen Task 1 (max_retries=1) for bot1.
        let (reopened_r1_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_r1,"actor":"bot1","extend_deadline":60}),
            135,
        );
        let reopened_r1 = &reopened_r1_resp["result"];
        assert_eq!(reopened_r1["status"], "failed", "{reopened_r1_resp}");
        assert_eq!(
            reopened_r1["pending"],
            json!(["bot1"]),
            "{reopened_r1_resp}"
        );
        assert_eq!(
            reopened_r1["failed"],
            json!(["bot0", "bot2"]),
            "{reopened_r1_resp}"
        );
        assert_eq!(reopened_r1["expired"], json!([]), "{reopened_r1_resp}");
        assert_eq!(turn_of(reopened_r1, "bot0")["status"], "failed");
        assert_eq!(turn_of(reopened_r1, "bot0")["last_error"], "attempt failed");
        assert_eq!(turn_of(reopened_r1, "bot2")["status"], "failed");
        assert_eq!(
            turn_of(reopened_r1, "bot2")["last_error"],
            "closed without reply"
        );
        assert_eq!(turn_of(reopened_r1, "bot1")["status"], "pending");
        assert!(turn_of(reopened_r1, "bot1")["last_error"].is_null());

        // Reopen Task 2 (max_retries=2) for bot1.
        let (reopened_r2_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_r2,"actor":"bot1","extend_deadline":60}),
            136,
        );
        let reopened_r2 = &reopened_r2_resp["result"];
        assert_eq!(reopened_r2["status"], "pending", "{reopened_r2_resp}");
        assert_eq!(
            reopened_r2["pending"],
            json!(["bot0", "bot1", "bot2"]),
            "{reopened_r2_resp}"
        );
        assert_eq!(reopened_r2["failed"], json!([]), "{reopened_r2_resp}");
        assert_eq!(reopened_r2["expired"], json!([]), "{reopened_r2_resp}");
        assert_eq!(turn_of(reopened_r2, "bot0")["status"], "pending");
        assert_eq!(
            turn_of(reopened_r2, "bot0")["last_error"],
            "attempt failed; retry available"
        );
        assert_eq!(turn_of(reopened_r2, "bot2")["status"], "pending");
        assert_eq!(
            turn_of(reopened_r2, "bot2")["last_error"],
            "closed without reply; retry available"
        );
        assert_eq!(turn_of(reopened_r2, "bot1")["status"], "pending");
        assert!(turn_of(reopened_r2, "bot1")["last_error"].is_null());
    }

    #[test]
    fn round8_bug_r8_2_retry_required_preserves_unselected_ceiling_actor_lease_expired_worker_parity()
     {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        // Deadline = 400, initial max_retries = 3.
        let (m, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"ceiling lease","id":"r8-2-w-task","require":["bot0","bot1"],"deadline":300,"max_retries":3}),
            100,
        );
        let seq = m["result"]["seq"].as_i64().unwrap();

        for t in [110_i64, 120, 130] {
            let (c, _) = sealed_json(
                &store,
                &relay,
                &bot1,
                "bot1",
                json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
                t,
            );
            let p = c["result"]["permit"].as_str().unwrap().to_owned();
            sealed_json(
                &store,
                &relay,
                &bot1,
                "bot1",
                json!({"op":"finish","permit":p,"failed":false}),
                t + 1,
            );
        }

        // Bump max_retries -> 4, exhaust attempt 4.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot1"}),
            140,
        );
        let (c4, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
            150,
        );
        let p4 = c4["result"]["permit"].as_str().unwrap().to_owned();
        sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"finish","permit":p4,"failed":false}),
            151,
        );

        // Bump max_retries -> 5, bot1 claims 5th permit p5 at t=200 and stalls past 120s lease.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq,"actor":"bot1"}),
            160,
        );
        let (c5, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
            200,
        );
        assert!(c5["result"]["permit"].is_string(), "{c5}");

        // Before retry at t=325.
        let (before_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq}),
            325,
        );
        let b1_before = turn_of(&before_resp["result"], "bot1");
        assert_eq!(b1_before["status"], "failed", "{b1_before}");
        assert_eq!(b1_before["attempts"], 5, "{b1_before}");
        assert_eq!(b1_before["lease_expired"], true, "{b1_before}");
        assert_eq!(
            b1_before["last_error"], "permit lease expired",
            "{b1_before}"
        );

        // Sub-case A (t=325, before deadline).
        let (after_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq}),
            325,
        );
        let b1_a = turn_of(&after_a_resp["result"], "bot1");
        assert_eq!(b1_a["status"], "failed", "{b1_a}");
        assert_eq!(b1_a["lease_expired"], true, "{b1_a}");
        assert_eq!(b1_a["last_error"], "permit lease expired", "{b1_a}");

        // Sub-case B (t=405, after deadline).
        let (after_b_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq,"extend_deadline":60}),
            405,
        );
        let after_b = &after_b_resp["result"];
        let b1_b = turn_of(after_b, "bot1");
        assert_eq!(b1_b["status"], "failed", "{b1_b}");
        assert_eq!(b1_b["lease_expired"], true, "{b1_b}");
        assert_eq!(b1_b["last_error"], "permit lease expired", "{b1_b}");
        assert_eq!(after_b["pending"], json!(["bot0"]), "{after_b}");
        assert_eq!(after_b["failed"], json!(["bot1"]), "{after_b}");
    }

    #[test]
    fn round9_bug_r9_1_late_claim_preserves_retry_and_expired_status_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        // Default-deadline (72h = 259_200s) root required task: auto=0, threads.expires == required_tasks.deadline == 259_300.
        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r9-1 default deadline","id":"r9-1-w-root","require":["bot0","bot1"]}),
            100,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();

        // Approved (auto=1) required task where th.expires (121) < tk.deadline (401).
        let (ma, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r9-1 auto","id":"r9-1-w-auto","require":["bot0","bot1"],"deadline":300}),
            101,
        );
        let seq_auto = ma["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":seq_auto,"turns":6,"depth":2,"ttl":20,"tokens":24576,"micros":60000}),
            101,
        );

        // bot0 claims both at t=105 and neither bot0 nor bot1 answers before deadline.
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            105,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_auto,"kind":"reply"}),
            105,
        );

        // Expired auto=1 thread: late bot1 claim returns deadline error without tripping;
        // bot2 non-required claim at t=132 trips thread without mutating seq_auto's expired history.
        let (auto_req_resp, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq_auto,"kind":"reply"}),
            131,
        );
        assert_eq!(
            auto_req_resp["error"], "required reply deadline expired",
            "{auto_req_resp}"
        );
        let (auto_other_resp, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq_auto,"kind":"reply"}),
            132,
        );
        assert_eq!(
            auto_other_resp["error"]["error"], "expired",
            "{auto_other_resp}"
        );
        let (st_auto_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_auto}),
            132,
        );
        let st_auto = &st_auto_resp["result"];
        assert_eq!(st_auto["status"], "expired", "{st_auto_resp}");
        assert!(st_auto["closed_reason"].is_null(), "{st_auto_resp}");
        assert_eq!(
            st_auto["expired"],
            json!(["bot0", "bot1"]),
            "{st_auto_resp}"
        );
        assert_eq!(st_auto["failed"], json!([]), "{st_auto_resp}");
        assert_eq!(st_auto["stopped"], json!([]), "{st_auto_resp}");
        for who in ["bot0", "bot1"] {
            let tr = turn_of(st_auto, who);
            assert_eq!(tr["status"], "expired", "{tr}");
            assert!(tr["last_error"].is_null(), "{tr}");
        }

        // Expired auto=0 default-deadline thread (expires == deadline == 259_300):
        // late bot1 claim & non-required bot2 claim at t=259_301.
        let (req_resp, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            259_301,
        );
        assert_eq!(
            req_resp["error"], "required reply deadline expired",
            "{req_resp}"
        );
        let (other_resp, _) = sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            259_301,
        );
        assert_eq!(other_resp["error"], "thread expired", "{other_resp}");

        let (st1_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            259_302,
        );
        let st1 = &st1_resp["result"];
        assert_eq!(st1["status"], "expired", "{st1_resp}");
        assert!(st1["closed_reason"].is_null(), "{st1_resp}");
        assert_eq!(st1["expired"], json!(["bot0", "bot1"]), "{st1_resp}");
        assert_eq!(st1["failed"], json!([]), "{st1_resp}");
        assert_eq!(st1["stopped"], json!([]), "{st1_resp}");
        for who in ["bot0", "bot1"] {
            let tr = turn_of(st1, who);
            assert_eq!(tr["status"], "expired", "{tr}");
            assert!(tr["last_error"].is_null(), "{tr}");
        }

        // Human reopens at t=259_303 -> must succeed and extend threads.expires.
        let (reopened_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq1,"extend_deadline":60}),
            259_303,
        );
        let reopened = &reopened_resp["result"];
        assert_eq!(reopened["status"], "pending", "{reopened_resp}");
        assert!(reopened["closed_reason"].is_null(), "{reopened_resp}");
        assert_eq!(reopened["deadline"], 259_363, "{reopened_resp}");
        assert_eq!(
            reopened["pending"],
            json!(["bot0", "bot1"]),
            "{reopened_resp}"
        );

        // bot1 can now claim and reply at t=259_304.
        let (c_after, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            259_304,
        );
        let permit = c_after["result"]["permit"]
            .as_str()
            .unwrap_or_else(|| panic!("expected permit after retry: {c_after}"))
            .to_owned();
        let (reply_resp, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"send","room":"r","parent":seq1,"permit":permit,"text":"late recovery answer","id":"r9-1-w-reply"}),
            259_304,
        );
        assert!(reply_resp["result"]["seq"].is_i64(), "{reply_resp}");
        let (after_reply_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            259_304,
        );
        assert_eq!(
            after_reply_resp["result"]["answered"],
            json!(["bot1"]),
            "{after_reply_resp}"
        );
        assert_eq!(
            after_reply_resp["result"]["pending"],
            json!(["bot0"]),
            "{after_reply_resp}"
        );
    }

    #[test]
    fn round9_bug_r9_2_trip_preserves_expired_required_task_history_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        // Task 1 on auto=0 root=1 expires at t=120; bot0 claims at t=105 and never answers.
        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r9-2 task1","id":"r9-2-w-t1","require":["bot0","bot1"],"deadline":20}),
            100,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();
        assert_eq!(seq1, 1);
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            105,
        );

        let (t1_before_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            130,
        );
        let t1_before = &t1_before_resp["result"];
        assert_eq!(t1_before["status"], "expired", "{t1_before_resp}");
        assert!(t1_before["closed_reason"].is_null(), "{t1_before_resp}");
        assert_eq!(
            t1_before["expired"],
            json!(["bot0", "bot1"]),
            "{t1_before_resp}"
        );
        assert_eq!(t1_before["failed"], json!([]), "{t1_before_resp}");
        for who in ["bot0", "bot1"] {
            assert!(turn_of(t1_before, who)["last_error"].is_null());
        }

        // At t=135, send active Task 2 (deadline=435), bot0 claims Task 2, then admin stops thread.
        let (m2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":seq1,"text":"r9-2 task2","id":"r9-2-w-t2","require":["bot0","bot1"],"deadline":300}),
            135,
        );
        let seq2 = m2["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq2,"kind":"reply"}),
            135,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq1}),
            135,
        );

        // Task 1 keeps expired history.
        let (t1_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            135,
        );
        let t1_after = &t1_after_resp["result"];
        assert_eq!(t1_after["status"], "expired", "{t1_after_resp}");
        assert!(t1_after["closed_reason"].is_null(), "{t1_after_resp}");
        assert_eq!(
            t1_after["expired"],
            json!(["bot0", "bot1"]),
            "{t1_after_resp}"
        );
        assert_eq!(t1_after["failed"], json!([]), "{t1_after_resp}");
        assert_eq!(t1_after["stopped"], json!([]), "{t1_after_resp}");
        for who in ["bot0", "bot1"] {
            let tr = turn_of(t1_after, who);
            assert_eq!(tr["status"], "expired", "{tr}");
            assert!(tr["last_error"].is_null(), "{tr}");
        }

        // Task 2 reports stopped with closed_reason="human stop".
        let (t2_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq2}),
            135,
        );
        let t2_after = &t2_after_resp["result"];
        assert_eq!(t2_after["status"], "stopped", "{t2_after_resp}");
        assert_eq!(t2_after["closed_reason"], "human stop", "{t2_after_resp}");
        assert_eq!(t2_after["failed"], json!(["bot0"]), "{t2_after_resp}");
        assert_eq!(t2_after["stopped"], json!(["bot1"]), "{t2_after_resp}");
        assert_eq!(turn_of(t2_after, "bot0")["last_error"], "human stop");
        assert!(turn_of(t2_after, "bot1")["last_error"].is_null());

        // Stopped thread still rejects retry_required on Task 1.
        let (retry_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq1,"extend_deadline":60}),
            136,
        );
        assert_eq!(
            retry_resp["error"], "thread stopped, cannot retry required task",
            "{retry_resp}"
        );

        // After Task 2's original deadline (t=500), Task 2 remains "stopped".
        let (t2_later_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq2}),
            500,
        );
        let t2_later = &t2_later_resp["result"];
        assert_eq!(t2_later["status"], "stopped", "{t2_later_resp}");
        assert_eq!(t2_later["closed_reason"], "human stop", "{t2_later_resp}");
        assert_eq!(t2_later["failed"], json!(["bot0"]), "{t2_later_resp}");
        assert_eq!(t2_later["stopped"], json!(["bot1"]), "{t2_later_resp}");
    }

    #[test]
    fn round10_bug_r10_1_retry_required_actor_does_not_resurrect_unselected_exhausted_turns_worker_parity()
     {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        // Path A task (deadline=300, max_retries=1) and Path B task (deadline=20, max_retries=1).
        let (ma, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r10-1 path A","id":"r10-1-w-a","require":["bot0","bot1"],"deadline":300,"max_retries":1}),
            100,
        );
        let seq_a = ma["result"]["seq"].as_i64().unwrap();
        let (mb, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"r10-1 path B","id":"r10-1-w-b","require":["bot0","bot1"],"deadline":20,"max_retries":1}),
            100,
        );
        let seq_b = mb["result"]["seq"].as_i64().unwrap();

        // Both claim both tasks at t=105.
        let (c0a, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
            105,
        );
        let p0_a = c0a["result"]["permit"].as_str().unwrap().to_owned();
        sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
            105,
        );
        let (c0b, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_b,"kind":"reply"}),
            105,
        );
        let p0_b = c0b["result"]["permit"].as_str().unwrap().to_owned();
        let (c1b, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq_b,"kind":"reply"}),
            105,
        );
        let p1_b = c1b["result"]["permit"].as_str().unwrap().to_owned();

        // Path A: bot0 fails at t=106; bot1 stalls past 120s lease.
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p0_a,"failed":true}),
            106,
        );

        // Path B: both finish(failed=true) at t=125 after deadline=120.
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":p0_b,"failed":true}),
            125,
        );
        sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"finish","permit":p1_b,"failed":true}),
            125,
        );

        // Path B retry for bot0 only with --extend-deadline at t=130.
        let (retry_b_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_b,"actor":"bot0","extend_deadline":60}),
            130,
        );
        let retry_b = &retry_b_resp["result"];
        assert_eq!(retry_b["pending"], json!(["bot0"]), "{retry_b_resp}");
        assert_eq!(retry_b["failed"], json!(["bot1"]), "{retry_b_resp}");
        let b1_b = turn_of(retry_b, "bot1");
        assert_eq!(b1_b["status"], "failed", "{b1_b}");
        assert_eq!(b1_b["last_error"], "attempt failed", "{b1_b}");
        assert_eq!(b1_b["lease_expired"], false, "{b1_b}");

        // Path B claims at t=131: bot1 must be rejected, bot0 must succeed.
        let (err_b1_resp, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq_b,"kind":"reply"}),
            131,
        );
        assert_eq!(
            err_b1_resp["error"], "required reply attempts exhausted",
            "{err_b1_resp}"
        );
        let (ok_b0_resp, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_b,"kind":"reply"}),
            131,
        );
        assert!(ok_b0_resp["result"]["permit"].is_string(), "{ok_b0_resp}");

        // Path A at t=230: both failed, bot1 lease expired.
        let (before_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_a}),
            230,
        );
        let before_a = &before_a_resp["result"];
        assert_eq!(
            before_a["failed"],
            json!(["bot0", "bot1"]),
            "{before_a_resp}"
        );
        assert_eq!(
            turn_of(before_a, "bot1")["last_error"],
            "permit lease expired",
            "{before_a_resp}"
        );
        assert_eq!(
            turn_of(before_a, "bot1")["lease_expired"],
            true,
            "{before_a_resp}"
        );

        // Path A retry for bot0 only at t=235: bot1 must remain failed with lease_expired=true.
        let (retry_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_a,"actor":"bot0"}),
            235,
        );
        let (status_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_a}),
            235,
        );
        for view in [&retry_a_resp["result"], &status_a_resp["result"]] {
            assert_eq!(view["pending"], json!(["bot0"]), "{view}");
            assert_eq!(view["failed"], json!(["bot1"]), "{view}");
            let b1 = turn_of(view, "bot1");
            assert_eq!(b1["status"], "failed", "{b1}");
            assert_eq!(b1["last_error"], "permit lease expired", "{b1}");
            assert_eq!(b1["lease_expired"], true, "{b1}");
        }

        // Path A claims at t=236: bot1 must be rejected, bot0 must succeed.
        let (err_a1_resp, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
            236,
        );
        assert_eq!(
            err_a1_resp["error"], "required reply attempts exhausted",
            "{err_a1_resp}"
        );
        let (ok_a0_resp, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
            236,
        );
        assert!(ok_a0_resp["result"]["permit"].is_string(), "{ok_a0_resp}");
    }

    #[test]
    fn round10_bug_r10_2_stale_lease_expired_permits_preserved_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot0_new = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();
        let bot3 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [
            ("bot0", &bot0),
            ("bot1", &bot1),
            ("bot2", &bot2),
            ("bot3", &bot3),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        for room_name in ["r", "r2"] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"create","room":room_name}),
                100,
            );
            for (id, bot) in [
                ("bot0", &bot0),
                ("bot1", &bot1),
                ("bot2", &bot2),
                ("bot3", &bot3),
            ] {
                sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"invite","room":room_name,"peer":id}),
                    100,
                );
                sealed_json(
                    &store,
                    &relay,
                    bot,
                    id,
                    json!({"op":"join","room":room_name}),
                    100,
                );
            }
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        let send_req = |room_name: &str, id: &str, actors: &[&str], max_retries: i64| -> i64 {
            let (resp, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({
                    "op": "send",
                    "room": room_name,
                    "text": id,
                    "id": id,
                    "require": actors,
                    "deadline": 300,
                    "max_retries": max_retries,
                }),
                100,
            );
            resp["result"]["seq"].as_i64().unwrap()
        };

        let seq1 = send_req("r", "r10-2-w-c1", &["bot0", "bot1"], 2);
        let seq2 = send_req("r", "r10-2-w-c2", &["bot0", "bot1"], 1);
        let seq3 = send_req("r", "r10-2-w-c3a", &["bot0", "bot1"], 1);
        let seq4 = send_req("r2", "r10-2-w-c3b", &["bot0", "bot1"], 1);
        let seq5 = send_req("r2", "r10-2-w-c3c1", &["bot2", "bot1"], 1);
        let seq6 = send_req("r2", "r10-2-w-c3c2", &["bot2", "bot1"], 2);
        let seq7 = send_req("r2", "r10-2-w-c3d1", &["bot3", "bot1"], 1);
        let seq8 = send_req("r2", "r10-2-w-c3d2", &["bot3", "bot1"], 2);

        for (id, ident, room_name, seq) in [
            ("bot0", &bot0, "r", seq1),
            ("bot0", &bot0, "r", seq2),
            ("bot0", &bot0, "r", seq3),
            ("bot0", &bot0, "r2", seq4),
            ("bot2", &bot2, "r2", seq5),
            ("bot2", &bot2, "r2", seq6),
            ("bot3", &bot3, "r2", seq7),
            ("bot3", &bot3, "r2", seq8),
        ] {
            sealed_json(
                &store,
                &relay,
                ident,
                id,
                json!({"op":"claim","room":room_name,"parent":seq,"kind":"reply"}),
                105,
            );
        }

        // Pre-stop lease expiry views at t=230.
        let (c1_before_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            230,
        );
        let c1_before = &c1_before_resp["result"];
        assert_eq!(
            c1_before["pending"],
            json!(["bot0", "bot1"]),
            "{c1_before_resp}"
        );
        assert_eq!(turn_of(c1_before, "bot0")["lease_expired"], true);

        let (c2_before_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq2}),
            230,
        );
        let c2_before = &c2_before_resp["result"];
        assert_eq!(c2_before["failed"], json!(["bot0"]), "{c2_before_resp}");
        assert_eq!(turn_of(c2_before, "bot0")["lease_expired"], true);
        assert_eq!(
            turn_of(c2_before, "bot0")["last_error"],
            "permit lease expired"
        );

        // Case 1: Stop on non-exhausted lease-expired turn at t=235.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq1}),
            235,
        );
        let (c1_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq1}),
            235,
        );
        let c1_after = &c1_after_resp["result"];
        assert_eq!(c1_after["status"], "stopped", "{c1_after_resp}");
        assert_eq!(
            c1_after["stopped"],
            json!(["bot0", "bot1"]),
            "{c1_after_resp}"
        );
        assert_eq!(c1_after["failed"], json!([]), "{c1_after_resp}");
        assert_eq!(
            turn_of(c1_after, "bot0")["status"],
            "stopped",
            "{c1_after_resp}"
        );
        assert_eq!(
            turn_of(c1_after, "bot0")["last_error"],
            "permit lease expired",
            "{c1_after_resp}"
        );

        // Case 2: Stop on exhausted lease-expired turn at t=235.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq2}),
            235,
        );
        let (c2_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq2}),
            235,
        );
        let c2_after = &c2_after_resp["result"];
        assert_eq!(c2_after["status"], "stopped", "{c2_after_resp}");
        assert_eq!(c2_after["failed"], json!(["bot0"]), "{c2_after_resp}");
        assert_eq!(c2_after["stopped"], json!(["bot1"]), "{c2_after_resp}");
        assert_eq!(
            turn_of(c2_after, "bot0")["last_error"],
            "permit lease expired",
            "{c2_after_resp}"
        );
        assert_eq!(
            turn_of(c2_after, "bot0")["lease_expired"],
            true,
            "{c2_after_resp}"
        );

        // Case 3a: SetPolicy on room r at t=235 reports revoked_permits == 0 and keeps lease expiry.
        let (set_pol_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","responders":["bot1"]}),
            235,
        );
        assert_eq!(
            set_pol_resp["result"]["revoked_permits"], 0,
            "{set_pol_resp}"
        );
        let (c3a_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq3}),
            235,
        );
        let c3a_after = &c3a_after_resp["result"];
        assert_eq!(c3a_after["failed"], json!(["bot0"]), "{c3a_after_resp}");
        assert_eq!(
            turn_of(c3a_after, "bot0")["last_error"],
            "permit lease expired",
            "{c3a_after_resp}"
        );
        assert_eq!(
            turn_of(c3a_after, "bot0")["lease_expired"],
            true,
            "{c3a_after_resp}"
        );

        // Case 3b: Rekey bot0 at t=236 preserves lease expiry on seq4.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"rekey","id":"bot0","fingerprint":bot0_new.public().fingerprint()}),
            236,
        );
        let (c3b_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r2","message":seq4}),
            236,
        );
        let c3b_after = &c3b_after_resp["result"];
        assert_eq!(c3b_after["failed"], json!(["bot0"]), "{c3b_after_resp}");
        assert_eq!(
            turn_of(c3b_after, "bot0")["last_error"],
            "permit lease expired",
            "{c3b_after_resp}"
        );
        assert_eq!(
            turn_of(c3b_after, "bot0")["lease_expired"],
            true,
            "{c3b_after_resp}"
        );

        // Case 3c: Role reader on bot2 preserves exhausted lease expiry (seq5) and marks non-exhausted removed (seq6).
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r2","peer":"bot2","role":"reader"}),
            236,
        );
        let (c3c1_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r2","message":seq5}),
            236,
        );
        assert_eq!(
            turn_of(&c3c1_after_resp["result"], "bot2")["last_error"],
            "permit lease expired",
            "{c3c1_after_resp}"
        );
        assert_eq!(
            turn_of(&c3c1_after_resp["result"], "bot2")["lease_expired"],
            true,
            "{c3c1_after_resp}"
        );
        let (c3c2_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r2","message":seq6}),
            236,
        );
        assert_eq!(
            turn_of(&c3c2_after_resp["result"], "bot2")["last_error"],
            "actor removed or revoked",
            "{c3c2_after_resp}"
        );
        assert_eq!(
            turn_of(&c3c2_after_resp["result"], "bot2")["lease_expired"],
            false,
            "{c3c2_after_resp}"
        );

        // Case 3d: Revoke bot3 preserves exhausted lease expiry (seq7) and marks non-exhausted removed (seq8).
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot3"}),
            236,
        );
        let (c3d1_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r2","message":seq7}),
            236,
        );
        assert_eq!(
            turn_of(&c3d1_after_resp["result"], "bot3")["last_error"],
            "permit lease expired",
            "{c3d1_after_resp}"
        );
        assert_eq!(
            turn_of(&c3d1_after_resp["result"], "bot3")["lease_expired"],
            true,
            "{c3d1_after_resp}"
        );
        let (c3d2_after_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r2","message":seq8}),
            236,
        );
        assert_eq!(
            turn_of(&c3d2_after_resp["result"], "bot3")["last_error"],
            "actor removed or revoked",
            "{c3d2_after_resp}"
        );
        assert_eq!(
            turn_of(&c3d2_after_resp["result"], "bot3")["lease_expired"],
            false,
            "{c3d2_after_resp}"
        );
    }

    #[test]
    fn round11_bug_r11_1_retry_required_extend_deadline_preserves_exhausted_closed_permit_errors_worker_parity()
     {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let bot2 = Identity::generate();
        let bot3 = Identity::generate();
        let bot4 = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        for (id, bot) in [
            ("bot0", &bot0),
            ("bot1", &bot1),
            ("bot2", &bot2),
            ("bot3", &bot3),
            ("bot4", &bot4),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
        }
        for room_name in ["r", "r2"] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"create","room":room_name}),
                100,
            );
        }
        for (id, bot) in [
            ("bot0", &bot0),
            ("bot1", &bot1),
            ("bot2", &bot2),
            ("bot3", &bot3),
            ("bot4", &bot4),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }
        for (id, bot) in [("bot0", &bot0), ("bot2", &bot2)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r2","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r2"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        // Task A (max_retries=1, deadline=20 -> expires at 120) in room r.
        let (resp_a, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({
                "op":"send",
                "room":"r",
                "text":"r11-1 task a",
                "id":"r11-1-w-a",
                "require":["bot0","bot1","bot2","bot3","bot4"],
                "deadline":20,
                "max_retries":1
            }),
            100,
        );
        let seq_a = resp_a["result"]["seq"].as_i64().unwrap();

        // Task B (max_retries=2, deadline=20 -> expires at 120) in fresh room r2.
        let (resp_b, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({
                "op":"send",
                "room":"r2",
                "text":"r11-1 task b",
                "id":"r11-1-w-b",
                "require":["bot0","bot2"],
                "deadline":20,
                "max_retries":2
            }),
            100,
        );
        let seq_b = resp_b["result"]["seq"].as_i64().unwrap();

        // Claim at t=105 (lease expires at 225).
        let (p1_resp, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
            105,
        );
        let p1 = p1_resp["result"]["permit"].as_str().unwrap().to_owned();
        for (id, bot) in [("bot2", &bot2), ("bot3", &bot3), ("bot4", &bot4)] {
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
                105,
            );
        }
        sealed_json(
            &store,
            &relay,
            &bot2,
            "bot2",
            json!({"op":"claim","room":"r2","parent":seq_b,"kind":"reply"}),
            105,
        );

        // Post-expiry (120) and pre-lease-expiry (225): bot1 finishes failed; role(reader) on bot1 & bot4.
        sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"finish","permit":p1,"failed":true}),
            125,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot1","role":"reader"}),
            130,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"r","peer":"bot4","role":"reader"}),
            130,
        );

        // Past lease (225) at t=230: set_policy excludes bot2 (revoked_permits=0), revoke bot3.
        let (pol_a, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","responders":["bot0","bot3"]}),
            230,
        );
        assert_eq!(pol_a["result"]["revoked_permits"], 0, "{pol_a}");
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bot3"}),
            230,
        );

        let (pol_b, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r2","responders":["bot0"]}),
            230,
        );
        assert_eq!(pol_b["result"]["revoked_permits"], 0, "{pol_b}");

        // At t=235: retry_required on Task A for bot0 with extend_deadline=60.
        let (retry_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_a,"actor":"bot0","extend_deadline":60}),
            235,
        );
        let (status_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_a}),
            235,
        );
        for view in [&retry_a_resp["result"], &status_a_resp["result"]] {
            assert_eq!(view["pending"], json!(["bot0"]), "{view}");
            assert_eq!(
                view["failed"],
                json!(["bot1", "bot2", "bot3", "bot4"]),
                "{view}"
            );

            let b0 = turn_of(view, "bot0");
            assert_eq!(b0["status"], "pending", "{b0}");
            assert_eq!(b0["last_error"], Value::Null, "{b0}");
            assert_eq!(b0["lease_expired"], false, "{b0}");

            let b1 = turn_of(view, "bot1");
            assert_eq!(b1["status"], "failed", "{b1}");
            assert_eq!(b1["last_error"], "attempt failed", "{b1}");
            assert_eq!(b1["lease_expired"], false, "{b1}");

            let b2 = turn_of(view, "bot2");
            assert_eq!(b2["status"], "failed", "{b2}");
            assert_eq!(b2["last_error"], "permit lease expired", "{b2}");
            assert_eq!(b2["lease_expired"], true, "{b2}");

            let b3 = turn_of(view, "bot3");
            assert_eq!(b3["status"], "failed", "{b3}");
            assert_eq!(b3["last_error"], "permit lease expired", "{b3}");
            assert_eq!(b3["lease_expired"], true, "{b3}");

            let b4 = turn_of(view, "bot4");
            assert_eq!(b4["status"], "failed", "{b4}");
            assert_eq!(b4["last_error"], "actor removed or revoked", "{b4}");
            assert_eq!(b4["lease_expired"], false, "{b4}");
        }

        // At t=235: retry_required on Task B (non-exhausted bot2) -> excluded by reply policy.
        let (retry_b_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r2","seq":seq_b,"actor":"bot0","extend_deadline":60}),
            235,
        );
        let (status_b_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r2","message":seq_b}),
            235,
        );
        for view in [&retry_b_resp["result"], &status_b_resp["result"]] {
            assert_eq!(view["pending"], json!(["bot0"]), "{view}");
            assert_eq!(view["failed"], json!(["bot2"]), "{view}");

            let b2 = turn_of(view, "bot2");
            assert_eq!(b2["status"], "failed", "{b2}");
            assert_eq!(b2["last_error"], "excluded by reply policy", "{b2}");
            assert_eq!(b2["lease_expired"], false, "{b2}");
        }
    }

    #[test]
    fn round11_bug_r11_2_materialized_pending_lease_expired_turns_preserve_lease_expired_flag_worker_parity()
     {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot0_new = Identity::generate();
        let bot1 = Identity::generate();
        let bot1_new = Identity::generate();

        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, bot) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":bot.public().fingerprint(),"capability":"chat"}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let turn_of = |view: &Value, who: &str| -> Value {
            view["turns"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tr| tr["actor"] == who)
                .unwrap()
                .clone()
        };

        let send_req = |id: &str, deadline: i64| -> i64 {
            let (resp, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({
                    "op":"send",
                    "room":"r",
                    "text":id,
                    "id":id,
                    "require":["bot0","bot1"],
                    "deadline":deadline,
                    "max_retries":2
                }),
                100,
            );
            resp["result"]["seq"].as_i64().unwrap()
        };

        // Path A: non-exhausted lease-expired turn materialized by rekey.
        let seq_a = send_req("r11-2-w-a", 300);
        // Path B: non-exhausted lease-expired turn materialized by stop.
        let seq_b = send_req("r11-2-w-b", 300);
        // Path C: expired auto=0 task where bot1 claims, rekeys past lease, and retry_required extends deadline for bot0.
        let seq_c = send_req("r11-2-w-c", 20);

        for (id, bot, seq) in [
            ("bot0", &bot0, seq_a),
            ("bot0", &bot0, seq_b),
            ("bot1", &bot1, seq_c),
        ] {
            sealed_json(
                &store,
                &relay,
                bot,
                id,
                json!({"op":"claim","room":"r","parent":seq,"kind":"reply"}),
                105,
            );
        }

        // Path C: rekey bot1 at t=226, retry_required(bot0, extend_deadline=60) at t=228.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"rekey","id":"bot1","fingerprint":bot1_new.public().fingerprint()}),
            226,
        );
        let (retry_c_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_c,"actor":"bot0","extend_deadline":60}),
            228,
        );
        let b1_c = turn_of(&retry_c_resp["result"], "bot1");
        assert_eq!(b1_c["status"], "pending", "{b1_c}");
        assert_eq!(b1_c["last_error"], "permit lease expired", "{b1_c}");
        assert_eq!(b1_c["lease_expired"], true, "{b1_c}");

        // Resetting bot1 via retry_required clears lease_expired back to false.
        let (retry_c_reset_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"retry_required","room":"r","seq":seq_c,"actor":"bot1"}),
            229,
        );
        let b1_c_reset = turn_of(&retry_c_reset_resp["result"], "bot1");
        assert_eq!(b1_c_reset["status"], "pending", "{b1_c_reset}");
        assert_eq!(b1_c_reset["last_error"], Value::Null, "{b1_c_reset}");
        assert_eq!(b1_c_reset["lease_expired"], false, "{b1_c_reset}");

        // Path A pre-rekey at t=230: lease_expired is true.
        let (before_a_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_a}),
            230,
        );
        assert_eq!(
            turn_of(&before_a_resp["result"], "bot0")["status"],
            "pending",
            "{before_a_resp}"
        );
        assert_eq!(
            turn_of(&before_a_resp["result"], "bot0")["lease_expired"],
            true,
            "{before_a_resp}"
        );

        // Path B: Stop(r, seq_b) at t=235 on non-exhausted lease-expired turn preserves lease_expired=true.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":seq_b}),
            235,
        );
        let (after_b_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_b}),
            235,
        );
        let b0_b = turn_of(&after_b_resp["result"], "bot0");
        assert_eq!(b0_b["status"], "stopped", "{b0_b}");
        assert_eq!(b0_b["last_error"], "permit lease expired", "{b0_b}");
        assert_eq!(b0_b["lease_expired"], true, "{b0_b}");

        // Path A: rekey bot0 at t=236 preserves lease_expired=true on materialized pending turn.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"rekey","id":"bot0","fingerprint":bot0_new.public().fingerprint()}),
            236,
        );
        let (after_a_rekey_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_a}),
            236,
        );
        let b0_a = turn_of(&after_a_rekey_resp["result"], "bot0");
        assert_eq!(b0_a["status"], "pending", "{b0_a}");
        assert_eq!(b0_a["last_error"], "permit lease expired", "{b0_a}");
        assert_eq!(b0_a["lease_expired"], true, "{b0_a}");

        // Claiming attempt 2 resets lease_expired to false.
        let (claim2_resp, _) = sealed_json(
            &store,
            &relay,
            &bot0_new,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq_a,"kind":"reply"}),
            237,
        );
        assert!(claim2_resp["result"]["permit"].is_string(), "{claim2_resp}");
        let (after_a_claim_resp, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":seq_a}),
            237,
        );
        let b0_a_claimed = turn_of(&after_a_claim_resp["result"], "bot0");
        assert_eq!(b0_a_claimed["status"], "claimed", "{b0_a_claimed}");
        assert_eq!(b0_a_claimed["attempts"], 2, "{b0_a_claimed}");
        assert_eq!(b0_a_claimed["last_error"], Value::Null, "{b0_a_claimed}");
        assert_eq!(b0_a_claimed["lease_expired"], false, "{b0_a_claimed}");
    }

    #[test]
    fn round13_r13a1_owner_admin_ignores_non_owner_block_and_revoke_clears_filters_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bot0 = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        for (id, ident, human) in [
            ("alice", &alice, true),
            ("bob", &bob, true),
            ("bot0", &bot0, false),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"human":human,"capability":"chat"}),
                100,
            );
        }
        sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, ident) in [("bob", &bob), ("bot0", &bot0)] {
            sealed_json(
                &store,
                &relay,
                &alice,
                "alice",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                ident,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let (m1, _) = sealed_json(
            &store,
            &relay,
            &bob,
            "bob",
            json!({"op":"send","room":"r","text":"bob root 1","id":"bob-1","require":["bot0"],"deadline":300}),
            100,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();
        sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"set_policy","room":"r","thread":seq1,"responders":["bot0"]}),
            101,
        );
        let (m2, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"r","text":"alice root 2","id":"alice-2","require":["bot0"],"deadline":300}),
            102,
        );
        let seq2 = m2["result"]["seq"].as_i64().unwrap();

        sealed_json(
            &store,
            &relay,
            &bob,
            "bob",
            json!({"op":"filter","peer":"alice","mode":"block"}),
            103,
        );

        // Non-owner bob remains blocked from interacting with alice's message/thread.
        for op in [
            json!({"op":"policy","room":"r","thread":seq2}),
            json!({"op":"policy","room":"r","message":seq2}),
            json!({"op":"required_status","room":"r","thread":seq2}),
            json!({"op":"required_status","room":"r","message":seq2}),
            json!({"op":"set_policy","room":"r","thread":seq2,"responders":["bot0"]}),
            json!({"op":"clear_policy","room":"r","thread":seq2}),
            json!({"op":"stop","room":"r","root":seq2}),
            json!({"op":"handoff","room":"r","root":seq2}),
            json!({"op":"read","room":"r","seq":seq2}),
        ] {
            let (resp, _) = sealed_json(&store, &relay, &bob, "bob", op.clone(), 103);
            assert!(
                resp["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("peer blocked"),
                "bob must remain blocked for {op}: {resp}"
            );
        }

        // Owner alice can still administer bob's thread/message despite bob's Filter(block).
        let (pol_t, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"policy","room":"r","thread":seq1}),
            104,
        );
        assert_eq!(pol_t["result"]["effective"]["mode"], "allowlist", "{pol_t}");
        let (pol_m, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"policy","room":"r","message":seq1}),
            104,
        );
        assert_eq!(pol_m["result"]["effective"]["mode"], "allowlist", "{pol_m}");
        let (rs_t, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"required_status","room":"r","thread":seq1}),
            104,
        );
        assert_eq!(rs_t["result"].as_array().unwrap().len(), 1, "{rs_t}");
        let (rs_m, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"required_status","room":"r","message":seq1}),
            104,
        );
        assert_eq!(rs_m["result"]["target_seq"], seq1, "{rs_m}");
        let (sp_t, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"set_policy","room":"r","thread":seq1,"responders":["all"]}),
            104,
        );
        assert_eq!(sp_t["result"]["mode"], "all", "{sp_t}");
        let (sp_m, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"set_policy","room":"r","message":seq1,"responders":["bot0"]}),
            104,
        );
        assert_eq!(sp_m["result"]["mode"], "allowlist", "{sp_m}");
        let (cp_m, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"clear_policy","room":"r","message":seq1}),
            104,
        );
        assert_eq!(cp_m["result"]["cleared"], true, "{cp_m}");
        let (cp_t, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"clear_policy","room":"r","thread":seq1}),
            104,
        );
        assert_eq!(cp_t["result"]["cleared"], true, "{cp_t}");
        let (app, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"approve","room":"r","root":seq1,"turns":4,"depth":2,"ttl":120,"tokens":16384,"micros":40000}),
            104,
        );
        assert_eq!(app["result"]["approved"], seq1, "{app}");
        let (stop, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"stop","room":"r","root":seq1}),
            104,
        );
        assert_eq!(stop["result"]["stopped"], seq1, "{stop}");

        let (m3, _) = sealed_json(
            &store,
            &relay,
            &bob,
            "bob",
            json!({"op":"send","room":"r","text":"bob root 3","id":"bob-3"}),
            105,
        );
        let seq3 = m3["result"]["seq"].as_i64().unwrap();
        let (hoff, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"handoff","room":"r","root":seq3}),
            105,
        );
        assert_eq!(hoff["result"]["reason"], "human handoff", "{hoff}");

        // Before Revoke, non-admin Read by alice on bob's message is still blocked.
        let (read_blocked, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"read","room":"r","seq":seq1}),
            105,
        );
        assert!(
            read_blocked["error"]
                .as_str()
                .unwrap_or("")
                .contains("peer blocked"),
            "{read_blocked}"
        );

        // Revoke("bob") deletes bob's filters rows.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke","id":"bob"}),
            106,
        );
        let (read_ok, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"read","room":"r","seq":seq1}),
            106,
        );
        assert_eq!(read_ok["result"]["read"], seq1, "{read_ok}");
        let bob_filters = db
            .exec("SELECT count(*) FROM filters WHERE actor='bob'", &[])
            .unwrap()
            .single()
            .unwrap()
            .col(0)
            .unwrap()
            .as_i64()
            .unwrap();
        assert_eq!(bob_filters, 0, "revoked actor filters must be cleared");
    }

    #[test]
    fn round13_r13a2_r2_snapshot_exports_permits_and_reads() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bot0 = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"register","id":"bot0","fingerprint":bot0.public().fingerprint(),"capability":"chat"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"r","peer":"bot0"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"join","room":"r"}),
            100,
        );

        // Non-required root + claim/reply + read receipt.
        let (m1, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"plain root","id":"snap-1"}),
            100,
        );
        let seq1 = m1["result"]["seq"].as_i64().unwrap();
        let (p1, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq1,"kind":"reply"}),
            101,
        );
        let permit1 = p1["result"]["permit"].as_str().unwrap().to_owned();
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq1,"permit":permit1,"text":"plain reply","id":"snap-1-rep"}),
            102,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"read","room":"r","seq":seq1}),
            102,
        );

        // Required root + failed attempt 1 + answered attempt 2 so permits has required=true and attempt=2.
        let (m2, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"required root","id":"snap-2","require":["bot0"],"deadline":300,"max_retries":2}),
            105,
        );
        let seq2 = m2["result"]["seq"].as_i64().unwrap();
        let (p2_a1, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq2,"kind":"reply"}),
            106,
        );
        let permit2_a1 = p2_a1["result"]["permit"].as_str().unwrap().to_owned();
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"finish","permit":permit2_a1,"failed":true}),
            107,
        );
        let (p2_a2, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":seq2,"kind":"reply"}),
            110,
        );
        let permit2_a2 = p2_a2["result"]["permit"].as_str().unwrap().to_owned();
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":seq2,"permit":permit2_a2,"text":"required reply","id":"snap-2-rep"}),
            111,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"read","room":"r","seq":seq2}),
            112,
        );

        let sealed = store.export_encrypted_snapshot(120).unwrap();
        let opened =
            CloudflareStore::<SqliteTestDb>::open_encrypted_snapshot(&store_key, &sealed).unwrap();

        let reads = opened["reads"]
            .as_array()
            .expect("snapshot must export reads array");
        assert_eq!(
            reads,
            &vec![
                json!({"seq": seq1, "actor": "bot0"}),
                json!({"seq": seq2, "actor": "admin"}),
            ],
            "exported reads mismatch: {reads:?}"
        );

        let permits = opened["permits"]
            .as_array()
            .expect("snapshot must export permits array");
        assert_eq!(permits.len(), 3, "exported permits mismatch: {permits:?}");
        assert_eq!(permits[0]["id"], permit1);
        assert_eq!(permits[0]["actor"], "bot0");
        assert_eq!(permits[0]["root"], seq1);
        assert_eq!(permits[0]["parent"], seq1);
        assert_eq!(permits[0]["kind"], "reply");
        assert_eq!(permits[0]["stamp"], 101);
        assert_eq!(permits[0]["status"], "done");
        assert_eq!(permits[0]["attempt"], 1);
        assert_eq!(permits[0]["required"], false);

        assert_eq!(permits[1]["id"], permit2_a1);
        assert_eq!(permits[1]["status"], "failed");
        assert_eq!(permits[1]["attempt"], 1);
        assert_eq!(permits[1]["required"], true);

        assert_eq!(permits[2]["id"], permit2_a2);
        assert_eq!(permits[2]["status"], "done");
        assert_eq!(permits[2]["attempt"], 2);
        assert_eq!(permits[2]["required"], true);

        assert!(!opened["required_tasks"].as_array().unwrap().is_empty());
        assert!(!opened["required_turns"].as_array().unwrap().is_empty());
    }

    #[test]
    fn round13_r13b1_status_advertises_schema_version_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        let (st, _) = sealed_call(
            &store,
            &relay,
            &admin,
            "admin",
            Action::Status { room: None },
            100,
        );
        assert_eq!(
            st["result"]["schema_version"], 4,
            "worker status(None) must advertise schema_version 4: {st}"
        );
    }

    #[test]
    fn round13_default_72h_message_expiration_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r"}),
            100,
        );
        for (id, ident) in [("bot0", &bot0), ("bot1", &bot1)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"capability":"chat"}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"r","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                ident,
                id,
                json!({"op":"join","room":"r"}),
                100,
            );
        }

        let thread_row = |at: i64, root: i64| -> Value {
            let (st, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"status","room":"r"}),
                at,
            );
            st["result"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["root"] == root)
                .unwrap()
                .clone()
        };

        // 1. Root message at t=100 stays live at 71h59m59s and expires at exact 72h boundary.
        let m_live = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"live root","id":"w-live"}),
            100,
        )
        .0["result"]["seq"]
            .as_i64()
            .unwrap();
        let m_bound = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"boundary root","id":"w-bound"}),
            100,
        )
        .0["result"]["seq"]
            .as_i64()
            .unwrap();
        let m_exp_reply = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"no resurrect","id":"w-no-res"}),
            100,
        )
        .0["result"]["seq"]
            .as_i64()
            .unwrap();

        let live_before = thread_row(259_299, m_live);
        assert_eq!(live_before["expires"], 259_300);
        assert!(live_before["alert"].is_null(), "{live_before}");
        let (p_live, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":m_live,"kind":"reply"}),
            259_299,
        );
        let (rep_agent, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":m_live,"permit":p_live["result"]["permit"],"text":"agent reply","id":"w-rep-agent"}),
            259_299,
        );
        assert!(rep_agent["result"]["seq"].is_i64(), "{rep_agent}");
        assert_eq!(thread_row(259_299, m_live)["expires"], 518_499);

        let bound_at_72h = thread_row(259_300, m_bound);
        assert_eq!(bound_at_72h["expires"], 259_300);
        assert_eq!(bound_at_72h["alert"], "expired", "{bound_at_72h}");
        let (bound_claim, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":m_bound,"kind":"reply"}),
            259_300,
        );
        assert_eq!(bound_claim["error"]["error"], "expired", "{bound_claim}");

        // 2. Human reply refreshes active auto=0 thread; never resurrects expired thread.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":m_live,"text":"human follow up","id":"w-rep-human"}),
            300_000,
        );
        assert_eq!(thread_row(300_000, m_live)["expires"], 559_200);

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":m_exp_reply,"text":"late human reply","id":"w-rep-exp"}),
            259_300,
        );
        let exp_after = thread_row(259_300, m_exp_reply);
        assert_eq!(exp_after["expires"], 259_300);
        assert_eq!(exp_after["alert"], "expired", "{exp_after}");

        // Follow-up human reply on a stopped auto=0 thread must NOT extend expires.
        let m_stopped = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"stopped root","id":"w-stopped"}),
            350_000,
        )
        .0["result"]["seq"]
            .as_i64()
            .unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"stop","room":"r","root":m_stopped}),
            350_000,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":m_stopped,"text":"after stop","id":"w-rep-stopped"}),
            350_100,
        );
        let stopped_after = thread_row(350_100, m_stopped);
        assert_eq!(stopped_after["expires"], 609_200);
        assert_eq!(stopped_after["alert"], "human stop");

        // 3. Explicit Approve --ttl overrides 72h default, replies on auto=1 never widen past it,
        //    and protocol default ttl deserializes as 259_200.
        let m_auto = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"auto root","id":"w-auto"}),
            400_000,
        )
        .0["result"]["seq"]
            .as_i64()
            .unwrap();
        for bad_ttl in [0, 259_201] {
            let (bad_res, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"approve","room":"r","root":m_auto,"turns":4,"depth":2,"ttl":bad_ttl,"tokens":16384,"micros":40000}),
                400_000,
            );
            assert!(bad_res.get("error").is_some(), "ttl={bad_ttl} must fail");
        }
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":m_auto,"turns":4,"depth":2,"ttl":120,"tokens":16384,"micros":40000}),
            400_000,
        );
        assert_eq!(thread_row(400_000, m_auto)["expires"], 400_120);
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","parent":m_auto,"text":"human on auto","id":"w-auto-h"}),
            400_050,
        );
        let (p_auto, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":m_auto,"kind":"reply"}),
            400_051,
        );
        sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":m_auto,"permit":p_auto["result"]["permit"],"text":"agent on auto","id":"w-auto-a"}),
            400_051,
        );
        assert_eq!(thread_row(400_051, m_auto)["expires"], 400_120);
        assert_eq!(thread_row(400_120, m_auto)["alert"], "expired");

        // Omitting ttl in Approve uses 259_200 default.
        let m_auto_def = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"auto default ttl","id":"w-auto-def"}),
            400_200,
        )
        .0["result"]["seq"]
            .as_i64()
            .unwrap();
        let (app_def, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"approve","room":"r","root":m_auto_def}),
            400_200,
        );
        assert_eq!(app_def["result"]["approved"], m_auto_def, "{app_def}");
        assert_eq!(thread_row(400_200, m_auto_def)["expires"], 659_400);

        // 4. Required deadlines default to 259_200 (accept 259_200, reject 9 & 259_201);
        //    explicit --deadline 60 expires task without shortening thread;
        //    120s permit lease stays independent.
        let (pol_def, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r"}),
            500_000,
        );
        assert_eq!(pol_def["result"]["effective"]["deadline_secs"], 259_200);
        for bad_dl in [9, 259_201] {
            let (err_res, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"set_policy","room":"r","deadline":bad_dl}),
                500_000,
            );
            assert!(
                err_res.get("error").is_some(),
                "deadline={bad_dl} must fail"
            );
        }
        let (set_max, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","deadline":259_200}),
            500_000,
        );
        assert_eq!(set_max["result"]["deadline_secs"], 259_200, "{set_max}");

        let (req_def, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"default required","id":"w-req-def","require":["bot0"]}),
            500_000,
        );
        let req_def_seq = req_def["result"]["seq"].as_i64().unwrap();
        assert_eq!(req_def["result"]["required"]["deadline"], 759_200);

        let (lease, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":req_def_seq,"kind":"reply"}),
            500_000,
        );
        let (stale_send, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"send","room":"r","parent":req_def_seq,"permit":lease["result"]["permit"],"text":"stale","id":"w-stale"}),
            500_120,
        );
        assert!(
            stale_send["error"]
                .as_str()
                .unwrap_or("")
                .contains("expired or invalid reply reservation"),
            "{stale_send}"
        );
        let (lease_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":req_def_seq}),
            500_120,
        );
        assert_eq!(lease_st["result"]["turns"][0]["lease_expired"], true);
        assert!(thread_row(500_120, req_def_seq)["alert"].is_null());

        let (req_short, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"short deadline","id":"w-req-short","require":["bot0"],"deadline":60}),
            500_200,
        );
        let req_short_seq = req_short["result"]["seq"].as_i64().unwrap();
        assert_eq!(req_short["result"]["required"]["deadline"], 500_260);
        assert_eq!(thread_row(500_200, req_short_seq)["expires"], 759_400);
        let (short_st, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"required_status","room":"r","message":req_short_seq}),
            500_260,
        );
        assert_eq!(short_st["result"]["status"], "expired");
        let (bot0_late, _) = sealed_json(
            &store,
            &relay,
            &bot0,
            "bot0",
            json!({"op":"claim","room":"r","parent":req_short_seq,"kind":"reply"}),
            500_260,
        );
        assert!(
            bot0_late["error"]
                .as_str()
                .unwrap_or("")
                .contains("deadline expired"),
            "{bot0_late}"
        );
        assert!(thread_row(500_260, req_short_seq)["alert"].is_null());
        let (bot1_ok, _) = sealed_json(
            &store,
            &relay,
            &bot1,
            "bot1",
            json!({"op":"claim","room":"r","parent":req_short_seq,"kind":"reply"}),
            500_260,
        );
        assert!(bot1_ok["result"]["permit"].is_string(), "{bot1_ok}");
    }

    #[test]
    fn round14_r14a1_pre_8e795d3_v4_reply_policies_upgrade_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let admin_fp = admin.public().fingerprint();
        let bot0 = Identity::generate();
        let bot1 = Identity::generate();

        let msg_seq = {
            let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"create","room":"r"}),
                100,
            );
            for (id, ident) in [("bot0", &bot0), ("bot1", &bot1)] {
                sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"capability":"chat"}),
                    100,
                );
                sealed_json(
                    &store,
                    &relay,
                    &admin,
                    "admin",
                    json!({"op":"invite","room":"r","peer":id}),
                    100,
                );
                sealed_json(
                    &store,
                    &relay,
                    ident,
                    id,
                    json!({"op":"join","room":"r"}),
                    100,
                );
            }
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"set_policy","room":"r","responders":["bot0","bot1"],"require_all":true,"deadline":300,"max_retries":2}),
                101,
            );
            let (sent, _) = sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"send","room":"r","text":"legacy worker v4 msg","id":"w-legacy-1","responders":["bot0"],"require":["bot0"],"deadline":600}),
                102,
            );
            sent["result"]["seq"].as_i64().unwrap()
        };

        // Downgrade reply_policies to pre-8e795d3 DDL (CHECK deadline_secs BETWEEN 10 AND 3600)
        // while keeping populated reply_policies and reply_policy_actors rows intact.
        db.exec("PRAGMA foreign_keys = OFF", &[]).unwrap();
        for stmt in [
            "CREATE TABLE reply_policies_old(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL CHECK((scope = 'room' AND target_seq = 0) OR (scope IN ('thread','message') AND target_seq > 0)), mode TEXT NOT NULL CHECK(mode IN ('all','allowlist','none')), require_mode TEXT NOT NULL DEFAULT 'none' CHECK(require_mode IN ('none','all','explicit')), deadline_secs INTEGER NOT NULL DEFAULT 300 CHECK(deadline_secs BETWEEN 10 AND 3600), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 3), updated_by TEXT NOT NULL REFERENCES actors, updated_at INTEGER NOT NULL, PRIMARY KEY(scope,room,target_seq))",
            "INSERT INTO reply_policies_old(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at) SELECT scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at FROM reply_policies",
            "DROP TABLE reply_policies",
            "ALTER TABLE reply_policies_old RENAME TO reply_policies",
            "CREATE INDEX reply_policies_room ON reply_policies(room,scope,target_seq)",
        ] {
            db.exec(stmt, &[]).unwrap();
        }
        db.exec("PRAGMA foreign_keys = ON", &[]).unwrap();

        // Re-init via CloudflareStore::init: must upgrade reply_policies losslessly without wiping reply_policy_actors.
        let store = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();

        let fk_rows = db.exec("PRAGMA foreign_key_check", &[]).unwrap().rows;
        assert!(
            fk_rows.is_empty(),
            "foreign key violations after worker upgrade: {fk_rows:?}"
        );

        let (room_pol, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r"}),
            200,
        );
        assert_eq!(room_pol["result"]["effective"]["mode"], "allowlist");
        assert_eq!(
            room_pol["result"]["effective"]["responders"],
            json!(["bot0", "bot1"])
        );
        assert_eq!(room_pol["result"]["effective"]["require_mode"], "all");
        assert_eq!(room_pol["result"]["effective"]["deadline_secs"], 300);

        let (msg_pol, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r","message":msg_seq}),
            200,
        );
        assert_eq!(msg_pol["result"]["effective"]["mode"], "allowlist");
        assert_eq!(
            msg_pol["result"]["effective"]["responders"],
            json!(["bot0"])
        );
        assert_eq!(msg_pol["result"]["effective"]["require_mode"], "explicit");
        assert_eq!(msg_pol["result"]["effective"]["required"], json!(["bot0"]));
        assert_eq!(msg_pol["result"]["effective"]["deadline_secs"], 600);

        // Create (default 72h), SetPolicy (7200 & 259200), and Send (7200 & default 72h) succeed.
        let (cr, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"r72","require_all":true}),
            201,
        );
        assert_eq!(cr["result"]["ok"], true, "{cr}");
        let (r72_pol, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r72"}),
            201,
        );
        assert_eq!(r72_pol["result"]["effective"]["deadline_secs"], 259_200);

        let (sp_7200, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","deadline":7200}),
            202,
        );
        assert_eq!(sp_7200["result"]["deadline_secs"], 7200, "{sp_7200}");

        let (send_7200, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"worker 7200","id":"w-up-7200","responders":["bot0"],"require":["bot0"],"deadline":7200}),
            203,
        );
        assert_eq!(
            send_7200["result"]["required"]["deadline"],
            203 + 7200,
            "{send_7200}"
        );

        let (sp_72h, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"set_policy","room":"r","deadline":259_200}),
            204,
        );
        assert_eq!(sp_72h["result"]["deadline_secs"], 259_200, "{sp_72h}");

        let (send_72h, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"r","text":"worker 72h","id":"w-up-72h","responders":["bot0"],"require":["bot0"]}),
            205,
        );
        assert_eq!(
            send_72h["result"]["required"]["deadline"],
            205 + 259_200,
            "{send_72h}"
        );

        // Re-init a second time is idempotent.
        let store2 = CloudflareStore::init(&db, store_key, &admin_fp).unwrap();
        let (room_pol2, _) = sealed_json(
            &store2,
            &relay,
            &admin,
            "admin",
            json!({"op":"policy","room":"r"}),
            206,
        );
        assert_eq!(
            room_pol2["result"]["effective"]["responders"],
            json!(["bot0", "bot1"])
        );
        assert_eq!(room_pol2["result"]["effective"]["deadline_secs"], 259_200);
    }

    #[test]
    fn round14_r14a2_health_payload_advertises_schema_version() {
        let payload = health_payload();
        assert_eq!(payload["ok"], true);
        assert_eq!(payload["draining"], false);
        assert_eq!(payload["protocol"], json!({ "min": 1, "max": 1 }));
        assert_eq!(
            payload["schema_version"], 4,
            "health payload missing schema_version: {payload}"
        );
        assert_eq!(payload["runtime"], "cloudflare-workers");
        assert_eq!(payload["durable_object"], "RelayObject");
    }

    #[test]
    fn round14_r14b4_e2ee_duplicate_send_across_epoch_rotation_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bot0 = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"vault","e2ee":true}),
            100,
        );
        for (id, ident, human) in [
            ("alice", &alice, true),
            ("bob", &bob, true),
            ("bot0", &bot0, false),
        ] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"human":human,"capability":"chat"}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"vault","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                ident,
                id,
                json!({"op":"join","room":"vault"}),
                100,
            );
        }

        let key_e1 = random_key();
        let key_e2 = random_key();
        let ct_e1 = horon_network_crypto::seal_e2ee_message(
            &key_e1,
            "vault",
            1,
            "alice",
            "w-idem-1",
            None,
            br#"{"text":"secret v1"}"#,
        )
        .unwrap();
        let ct_e1_diff = horon_network_crypto::seal_e2ee_message(
            &key_e1,
            "vault",
            1,
            "alice",
            "w-idem-1",
            None,
            br#"{"text":"tampered v1"}"#,
        )
        .unwrap();
        let ct_e2 = horon_network_crypto::seal_e2ee_message(
            &key_e2,
            "vault",
            2,
            "alice",
            "w-idem-1",
            None,
            br#"{"text":"secret v1"}"#,
        )
        .unwrap();
        let ct_new_e1 = horon_network_crypto::seal_e2ee_message(
            &key_e1,
            "vault",
            1,
            "alice",
            "w-new-1",
            None,
            br#"{"text":"stale epoch new msg"}"#,
        )
        .unwrap();

        let (first, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_e1,"epoch":1,"id":"w-idem-1","require":["bot0"],"deadline":300}),
            101,
        );
        assert_eq!(first["result"]["seq"], 1, "{first}");
        assert_eq!(first["result"]["duplicate"], false);

        // Rotate room epoch 1 -> 2 by removing bob.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"role","room":"vault","peer":"bob","role":"remove"}),
            102,
        );

        // 1. Retrying duplicate at rotated epoch 2 returns committed-epoch hint.
        let (err_e2, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_e2,"epoch":2,"id":"w-idem-1","require":["bot0"],"deadline":300}),
            103,
        );
        assert_eq!(
            err_e2["error"], "message ID already committed at epoch 1",
            "{err_e2}"
        );

        // 2. Re-submitting with epoch=1 and exact ciphertext + policy returns duplicate: true.
        let (dup, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_e1,"epoch":1,"id":"w-idem-1","require":["bot0"],"deadline":300}),
            104,
        );
        assert_eq!(dup["result"]["duplicate"], true, "{dup}");
        assert_eq!(dup["result"]["seq"], 1);
        assert_eq!(dup["result"]["required"], first["result"]["required"]);

        // 3. Re-submitting with epoch=1 and different ciphertext fails closed.
        let (err_diff, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_e1_diff,"epoch":1,"id":"w-idem-1","require":["bot0"],"deadline":300}),
            105,
        );
        assert_eq!(
            err_diff["error"], "message ID reused with different content",
            "{err_diff}"
        );

        // 4. Re-submitting with different parent fails closed without epoch hint.
        let (err_parent, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","parent":1,"ciphertext":ct_e2,"epoch":2,"id":"w-idem-1"}),
            106,
        );
        assert_eq!(
            err_parent["error"], "message ID reused with different content",
            "{err_parent}"
        );

        // 5. Brand-new client_id with stale epoch=1 is still rejected as outdated epoch.
        let (err_new_stale, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_new_e1,"epoch":1,"id":"w-new-1"}),
            107,
        );
        assert!(
            err_new_stale["error"]
                .as_str()
                .unwrap_or("")
                .contains("E2EE key sync required"),
            "expected outdated epoch rejection, got: {err_new_stale}"
        );
    }

    #[test]
    fn e2ee_duplicate_send_omitting_epoch_worker_parity() {
        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let alice = Identity::generate();
        let bot0 = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"vault","e2ee":true}),
            100,
        );
        for (id, ident, human) in [("alice", &alice, true), ("bot0", &bot0, false)] {
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"register","id":id,"fingerprint":ident.public().fingerprint(),"human":human,"capability":"chat"}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"invite","room":"vault","peer":id}),
                100,
            );
            sealed_json(
                &store,
                &relay,
                ident,
                id,
                json!({"op":"join","room":"vault"}),
                100,
            );
        }

        let key_e1 = random_key();
        let ct_orig = horon_network_crypto::seal_e2ee_message(
            &key_e1,
            "vault",
            1,
            "alice",
            "w-omit-epoch-1",
            None,
            br#"{"text":"secret without epoch"}"#,
        )
        .unwrap();
        let ct_diff = horon_network_crypto::seal_e2ee_message(
            &key_e1,
            "vault",
            1,
            "alice",
            "w-omit-epoch-1",
            None,
            br#"{"text":"different ciphertext"}"#,
        )
        .unwrap();

        // 1. E2EE Send omitting optional `epoch` commits at room epoch 1.
        let (first, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_orig,"id":"w-omit-epoch-1","require":["bot0"],"deadline":300}),
            101,
        );
        assert_eq!(first["result"]["seq"], 1, "{first}");
        assert_eq!(first["result"]["duplicate"], false);

        let (history, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"history","room":"vault","after":0}),
            102,
        );
        assert_eq!(history["result"][0]["epoch"], 1, "{history}");

        // 2. Retrying the identical request (still omitting `epoch`) deduplicates cleanly.
        let (dup, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_orig,"id":"w-omit-epoch-1","require":["bot0"],"deadline":300}),
            103,
        );
        assert_eq!(dup["result"]["duplicate"], true, "{dup}");
        assert_eq!(dup["result"]["seq"], 1);
        assert_eq!(dup["result"]["required"], first["result"]["required"]);

        // 3. Retrying with different ciphertext (still omitting `epoch`) fails closed.
        let (err_diff, _) = sealed_json(
            &store,
            &relay,
            &alice,
            "alice",
            json!({"op":"send","room":"vault","text":"","ciphertext":ct_diff,"id":"w-omit-epoch-1","require":["bot0"],"deadline":300}),
            104,
        );
        assert_eq!(
            err_diff["error"], "message ID reused with different content",
            "{err_diff}"
        );
    }

    #[test]
    fn oneshot_invite_tokens_worker_parity_and_r2_snapshot_exclusion() {
        use horon_network_crypto::{
            derive_invite_redeem_secret, hash_invite_redeem_secret, open_invite_room_key,
            seal_invite_room_key,
        };

        let db = SqliteTestDb::in_memory().unwrap();
        let store_key = random_key();
        let relay = Identity::generate();
        let admin = Identity::generate();
        let existing_bot = Identity::generate();
        let new_agent = Identity::generate();
        let impostor = Identity::generate();
        let store = CloudflareStore::init(&db, store_key, &admin.public().fingerprint()).unwrap();

        // endpoint_payload carries relay public key, matching fingerprint, and ws+sse push support.
        let ep = endpoint_payload(&relay.public());
        assert_eq!(ep["fingerprint"], relay.public().fingerprint());
        assert_eq!(ep["events_push"], json!(["ws", "sse"]));

        // Create E2EE room with responders=["none"] and existing bot0.
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"register","id":"bot0","fingerprint":existing_bot.public().fingerprint(),"capability":"chat"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create","room":"vault","e2ee":true,"responders":["none"]}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"invite","room":"vault","peer":"bot0"}),
            100,
        );
        sealed_json(
            &store,
            &relay,
            &existing_bot,
            "bot0",
            json!({"op":"join","room":"vault"}),
            100,
        );

        let room_key = random_key();
        for (recipient, rec_pub) in [("admin", admin.public()), ("bot0", existing_bot.public())] {
            let wrapped =
                horon_network_crypto::wrap_room_key(&admin, &rec_pub, "vault", 1, &room_key)
                    .unwrap();
            sealed_json(
                &store,
                &relay,
                &admin,
                "admin",
                json!({"op":"publish_key","room":"vault","epoch":1,"recipient":recipient,"wrapped":wrapped}),
                100,
            );
        }
        let welcome_ct = horon_network_crypto::seal_e2ee_message(
            &room_key,
            "vault",
            1,
            "admin",
            "w-welcome-1",
            None,
            br#"{"text":"Worker welcome anchor"}"#,
        )
        .unwrap();
        let (welcome, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"send","room":"vault","text":"","ciphertext":welcome_ct,"epoch":1,"id":"w-welcome-1","no_require":true,"responders":["none"]}),
            101,
        );
        let welcome_seq = welcome["result"]["seq"].as_i64().unwrap();

        let invite_secret = random_key();
        let redeem_secret = derive_invite_redeem_secret(&invite_secret);
        let redeem_hash = hash_invite_redeem_secret(&redeem_secret);
        let invite_id = "inv_worker_e2ee_0001";
        let sealed_key =
            seal_invite_room_key(&admin, &invite_secret, invite_id, "vault", 1, &room_key).unwrap();
        let (created, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({
                "op": "create_invite",
                "room": "vault",
                "invite_id": invite_id,
                "redeem_hash": redeem_hash,
                "target_actor": "gemini",
                "allow_register": true,
                "ttl": 300,
                "max_uses": 1,
                "e2ee_epoch": 1,
                "e2ee_sealed": sealed_key,
                "welcome_seq": welcome_seq,
            }),
            102,
        );
        assert_eq!(created["result"]["e2ee"], true, "{created}");

        // R2 encrypted snapshot must NOT include invite_tokens.
        let snap_bytes = store.export_encrypted_snapshot(103).unwrap();
        let snap =
            CloudflareStore::<SqliteTestDb>::open_encrypted_snapshot(&store_key, &snap_bytes)
                .unwrap();
        assert!(snap.get("invite_tokens").is_none());

        // Failed unauthenticated RedeemInvite must return audit_event = None (blocks /v1/ws promotion/eviction).
        let (bad_res, bad_audit) = sealed_json(
            &store,
            &relay,
            &impostor,
            "gemini",
            json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":hex::encode(random_key())}),
            104,
        );
        assert!(
            bad_res["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("identity rejected")
        );
        assert!(
            bad_audit.is_none(),
            "failed unauth RedeemInvite must not emit audit_event"
        );

        // Existing account name takeover attempt must also fail with audit_event = None.
        let (takeover_res, takeover_audit) = sealed_json(
            &store,
            &relay,
            &impostor,
            "bot0",
            json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":hex::encode(*redeem_secret)}),
            104,
        );
        assert!(takeover_res.get("error").is_some());
        assert!(takeover_audit.is_none());

        // Unregistered `gemini` redeems atomically, unwraps E2EE room key, and is exclusively allowed on welcome_seq.
        let (redeemed, redeem_audit) = sealed_json(
            &store,
            &relay,
            &new_agent,
            "gemini",
            json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":hex::encode(*redeem_secret)}),
            105,
        );
        assert_eq!(redeemed["result"]["registered"], true, "{redeemed}");
        assert!(redeem_audit.is_some());
        let bs = &redeemed["result"]["e2ee_bootstrap"];
        let owner_pub: Public = serde_json::from_value(bs["owner_public"].clone()).unwrap();
        let bs_sealed: SealedInviteRoomKey = serde_json::from_value(bs["sealed"].clone()).unwrap();
        let unwrapped = open_invite_room_key(
            &owner_pub,
            &invite_secret,
            invite_id,
            "vault",
            1,
            &bs_sealed,
        )
        .unwrap();
        assert_eq!(*unwrapped, room_key);

        // bot0 is still barred on welcome_seq; gemini can claim welcome_seq.
        let (bot0_claim, _) = sealed_json(
            &store,
            &relay,
            &existing_bot,
            "bot0",
            json!({"op":"claim","room":"vault","parent":welcome_seq,"kind":"reply"}),
            106,
        );
        assert!(bot0_claim.get("error").is_some());
        let (gem_claim, _) = sealed_json(
            &store,
            &relay,
            &new_agent,
            "gemini",
            json!({"op":"claim","room":"vault","parent":welcome_seq,"kind":"reply"}),
            106,
        );
        assert!(gem_claim["result"]["permit"].is_string(), "{gem_claim}");

        // Reuse fails with audit_event = None.
        let (reuse_res, reuse_audit) = sealed_json(
            &store,
            &relay,
            &impostor,
            "gemini2",
            json!({"op":"redeem_invite","invite_id":invite_id,"redeem_secret":hex::encode(*redeem_secret)}),
            107,
        );
        assert!(
            reuse_res["error"]
                .as_str()
                .unwrap_or("")
                .contains("already used")
        );
        assert!(reuse_audit.is_none());

        // RevokeInvite revokes an open invite.
        let s2 = random_key();
        let r2 = derive_invite_redeem_secret(&s2);
        let h2 = hash_invite_redeem_secret(&r2);
        let inv2 = "inv_worker_revk_0002";
        let sealed2 = seal_invite_room_key(&admin, &s2, inv2, "vault", 1, &room_key).unwrap();
        sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"create_invite","room":"vault","invite_id":inv2,"redeem_hash":h2,"e2ee_epoch":1,"e2ee_sealed":sealed2}),
            108,
        );
        let (revoked, _) = sealed_json(
            &store,
            &relay,
            &admin,
            "admin",
            json!({"op":"revoke_invite","invite_id":inv2}),
            109,
        );
        assert_eq!(revoked["result"]["revoked"], true);
        let (after_rev, after_rev_audit) = sealed_json(
            &store,
            &relay,
            &impostor,
            "other",
            json!({"op":"redeem_invite","invite_id":inv2,"redeem_secret":hex::encode(*r2)}),
            110,
        );
        assert!(
            after_rev["error"]
                .as_str()
                .unwrap_or("")
                .contains("revoked")
        );
        assert!(after_rev_audit.is_none());
    }
}
