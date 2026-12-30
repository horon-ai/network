//! Authenticated relay state. All decisions about an action run under a single SQLite writer lock.
#![forbid(unsafe_code)]
mod action;
mod chat;
mod policy;
mod skills;
pub use action::{Action, DEFAULT_MESSAGE_TTL_SECS, Request};
use anyhow::{Context, Result, bail, ensure};
use horon_network_crypto::{Public, WrappedRoomKey, derive, open, open_in_place, random_key, seal};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const SCHEMA_VERSION: i64 = 4;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const STATEMENT_CACHE_CAPACITY: usize = 64;
const PAGE_CACHE_KIB: i64 = -16_000;
const REPLAY_RETENTION_SECS: i64 = 300;
const MAX_QUERY_BYTES: usize = 256;
const MAX_WRAPPED_KEY_BYTES: usize = 16 * 1024;

const INDEXES_V1: &str = "
CREATE INDEX IF NOT EXISTS replies ON messages(parent,seq) WHERE parent IS NOT NULL;
CREATE INDEX IF NOT EXISTS threads_stopped ON threads(root) WHERE stopped IS NOT NULL;
CREATE INDEX IF NOT EXISTS open_permits ON permits(actor,status) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS audit_denied ON audit(outcome) WHERE outcome = 'denied';
PRAGMA user_version = 1;
";

const INDEXES_V2: &str = "
CREATE INDEX IF NOT EXISTS actor_rooms ON members(actor,room,role);
CREATE INDEX IF NOT EXISTS filters_peer ON filters(peer,actor,mode);
PRAGMA user_version = 2;
";

const MIGRATION_V3_TABLE: &str = "
CREATE TABLE IF NOT EXISTS room_keys(room TEXT NOT NULL REFERENCES rooms, epoch INTEGER NOT NULL, recipient TEXT NOT NULL REFERENCES actors, sender TEXT NOT NULL REFERENCES actors, wrapped BLOB NOT NULL, PRIMARY KEY(room,epoch,recipient));
PRAGMA user_version = 3;
";

const MIGRATION_V4_TABLES: &str = "
CREATE TABLE IF NOT EXISTS reply_policies(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL CHECK((scope = 'room' AND target_seq = 0) OR (scope IN ('thread','message') AND target_seq > 0)), mode TEXT NOT NULL CHECK(mode IN ('all','allowlist','none')), require_mode TEXT NOT NULL DEFAULT 'none' CHECK(require_mode IN ('none','all','explicit')), deadline_secs INTEGER NOT NULL DEFAULT 259200 CHECK(deadline_secs BETWEEN 10 AND 259200), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 3), updated_by TEXT NOT NULL REFERENCES actors, updated_at INTEGER NOT NULL, PRIMARY KEY(scope,room,target_seq));
CREATE INDEX IF NOT EXISTS reply_policies_room ON reply_policies(room,scope,target_seq);
CREATE TABLE IF NOT EXISTS reply_policy_actors(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL, list_kind TEXT NOT NULL CHECK(list_kind IN ('responder','required')), actor TEXT NOT NULL REFERENCES actors, PRIMARY KEY(scope,room,target_seq,list_kind,actor), FOREIGN KEY(scope,room,target_seq) REFERENCES reply_policies(scope,room,target_seq) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS reply_policy_actors_actor ON reply_policy_actors(actor,room);
CREATE TABLE IF NOT EXISTS required_tasks(target_seq INTEGER PRIMARY KEY NOT NULL REFERENCES messages, room TEXT NOT NULL REFERENCES rooms, root INTEGER NOT NULL REFERENCES threads, mode TEXT NOT NULL CHECK(mode IN ('all','explicit')), created_by TEXT NOT NULL REFERENCES actors, created_at INTEGER NOT NULL, deadline INTEGER NOT NULL CHECK(deadline > 0), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 5), completed_at INTEGER, closed_reason TEXT);
CREATE INDEX IF NOT EXISTS required_tasks_room_root ON required_tasks(room,root,target_seq);
CREATE TABLE IF NOT EXISTS required_turns(target_seq INTEGER NOT NULL REFERENCES required_tasks(target_seq) ON DELETE CASCADE, actor TEXT NOT NULL REFERENCES actors, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','claimed','answered','failed')), attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0), last_permit TEXT, reply_seq INTEGER REFERENCES messages(seq), claimed_at INTEGER, answered_at INTEGER, last_error TEXT, PRIMARY KEY(target_seq,actor));
CREATE INDEX IF NOT EXISTS required_turns_actor ON required_turns(actor,status);
CREATE TABLE IF NOT EXISTS policy_audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER NOT NULL, room TEXT NOT NULL REFERENCES rooms, scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), target_seq INTEGER NOT NULL, actor TEXT NOT NULL REFERENCES actors, change TEXT NOT NULL CHECK(change IN ('set','clear','require','retry')), detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS policy_audit_room ON policy_audit(room,seq DESC);
";

const MIGRATION_V4_REBUILD_PERMITS: &str = "
CREATE TABLE permits_v4(id TEXT PRIMARY KEY NOT NULL, actor TEXT NOT NULL REFERENCES actors, root INTEGER NOT NULL REFERENCES threads, parent INTEGER NOT NULL REFERENCES messages, kind TEXT NOT NULL, stamp INTEGER NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1), required INTEGER NOT NULL DEFAULT 0 CHECK(required IN (0, 1)), UNIQUE(actor,parent,kind,attempt));
INSERT INTO permits_v4(id,actor,root,parent,kind,stamp,status,attempt,required) SELECT id,actor,root,parent,kind,stamp,status,1,0 FROM permits;
DROP TABLE permits;
ALTER TABLE permits_v4 RENAME TO permits;
CREATE INDEX IF NOT EXISTS spending ON permits(root,actor,stamp);
CREATE INDEX IF NOT EXISTS open_permits ON permits(actor,status) WHERE status = 'open';
CREATE UNIQUE INDEX IF NOT EXISTS permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open';
";

const MIGRATION_V4_REBUILD_REPLY_POLICIES: &str = "
CREATE TABLE reply_policy_actors_backup(scope TEXT NOT NULL, room TEXT NOT NULL, target_seq INTEGER NOT NULL, list_kind TEXT NOT NULL, actor TEXT NOT NULL);
INSERT INTO reply_policy_actors_backup(scope,room,target_seq,list_kind,actor) SELECT scope,room,target_seq,list_kind,actor FROM reply_policy_actors;
CREATE TABLE reply_policies_v4_new(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL CHECK((scope = 'room' AND target_seq = 0) OR (scope IN ('thread','message') AND target_seq > 0)), mode TEXT NOT NULL CHECK(mode IN ('all','allowlist','none')), require_mode TEXT NOT NULL DEFAULT 'none' CHECK(require_mode IN ('none','all','explicit')), deadline_secs INTEGER NOT NULL DEFAULT 259200 CHECK(deadline_secs BETWEEN 10 AND 259200), max_retries INTEGER NOT NULL DEFAULT 2 CHECK(max_retries BETWEEN 1 AND 3), updated_by TEXT NOT NULL REFERENCES actors, updated_at INTEGER NOT NULL, PRIMARY KEY(scope,room,target_seq));
INSERT INTO reply_policies_v4_new(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at) SELECT scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at FROM reply_policies;
DROP TABLE reply_policy_actors;
DROP TABLE reply_policies;
ALTER TABLE reply_policies_v4_new RENAME TO reply_policies;
CREATE INDEX IF NOT EXISTS reply_policies_room ON reply_policies(room,scope,target_seq);
CREATE TABLE reply_policy_actors(scope TEXT NOT NULL CHECK(scope IN ('room','thread','message')), room TEXT NOT NULL REFERENCES rooms, target_seq INTEGER NOT NULL, list_kind TEXT NOT NULL CHECK(list_kind IN ('responder','required')), actor TEXT NOT NULL REFERENCES actors, PRIMARY KEY(scope,room,target_seq,list_kind,actor), FOREIGN KEY(scope,room,target_seq) REFERENCES reply_policies(scope,room,target_seq) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS reply_policy_actors_actor ON reply_policy_actors(actor,room);
INSERT INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) SELECT scope,room,target_seq,list_kind,actor FROM reply_policy_actors_backup;
DROP TABLE reply_policy_actors_backup;
";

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

fn add_column_if_missing(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<bool> {
    let exists: bool = tx
        .prepare(&format!(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name=?1)"
        ))?
        .query_row([column], |r| r.get(0))?;
    if !exists {
        tx.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
            [],
        )?;
        return Ok(true);
    }
    Ok(false)
}

fn backfill_permits_required(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    let has_required_turns: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='required_turns')",
        [],
        |r| r.get(0),
    )?;
    if has_required_turns {
        tx.execute(BACKFILL_PERMITS_REQUIRED_SQL, [])?;
    }
    Ok(())
}

fn reply_policies_needs_deadline_upgrade(conn: &Connection) -> Result<bool> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='reply_policies'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(sql.is_some_and(|ddl| !ddl.contains("259200")))
}

fn upgrade_reply_policies_deadline_check(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute_batch(MIGRATION_V4_REBUILD_REPLY_POLICIES)?;
    let mut fk_stmt = tx.prepare("PRAGMA foreign_key_check")?;
    ensure!(
        !fk_stmt.exists([])?,
        "foreign key violation detected after upgrading reply_policies"
    );
    Ok(())
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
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

/// Validates message link metadata: single-line `https://` URL without embedded credentials or backslashes.
#[must_use]
pub fn valid_https_link(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || url.len() > 1024
        || url.contains(char::is_whitespace)
        || url.chars().any(char::is_control)
    {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty() && !authority.contains('@') && !rest.contains('\\')
}
fn valid_hash(s: &str) -> Result<()> {
    ensure!(
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "expected a lowercase SHA-256 fingerprint"
    );
    Ok(())
}

fn configure_connection(db: &Connection) -> Result<()> {
    db.busy_timeout(BUSY_TIMEOUT)?;
    db.set_prepared_statement_cache_capacity(STATEMENT_CACHE_CAPACITY);
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.pragma_update(None, "temp_store", "MEMORY")?;
    db.pragma_update(None, "cache_size", PAGE_CACHE_KIB)?;
    Ok(())
}

fn ensure_indexes(db: &mut Connection) -> Result<()> {
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    ensure!(
        version <= SCHEMA_VERSION,
        "database schema version {version} is newer than supported version {SCHEMA_VERSION}; upgrade horon-network"
    );
    if version == SCHEMA_VERSION {
        let has_required: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('permits') WHERE name='required')",
            [],
            |r| r.get(0),
        )?;
        let needs_reply_policies_upgrade = reply_policies_needs_deadline_upgrade(db)?;
        if has_required && !needs_reply_policies_upgrade {
            return Ok(());
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if add_column_if_missing(
            &tx,
            "permits",
            "required",
            "INTEGER NOT NULL DEFAULT 0 CHECK(required IN (0, 1))",
        )? {
            backfill_permits_required(&tx)?;
        }
        if reply_policies_needs_deadline_upgrade(&tx)? {
            upgrade_reply_policies_deadline_check(&tx)?;
        }
        tx.commit()?;
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    ensure!(
        version <= SCHEMA_VERSION,
        "database schema version {version} is newer than supported version {SCHEMA_VERSION}; upgrade horon-network"
    );
    if version < 1 {
        tx.execute_batch(INDEXES_V1)?;
    }
    if version < 2 {
        tx.execute_batch(INDEXES_V2)?;
    }
    if version < 3 {
        add_column_if_missing(&tx, "actors", "public_key", "BLOB")?;
        add_column_if_missing(&tx, "rooms", "e2ee", "INTEGER NOT NULL DEFAULT 0")?;
        tx.execute_batch(MIGRATION_V3_TABLE)?;
    }
    if version < 4 {
        tx.execute_batch(MIGRATION_V4_TABLES)?;
        if reply_policies_needs_deadline_upgrade(&tx)? {
            upgrade_reply_policies_deadline_check(&tx)?;
        }
        let has_attempt: bool = tx
            .prepare(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('permits') WHERE name='attempt')",
            )?
            .query_row([], |r| r.get(0))?;
        if !has_attempt {
            tx.execute_batch(MIGRATION_V4_REBUILD_PERMITS)?;
        } else {
            if add_column_if_missing(
                &tx,
                "permits",
                "required",
                "INTEGER NOT NULL DEFAULT 0 CHECK(required IN (0, 1))",
            )? {
                backfill_permits_required(&tx)?;
            }
            tx.execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS permits_open_unique ON permits(actor,parent,kind) WHERE status = 'open';",
            )?;
        }
        tx.execute_batch("PRAGMA user_version = 4;")?;
    }
    tx.commit()?;
    Ok(())
}

/// The server has not accepted this command and a fresh wire attempt may succeed.
#[derive(Debug)]
pub struct Deferred(&'static str);
impl std::fmt::Display for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Deferred {}
pub struct Store {
    db: Connection,
    key: Zeroizing<[u8; 32]>,
    last_replay_prune: i64,
}
impl Store {
    /// Bootstrap once with a verified administrator fingerprint. Reopening never replaces it.
    pub fn init(path: &Path, key: [u8; 32], admin: &str) -> Result<Self> {
        let key = Zeroizing::new(key);
        valid_hash(admin)?;
        let mut db = Connection::open(path)?;
        configure_connection(&db)?;
        let has_meta: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta')",
            [],
            |r| r.get(0),
        )?;
        if !has_meta {
            db.execute_batch(include_str!("schema.sql"))?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT OR IGNORE INTO actors(id,fingerprint,human,capability) VALUES ('admin',?1,1,'admin')",
                [admin],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO meta VALUES('check',?1)",
                [seal(&key, b"store", b"horon-v1")?],
            )?;
            tx.commit()?;
        }
        Self::checked(db, key)
    }
    pub fn load(path: &Path, key: [u8; 32]) -> Result<Self> {
        let key = Zeroizing::new(key);
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure_connection(&db)?;
        Self::checked(db, key)
    }
    /// Reads `PRAGMA user_version` without modifying or migrating the database file.
    /// Returns `Ok(None)` when `path` does not exist yet.
    pub fn db_schema_version(path: &Path) -> Result<Option<u32>> {
        if !path.exists() {
            return Ok(None);
        }
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(BUSY_TIMEOUT)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let version = u32::try_from(version)
            .with_context(|| format!("invalid database schema version: {version}"))?;
        Ok(Some(version))
    }
    fn checked(mut db: Connection, key: Zeroizing<[u8; 32]>) -> Result<Self> {
        let data: Vec<u8> = db.query_row("SELECT value FROM meta WHERE name='check'", [], |r| {
            r.get(0)
        })?;
        ensure!(
            open(&key, b"store", &data)? == b"horon-v1",
            "wrong store key"
        );
        ensure_indexes(&mut db)?;
        Ok(Self {
            db,
            key,
            last_replay_prune: i64::MIN,
        })
    }
    pub fn backup(&self, to: &Path) -> Result<()> {
        ensure!(!to.exists(), "backup already exists");
        self.db.backup(
            rusqlite::MAIN_DB,
            to,
            None::<fn(rusqlite::backup::Progress)>,
        )?;
        Ok(())
    }
    /// Recover content offline, revoke outstanding work and require fresh membership checks.
    /// The operator must also change the pinned relay key before exposing the recovered file.
    pub fn quarantine(&mut self, admin: &str) -> Result<()> {
        valid_hash(admin)?;
        let tx = self.db.transaction()?;
        let check: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(check == "ok", "invalid backup");
        tx.execute_batch("UPDATE threads SET stopped='restored: human review required'; UPDATE permits SET status='revoked'; UPDATE required_tasks SET closed_reason='restored: human review required' WHERE completed_at IS NULL AND closed_reason IS NULL; UPDATE required_turns SET status='failed', last_error='restored: human review required' WHERE status='claimed'; DELETE FROM installed; DELETE FROM room_keys; UPDATE rooms SET epoch=epoch+1 WHERE e2ee=1; UPDATE actors SET status='offline'; UPDATE actors SET fingerprint='revoked:'||id, public_key=NULL WHERE id!='admin';")?;
        tx.execute(
            "UPDATE actors SET fingerprint=?1, public_key=NULL WHERE id='admin'",
            [admin],
        )?;
        tx.execute(
            "INSERT INTO audit(stamp,actor,action,outcome) VALUES(?1,'admin','restore','quarantined')",
            [now()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn apply(&mut self, fingerprint: &str, req: Request, at: i64) -> Result<Value> {
        self.apply_inner(fingerprint, None, req, at)
    }

    /// Applies an authenticated request and persists the verified sender [`Public`] key
    /// so peers in E2EE rooms can wrap epoch keys directly to this participant.
    pub fn apply_with_public(&mut self, public: &Public, req: Request, at: i64) -> Result<Value> {
        self.apply_inner(&public.fingerprint(), Some(public), req, at)
    }

    fn apply_inner(
        &mut self,
        fingerprint: &str,
        public: Option<&Public>,
        req: Request,
        at: i64,
    ) -> Result<Value> {
        valid_id(&req.actor)?;
        valid_hash(&req.nonce)?;
        ensure!(
            at.abs_diff(req.time) <= 90,
            Deferred("clock outside the 90 second window")
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let actor = req.actor.as_str();
        let (human, current_status, seen, has_pub): (bool, String, i64, bool) = tx
            .prepare_cached(
                "SELECT human, status, seen, public_key IS NOT NULL FROM actors WHERE id=?1 AND fingerprint=?2",
            )?
            .query_row(params![actor, fingerprint], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?
            .context("identity rejected")?;
        if !has_pub && let Some(pub_key) = public {
            let encoded = serde_json::to_vec(pub_key)?;
            tx.prepare_cached("UPDATE actors SET public_key=?1 WHERE id=?2")?
                .execute(params![encoded, actor])?;
        }
        let pruned_replay = at > self.last_replay_prune;
        if pruned_replay {
            tx.prepare_cached("DELETE FROM replay WHERE stamp < ?1")?
                .execute([at - REPLAY_RETENTION_SECS])?;
        }
        ensure!(
            tx.prepare_cached("INSERT OR IGNORE INTO replay VALUES(?1,?2)")?
                .execute(params![req.nonce, req.time.max(at)])?
                == 1,
            "replayed request"
        );
        let rate: i64 = tx
            .prepare_cached("SELECT count(*) FROM audit WHERE actor=?1 AND stamp>?2")?
            .query_row(params![actor, at - 60], |r| r.get(0))?;
        ensure!(
            rate < 240,
            Deferred("request rate exceeded, wait one minute")
        );
        if seen < at || current_status == "offline" {
            tx.prepare_cached(
                "UPDATE actors SET seen=?1, status=CASE WHEN status='offline' THEN 'online' ELSE status END WHERE id=?2",
            )?
            .execute(params![at, actor])?;
        }
        let op_name = req.action.op_name();
        let read_only = req.action.is_read_only();
        let ctx = ContextTx {
            db: &tx,
            actor,
            human,
            at,
            key: &self.key,
        };
        let result = if read_only {
            ctx.dispatch(req.action)
        } else {
            tx.execute_batch("SAVEPOINT operation")?;
            let out = ctx.dispatch(req.action);
            if out.is_err() {
                tx.execute_batch("ROLLBACK TO operation")?;
            }
            tx.execute_batch("RELEASE operation")?;
            out
        };
        let outcome = match &result {
            Ok(v) if v.get("error").is_some() => "escalated",
            Ok(_) => "ok",
            Err(_) => "denied",
        };
        tx.prepare_cached("INSERT INTO audit(stamp,actor,action,outcome) VALUES(?1,?2,?3,?4)")?
            .execute(params![at, actor, op_name, outcome])?;
        tx.commit()?;
        if pruned_replay {
            self.last_replay_prune = at;
        }
        result
    }
}
struct ContextTx<'a> {
    db: &'a Connection,
    actor: &'a str,
    human: bool,
    at: i64,
    key: &'a [u8; 32],
}
impl ContextTx<'_> {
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
        let role: Option<String> = self
            .db
            .prepare_cached("SELECT role FROM members WHERE actor=?1 AND room=?2")?
            .query_row(params![self.actor, room], |r| r.get(0))
            .optional()?;
        ensure!(
            matches!(role.as_deref(), Some("writer"))
                || (!write && role.as_deref() == Some("reader")),
            "room permission denied"
        );
        Ok(())
    }
    fn owner(&self, room: &str) -> Result<()> {
        self.person()?;
        ensure!(
            self.db
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?1 AND owner=?2)")?
                .query_row(params![room, self.actor], |r| r.get::<_, bool>(0))?,
            "room owner required"
        );
        Ok(())
    }
    fn blocked(&self, peer: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM filters WHERE mode='block' AND ((actor=?1 AND peer=?2) OR (peer=?1 AND actor=?2)))",
            )?
            .query_row(params![self.actor, peer], |r| r.get(0))?)
    }
    fn dispatch(&self, action: Action) -> Result<Value> {
        use Action::*;
        let db = self.db;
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
                db.prepare_cached(
                    "INSERT INTO actors(id,fingerprint,human,capability) VALUES(?1,?2,?3,?4)",
                )?
                .execute(params![id, fingerprint, human, capability])
                .context("name or key already registered")?;
            }
            Rekey { id, fingerprint } => {
                self.admin()?;
                valid_id(&id)?;
                valid_hash(&fingerprint)?;
                ensure!(
                    db.prepare_cached(
                        "UPDATE actors SET fingerprint=?1, public_key=NULL WHERE id=?2",
                    )?
                    .execute(params![fingerprint, id])
                    .context("fingerprint already registered")?
                        == 1,
                    "unknown identity"
                );
                db.prepare_cached(
                    "UPDATE permits SET status='expired' WHERE actor=?1 AND status='open' AND stamp<=?2",
                )?
                .execute(params![&id, self.at - policy::PERMIT_LEASE_SECS])?;
                db.prepare_cached(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                )?
                .execute([&id])?;
                self.reconcile_revoked_required_turns(Some(&id), None)?;
                db.prepare_cached(
                    "DELETE FROM room_keys WHERE recipient=?1 OR room IN (SELECT id FROM rooms WHERE owner=?1)",
                )?
                .execute([&id])?;
                db.prepare_cached(
                    "UPDATE rooms SET epoch=epoch+1 WHERE id IN (SELECT room FROM members WHERE actor=?1 AND role!='invited')",
                )?
                .execute([id])?;
            }
            Revoke { id } => {
                self.admin()?;
                valid_id(&id)?;
                ensure!(id != "admin", "cannot revoke the administrator account");
                let revoked_fp = format!("revoked:{id}:{}", hex::encode(&random_key()[..16]));
                ensure!(
                    db.prepare_cached(
                        "UPDATE actors SET fingerprint=?1, public_key=NULL, status='offline' WHERE id=?2",
                    )?
                    .execute(params![revoked_fp, id])?
                        == 1,
                    "unknown identity"
                );
                let rooms_rotated = db
                    .prepare_cached(
                        "UPDATE rooms SET epoch=epoch+1 WHERE id IN (SELECT room FROM members WHERE actor=?1 AND role!='invited')",
                    )?
                    .execute([&id])?;
                db.prepare_cached("DELETE FROM members WHERE actor=?1")?
                    .execute([&id])?;
                db.prepare_cached("DELETE FROM filters WHERE actor=?1")?
                    .execute([&id])?;
                db.prepare_cached("DELETE FROM room_keys WHERE recipient=?1 OR sender=?1")?
                    .execute([&id])?;
                db.prepare_cached("DELETE FROM installed WHERE actor=?1")?
                    .execute([&id])?;
                db.prepare_cached(
                    "UPDATE permits SET status='expired' WHERE actor=?1 AND status='open' AND stamp<=?2",
                )?
                .execute(params![&id, self.at - policy::PERMIT_LEASE_SECS])?;
                self.reconcile_expired_required_turns(Some(&id), None)?;
                db.prepare_cached(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                )?
                .execute([&id])?;
                db.prepare_cached("DELETE FROM reply_policy_actors WHERE actor=?1")?
                    .execute([&id])?;
                self.normalize_empty_reply_policies(None)?;
                db.prepare_cached(
                    "UPDATE required_turns SET status='failed', last_error='actor removed or revoked' \
                     WHERE actor=?1 AND status IN ('pending','claimed') \
                       AND target_seq IN (\
                         SELECT tk.target_seq FROM required_tasks tk \
                         JOIN threads th ON th.root = tk.root \
                         WHERE tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                           AND tk.deadline > ?2 AND NOT (th.auto = 1 AND th.expires <= ?2)\
                       )",
                )?
                .execute(params![id, self.at])?;
                return Ok(json!({"revoked": id, "rooms_rotated": rooms_rotated}));
            }
            Agents { query } => {
                let query = query.unwrap_or_default();
                ensure!(query.len() <= MAX_QUERY_BYTES, "query too long");
                let mut q = db.prepare_cached(
                    "SELECT id, fingerprint, human, capability, CASE WHEN seen<?1 THEN 'offline' ELSE status END FROM actors WHERE instr(id,?2)>0 OR instr(capability,?2)>0 ORDER BY id LIMIT 500",
                )?;
                let rows = q
                    .query_map(params![self.at - 90, query], |r| {
                        let fp: String = r.get(1)?;
                        let revoked = fp.starts_with("revoked:");
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "fingerprint": fp,
                            "human": r.get::<_, bool>(2)?,
                            "capability": r.get::<_, String>(3)?,
                            "status": r.get::<_, String>(4)?,
                            "revoked": revoked
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                return Ok(json!(rows));
            }
            Presence { status } => {
                ensure!(
                    matches!(status.as_str(), "offline" | "online" | "busy" | "away"),
                    "choose online, busy, away or offline"
                );
                db.prepare_cached("UPDATE actors SET status=?1 WHERE id=?2")?
                    .execute(params![status, me])?;
            }
            Rooms => {
                let mut q = db.prepare_cached(
                    "SELECT room, role, direct, e2ee FROM members JOIN rooms ON room=id WHERE actor=?1 ORDER BY room",
                )?;
                let rows = q
                    .query_map([me], |r| {
                        Ok(json!({
                            "room": r.get::<_, String>(0)?,
                            "role": r.get::<_, String>(1)?,
                            "direct": r.get::<_, bool>(2)?,
                            "e2ee": r.get::<_, bool>(3)?
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                return Ok(json!(rows));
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
                db.prepare_cached("INSERT INTO rooms(id,owner,direct,e2ee) VALUES(?1,?2,0,?3)")?
                    .execute(params![room, me, e2ee])?;
                db.prepare_cached("INSERT INTO members VALUES(?1,?2,'writer')")?
                    .execute(params![room, me])?;
                if responders.is_some()
                    || require_all
                    || deadline.is_some()
                    || max_retries.is_some()
                {
                    self.create_room_policy(&room, responders, require_all, deadline, max_retries)?;
                }
            }
            Dm { peer, e2ee } => {
                self.person()?;
                valid_id(&peer)?;
                ensure!(peer != me && !self.blocked(&peer)?, "DM unavailable");
                let peer_active: Option<bool> = db
                    .prepare_cached(
                        "SELECT fingerprint NOT LIKE 'revoked:%' FROM actors WHERE id=?1",
                    )?
                    .query_row([&peer], |r| r.get(0))
                    .optional()?;
                ensure!(peer_active == Some(true), "identity not found or revoked");
                let mut pair = [me, peer.as_str()];
                pair.sort();
                let room = format!("dm:{}:{}", pair[0], pair[1]);
                let existing_e2ee: Option<bool> = db
                    .prepare_cached("SELECT e2ee FROM rooms WHERE id=?1")?
                    .query_row([&room], |r| r.get(0))
                    .optional()?;
                let effective_e2ee = match existing_e2ee {
                    Some(false) if e2ee => bail!("direct message room already exists without E2EE"),
                    Some(existing) => existing,
                    None => {
                        db.prepare_cached(
                            "INSERT INTO rooms(id,owner,direct,e2ee) VALUES(?1,?2,1,?3)",
                        )?
                        .execute(params![room, me, e2ee])?;
                        e2ee
                    }
                };
                let mut add =
                    db.prepare_cached("INSERT OR IGNORE INTO members VALUES(?1,?2,'writer')")?;
                for who in pair {
                    add.execute(params![room, who])?;
                }
                return Ok(json!({"room": room, "e2ee": effective_e2ee}));
            }
            Invite { room, peer } => {
                self.owner(&room)?;
                valid_id(&peer)?;
                ensure!(
                    !self.blocked(&peer)? && !room.contains(':'),
                    "invitation denied"
                );
                let peer_active: Option<bool> = db
                    .prepare_cached(
                        "SELECT fingerprint NOT LIKE 'revoked:%' FROM actors WHERE id=?1",
                    )?
                    .query_row([&peer], |r| r.get(0))
                    .optional()?;
                ensure!(peer_active == Some(true), "identity not found or revoked");
                db.prepare_cached("INSERT INTO members VALUES(?1,?2,'invited')")?
                    .execute(params![room, peer])?;
            }
            Join { room } => {
                ensure!(
                    db.prepare_cached(
                        "UPDATE members SET role='writer' WHERE room=?1 AND actor=?2 AND role='invited' AND NOT EXISTS(SELECT 1 FROM rooms JOIN filters ON (actor=owner AND peer=?2 OR peer=owner AND actor=?2) WHERE id=?1 AND mode='block')",
                    )?
                    .execute(params![room, me])?
                        == 1,
                    "invitation required"
                );
            }
            Role { room, peer, role } => {
                self.owner(&room)?;
                valid_id(&peer)?;
                ensure!(peer != me && !room.contains(':'), "fixed membership");
                let rotate_epoch = match role.as_str() {
                    "remove" => {
                        let prior: String = db
                            .prepare_cached(
                                "DELETE FROM members WHERE room=?1 AND actor=?2 RETURNING role",
                            )?
                            .query_row(params![room, peer], |r| r.get(0))
                            .optional()?
                            .context("no such member")?;
                        db.prepare_cached("DELETE FROM room_keys WHERE room=?1 AND recipient=?2")?
                            .execute(params![room, peer])?;
                        prior != "invited"
                    }
                    "reader" | "writer" => {
                        let prior: String = db
                            .prepare_cached(
                                "SELECT role FROM members WHERE room=?1 AND actor=?2 AND role!='invited'",
                            )?
                            .query_row(params![room, peer], |r| r.get(0))
                            .optional()?
                            .context("no such member")?;
                        if prior == role {
                            false
                        } else {
                            db.prepare_cached(
                                "UPDATE members SET role=?3 WHERE room=?1 AND actor=?2",
                            )?
                            .execute(params![room, peer, role])?;
                            true
                        }
                    }
                    _ => bail!("choose reader, writer or remove"),
                };
                if rotate_epoch {
                    db.prepare_cached("UPDATE rooms SET epoch=epoch+1 WHERE id=?1")?
                        .execute([&room])?;
                }
                db.prepare_cached(
                    "UPDATE permits SET status='expired' WHERE actor=?1 AND status='open' AND stamp<=?3 AND root IN (SELECT seq FROM messages WHERE room=?2)",
                )?
                .execute(params![peer, room, self.at - policy::PERMIT_LEASE_SECS])?;
                if matches!(role.as_str(), "remove" | "reader") {
                    self.reconcile_expired_required_turns(Some(&peer), Some(&room))?;
                    db.prepare_cached(
                        "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open' AND root IN (SELECT seq FROM messages WHERE room=?2)",
                    )?
                    .execute(params![peer, room])?;
                    db.prepare_cached(
                        "DELETE FROM reply_policy_actors WHERE room=?1 AND actor=?2",
                    )?
                    .execute(params![room, peer])?;
                    self.normalize_empty_reply_policies(Some(&room))?;
                    db.prepare_cached(
                        "UPDATE required_turns SET status='failed', last_error='actor removed or revoked' \
                         WHERE actor=?1 AND status IN ('pending','claimed') \
                           AND target_seq IN (\
                             SELECT tk.target_seq FROM required_tasks tk \
                             JOIN threads th ON th.root = tk.root \
                             WHERE tk.room=?2 AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                               AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3)\
                           )",
                    )?
                    .execute(params![peer, room, self.at])?;
                } else {
                    db.prepare_cached(
                        "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open' AND root IN (SELECT seq FROM messages WHERE room=?2)",
                    )?
                    .execute(params![peer, room])?;
                    self.reconcile_revoked_required_turns(Some(&peer), Some(&room))?;
                }
            }
            Filter { peer, mode } => {
                valid_id(&peer)?;
                ensure!(
                    matches!(mode.as_str(), "mute" | "block" | "allow") && peer != me,
                    "choose a different peer and mute, block or allow"
                );
                db.prepare_cached("INSERT OR REPLACE INTO filters VALUES(?1,?2,?3)")?
                    .execute(params![me, peer, mode])?;
            }
            Status { room } => return self.status(room.as_deref()),
            Metrics => {
                self.admin()?;
                let (messages, requests, denied, stopped, reserved): (i64, i64, i64, i64, i64) = db
                    .prepare_cached(
                        "SELECT \
                            (SELECT count(*) FROM messages), \
                            (SELECT count(*) FROM audit), \
                            (SELECT count(*) FROM audit WHERE outcome='denied'), \
                            (SELECT count(*) FROM threads WHERE stopped IS NOT NULL), \
                            (SELECT count(*) FROM permits)",
                    )?
                    .query_row([], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                    })?;
                return Ok(json!({
                    "messages": messages,
                    "requests": requests,
                    "denied": denied,
                    "stopped": stopped,
                    "reserved": reserved
                }));
            }
            Logs => {
                self.admin()?;
                let mut q = db.prepare_cached(
                    "SELECT stamp,actor,action,outcome FROM audit ORDER BY seq DESC LIMIT 100",
                )?;
                let rows = q
                    .query_map([], |r| {
                        Ok(json!({
                            "time": r.get::<_, i64>(0)?,
                            "actor": r.get::<_, String>(1)?,
                            "action": r.get::<_, String>(2)?,
                            "result": r.get::<_, String>(3)?
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                return Ok(json!(rows));
            }
            Keys { room } => {
                self.member(&room, false)?;
                let (owner, owner_fp, epoch, e2ee): (String, String, i64, bool) = db
                    .prepare_cached(
                        "SELECT r.owner, a.fingerprint, r.epoch, r.e2ee FROM rooms r JOIN actors a ON a.id=r.owner WHERE r.id=?1",
                    )?
                    .query_row([&room], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
                if !e2ee {
                    return Ok(json!({
                        "room": room,
                        "owner": owner,
                        "owner_fingerprint": owner_fp,
                        "e2ee": false,
                        "epoch": epoch,
                        "members": [],
                        "wrapped_keys": []
                    }));
                }
                let mut mq = db.prepare_cached(
                    "SELECT m.actor, a.fingerprint, m.role, a.public_key, EXISTS(SELECT 1 FROM room_keys rk WHERE rk.room=m.room AND rk.epoch=?2 AND rk.recipient=m.actor) \
                     FROM members m JOIN actors a ON a.id=m.actor WHERE m.room=?1 ORDER BY m.actor",
                )?;
                let mut members = Vec::new();
                for row in mq.query_map(params![room, epoch], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<Vec<u8>>>(3)?,
                        r.get::<_, bool>(4)?,
                    ))
                })? {
                    let (id, fp, role, raw_pub, has_current_key) = row?;
                    let public = raw_pub
                        .map(|b| serde_json::from_slice::<Value>(&b))
                        .transpose()?;
                    members.push(json!({
                        "id": id,
                        "fingerprint": fp,
                        "role": role,
                        "public": public,
                        "has_current_key": has_current_key
                    }));
                }
                let mut kq = db.prepare_cached(
                    "SELECT rk.epoch, rk.sender, a.fingerprint, rk.wrapped FROM room_keys rk JOIN actors a ON a.id=rk.sender WHERE rk.room=?1 AND rk.recipient=?2 ORDER BY rk.epoch",
                )?;
                let mut wrapped_keys = Vec::new();
                for row in kq.query_map(params![room, me], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                })? {
                    let (k_epoch, sender, sender_fp, blob) = row?;
                    let wrapped: Value = serde_json::from_slice(&blob)?;
                    wrapped_keys.push(json!({
                        "epoch": k_epoch,
                        "sender": sender,
                        "sender_fingerprint": sender_fp,
                        "wrapped": wrapped
                    }));
                }
                return Ok(json!({
                    "room": room,
                    "owner": owner,
                    "owner_fingerprint": owner_fp,
                    "e2ee": e2ee,
                    "epoch": epoch,
                    "members": members,
                    "wrapped_keys": wrapped_keys
                }));
            }
            PublishKey {
                room,
                epoch,
                recipient,
                wrapped,
            } => {
                self.owner(&room)?;
                valid_id(&recipient)?;
                let (room_epoch, e2ee): (i64, bool) = db
                    .prepare_cached("SELECT epoch, e2ee FROM rooms WHERE id=?1")?
                    .query_row([&room], |r| Ok((r.get(0)?, r.get(1)?)))?;
                ensure!(e2ee, "room is not E2EE enabled");
                ensure!((1..=room_epoch).contains(&epoch), "invalid room key epoch");
                let active_member: bool = db
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM members WHERE room=?1 AND actor=?2 AND role!='invited')",
                    )?
                    .query_row(params![room, recipient], |r| r.get(0))?;
                ensure!(active_member, "recipient must be a joined room member");
                if recipient != me {
                    let owner_persisted: bool = db
                        .prepare_cached(
                            "SELECT EXISTS(SELECT 1 FROM room_keys WHERE room=?1 AND epoch=?2 AND recipient=?3)",
                        )?
                        .query_row(params![room, epoch, me], |r| r.get(0))?;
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
                db.prepare_cached(
                    "INSERT OR REPLACE INTO room_keys(room,epoch,recipient,sender,wrapped) VALUES(?1,?2,?3,?4,?5)",
                )?
                .execute(params![room, epoch, recipient, me, bytes])?;
                return Ok(json!({"room": room, "epoch": epoch, "recipient": recipient}));
            }
            Shutdown => {
                self.admin()?;
                return Ok(json!({"shutting_down": true}));
            }
            Share { .. }
            | Skills { .. }
            | Fetch { .. }
            | InstallSkill { .. }
            | RevokeSkill { .. }
            | RunSkill { .. } => return self.skills(action),
            Approve { .. }
            | Stop { .. }
            | Handoff { .. }
            | Claim { .. }
            | Finish { .. }
            | SetPolicy { .. }
            | ClearPolicy { .. }
            | Policy { .. }
            | PolicyAudit { .. }
            | RequiredStatus { .. }
            | RetryRequired { .. } => {
                return self.policy(action);
            }
            other => return self.chat(other),
        }
        Ok(json!({"ok": true}))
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
}
