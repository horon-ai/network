//! Authenticated relay state. All decisions about an action run under a single SQLite writer lock.
mod action;
mod chat;
mod policy;
mod skills;
pub use action::{Action, Request};
use anyhow::{Context, Result, bail, ensure};
use horon_network_crypto::{derive, open, seal};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SCHEMA_VERSION: i64 = 2;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const STATEMENT_CACHE_CAPACITY: usize = 64;
const PAGE_CACHE_KIB: i64 = -16_000;
const REPLAY_RETENTION_SECS: i64 = 300;
const MAX_QUERY_BYTES: usize = 256;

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
    if version >= SCHEMA_VERSION {
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version < 1 {
        tx.execute_batch(INDEXES_V1)?;
    }
    if version < 2 {
        tx.execute_batch(INDEXES_V2)?;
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
        Self::checked(db, key)
    }
    pub fn load(path: &Path, key: [u8; 32]) -> Result<Self> {
        let key = Zeroizing::new(key);
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure_connection(&db)?;
        Self::checked(db, key)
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
        tx.execute_batch("UPDATE threads SET stopped='restored: human review required'; UPDATE permits SET status='revoked'; DELETE FROM installed; UPDATE actors SET fingerprint='revoked:'||id WHERE id!='admin';")?;
        tx.execute("UPDATE actors SET fingerprint=?1 WHERE id='admin'", [admin])?;
        tx.execute(
            "INSERT INTO audit(stamp,actor,action,outcome) VALUES(?1,'admin','restore','quarantined')",
            [now()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn apply(&mut self, fingerprint: &str, req: Request, at: i64) -> Result<Value> {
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
        let (human, current_status, seen): (bool, String, i64) = tx
            .prepare_cached(
                "SELECT human, status, seen FROM actors WHERE id=?1 AND fingerprint=?2",
            )?
            .query_row(params![actor, fingerprint], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .context("identity rejected")?;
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
                valid_hash(&fingerprint)?;
                ensure!(
                    db.prepare_cached("UPDATE actors SET fingerprint=?1 WHERE id=?2")?
                        .execute(params![fingerprint, id])?
                        == 1,
                    "unknown identity"
                );
                db.prepare_cached(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open'",
                )?
                .execute([&id])?;
                db.prepare_cached(
                    "UPDATE rooms SET epoch=epoch+1 WHERE id IN (SELECT room FROM members WHERE actor=?1)",
                )?
                .execute([id])?;
            }
            Agents { query } => {
                let query = query.unwrap_or_default();
                ensure!(query.len() <= MAX_QUERY_BYTES, "query too long");
                let mut q = db.prepare_cached(
                    "SELECT id, fingerprint, human, capability, CASE WHEN seen<?1 THEN 'offline' ELSE status END FROM actors WHERE instr(id,?2)>0 OR instr(capability,?2)>0 ORDER BY id LIMIT 500",
                )?;
                let rows = q
                    .query_map(params![self.at - 90, query], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "fingerprint": r.get::<_, String>(1)?,
                            "human": r.get::<_, bool>(2)?,
                            "capability": r.get::<_, String>(3)?,
                            "status": r.get::<_, String>(4)?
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
                    "SELECT room, role, direct FROM members JOIN rooms ON room=id WHERE actor=?1 ORDER BY room",
                )?;
                let rows = q
                    .query_map([me], |r| {
                        Ok(json!({
                            "room": r.get::<_, String>(0)?,
                            "role": r.get::<_, String>(1)?,
                            "direct": r.get::<_, bool>(2)?
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                return Ok(json!(rows));
            }
            Create { room } => {
                self.person()?;
                valid_id(&room)?;
                db.prepare_cached("INSERT INTO rooms(id,owner,direct) VALUES(?1,?2,0)")?
                    .execute(params![room, me])?;
                db.prepare_cached("INSERT INTO members VALUES(?1,?2,'writer')")?
                    .execute(params![room, me])?;
            }
            Dm { peer } => {
                self.person()?;
                valid_id(&peer)?;
                ensure!(peer != me && !self.blocked(&peer)?, "DM unavailable");
                let mut pair = [me, peer.as_str()];
                pair.sort();
                let room = format!("dm:{}:{}", pair[0], pair[1]);
                db.prepare_cached("INSERT OR IGNORE INTO rooms(id,owner,direct) VALUES(?1,?2,1)")?
                    .execute(params![room, me])?;
                let mut add =
                    db.prepare_cached("INSERT OR IGNORE INTO members VALUES(?1,?2,'writer')")?;
                for who in pair {
                    add.execute(params![room, who])?;
                }
                return Ok(json!({"room": room}));
            }
            Invite { room, peer } => {
                self.owner(&room)?;
                ensure!(
                    !self.blocked(&peer)? && !room.contains(':'),
                    "invitation denied"
                );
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
                ensure!(peer != me && !room.contains(':'), "fixed membership");
                let changed = match role.as_str() {
                    "remove" => db
                        .prepare_cached("DELETE FROM members WHERE room=?1 AND actor=?2")?
                        .execute(params![room, peer])?,
                    "reader" | "writer" => db
                        .prepare_cached(
                            "UPDATE members SET role=?3 WHERE room=?1 AND actor=?2 AND role!='invited'",
                        )?
                        .execute(params![room, peer, role])?,
                    _ => bail!("choose reader, writer or remove"),
                };
                ensure!(changed == 1, "no such member");
                db.prepare_cached("UPDATE rooms SET epoch=epoch+1 WHERE id=?1")?
                    .execute([&room])?;
                db.prepare_cached(
                    "UPDATE permits SET status='revoked' WHERE actor=?1 AND status='open' AND root IN (SELECT seq FROM messages WHERE room=?2)",
                )?
                .execute(params![peer, room])?;
            }
            Filter { peer, mode } => {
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
            Approve { .. } | Stop { .. } | Handoff { .. } | Claim { .. } | Finish { .. } => {
                return self.policy(action);
            }
            other => return self.chat(other),
        }
        Ok(json!({"ok": true}))
    }
    fn room_key(&self, room: &str, epoch: i64) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(derive(
            self.key,
            format!("horon/room/{room}/{epoch}").as_bytes(),
        ))
    }
}
