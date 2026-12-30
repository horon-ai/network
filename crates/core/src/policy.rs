use super::*;
use horon_network_crypto::random_key;
use std::collections::BTreeSet;

// Reserve before a process can run. The ledger is append-only with respect to costs:
// a failure, disconnect, or expired lease never refunds an invocation.
const CALL_TOKENS: i64 = 4096;
const CALL_MICROS: i64 = 10000;
pub(super) const PERMIT_LEASE_SECS: i64 = 120;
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

pub(super) struct SendPolicyOpts {
    pub(super) responders: Option<Vec<String>>,
    pub(super) require_all: bool,
    pub(super) require: Option<Vec<String>>,
    pub(super) no_require: bool,
    pub(super) deadline: Option<i64>,
    pub(super) max_retries: Option<i64>,
}

pub(super) struct PreparedSendPolicy {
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

impl ContextTx<'_> {
    pub(super) fn trip(&self, root: i64, reason: &str) -> Result<Value> {
        self.db
            .prepare_cached(
                "UPDATE permits SET status='expired' WHERE root=?1 AND status='open' AND stamp<=?2",
            )?
            .execute(params![root, self.at - PERMIT_LEASE_SECS])?;
        self.db
            .prepare_cached(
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
            )?
            .execute(params![root, self.at])?;
        self.db
            .prepare_cached(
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
            )?
            .execute(params![reason, root, self.at])?;
        self.db
            .prepare_cached("UPDATE permits SET status='revoked' WHERE root=?1 AND status='open'")?
            .execute([root])?;
        self.db
            .prepare_cached(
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
            )?
            .execute(params![reason, root, self.at])?;
        self.db
            .prepare_cached("UPDATE threads SET stopped=coalesce(stopped,?1) WHERE root=?2")?
            .execute(params![reason, root])?;
        Ok(json!({"error": reason, "root": root, "escalate": "human"}))
    }

    pub(super) fn root_of_unfiltered(&self, room: &str, parent: i64) -> Result<(i64, String)> {
        self.db
            .prepare_cached("SELECT root, actor FROM messages WHERE seq=?1 AND room=?2")?
            .query_row(params![parent, room], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .context("unknown parent in this room")
    }

    pub(super) fn root_of(&self, room: &str, parent: i64) -> Result<(i64, String)> {
        let pair = self.root_of_unfiltered(room, parent)?;
        ensure!(!self.blocked(&pair.1)?, "peer blocked");
        Ok(pair)
    }

    fn load_policy_actors(
        &self,
        scope: &str,
        room: &str,
        target_seq: i64,
        list_kind: &str,
    ) -> Result<Vec<String>> {
        let mut q = self.db.prepare_cached(
            "SELECT actor FROM reply_policy_actors WHERE scope=?1 AND room=?2 AND target_seq=?3 AND list_kind=?4 ORDER BY actor",
        )?;
        let rows = q
            .query_map(params![scope, room, target_seq, list_kind], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    fn load_stored_policy(
        &self,
        scope: &str,
        room: &str,
        target_seq: i64,
    ) -> Result<Option<StoredPolicy>> {
        let row: Option<(String, String, i64, i64, String, i64)> = self
            .db
            .prepare_cached(
                "SELECT mode, require_mode, deadline_secs, max_retries, updated_by, updated_at \
                 FROM reply_policies WHERE scope=?1 AND room=?2 AND target_seq=?3",
            )?
            .query_row(params![scope, room, target_seq], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .optional()?;
        let Some((mode, require_mode, deadline_secs, max_retries, updated_by, updated_at)) = row
        else {
            return Ok(None);
        };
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
            .prepare_cached("SELECT owner FROM rooms WHERE id=?1")?
            .query_row([room], |r| r.get(0))?)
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

    pub(super) fn ensure_responder_allowed(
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
        let info: Option<(bool, bool, Option<String>)> = self
            .db
            .prepare_cached(
                "SELECT a.human, a.fingerprint NOT LIKE 'revoked:%', m.role \
                 FROM actors a LEFT JOIN members m ON m.actor=a.id AND m.room=?1 \
                 WHERE a.id=?2",
            )?
            .query_row(params![room, actor], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((human, active, member_role)) = info else {
            bail!("{role_label} '{actor}' must be an active non-human agent");
        };
        ensure!(
            !human && active,
            "{role_label} '{actor}' must be an active non-human agent"
        );
        if require_room_writer {
            ensure!(
                member_role.as_deref() == Some("writer"),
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
        let mut q = self.db.prepare_cached(
            "SELECT m.actor FROM members m JOIN actors a ON a.id=m.actor \
             WHERE m.room=?1 AND m.role='writer' AND a.human=0 AND a.fingerprint NOT LIKE 'revoked:%' \
             ORDER BY m.actor",
        )?;
        let mut actors = Vec::new();
        for row in q.query_map([room], |r| r.get::<_, String>(0))? {
            let actor = row?;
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
        self.db
            .prepare_cached(
                "DELETE FROM reply_policy_actors WHERE scope=?1 AND room=?2 AND target_seq=?3",
            )?
            .execute(params![scope, room, target_seq])?;
        self.db
            .prepare_cached(
                "INSERT INTO reply_policies(scope,room,target_seq,mode,require_mode,deadline_secs,max_retries,updated_by,updated_at) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) \
                 ON CONFLICT(scope,room,target_seq) DO UPDATE SET \
                   mode=excluded.mode, require_mode=excluded.require_mode, \
                   deadline_secs=excluded.deadline_secs, max_retries=excluded.max_retries, \
                   updated_by=excluded.updated_by, updated_at=excluded.updated_at",
            )?
            .execute(params![
                scope,
                room,
                target_seq,
                spec.mode,
                spec.require_mode,
                spec.deadline_secs,
                spec.max_retries,
                self.actor,
                self.at
            ])?;
        let mut ins = self.db.prepare_cached(
            "INSERT INTO reply_policy_actors(scope,room,target_seq,list_kind,actor) VALUES(?1,?2,?3,?4,?5)",
        )?;
        for actor in &spec.responders {
            ins.execute(params![scope, room, target_seq, "responder", actor])?;
        }
        for actor in &spec.required {
            ins.execute(params![scope, room, target_seq, "required", actor])?;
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
        self.db
            .prepare_cached(
                "INSERT INTO policy_audit(stamp,room,scope,target_seq,actor,change,detail) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            )?
            .execute(params![
                self.at, room, scope, target_seq, self.actor, change, encoded
            ])?;
        Ok(())
    }

    pub(super) fn reconcile_revoked_required_turns(
        &self,
        actor: Option<&str>,
        room: Option<&str>,
    ) -> Result<()> {
        self.reconcile_required_turns_with_filter(actor, room, false)
    }

    pub(super) fn reconcile_expired_required_turns(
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
        self.db
            .prepare_cached(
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
            )?
            .execute(params![actor, room, self.at, i64::from(expired_only)])?;
        Ok(())
    }

    fn reconcile_non_revoked_closed_required_turns(&self, target_seq: i64) -> Result<()> {
        self.db
            .prepare_cached(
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
            )?
            .execute([target_seq])?;
        Ok(())
    }

    pub(super) fn normalize_empty_reply_policies(&self, room_filter: Option<&str>) -> Result<()> {
        self.db
            .prepare_cached(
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
            )?
            .execute([room_filter])?;
        self.db
            .prepare_cached(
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
            )?
            .execute([room_filter])?;
        self.db
            .prepare_cached(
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
            )?
            .execute([room_filter])?;
        Ok(())
    }

    fn message_hops(&self, seq: i64, limit: i64) -> Result<i64> {
        Ok(self
            .db
            .prepare_cached(
                "WITH RECURSIVE chain(seq,parent) AS (\
                    SELECT seq,parent FROM messages WHERE seq=?1 \
                    UNION ALL \
                    SELECT m.seq,m.parent FROM messages m JOIN chain c ON c.parent=m.seq LIMIT ?2\
                 ) SELECT count(*) FROM chain",
            )?
            .query_row(params![seq, limit], |r| r.get(0))?)
    }

    fn check_required_budget(&self, root: i64, min_needed_new_slots: i64) -> Result<()> {
        let (budget, auto, tokens, micros): (i64, bool, i64, i64) = self
            .db
            .prepare_cached("SELECT budget, auto, tokens, micros FROM threads WHERE root=?1")?
            .query_row([root], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        let spent: i64 = self
            .db
            .prepare_cached("SELECT count(*) FROM permits WHERE root=?1")?
            .query_row([root], |r| r.get(0))?;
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
        Ok(self
            .db
            .prepare_cached(
                "SELECT coalesce(sum(max(0, tk.max_retries - rt.attempts)), 0) \
                 FROM required_turns rt \
                 JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                 JOIN threads th ON th.root = tk.root \
                 WHERE tk.root=?1 AND tk.completed_at IS NULL AND tk.closed_reason IS NULL \
                   AND th.stopped IS NULL AND tk.deadline > ?2 AND NOT (th.auto = 1 AND th.expires <= ?2) \
                   AND rt.status IN ('pending','claimed')",
            )?
            .query_row(params![root, self.at], |r| r.get(0))?)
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
        let open_rows: Vec<(String, String, i64, i64, i64)> = match scope {
            "message" => {
                let mut q = self.db.prepare_cached(
                    "SELECT p.id, p.actor, p.root, p.parent, p.stamp FROM permits p \
                     JOIN messages m ON m.seq=p.root \
                     WHERE m.room=?1 AND p.parent=?2 AND p.status='open'",
                )?;
                q.query_map(params![room, target_seq], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            "thread" => {
                let mut q = self.db.prepare_cached(
                    "SELECT p.id, p.actor, p.root, p.parent, p.stamp FROM permits p \
                     JOIN messages m ON m.seq=p.root \
                     WHERE m.room=?1 AND p.root=?2 AND p.status='open'",
                )?;
                q.query_map(params![room, target_seq], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            _ => {
                let mut q = self.db.prepare_cached(
                    "SELECT p.id, p.actor, p.root, p.parent, p.stamp FROM permits p \
                     JOIN messages m ON m.seq=p.root \
                     WHERE m.room=?1 AND p.status='open'",
                )?;
                q.query_map([room], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        let mut revoked = 0i64;
        for (permit_id, actor, root, parent, stamp) in open_rows {
            let eff = self.effective_policy(room, Some(root), Some(parent))?;
            if !eff.allows(&actor) {
                if stamp <= self.at - PERMIT_LEASE_SECS {
                    self.db
                        .prepare_cached(
                            "UPDATE permits SET status='expired' WHERE id=?1 AND status='open'",
                        )?
                        .execute([&permit_id])?;
                } else {
                    let n = self
                        .db
                        .prepare_cached(
                            "UPDATE permits SET status='revoked' WHERE id=?1 AND status='open'",
                        )?
                        .execute([&permit_id])?;
                    if n > 0 {
                        revoked += 1;
                        self.db
                            .prepare_cached(
                                "UPDATE required_turns SET status='failed', last_error='excluded by reply policy' \
                                 WHERE target_seq=?1 AND actor=?2 AND last_permit=?3 AND status='claimed' \
                                   AND target_seq IN (\
                                       SELECT tk.target_seq FROM required_tasks tk \
                                       JOIN threads th ON th.root = tk.root \
                                       WHERE tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                                         AND tk.deadline > ?4 AND NOT (th.auto = 1 AND th.expires <= ?4)\
                                   )",
                            )?
                            .execute(params![parent, actor, permit_id, self.at])?;
                    }
                }
            }
        }
        self.reconcile_revoked_required_turns(None, Some(room))?;
        let open_turns: Vec<(i64, i64, String)> = match scope {
            "message" => {
                let mut q = self.db.prepare_cached(
                    "SELECT tk.target_seq, tk.root, rt.actor \
                     FROM required_tasks tk \
                     JOIN threads th ON th.root = tk.root \
                     JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                     WHERE tk.room=?1 AND tk.target_seq=?2 \
                       AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                       AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3) \
                       AND rt.status IN ('pending','claimed')",
                )?;
                q.query_map(params![room, target_seq, self.at], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            "thread" => {
                let mut q = self.db.prepare_cached(
                    "SELECT tk.target_seq, tk.root, rt.actor \
                     FROM required_tasks tk \
                     JOIN threads th ON th.root = tk.root \
                     JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                     WHERE tk.room=?1 AND tk.root=?2 \
                       AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                       AND tk.deadline > ?3 AND NOT (th.auto = 1 AND th.expires <= ?3) \
                       AND rt.status IN ('pending','claimed')",
                )?;
                q.query_map(params![room, target_seq, self.at], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            _ => {
                let mut q = self.db.prepare_cached(
                    "SELECT tk.target_seq, tk.root, rt.actor \
                     FROM required_tasks tk \
                     JOIN threads th ON th.root = tk.root \
                     JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                     WHERE tk.room=?1 \
                       AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                       AND tk.deadline > ?2 AND NOT (th.auto = 1 AND th.expires <= ?2) \
                       AND rt.status IN ('pending','claimed')",
                )?;
                q.query_map(params![room, self.at], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        for (task_seq, task_root, actor) in open_turns {
            let eff = self.effective_policy(room, Some(task_root), Some(task_seq))?;
            if !eff.allows(&actor) {
                self.db
                    .prepare_cached(
                        "UPDATE required_turns SET status='failed', last_error='excluded by reply policy' \
                         WHERE target_seq=?1 AND actor=?2 AND status IN ('pending','claimed')",
                    )?
                    .execute(params![task_seq, actor])?;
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

        let (thread_auto, thread_expires): (bool, i64) = self
            .db
            .prepare_cached("SELECT auto, expires FROM threads WHERE root=?1")?
            .query_row([root], |r| Ok((r.get(0)?, r.get(1)?)))?;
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
            let existing_reply: Option<(i64, i64)> = self
                .db
                .prepare_cached(
                    "SELECT seq, stamp FROM messages WHERE parent=?1 AND actor=?2 ORDER BY seq DESC LIMIT 1",
                )?
                .query_row(params![target_seq, actor], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            if let Some((reply_seq, answered_at)) = existing_reply {
                let prior_permits: i64 = self
                    .db
                    .prepare_cached(
                        "SELECT count(*) FROM permits WHERE actor=?1 AND parent=?2 AND kind='reply'",
                    )?
                    .query_row(params![actor, target_seq], |r| r.get(0))?;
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
            let active_open: Option<(String, i64)> = self
                .db
                .prepare_cached(
                    "SELECT id, stamp FROM permits \
                     WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp>?3 \
                     ORDER BY attempt DESC LIMIT 1",
                )?
                .query_row(
                    params![actor, target_seq, self.at - PERMIT_LEASE_SECS],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((permit_id, claimed_at)) = active_open {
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

        self.db
            .prepare_cached(
                "INSERT INTO required_tasks(target_seq,room,root,mode,created_by,created_at,deadline,max_retries) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            )?
            .execute(params![
                target_seq,
                room,
                root,
                spec.mode,
                self.actor,
                self.at,
                deadline,
                spec.max_retries
            ])?;
        for (actor, turn) in planned {
            match turn {
                InitialTurn::Answered {
                    attempts,
                    reply_seq,
                    answered_at,
                } => {
                    self.db
                        .prepare_cached(
                            "INSERT INTO required_turns(target_seq,actor,status,attempts,reply_seq,answered_at) \
                             VALUES(?1,?2,'answered',?3,?4,?5)",
                        )?
                        .execute(params![target_seq, actor, attempts, reply_seq, answered_at])?;
                }
                InitialTurn::Claimed {
                    permit_id,
                    claimed_at,
                } => {
                    self.db
                        .prepare_cached("UPDATE permits SET required=1 WHERE id=?1")?
                        .execute([&permit_id])?;
                    self.db
                        .prepare_cached(
                            "INSERT INTO required_turns(target_seq,actor,status,attempts,last_permit,claimed_at) \
                             VALUES(?1,?2,'claimed',1,?3,?4)",
                        )?
                        .execute(params![target_seq, actor, permit_id, claimed_at])?;
                }
                InitialTurn::Pending => {
                    self.db
                        .prepare_cached(
                            "INSERT INTO required_turns(target_seq,actor,status,attempts) \
                             VALUES(?1,?2,'pending',0)",
                        )?
                        .execute(params![target_seq, actor])?;
                }
            }
        }
        if all_answered {
            self.db
                .prepare_cached("UPDATE required_tasks SET completed_at=?1 WHERE target_seq=?2")?
                .execute(params![self.at, target_seq])?;
        }
        if !thread_auto && !all_answered {
            let spent: i64 = self
                .db
                .prepare_cached("SELECT count(*) FROM permits WHERE root=?1")?
                .query_row([root], |r| r.get(0))?;
            let total_remaining_slots = self.open_required_remaining_slots(root)?;
            let needed_budget = (spent + total_remaining_slots).clamp(8, MAX_REQUIRED_BUDGET);
            let needed_remaining = (needed_budget - spent).max(0);
            let needed_tokens = needed_remaining * CALL_TOKENS;
            let needed_micros = needed_remaining * CALL_MICROS;
            self.db
                .prepare_cached(
                    "UPDATE threads SET budget=max(budget,?1), tokens=max(tokens,?2), micros=max(micros,?3), expires=max(expires,?4) \
                     WHERE root=?5 AND auto=0 AND stopped IS NULL",
                )?
                .execute(params![
                    needed_budget,
                    needed_tokens,
                    needed_micros,
                    deadline,
                    root
                ])?;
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

    pub(super) fn create_room_policy(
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

    pub(super) fn prepare_send_policy(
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
            let (stopped, auto, expires, depth): (Option<String>, bool, i64, i64) = self
                .db
                .prepare_cached("SELECT stopped, auto, expires, depth FROM threads WHERE root=?1")?
                .query_row([root], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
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

    pub(super) fn apply_send_policy(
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

    pub(super) fn verify_duplicate_send_policy(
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

        let (thread_auto, thread_expires): (bool, i64) = self
            .db
            .prepare_cached("SELECT auto, expires FROM threads WHERE root=?1")?
            .query_row([root], |r| Ok((r.get(0)?, r.get(1)?)))?;

        let stored_task: Option<(String, i64, i64, i64)> = self
            .db
            .prepare_cached(
                "SELECT mode, created_at, deadline, max_retries FROM required_tasks WHERE target_seq=?1",
            )?
            .query_row([seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()?;
        let stored_actors = if stored_task.is_some() {
            let mut q = self.db.prepare_cached(
                "SELECT actor FROM required_turns WHERE target_seq=?1 ORDER BY actor",
            )?;
            q.query_map([seq], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            Vec::new()
        };

        let (orig_deadline_secs, orig_max_retries): (Option<i64>, Option<i64>) =
            if stored_task.is_some() {
                self.db
                    .prepare_cached(
                        "SELECT detail FROM policy_audit \
                         WHERE room=?1 AND scope='message' AND target_seq=?2 AND change='require' \
                         ORDER BY seq ASC LIMIT 1",
                    )?
                    .query_row(params![room, seq], |r| r.get::<_, String>(0))
                    .optional()?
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

    pub(super) fn check_required_send_deadline(&self, parent: i64) -> Result<()> {
        let info: Option<(i64, Option<String>, bool, i64)> = self
            .db
            .prepare_cached(
                "SELECT tk.deadline, tk.closed_reason, th.auto, th.expires \
                 FROM required_turns rt \
                 JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                 JOIN threads th ON th.root=tk.root \
                 WHERE rt.target_seq=?1 AND rt.actor=?2",
            )?
            .query_row(params![parent, self.actor], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        if let Some((deadline, closed_reason, auto, expires)) = info {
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

    pub(super) fn record_required_reply(&self, target_seq: i64, reply_seq: i64) -> Result<()> {
        let updated = self
            .db
            .prepare_cached(
                "UPDATE required_turns SET status='answered', reply_seq=?1, answered_at=?2, last_error=NULL \
                 WHERE target_seq=?3 AND actor=?4",
            )?
            .execute(params![reply_seq, self.at, target_seq, self.actor])?;
        if updated > 0 {
            let remaining: bool = self
                .db
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM required_turns WHERE target_seq=?1 AND status!='answered')",
                )?
                .query_row([target_seq], |r| r.get(0))?;
            if !remaining {
                self.db
                    .prepare_cached(
                        "UPDATE required_tasks SET completed_at=?1 WHERE target_seq=?2 AND completed_at IS NULL",
                    )?
                    .execute(params![self.at, target_seq])?;
            }
        }
        Ok(())
    }

    pub(super) fn claim(&self, room: &str, parent: i64, kind: &str) -> Result<Value> {
        self.member(room, true)?;
        ensure!(
            !self.human && matches!(kind, "reply" | "skill" | "tool"),
            "agent key and reply, skill or tool required"
        );
        let db = self.db;
        let me = self.actor;
        let (root, peer) = self.root_of(room, parent)?;
        ensure!(peer != me, "self response denied");
        self.ensure_responder_allowed(room, Some(root), Some(parent))?;

        let (expires, limit, depth, auto, stopped, tokens, micros): (
            i64,
            i64,
            i64,
            bool,
            Option<String>,
            i64,
            i64,
        ) = db
            .prepare_cached(
                "SELECT expires,budget,depth,auto,stopped,tokens,micros FROM threads WHERE root=?1",
            )?
            .query_row([root], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?;
        ensure!(stopped.is_none(), "thread stopped, hand off to a human");
        let required_slot: Option<RequiredSlot> = if kind == "reply" {
            db.prepare_cached(
                "SELECT rt.status, rt.attempts, tk.deadline, tk.max_retries, tk.closed_reason, \
                        (SELECT count(*) FROM required_turns WHERE target_seq=?1) \
                 FROM required_turns rt \
                 JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                 WHERE rt.target_seq=?1 AND rt.actor=?2",
            )?
            .query_row(params![parent, me], |r| {
                Ok(RequiredSlot {
                    status: r.get(0)?,
                    attempts: r.get(1)?,
                    deadline: r.get(2)?,
                    max_retries: r.get(3)?,
                    closed_reason: r.get(4)?,
                    required_count: r.get(5)?,
                })
            })
            .optional()?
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
                let has_open_required: bool = db
                    .prepare_cached(
                        "SELECT EXISTS( \
                             SELECT 1 FROM required_tasks \
                             WHERE root=?1 AND completed_at IS NULL AND closed_reason IS NULL \
                         )",
                    )?
                    .query_row([root], |r| r.get(0))?;
                if has_open_required {
                    bail!("thread expired");
                }
            }
            return self.trip(root, "expired");
        }
        let from_human: bool = db
            .prepare_cached("SELECT human FROM actors WHERE id=?1")?
            .query_row([peer], |r| r.get(0))?;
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

            let has_active_open: bool = db
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM permits WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp>?3)",
                )?
                .query_row(params![me, parent, self.at - PERMIT_LEASE_SECS], |r| {
                    r.get(0)
                })?;
            ensure!(!has_active_open, "already claimed this parent");
            ensure!(
                slot.status != "failed" && slot.attempts < slot.max_retries,
                "required reply attempts exhausted"
            );

            let (
                total,
                own,
                participants,
                own_on_parent,
                distinct_parent_actors,
                parent_permits,
                last,
            ): (i64, i64, i64, i64, i64, i64, Option<i64>) = db
                .prepare_cached(
                    "SELECT count(*), \
                            count(*) FILTER(WHERE actor=?1), \
                            count(DISTINCT actor), \
                            count(*) FILTER(WHERE actor=?1 AND parent=?2), \
                            count(DISTINCT actor) FILTER(WHERE parent=?2), \
                            count(*) FILTER(WHERE parent=?2), \
                            max(stamp) FILTER(WHERE actor=?1) \
                     FROM permits WHERE root=?3",
                )?
                .query_row(params![me, parent, root], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })?;

            if total >= limit || tokens < CALL_TOKENS || micros < CALL_MICROS {
                return self.trip(root, "conversation budget exhausted");
            }
            let r_root: i64 = db
                .prepare_cached(
                    "SELECT count(DISTINCT rt.actor) FROM required_tasks tk \
                     JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                     WHERE tk.root=?1",
                )?
                .query_row([root], |r| r.get(0))?;
            let (actor_required_slots, actor_required_attempts): (i64, i64) = db
                .prepare_cached(
                    "SELECT coalesce(sum(tk.max_retries), 0), coalesce(sum(rt.attempts), 0) \
                     FROM required_turns rt \
                     JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                     WHERE tk.root=?1 AND rt.actor=?2",
                )?
                .query_row(params![root, me], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let non_req_root_actors: i64 = db
                .prepare_cached(
                    "SELECT count(DISTINCT p.actor) FROM permits p \
                     WHERE p.root=?1 \
                       AND NOT EXISTS( \
                           SELECT 1 FROM required_tasks tk \
                           JOIN required_turns rt ON rt.target_seq=tk.target_seq \
                           WHERE tk.root=?1 AND rt.actor=p.actor \
                       )",
                )?
                .query_row([root], |r| r.get(0))?;
            let non_req_parent_actors: i64 = db
                .prepare_cached(
                    "SELECT count(DISTINCT p.actor) FROM permits p \
                     WHERE p.root=?1 AND p.parent=?2 \
                       AND NOT EXISTS( \
                           SELECT 1 FROM required_turns rt \
                           WHERE rt.target_seq=?2 AND rt.actor=p.actor \
                       )",
                )?
                .query_row(params![root, parent], |r| r.get(0))?;
            let non_req_parent_permits: i64 = db
                .prepare_cached(
                    "SELECT count(*) FROM permits WHERE root=?1 AND parent=?2 AND required=0",
                )?
                .query_row(params![root, parent], |r| r.get(0))?;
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
            db.prepare_cached(
                "UPDATE permits SET status='expired' \
                 WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp<=?3",
            )?
            .execute(params![me, parent, self.at - PERMIT_LEASE_SECS])?;
            let prior_max_permit_attempt: i64 = db
                .prepare_cached(
                    "SELECT coalesce(max(attempt), 0) FROM permits \
                     WHERE actor=?1 AND parent=?2 AND kind='reply'",
                )?
                .query_row(params![me, parent], |r| r.get(0))?;
            let next_attempt = slot.attempts + 1;
            let permit_attempt = slot.attempts.max(prior_max_permit_attempt) + 1;
            let id = hex::encode(random_key());
            db.prepare_cached(
                "INSERT INTO permits(id,actor,root,parent,kind,stamp,status,attempt,required) VALUES(?1,?2,?3,?4,?5,?6,'open',?7,1)",
            )?
            .execute(params![id, me, root, parent, kind, self.at, permit_attempt])
            .context("already claimed this parent")?;
            db.prepare_cached(
                "UPDATE threads SET tokens=tokens-?1,micros=micros-?2 WHERE root=?3",
            )?
            .execute(params![CALL_TOKENS, CALL_MICROS, root])?;
            db.prepare_cached(
                "UPDATE required_turns SET status='claimed', attempts=?1, last_permit=?2, claimed_at=?3, last_error=NULL \
                 WHERE target_seq=?4 AND actor=?5",
            )?
            .execute(params![next_attempt, id, self.at, parent, me])?;
            return Ok(json!({
                "permit": id,
                "root": root,
                "turns_left": limit - total - 1,
                "tokens": CALL_TOKENS,
                "micros": CALL_MICROS,
                "attempt": next_attempt
            }));
        }

        let (total, own, participants, fanout, last): (i64, i64, i64, i64, Option<i64>) = db
            .prepare_cached(
                "SELECT count(*), \
                        count(*) FILTER(WHERE actor=?1 AND required=0), \
                        count(DISTINCT actor) FILTER(WHERE required=0), \
                        count(*) FILTER(WHERE parent=?2 AND required=0), \
                        max(stamp) FILTER(WHERE actor=?1) \
                 FROM permits WHERE root=?3",
            )?
            .query_row(params![me, parent, root], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?;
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
        db.prepare_cached(
            "INSERT INTO permits(id,actor,root,parent,kind,stamp,status,attempt,required) VALUES(?1,?2,?3,?4,?5,?6,'open',?7,0)",
        )?
        .execute(params![id, me, root, parent, kind, self.at, 1i64])
        .context("already claimed this parent")?;
        db.prepare_cached("UPDATE threads SET tokens=tokens-?1,micros=micros-?2 WHERE root=?3")?
            .execute(params![CALL_TOKENS, CALL_MICROS, root])?;
        Ok(json!({
            "permit": id,
            "root": root,
            "turns_left": limit - total - 1,
            "tokens": CALL_TOKENS,
            "micros": CALL_MICROS
        }))
    }

    pub(super) fn finish(&self, id: &str, failed: bool) -> Result<Value> {
        self.finish_inner(id, failed, false)
    }

    pub(super) fn finish_for_send(&self, id: &str) -> Result<Value> {
        self.finish_inner(id, false, true)
    }

    fn finish_inner(&self, id: &str, failed: bool, from_send: bool) -> Result<Value> {
        let db = self.db;
        let (root, parent, kind, is_required): (i64, i64, String, bool) = db
            .prepare_cached(
                "UPDATE permits SET status=?1 WHERE id=?2 AND actor=?3 AND status='open' AND stamp>?4 RETURNING root, parent, kind, required",
            )?
            .query_row(
                params![
                    if failed { "failed" } else { "done" },
                    id,
                    self.actor,
                    self.at - PERMIT_LEASE_SECS
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .context("permit unavailable")?;
        if failed {
            db.prepare_cached("UPDATE threads SET failures=failures+1 WHERE root=?1")?
                .execute([root])?;
            if !is_required {
                let non_req_failures: i64 = db
                    .prepare_cached(
                        "SELECT count(*) FROM permits WHERE root=?1 AND status='failed' AND required=0",
                    )?
                    .query_row([root], |r| r.get(0))?;
                if non_req_failures >= 2 {
                    return self.trip(root, "circuit open after failures");
                }
            } else {
                if kind == "reply"
                    && let Some((attempts, max_retries)) = db
                        .prepare_cached(
                            "SELECT rt.attempts, tk.max_retries \
                             FROM required_turns rt \
                             JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                             JOIN threads th ON th.root=tk.root \
                             WHERE rt.target_seq=?1 AND rt.actor=?2 AND rt.last_permit=?3 AND rt.status='claimed' \
                               AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                               AND tk.deadline > ?4 AND NOT (th.auto = 1 AND th.expires <= ?4)",
                        )?
                        .query_row(params![parent, self.actor, id, self.at], |r| {
                            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                        })
                        .optional()?
                {
                    if attempts >= max_retries {
                        db.prepare_cached(
                            "UPDATE required_turns SET status='failed', last_error='attempt failed' \
                             WHERE target_seq=?1 AND actor=?2",
                        )?
                        .execute(params![parent, self.actor])?;
                    } else {
                        db.prepare_cached(
                            "UPDATE required_turns SET status='pending', last_error='attempt failed; retry available' \
                             WHERE target_seq=?1 AND actor=?2",
                        )?
                        .execute(params![parent, self.actor])?;
                    }
                }
                let req_failures: i64 = db
                    .prepare_cached(
                        "SELECT count(*) FROM permits WHERE root=?1 AND status='failed' AND required=1",
                    )?
                    .query_row([root], |r| r.get(0))?;
                let total_required_slots: i64 = db
                    .prepare_cached(
                        "SELECT coalesce(sum(tk.max_retries), 0) \
                         FROM required_turns rt \
                         JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                         WHERE tk.root=?1",
                    )?
                    .query_row([root], |r| r.get(0))?;
                if req_failures >= 2.max(total_required_slots + 1) {
                    return self.trip(root, "circuit open after failures");
                }
            }
        } else if !from_send
            && kind == "reply"
            && let Some((attempts, max_retries)) = db
                .prepare_cached(
                    "SELECT rt.attempts, tk.max_retries \
                     FROM required_turns rt \
                     JOIN required_tasks tk ON tk.target_seq=rt.target_seq \
                     JOIN threads th ON th.root=tk.root \
                     WHERE rt.target_seq=?1 AND rt.actor=?2 AND rt.last_permit=?3 AND rt.status='claimed' \
                       AND tk.completed_at IS NULL AND tk.closed_reason IS NULL AND th.stopped IS NULL \
                       AND tk.deadline > ?4 AND NOT (th.auto = 1 AND th.expires <= ?4)",
                )?
                .query_row(params![parent, self.actor, id, self.at], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })
                .optional()?
        {
            if attempts >= max_retries {
                db.prepare_cached(
                    "UPDATE required_turns SET status='failed', last_error='closed without reply' \
                     WHERE target_seq=?1 AND actor=?2",
                )?
                .execute(params![parent, self.actor])?;
            } else {
                db.prepare_cached(
                    "UPDATE required_turns SET status='pending', last_error='closed without reply; retry available' \
                     WHERE target_seq=?1 AND actor=?2",
                )?
                .execute(params![parent, self.actor])?;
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
            let author_human: bool = self
                .db
                .prepare_cached("SELECT human FROM actors WHERE id=?1")?
                .query_row([author], |r| r.get(0))?;
            ensure!(
                author_human,
                "required replies can only target a human message"
            );
            let task_root = root_for_parent.unwrap_or(target_seq);
            let (stopped, auto, expires, depth): (Option<String>, bool, i64, i64) = self
                .db
                .prepare_cached("SELECT stopped, auto, expires, depth FROM threads WHERE root=?1")?
                .query_row([task_root], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?;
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
            let exists: bool = self
                .db
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM required_tasks WHERE target_seq=?1)")?
                .query_row([target_seq], |r| r.get(0))?;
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

        self.db
            .prepare_cached(
                "DELETE FROM reply_policy_actors WHERE scope=?1 AND room=?2 AND target_seq=?3",
            )?
            .execute(params![scope, room, target_seq])?;
        let removed = self
            .db
            .prepare_cached(
                "DELETE FROM reply_policies WHERE scope=?1 AND room=?2 AND target_seq=?3",
            )?
            .execute(params![scope, room, target_seq])?;
        let revoked_permits = self.revoke_disallowed_open_permits(room, scope, target_seq)?;
        self.record_policy_audit(
            room,
            scope,
            target_seq,
            "clear",
            &json!({
                "cleared": removed > 0,
                "revoked_permits": revoked_permits,
            }),
        )?;
        Ok(json!({
            "room": room,
            "scope": scope,
            "target_seq": target_seq,
            "cleared": removed > 0,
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
            "room" => {
                let mut q = self.db.prepare_cached(
                    "SELECT scope, target_seq FROM reply_policies \
                     WHERE room=?1 AND scope!='room' \
                     ORDER BY target_seq DESC, scope DESC LIMIT ?2",
                )?;
                q.query_map(params![room, MAX_POLICY_OVERRIDES], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            }
            "thread" => {
                let root = root_opt.unwrap_or(0);
                let mut q = self.db.prepare_cached(
                    "SELECT scope, target_seq FROM reply_policies \
                     WHERE room=?1 AND scope='message' \
                       AND target_seq IN (SELECT seq FROM messages WHERE room=?1 AND root=?2) \
                     ORDER BY target_seq DESC LIMIT ?3",
                )?;
                q.query_map(params![room, root, MAX_POLICY_OVERRIDES], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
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
        let room_exists: bool = self
            .db
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?1)")?
            .query_row([room], |r| r.get(0))?;
        ensure!(room_exists, "unknown room");
        let limit = limit.clamp(1, 100);
        let mut q = self.db.prepare_cached(
            "SELECT seq, stamp, room, scope, target_seq, actor, change, detail \
             FROM policy_audit WHERE room=?1 ORDER BY seq DESC LIMIT ?2",
        )?;
        let rows = q
            .query_map(params![room, limit], |r| {
                let raw_detail: String = r.get(7)?;
                let detail =
                    serde_json::from_str::<Value>(&raw_detail).unwrap_or(Value::String(raw_detail));
                Ok(json!({
                    "seq": r.get::<_, i64>(0)?,
                    "time": r.get::<_, i64>(1)?,
                    "room": r.get::<_, String>(2)?,
                    "scope": r.get::<_, String>(3)?,
                    "target_seq": r.get::<_, i64>(4)?,
                    "actor": r.get::<_, String>(5)?,
                    "change": r.get::<_, String>(6)?,
                    "detail": detail,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Value::Array(rows))
    }

    fn build_required_task_view(&self, target_seq: i64) -> Result<Option<Value>> {
        let task: Option<RequiredTaskRow> = self
            .db
            .prepare_cached(
                "SELECT tk.target_seq, tk.room, tk.root, tk.mode, tk.created_by, tk.created_at, \
                        tk.deadline, tk.max_retries, tk.completed_at, tk.closed_reason, th.stopped, \
                        th.auto, th.expires \
                 FROM required_tasks tk \
                 JOIN threads th ON th.root=tk.root \
                 WHERE tk.target_seq=?1",
            )?
            .query_row([target_seq], |r| {
                Ok(RequiredTaskRow {
                    target_seq: r.get(0)?,
                    room: r.get(1)?,
                    root: r.get(2)?,
                    mode: r.get(3)?,
                    created_by: r.get(4)?,
                    created_at: r.get(5)?,
                    deadline: r.get(6)?,
                    max_retries: r.get(7)?,
                    completed_at: r.get(8)?,
                    closed_reason: r.get(9)?,
                    thread_stopped: r.get(10)?,
                    thread_auto: r.get(11)?,
                    thread_expires: r.get(12)?,
                })
            })
            .optional()?;
        let Some(task) = task else {
            return Ok(None);
        };

        let mut q = self.db.prepare_cached(
            "SELECT rt.actor, rt.status, rt.attempts, rt.reply_seq, rt.claimed_at, \
                    rt.answered_at, rt.last_error, p.status, p.stamp \
             FROM required_turns rt \
             LEFT JOIN permits p ON p.id=rt.last_permit \
             WHERE rt.target_seq=?1 \
             ORDER BY rt.actor",
        )?;
        let turn_rows = q
            .query_map([target_seq], |r| {
                Ok(RequiredTurnRow {
                    actor: r.get(0)?,
                    status: r.get(1)?,
                    attempts: r.get(2)?,
                    reply_seq: r.get(3)?,
                    claimed_at: r.get(4)?,
                    answered_at: r.get(5)?,
                    last_error: r.get(6)?,
                    permit_status: r.get(7)?,
                    permit_stamp: r.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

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

    pub(super) fn receipt_required_summary(&self, seq: i64) -> Result<Value> {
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
            let mut q = self.db.prepare_cached(
                "SELECT target_seq FROM required_tasks \
                 WHERE room=?1 AND root=?2 ORDER BY target_seq DESC LIMIT ?3",
            )?;
            q.query_map(params![room, root, MAX_REQUIRED_STATUS_ROWS], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            let mut q = self.db.prepare_cached(
                "SELECT target_seq FROM required_tasks \
                 WHERE room=?1 ORDER BY target_seq DESC LIMIT ?2",
            )?;
            q.query_map(params![room, MAX_REQUIRED_STATUS_ROWS], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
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

        let task: (i64, String, i64, i64, Option<i64>, Option<String>) = self
            .db
            .prepare_cached(
                "SELECT root, created_by, deadline, max_retries, completed_at, closed_reason \
                 FROM required_tasks WHERE target_seq=?1 AND room=?2",
            )?
            .query_row(params![seq, room], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .optional()?
            .with_context(|| format!("no required task for message {seq}"))?;
        let (root, created_by, deadline, max_retries, completed_at, closed_reason) = task;
        ensure!(
            self.owner(room).is_ok() || created_by == self.actor,
            "room owner or task creator required"
        );

        let (thread_stopped, thread_auto, thread_expires, thread_depth): (
            Option<String>,
            bool,
            i64,
            i64,
        ) = self
            .db
            .prepare_cached("SELECT stopped, auto, expires, depth FROM threads WHERE root=?1")?
            .query_row([root], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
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
        let mut q = self.db.prepare_cached(
            "SELECT rt.actor, rt.status, rt.attempts, \
                    EXISTS(SELECT 1 FROM permits p WHERE p.actor=rt.actor AND p.parent=rt.target_seq AND p.kind='reply' AND p.status='open' AND p.stamp>?2) \
             FROM required_turns rt WHERE rt.target_seq=?1 ORDER BY rt.actor",
        )?;
        let turns: Vec<(String, String, i64, bool)> = q
            .query_map(params![seq, self.at - PERMIT_LEASE_SECS], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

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
            self.db
                .prepare_cached(
                    "UPDATE permits SET status='expired' \
                     WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp<=?3",
                )?
                .execute(params![selected_actor, seq, self.at - PERMIT_LEASE_SECS])?;
        }

        if extend_deadline.is_some() {
            self.db
                .prepare_cached("UPDATE required_tasks SET deadline=?1 WHERE target_seq=?2")?
                .execute(params![effective_deadline, seq])?;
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
                    self.db
                        .prepare_cached(
                            "UPDATE required_turns SET status='failed', last_error='actor removed or revoked' \
                             WHERE target_seq=?1 AND actor=?2 AND status IN ('pending','claimed')",
                        )?
                        .execute(params![seq, a])?;
                } else if !eff.allows(a) {
                    self.db
                        .prepare_cached(
                            "UPDATE required_turns SET status='failed', last_error='excluded by reply policy' \
                             WHERE target_seq=?1 AND actor=?2 AND status IN ('pending','claimed')",
                        )?
                        .execute(params![seq, a])?;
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
                    self.db
                        .prepare_cached(
                            "UPDATE permits SET status='expired' \
                             WHERE actor=?1 AND parent=?2 AND kind='reply' AND status='open' AND stamp<=?3",
                        )?
                        .execute(params![a, seq, self.at - PERMIT_LEASE_SECS])?;
                }
            }
        }
        if extend_deadline.is_some() || needs_bump {
            self.reconcile_revoked_required_turns(None, Some(room))?;
        }

        let new_max_retries = if needs_bump {
            let bumped = (max_retries + 1).min(MAX_TOTAL_RETRY_ATTEMPTS);
            self.db
                .prepare_cached("UPDATE required_tasks SET max_retries=?1 WHERE target_seq=?2")?
                .execute(params![bumped, seq])?;
            bumped
        } else {
            max_retries
        };

        let mut reset_actors = Vec::with_capacity(selected.len());
        for (a, _) in selected {
            self.db
                .prepare_cached(
                    "UPDATE required_turns SET status='pending', last_error=NULL WHERE target_seq=?1 AND actor=?2",
                )?
                .execute(params![seq, a])?;
            reset_actors.push(a);
        }

        if !thread_auto {
            let spent: i64 = self
                .db
                .prepare_cached("SELECT count(*) FROM permits WHERE root=?1")?
                .query_row([root], |r| r.get(0))?;
            let total_remaining_slots = self.open_required_remaining_slots(root)?;
            let needed_budget = (spent + total_remaining_slots).clamp(8, MAX_REQUIRED_BUDGET);
            let needed_remaining = (needed_budget - spent).max(0);
            self.db
                .prepare_cached(
                    "UPDATE threads SET budget=max(budget,?1), tokens=max(tokens,?2), micros=max(micros,?3), expires=max(expires,?4) \
                     WHERE root=?5 AND auto=0 AND stopped IS NULL",
                )?
                .execute(params![
                    needed_budget,
                    needed_remaining * CALL_TOKENS,
                    needed_remaining * CALL_MICROS,
                    effective_deadline,
                    root
                ])?;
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

    pub(super) fn policy(&self, a: Action) -> Result<Value> {
        use Action::*;
        match a {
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
                        && (1..=32768).contains(&tokens)
                        && (1..=80000).contains(&micros),
                    "approval outside safe limits"
                );
                ensure!(
                    self.db
                        .prepare_cached(
                            "UPDATE threads SET auto=1, budget=min(budget,?1),depth=min(depth,?2),expires=min(expires,?3),tokens=min(tokens,?4),micros=min(micros,?5) WHERE root=?6 AND stopped IS NULL AND expires>?7",
                        )?
                        .execute(params![
                            turns,
                            depth,
                            self.at.saturating_add(ttl),
                            tokens,
                            micros,
                            root,
                            self.at
                        ])?
                        == 1,
                    "thread closed"
                );
                Ok(json!({"approved": root}))
            }
            Stop { ref room, root } | Handoff { ref room, root } => {
                self.member(room, true)?;
                let (resolved_root, _) = if self.owner(room).is_ok() {
                    self.root_of_unfiltered(room, root)?
                } else {
                    self.root_of(room, root)?
                };
                ensure!(resolved_root == root, "expected thread root");
                let reason = if matches!(a, Stop { .. }) {
                    self.person()?;
                    "human stop"
                } else {
                    if !self.human {
                        let has_active_open: bool = self
                            .db
                            .prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM permits WHERE actor=?1 AND root=?2 AND status='open' AND stamp>?3)",
                            )?
                            .query_row(
                                params![self.actor, root, self.at - PERMIT_LEASE_SECS],
                                |r| r.get(0),
                            )?;
                        if !has_active_open {
                            self.ensure_responder_allowed(room, Some(root), Some(root))?;
                        }
                    }
                    "human handoff"
                };
                self.trip(root, reason)?;
                Ok(json!({"stopped": root, "reason": reason}))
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
            _ => unreachable!(),
        }
    }

    fn summarize_thread_required_tasks(
        &self,
        room: &str,
        root: i64,
    ) -> Result<RequiredSummaryCounts> {
        let mut q = self
            .db
            .prepare_cached("SELECT target_seq FROM required_tasks WHERE room=?1 AND root=?2")?;
        let seqs = q
            .query_map(params![room, root], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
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

    pub(super) fn status(&self, room: Option<&str>) -> Result<Value> {
        let Some(room) = room else {
            return Ok(json!({
                "actor": self.actor,
                "human": self.human,
                "time": self.at,
                "protocol": 1,
                "protocol_min": 1,
                "protocol_max": 1,
                "schema_version": SCHEMA_VERSION,
                "version": env!("CARGO_PKG_VERSION")
            }));
        };
        self.member(room, false)?;
        let mut q = self.db.prepare_cached(
            "SELECT t.root,expires,budget-count(p.id),auto,coalesce(stopped,CASE WHEN expires<=?2 THEN 'expired' WHEN budget<=count(p.id) OR tokens<4096 OR micros<10000 THEN 'exhausted' END),tokens,micros,failures FROM threads t JOIN messages m ON m.seq=t.root LEFT JOIN permits p ON p.root=t.root WHERE m.room=?1 GROUP BY t.root ORDER BY t.root DESC LIMIT 100",
        )?;
        let raw_rows = q
            .query_map(params![room, self.at], |r| {
                Ok(ThreadStatusRow {
                    root: r.get(0)?,
                    expires: r.get(1)?,
                    remaining: r.get(2)?,
                    approved: r.get(3)?,
                    alert: r.get(4)?,
                    tokens: r.get(5)?,
                    micros: r.get(6)?,
                    failures: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut rows = Vec::with_capacity(raw_rows.len());
        for row in raw_rows {
            let policy_mode = self.effective_policy(room, Some(row.root), None)?.mode;
            let req = self.summarize_thread_required_tasks(room, row.root)?;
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
}
