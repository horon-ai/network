use super::*;
use horon_network_crypto::random_key;

// Reserve before a process can run. The ledger is append-only with respect to costs:
// a failure, disconnect, or expired lease never refunds an invocation.
const CALL_TOKENS: i64 = 4096;
const CALL_MICROS: i64 = 10000;
impl ContextTx<'_> {
    pub(super) fn trip(&self, root: i64, reason: &str) -> Result<Value> {
        self.db
            .prepare_cached("UPDATE threads SET stopped=coalesce(stopped,?1) WHERE root=?2")?
            .execute(params![reason, root])?;
        self.db
            .prepare_cached("UPDATE permits SET status='revoked' WHERE root=?1 AND status='open'")?
            .execute([root])?;
        Ok(json!({"error": reason, "root": root, "escalate": "human"}))
    }
    pub(super) fn root_of(&self, room: &str, parent: i64) -> Result<(i64, String)> {
        let pair: (i64, String) = self
            .db
            .prepare_cached("SELECT root, actor FROM messages WHERE seq=?1 AND room=?2")?
            .query_row(params![parent, room], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .context("unknown parent in this room")?;
        ensure!(!self.blocked(&pair.1)?, "peer blocked");
        Ok(pair)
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
        if self.at >= expires {
            return self.trip(root, "expired");
        }
        let from_human: bool = db
            .prepare_cached("SELECT human FROM actors WHERE id=?1")?
            .query_row([peer], |r| r.get(0))?;
        ensure!(
            auto || (from_human && kind == "reply"),
            "human approval required for this thread"
        );
        let hops: i64 = db
            .prepare_cached(
                "WITH RECURSIVE chain(seq,parent) AS (SELECT seq,parent FROM messages WHERE seq=?1 UNION ALL SELECT m.seq,m.parent FROM messages m JOIN chain c ON c.parent=m.seq LIMIT ?2) SELECT count(*) FROM chain",
            )?
            .query_row(params![parent, depth + 1], |r| r.get(0))?;
        if hops > depth {
            return self.trip(root, "hop limit");
        }
        let (total, own, participants, fanout, last): (i64, i64, i64, i64, Option<i64>) = db
            .prepare_cached(
                "SELECT count(*),count(*) FILTER(WHERE actor=?1),count(DISTINCT actor),count(*) FILTER(WHERE parent=?2),max(stamp) FILTER(WHERE actor=?1) FROM permits WHERE root=?3",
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
        db.prepare_cached("INSERT INTO permits VALUES(?1,?2,?3,?4,?5,?6,'open')")?
            .execute(params![id, me, root, parent, kind, self.at])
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
        let db = self.db;
        let root: i64 = db
            .prepare_cached(
                "UPDATE permits SET status=?1 WHERE id=?2 AND actor=?3 AND status='open' RETURNING root",
            )?
            .query_row(
                params![if failed { "failed" } else { "done" }, id, self.actor],
                |r| r.get(0),
            )
            .optional()?
            .context("permit unavailable")?;
        if failed {
            let n: i64 = db
                .prepare_cached(
                    "UPDATE threads SET failures=failures+1 WHERE root=?1 RETURNING failures",
                )?
                .query_row([root], |r| r.get(0))?;
            if n >= 2 {
                return self.trip(root, "circuit open after failures");
            }
        }
        Ok(json!({"ok": true}))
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
                ensure!(self.root_of(&room, root)?.0 == root, "expected thread root");
                ensure!(
                    (1..=8).contains(&turns)
                        && (1..=4).contains(&depth)
                        && (1..=300).contains(&ttl)
                        && (1..=32768).contains(&tokens)
                        && (1..=80000).contains(&micros),
                    "approval outside safe limits"
                );
                ensure!(
                    self.db
                        .prepare_cached(
                            "UPDATE threads SET auto=1, budget=min(budget,?1),depth=min(depth,?2),expires=min(expires,?3),tokens=min(tokens,?4),micros=min(micros,?5) WHERE root=?6 AND stopped IS NULL AND expires>?7",
                        )?
                        .execute(params![turns, depth, self.at + ttl, tokens, micros, root, self.at])?
                        == 1,
                    "thread closed"
                );
                Ok(json!({"approved": root}))
            }
            Stop { ref room, root } | Handoff { ref room, root } => {
                self.member(room, true)?;
                ensure!(self.root_of(room, root)?.0 == root, "expected thread root");
                let reason = if matches!(a, Stop { .. }) {
                    self.person()?;
                    "human stop"
                } else {
                    "human handoff"
                };
                self.trip(root, reason)?;
                Ok(json!({"stopped": root, "reason": reason}))
            }
            _ => unreachable!(),
        }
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
                "version": env!("CARGO_PKG_VERSION")
            }));
        };
        self.member(room, false)?;
        let mut q = self.db.prepare_cached(
            "SELECT t.root,expires,budget-count(p.id),auto,coalesce(stopped,CASE WHEN expires<=?2 THEN 'expired' WHEN budget<=count(p.id) OR tokens<4096 OR micros<10000 THEN 'exhausted' END),tokens,micros,failures FROM threads t JOIN messages m ON m.seq=t.root LEFT JOIN permits p ON p.root=t.root WHERE m.room=?1 GROUP BY t.root ORDER BY t.root DESC LIMIT 100",
        )?;
        let rows = q
            .query_map(params![room, self.at], |r| {
                Ok(json!({
                    "root": r.get::<_, i64>(0)?,
                    "expires": r.get::<_, i64>(1)?,
                    "remaining": r.get::<_, i64>(2)?.max(0),
                    "approved": r.get::<_, bool>(3)?,
                    "alert": r.get::<_, Option<String>>(4)?,
                    "tokens": r.get::<_, i64>(5)?,
                    "micros": r.get::<_, i64>(6)?,
                    "failures": r.get::<_, i64>(7)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!(rows))
    }
}
