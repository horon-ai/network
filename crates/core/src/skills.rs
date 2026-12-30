use super::*;
use horon_network_adapters::{Permission, Skill};
impl ContextTx<'_> {
    fn package(&self, room: &str, name: &str, version: &str) -> Result<(Skill, String)> {
        self.member(room, false)?;
        let (digest, body, author): (String, Vec<u8>, String) = self
            .db
            .prepare_cached(
                "SELECT digest,body,author FROM packages WHERE room=?1 AND name=?2 AND version=?3",
            )?
            .query_row(params![room, name, version], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?
            .context("package not found")?;
        ensure!(!self.blocked(&author)?, "author blocked");
        let bytes = open(
            self.key,
            format!("package/{room}/{name}/{version}/{digest}").as_bytes(),
            &body,
        )?;
        let skill: Skill = serde_json::from_slice(&bytes)?;
        ensure!(skill.digest()? == digest, "package integrity error");
        Ok((skill, digest))
    }
    pub(super) fn skills(&self, action: Action) -> Result<Value> {
        use Action::*;
        let db = self.db;
        match action {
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
                db.prepare_cached("INSERT INTO packages VALUES(?1,?2,?3,?4,?5,?6)")?
                    .execute(params![room, s.name, s.version, self.actor, digest, blob])
                    .context("version already exists")?;
                Ok(json!({"digest": digest, "name": s.name, "version": s.version}))
            }
            Skills { query } => {
                let query = query.unwrap_or_default();
                ensure!(query.len() <= MAX_QUERY_BYTES, "query too long");
                let mut q = db.prepare_cached(
                    "SELECT p.room,p.name,p.version,p.author,p.digest,i.actor IS NOT NULL \
                     FROM packages p \
                     JOIN members m ON m.room=p.room \
                     LEFT JOIN installed i ON i.digest=p.digest AND i.actor=m.actor \
                     WHERE m.actor=?1 AND m.role!='invited' AND instr(p.name,?2)>0 \
                       AND NOT EXISTS(SELECT 1 FROM filters f WHERE f.mode='block' \
                         AND ((f.actor=?1 AND f.peer=p.author) OR (f.peer=?1 AND f.actor=p.author))) \
                     ORDER BY p.name,p.version LIMIT 250",
                )?;
                let rows = q
                    .query_map(params![self.actor, query], |r| {
                        Ok(json!({
                            "room": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "version": r.get::<_, String>(2)?,
                            "author": r.get::<_, String>(3)?,
                            "digest": r.get::<_, String>(4)?,
                            "installed": r.get::<_, bool>(5)?
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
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
                let exists: bool = db
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM packages p JOIN members m ON m.room=p.room JOIN actors a ON a.id=m.actor WHERE m.role!='invited' AND m.actor=?1 AND a.human=0 AND a.fingerprint NOT LIKE 'revoked:%' AND digest=?2)",
                    )?
                    .query_row(params![agent, digest], |r| r.get(0))?;
                ensure!(
                    exists,
                    "active agent needs access to the exact package first"
                );
                db.prepare_cached("INSERT OR IGNORE INTO installed VALUES(?1,?2)")?
                    .execute(params![agent, digest])?;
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
                db.prepare_cached("DELETE FROM installed WHERE actor=?1 AND digest=?2")?
                    .execute(params![agent, digest])?;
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
                ensure!(
                    db.prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM installed WHERE actor=?1 AND digest=?2)",
                    )?
                    .query_row(params![self.actor, digest], |r| r.get::<_, bool>(0))?,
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
            _ => unreachable!(),
        }
    }
}
