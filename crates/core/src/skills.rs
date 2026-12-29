use super::*;
use horon_network_adapters::Skill;
impl ContextTx<'_> {
    fn package(&self, room: &str, name: &str, version: &str) -> Result<Skill> {
        self.member(room, false)?;
        let (digest, body, author): (String, Vec<u8>, String) = self
            .db
            .query_row(
                "SELECT digest,body,author FROM packages WHERE room=?1 AND name=?2 AND version=?3",
                params![room, name, version],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .context("package not found")?;
        ensure!(!self.blocked(&author)?, "author blocked");
        let bytes = open(
            self.key,
            format!("package/{room}/{name}/{version}/{digest}").as_bytes(),
            &body,
        )?;
        let skill: Skill = serde_json::from_slice(&bytes)?;
        skill.validate()?;
        ensure!(skill.digest()? == digest, "package integrity error");
        Ok(skill)
    }
    pub(super) fn skills(&self, action: Action) -> Result<Value> {
        use Action::*;
        let db = self.db;
        match action {
            Share { room, manifest } => {
                self.member(&room, true)?;
                let s: Skill = serde_json::from_value(manifest)?;
                s.validate()?;
                let digest = s.digest()?;
                let blob = seal(
                    self.key,
                    format!("package/{room}/{}/{}/{digest}", s.name, s.version).as_bytes(),
                    &serde_json::to_vec(&s)?,
                )?;
                db.execute(
                    "INSERT INTO packages VALUES(?1,?2,?3,?4,?5,?6)",
                    params![room, s.name, s.version, self.actor, digest, blob],
                )
                .context("version already exists")?;
                Ok(json!({"digest":digest,"name":s.name,"version":s.version}))
            }
            Skills { query } => {
                let mut q=db.prepare("SELECT p.room,name,version,author,p.digest, i.actor IS NOT NULL FROM packages p JOIN members m ON m.room=p.room LEFT JOIN installed i ON i.digest=p.digest AND i.actor=m.actor WHERE m.actor=?1 AND m.role!='invited' AND instr(name,?2)>0 ORDER BY name,version LIMIT 250")?;
                let mut rows = Vec::new();
                for row in q.query_map(params![self.actor,query.unwrap_or_default()],|r|Ok(json!({"room":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"version":r.get::<_,String>(2)?,"author":r.get::<_,String>(3)?,"digest":r.get::<_,String>(4)?,"installed":r.get::<_,bool>(5)?})))?{let v=row?; if !self.blocked(v["author"].as_str().context("invalid author")?)?{rows.push(v)}}
                Ok(Value::Array(rows))
            }
            Fetch {
                room,
                name,
                version,
            } => {
                let s = self.package(&room, &name, &version)?;
                Ok(json!({"digest":s.digest()?,"untrusted":s}))
            }
            InstallSkill { agent, digest } => {
                self.admin()?;
                valid_hash(
                    digest
                        .strip_prefix("sha256:")
                        .context("expected sha256 digest")?,
                )?;
                let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM packages p JOIN members m ON m.room=p.room WHERE m.role!='invited' AND m.actor=?1 AND digest=?2)",params![agent,digest],|r|r.get(0))?;
                ensure!(exists, "agent needs access to the exact package first");
                db.execute(
                    "INSERT OR IGNORE INTO installed VALUES(?1,?2)",
                    params![agent, digest],
                )?;
                Ok(json!({"approved":digest}))
            }
            RevokeSkill { agent, digest } => {
                self.admin()?;
                db.execute(
                    "DELETE FROM installed WHERE actor=?1 AND digest=?2",
                    params![agent, digest],
                )?;
                Ok(json!({"revoked":digest}))
            }
            RunSkill {
                room,
                parent,
                name,
                version,
                input,
            } => {
                let skill = self.package(&room, &name, &version)?;
                ensure!(
                    db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM installed WHERE actor=?1 AND digest=?2)",
                        params![self.actor, skill.digest()?],
                        |r| r.get::<_, bool>(0)
                    )?,
                    "ask the administrator to approve this exact digest"
                );
                let lease = self.claim(&room, parent, "skill")?;
                let Some(id) = lease["permit"].as_str() else {
                    return Ok(lease);
                };
                match skill.run(&input) {
                    Ok(value) => {
                        self.finish(id, false)?;
                        Ok(json!({"untrusted":value}))
                    }
                    Err(_) => {
                        let result = self.finish(id, true)?;
                        Ok(json!({"error":"skill rejected input","status":result}))
                    }
                }
            }
            _ => unreachable!(),
        }
    }
}
