use super::*;
use std::collections::HashSet;
fn similar(a: &str, b: &str) -> bool {
    let normalize = |s: &str| {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect::<Vec<_>>()
    };
    let (x, y) = (normalize(a), normalize(b));
    if x == y {
        return true;
    }
    if x.len().min(y.len()) < 10 {
        return false;
    }
    let grams = |v: &[char]| {
        v.windows(3)
            .map(|s| [s[0], s[1], s[2]])
            .collect::<HashSet<_>>()
    };
    let (x, y) = (grams(&x), grams(&y));
    10 * x.intersection(&y).count() >= 4 * (x.len() + y.len())
}
fn aad(room: &str, seq: i64, actor: &str, parent: Option<i64>, root: i64) -> Vec<u8> {
    format!("message/{room}/{seq}/{actor}/{parent:?}/{root}").into_bytes()
}
impl ContextTx<'_> {
    fn content(&self, room: &str, seq: i64) -> Result<Value> {
        let (who,stamp,parent,root,epoch,blob):(String,i64,Option<i64>,i64,i64,Vec<u8>)=self.db.query_row("SELECT actor,stamp,parent,root,epoch,payload FROM messages WHERE room=?1 AND seq=?2",params![room,seq],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
        let data = open(
            &self.room_key(room, epoch),
            &aad(room, seq, &who, parent, root),
            &blob,
        )?;
        Ok(
            json!({"actor":who,"seq":seq,"time":stamp,"parent":parent,"root":root,"untrusted":serde_json::from_slice::<Value>(&data)?}),
        )
    }
    pub(super) fn chat(&self, action: Action) -> Result<Value> {
        use Action::*;
        let db = self.db;
        let me = self.actor;
        match action {
            Send {
                room,
                text,
                parent,
                id,
                permit,
                link,
                attachment,
            } => {
                self.member(&room, true)?;
                ensure!(
                    !text.trim().is_empty() && text.len() <= 8192,
                    "send 1 to 8192 bytes of text"
                );
                ensure!(
                    link.as_ref().is_none_or(|l| l.starts_with("https://")
                        && l.len() <= 1024
                        && !l.contains(char::is_whitespace)),
                    "only HTTPS link metadata is accepted"
                );
                ensure!(
                    attachment.as_ref().is_none_or(|n| !n.contains(['/', '\\'])
                        && !n.chars().any(char::is_control)
                        && n.len() <= 256),
                    "attachment must be a filename"
                );
                if room.contains(':') {
                    let peer: String = db.query_row(
                        "SELECT actor FROM members WHERE room=?1 AND actor!=?2",
                        params![room, me],
                        |r| r.get(0),
                    )?;
                    ensure!(!self.blocked(&peer)?, "DM blocked");
                }
                let id = id.context("provide a stable message ID for retries")?;
                valid_id(&id)?;
                let data = json!({"text":text,"link":link,"attachment":attachment});
                if let Some((seq, original)) = db
                    .query_row(
                        "SELECT seq, room FROM messages WHERE actor=?1 AND client_id=?2",
                        params![me, id],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()?
                {
                    ensure!(original == room, "message ID already used");
                    let old = self.content(&room, seq)?;
                    ensure!(
                        old["parent"] == json!(parent) && old["untrusted"] == data,
                        "message ID reused with different content"
                    );
                    return Ok(json!({"seq":seq,"root":old["root"],"duplicate":true}));
                }
                let root = parent
                    .map(|p| self.root_of(&room, p).map(|r| r.0))
                    .transpose()?;
                if !self.human {
                    let root = root.context("agents cannot start threads")?;
                    let permit = permit.context("claim a response before running an agent")?;
                    let ok:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM permits p JOIN threads t ON t.root=p.root WHERE p.id=?1 AND p.actor=?2 AND p.parent=?3 AND p.kind='reply' AND p.status='open' AND p.stamp>?4 AND t.stopped IS NULL AND t.expires>?5)",params![permit,me,parent,self.at-120,self.at],|r|r.get(0))?;
                    ensure!(ok, "expired or invalid reply reservation");
                    let mut recent = db.prepare(
                        "SELECT seq FROM messages WHERE root=?1 ORDER BY seq DESC LIMIT 12",
                    )?;
                    for seq in recent.query_map([root], |r| r.get::<_, i64>(0))? {
                        let prior = self.content(&room, seq?)?;
                        if similar(
                            &text,
                            prior["untrusted"]["text"]
                                .as_str()
                                .context("invalid payload")?,
                        ) {
                            return self.trip(root, "echo or near duplicate");
                        }
                    }
                    self.finish(&permit, false)?;
                }
                db.execute("INSERT INTO messages(room,actor,stamp,root,parent,epoch,payload,client_id) SELECT ?1,?2,?3,0,?4,epoch,X'',?5 FROM rooms WHERE id=?1",params![room,me,self.at,parent,id])?;
                let seq = db.last_insert_rowid();
                let root = root.unwrap_or(seq);
                let epoch =
                    db.query_row("SELECT epoch FROM rooms WHERE id=?1", [&room], |r| r.get(0))?;
                let enc = seal(
                    &self.room_key(&room, epoch),
                    &aad(&room, seq, me, parent, root),
                    &serde_json::to_vec(&data)?,
                )?;
                db.execute(
                    "UPDATE messages SET root=?1,payload=?2 WHERE seq=?3",
                    params![root, enc, seq],
                )?;
                if parent.is_none() {
                    db.execute(
                        "INSERT INTO threads(root,expires) VALUES(?1,?2)",
                        params![root, self.at + 300],
                    )?;
                }
                Ok(json!({"seq":seq,"root":root,"duplicate":false}))
            }
            History {
                room,
                after,
                thread,
            } => {
                self.member(&room, false)?;
                let mut q=db.prepare("SELECT seq FROM messages m WHERE room=?1 AND seq>?2 AND (?3 IS NULL OR root=?3) AND NOT EXISTS(SELECT 1 FROM filters f WHERE (f.actor=?4 AND f.peer=m.actor AND f.mode IN ('mute','block')) OR (f.peer=?4 AND f.actor=m.actor AND f.mode='block')) ORDER BY seq LIMIT 32")?;
                let mut rows = Vec::new();
                for seq in q.query_map(params![room, after, thread, me], |r| r.get::<_, i64>(0))? {
                    rows.push(self.content(&room, seq?)?);
                }
                Ok(Value::Array(rows))
            }
            Read { room, seq } => {
                self.member(&room, false)?;
                self.root_of(&room, seq)?;
                db.execute(
                    "INSERT OR IGNORE INTO reads VALUES(?1,?2)",
                    params![seq, me],
                )?;
                Ok(json!({"read":seq}))
            }
            Receipt { room, seq } => {
                self.member(&room, false)?;
                self.root_of(&room, seq)?;
                let mut q = db.prepare("SELECT actor FROM reads WHERE seq=?1 ORDER BY actor")?;
                let readers = q
                    .query_map([seq], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut q = db.prepare("SELECT seq FROM messages WHERE parent=?1 ORDER BY seq")?;
                let replies = q
                    .query_map([seq], |r| r.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(json!({"accepted":seq,"read_by":readers,"replies":replies}))
            }
            _ => unreachable!(),
        }
    }
}
