use super::*;
use std::collections::HashSet;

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

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRow> {
    Ok(MessageRow {
        seq: r.get(0)?,
        actor: r.get(1)?,
        stamp: r.get(2)?,
        parent: r.get(3)?,
        root: r.get(4)?,
        epoch: r.get(5)?,
        payload: r.get(6)?,
        client_id: r.get(7)?,
    })
}

struct RoomKeyCache<'a, 'b> {
    ctx: &'a ContextTx<'b>,
    room: &'a str,
    cached: Option<(i64, Zeroizing<[u8; 32]>)>,
}

impl<'a, 'b> RoomKeyCache<'a, 'b> {
    fn new(ctx: &'a ContextTx<'b>, room: &'a str) -> Self {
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

fn decrypt_row(keys: &mut RoomKeyCache<'_, '_>, room: &str, row: MessageRow) -> Result<Value> {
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

impl ContextTx<'_> {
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
                let (room_e2ee, epoch, owner): (bool, i64, String) = db
                    .prepare_cached("SELECT e2ee, epoch, owner FROM rooms WHERE id=?1")?
                    .query_row([&room], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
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
                        link.as_deref().is_none_or(valid_https_link),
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
                    let peer: String = db
                        .prepare_cached("SELECT actor FROM members WHERE room=?1 AND actor!=?2")?
                        .query_row(params![room, me], |r| r.get(0))
                        .optional()?
                        .context("DM peer unavailable")?;
                    ensure!(!self.blocked(&peer)?, "DM blocked");
                }
                let id = id.context("provide a stable message ID for retries")?;
                valid_id(&id)?;
                if let Some((original, row)) = db
                    .prepare_cached(
                        "SELECT room,seq,actor,stamp,parent,root,epoch,payload,client_id FROM messages WHERE actor=?1 AND client_id=?2",
                    )?
                    .query_row(params![me, id], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            MessageRow {
                                seq: r.get(1)?,
                                actor: r.get(2)?,
                                stamp: r.get(3)?,
                                parent: r.get(4)?,
                                root: r.get(5)?,
                                epoch: r.get(6)?,
                                payload: r.get(7)?,
                                client_id: r.get(8)?,
                            },
                        ))
                    })
                    .optional()?
                {
                    ensure!(original == room, "message ID already used");
                    let seq = row.seq;
                    let msg_root = row.root;
                    let old_epoch = row.epoch;
                    let mut keys = RoomKeyCache::new(self, &room);
                    let old = decrypt_row(&mut keys, &room, row)?;
                    ensure!(
                        old["parent"] == json!(parent),
                        "message ID reused with different content"
                    );
                    if room_e2ee {
                        let req_epoch = client_epoch.unwrap_or(0);
                        if req_epoch != old_epoch {
                            bail!("message ID already committed at epoch {old_epoch}");
                        }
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
                            policy::SendPolicyOpts {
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
                        let pending: bool = db
                            .prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM members m JOIN actors a ON a.id=m.actor WHERE m.room=?1 AND m.role!='invited' AND a.public_key IS NOT NULL AND NOT EXISTS(SELECT 1 FROM room_keys rk WHERE rk.room=m.room AND rk.epoch=?2 AND rk.recipient=m.actor))",
                            )?
                            .query_row(params![room, epoch], |r| r.get(0))?;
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
                        policy::SendPolicyOpts {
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
                    let ok: bool = db
                        .prepare_cached(
                            "SELECT EXISTS(SELECT 1 FROM permits p JOIN threads t ON t.root=p.root WHERE p.id=?1 AND p.actor=?2 AND p.parent=?3 AND p.kind='reply' AND p.status='open' AND p.stamp>?4 AND t.stopped IS NULL AND t.expires>?5)",
                        )?
                        .query_row(params![permit, me, parent_seq, self.at - 120, self.at], |r| {
                            r.get(0)
                        })?;
                    ensure!(ok, "expired or invalid reply reservation");
                    if !room_e2ee {
                        let mut candidate = NormalizedText::new(&text);
                        let mut recent = db.prepare_cached(
                            "SELECT seq,actor,stamp,parent,root,epoch,payload,client_id FROM messages WHERE root=?1 ORDER BY seq DESC LIMIT 12",
                        )?;
                        for row in recent.query_map([root], read_row)? {
                            let prior = decrypt_row(&mut keys, &room, row?)?;
                            if let Some(prior_text) = prior["untrusted"]["text"].as_str()
                                && candidate.matches(prior_text)
                            {
                                return self.trip(root, "echo or near duplicate");
                            }
                        }
                    }
                    self.finish_for_send(&permit)?;
                }
                let seq: i64 = db
                    .prepare_cached(
                        "SELECT max(coalesce((SELECT seq FROM sqlite_sequence WHERE name='messages'),0), coalesce((SELECT max(seq) FROM messages),0)) + 1",
                    )?
                    .query_row([], |r| r.get(0))?;
                let root = root.unwrap_or(seq);
                let mut aad_stack = [0u8; 256];
                let mut aad_heap = Vec::new();
                let aad = message_aad(&room, seq, me, parent, root, &mut aad_stack, &mut aad_heap);
                let encoded = Zeroizing::new(serde_json::to_vec(&data)?);
                let enc = seal(keys.get(epoch), aad, &encoded)?;
                db.prepare_cached(
                    "INSERT INTO messages(seq,room,actor,stamp,root,parent,epoch,payload,client_id) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                )?
                .execute(params![seq, room, me, self.at, root, parent, epoch, enc, id])?;
                if parent.is_none() {
                    db.prepare_cached("INSERT INTO threads(root,expires) VALUES(?1,?2)")?
                        .execute(params![
                            root,
                            self.at.saturating_add(DEFAULT_MESSAGE_TTL_SECS)
                        ])?;
                } else {
                    db.prepare_cached(
                        "UPDATE threads SET expires = max(expires, ?1) \
                         WHERE root = ?2 AND auto = 0 AND stopped IS NULL AND expires > ?3",
                    )?
                    .execute(params![
                        self.at.saturating_add(DEFAULT_MESSAGE_TTL_SECS),
                        root,
                        self.at
                    ])?;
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
                let mut q = db.prepare_cached(
                    "SELECT seq,actor,stamp,parent,root,epoch,payload,client_id FROM messages m WHERE room=?1 AND seq>?2 AND (?3 IS NULL OR root=?3) AND NOT EXISTS(SELECT 1 FROM filters f WHERE (f.actor=?4 AND f.peer=m.actor AND f.mode IN ('mute','block')) OR (f.peer=?4 AND f.actor=m.actor AND f.mode='block')) ORDER BY seq LIMIT 32",
                )?;
                let mut keys = RoomKeyCache::new(self, &room);
                let mut rows = Vec::with_capacity(32);
                for row in q.query_map(params![room, after, thread, me], read_row)? {
                    rows.push(decrypt_row(&mut keys, &room, row?)?);
                }
                Ok(Value::Array(rows))
            }
            Read { room, seq } => {
                self.member(&room, false)?;
                self.root_of(&room, seq)?;
                db.prepare_cached("INSERT OR IGNORE INTO reads VALUES(?1,?2)")?
                    .execute(params![seq, me])?;
                Ok(json!({"read": seq}))
            }
            Receipt { room, seq } => {
                self.member(&room, false)?;
                self.root_of(&room, seq)?;
                let mut q =
                    db.prepare_cached("SELECT actor FROM reads WHERE seq=?1 ORDER BY actor")?;
                let readers = q
                    .query_map([seq], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut q =
                    db.prepare_cached("SELECT seq FROM messages WHERE parent=?1 ORDER BY seq")?;
                let replies = q
                    .query_map([seq], |r| r.get::<_, i64>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let required = self.receipt_required_summary(seq)?;
                Ok(
                    json!({"accepted": seq, "read_by": readers, "replies": replies, "required": required}),
                )
            }
            _ => unreachable!(),
        }
    }
}
