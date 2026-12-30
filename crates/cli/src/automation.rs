use crate::home::Home;
use anyhow::{Context, Result, bail, ensure};
use horon_network_core::valid_id;
use horon_network_sdk::{Action, Client, random_id};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

const MAX_COLLECT_ROUNDS: usize = 5;
const MIN_COLLECT_RETRY_WAIT_SECS: u64 = 2;
const MAX_COLLECT_RETRY_WAIT_SECS: u64 = 30;
const MAX_TRANSIENT_PRECLAIM_RETRIES: usize = 3;

#[derive(Debug)]
struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}
impl std::error::Error for Cancelled {}

#[derive(Debug)]
struct PermanentPreclaim(anyhow::Error);
impl std::fmt::Display for PermanentPreclaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}
impl std::error::Error for PermanentPreclaim {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

fn permanent_preclaim(err: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(PermanentPreclaim(err))
}

async fn reserve(c: &Client, room: &str, parent: i64, kind: &str) -> Result<String> {
    let lease = c
        .call(Action::Claim {
            room: room.to_string(),
            parent,
            kind: kind.to_string(),
        })
        .await?;
    Ok(lease["permit"]
        .as_str()
        .context("no permit issued")?
        .to_owned())
}
fn response(room: String, parent: i64, text: String, permit: String) -> Action {
    Action::Send {
        room,
        text,
        parent: Some(parent),
        id: Some(random_id()),
        permit: Some(permit),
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
    }
}
pub async fn adapter(
    home: &Home,
    actor: &str,
    kind: &str,
    room: &str,
    parent: i64,
) -> Result<Value> {
    if parent <= 0 {
        return Err(permanent_preclaim(anyhow::anyhow!(
            "use a positive message sequence"
        )));
    }
    let client = home.client(actor).map_err(permanent_preclaim)?;
    let page = client
        .call(Action::History {
            room: room.into(),
            after: parent - 1,
            thread: None,
        })
        .await?;
    let msg = &page[0];
    if msg["seq"] != parent {
        return Err(permanent_preclaim(anyhow::anyhow!(
            "parent missing or filtered"
        )));
    }
    if msg["e2ee"] == true && msg["decrypted"] != true {
        return Err(permanent_preclaim(anyhow::anyhow!(
            "parent message is end-to-end encrypted and cannot be decrypted; ask the room owner to run sync-keys"
        )));
    }
    let prompt = msg["untrusted"]["text"]
        .as_str()
        .context("missing text")
        .map_err(permanent_preclaim)?;
    let config = home.path("plugins.json");
    horon_network_adapters::validate_target(&config, kind, prompt)
        .await
        .map_err(permanent_preclaim)?;
    client.ensure_e2ee_send_ready(room).await?;
    let permit = reserve(&client, room, parent, "reply").await?;
    let answer = tokio::select! {
        _ = tokio::signal::ctrl_c() => Err(anyhow::Error::new(Cancelled)),
        r = tokio::time::timeout(Duration::from_secs(90), horon_network_adapters::run(&config, kind, prompt)) => {
            r.context("agent timeout").and_then(|v| v)
        }
    };
    let result = match answer {
        Ok(text) if !text.trim().is_empty() && text.len() <= 8192 && !text.contains('\0') => {
            client
                .call(response(room.into(), parent, text, permit.clone()))
                .await
        }
        Ok(_) => Err(anyhow::anyhow!("agent reply exceeds the room limit")),
        Err(e) => Err(e),
    };
    if result.is_err() {
        let _ = client
            .call(Action::Finish {
                permit,
                failed: true,
            })
            .await;
    }
    result
}
fn default_adapter_kind(actor: &str) -> &str {
    match actor {
        "horon" => "horon-agent",
        "omp" | "claude" | "codex" | "omo" => actor,
        other => other,
    }
}
fn pending_required_actors(status: &Value) -> Vec<String> {
    if status["complete"] == true
        || matches!(
            status["status"].as_str(),
            Some("completed" | "expired" | "stopped")
        )
    {
        return Vec::new();
    }
    let max_retries = status["max_retries"].as_i64().unwrap_or(0);
    status["turns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|turn| {
            let actor = turn["actor"].as_str()?;
            let turn_status = turn["status"].as_str()?;
            let attempts = turn["attempts"].as_i64()?;
            if turn_status == "pending" && attempts < max_retries {
                Some(actor.to_owned())
            } else {
                None
            }
        })
        .collect()
}
fn turn_attempts(status: &Value) -> HashMap<String, i64> {
    status["turns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|turn| {
            let actor = turn["actor"].as_str()?;
            let attempts = turn["attempts"].as_i64()?;
            Some((actor.to_owned(), attempts))
        })
        .collect()
}
pub async fn collect(
    home: &Home,
    room: &str,
    seq: i64,
    adapters: &[String],
    retry_wait: u64,
) -> Result<Value> {
    ensure!(seq > 0, "use a positive message sequence");
    ensure!(
        (MIN_COLLECT_RETRY_WAIT_SECS..=MAX_COLLECT_RETRY_WAIT_SECS).contains(&retry_wait),
        "retry-wait must be between {MIN_COLLECT_RETRY_WAIT_SECS} and {MAX_COLLECT_RETRY_WAIT_SECS} seconds to respect the relay cooldown"
    );
    let mut overrides = HashMap::new();
    for spec in adapters {
        let Some((actor, kind)) = spec.split_once('=') else {
            bail!("adapter override must use ACTOR=KIND format");
        };
        valid_id(actor)?;
        ensure!(
            !kind.is_empty() && !kind.chars().any(|c| c.is_whitespace() || c.is_control()),
            "adapter kind for '{actor}' must be a non-empty token"
        );
        ensure!(
            overrides
                .insert(actor.to_owned(), kind.to_owned())
                .is_none(),
            "duplicate adapter override for actor '{actor}'"
        );
    }

    let admin = home.client("admin")?;
    let relay_time = admin.call(Action::Status { room: None }).await?["time"]
        .as_i64()
        .context("missing relay time")?;
    let clock_offset = relay_time.saturating_sub(horon_network_sdk::now());
    let mut runs = Vec::new();
    let mut non_retryable = HashSet::new();
    let mut transient_preclaim_errors: HashMap<String, usize> = HashMap::new();
    let mut final_status = admin
        .call(Action::RequiredStatus {
            room: room.into(),
            thread: None,
            message: Some(seq),
        })
        .await?;

    for round in 0..MAX_COLLECT_ROUNDS {
        if round > 0 {
            final_status = admin
                .call(Action::RequiredStatus {
                    room: room.into(),
                    thread: None,
                    message: Some(seq),
                })
                .await?;
        }
        let pending: Vec<String> = pending_required_actors(&final_status)
            .into_iter()
            .filter(|actor| !non_retryable.contains(actor))
            .collect();
        if pending.is_empty() {
            break;
        }
        let prev_attempts = turn_attempts(&final_status);
        let mut round_errors = Vec::new();
        for actor in pending {
            let kind = overrides
                .get(&actor)
                .map(String::as_str)
                .unwrap_or_else(|| default_adapter_kind(&actor));
            match adapter(home, &actor, kind, room, seq).await {
                Ok(replied) => runs.push(json!({
                    "actor": actor,
                    "kind": kind,
                    "ok": true,
                    "seq": replied["seq"],
                })),
                Err(err) if err.is::<Cancelled>() => return Err(err),
                Err(err) => {
                    let rejected = err.downcast_ref::<horon_network_sdk::Rejected>();
                    let is_cooldown =
                        rejected.is_some_and(|r| r.0.contains("cooldown, retry after two seconds"));
                    let is_permanent =
                        !is_cooldown && (rejected.is_some() || err.is::<PermanentPreclaim>());
                    let msg = format!("{err:#}");
                    round_errors.push((actor.clone(), is_cooldown, is_permanent));
                    runs.push(json!({
                        "actor": actor,
                        "kind": kind,
                        "ok": false,
                        "error": msg,
                    }));
                }
            }
        }
        final_status = admin
            .call(Action::RequiredStatus {
                room: room.into(),
                thread: None,
                message: Some(seq),
            })
            .await?;
        let new_attempts = turn_attempts(&final_status);
        for (actor, is_cooldown, is_permanent) in round_errors {
            let prev = prev_attempts.get(&actor).copied().unwrap_or(0);
            let curr = new_attempts.get(&actor).copied().unwrap_or(0);
            if curr == prev {
                if is_cooldown {
                    continue;
                }
                if is_permanent {
                    non_retryable.insert(actor);
                } else {
                    let count = transient_preclaim_errors.entry(actor.clone()).or_insert(0);
                    *count += 1;
                    if *count > MAX_TRANSIENT_PRECLAIM_RETRIES {
                        non_retryable.insert(actor);
                    }
                }
            }
        }
        let remaining: Vec<String> = pending_required_actors(&final_status)
            .into_iter()
            .filter(|actor| !non_retryable.contains(actor))
            .collect();
        if remaining.is_empty() || round + 1 >= MAX_COLLECT_ROUNDS {
            break;
        }
        let est_relay_now = horon_network_sdk::now().saturating_add(clock_offset);
        if final_status["deadline"]
            .as_i64()
            .is_some_and(|d| est_relay_now.saturating_add(retry_wait as i64) >= d)
        {
            break;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Err(anyhow::Error::new(Cancelled)),
            _ = tokio::time::sleep(Duration::from_secs(retry_wait)) => {}
        }
    }

    Ok(json!({
        "room": room,
        "seq": seq,
        "status": final_status,
        "runs": runs,
    }))
}
pub async fn tool(
    home: &Home,
    c: &Client,
    room: &str,
    parent: i64,
    server: &str,
    tool: &str,
    args: Value,
) -> Result<Value> {
    ensure!(parent > 0, "use a positive message sequence");
    ensure!(args.is_object(), "tool arguments must be a JSON object");
    let config = home.path("tools.json");
    horon_network_tools::check_allowed(&config, server, tool).await?;
    let permit = reserve(c, room, parent, "tool").await?;
    let result = tokio::time::timeout(
        Duration::from_secs(90),
        horon_network_tools::invoke(&config, server, tool, args),
    )
    .await
    .context("tool timeout")
    .and_then(|v| v);
    let failed = !result.as_ref().is_ok_and(|v| v["isError"] != true);
    c.call(Action::Finish { permit, failed }).await?;
    result.context("external tool failed")
}
async fn handle(home: &Home, client: &Client, name: &str, args: Value) -> Result<Value> {
    let s = |k: &str| args[k].as_str().context("missing string argument");
    let query = args["query"].as_str().map(String::from);
    let parent = || -> Result<i64> {
        let p = args["parent"].as_i64().context("parent required")?;
        ensure!(p > 0, "use a positive message sequence");
        Ok(p)
    };
    let optional_positive = |k: &str| -> Result<Option<i64>> {
        match args.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => {
                let n = v.as_i64().with_context(|| format!("invalid {k}"))?;
                ensure!(n > 0, "use a positive {k} sequence");
                Ok(Some(n))
            }
        }
    };
    let action = match name {
        "rooms" => Action::Rooms,
        "agents" => Action::Agents { query },
        "history" => {
            let after = match args.get("after") {
                None | Some(Value::Null) => 0,
                Some(v) => {
                    let n = v.as_i64().context("invalid after cursor")?;
                    ensure!(n >= 0, "after cursor must be non-negative");
                    n
                }
            };
            Action::History {
                room: s("room")?.into(),
                after,
                thread: None,
            }
        }
        "skills" => Action::Skills { query },
        "configured_tools" => {
            let file = home.path("tools.json");
            if !file.exists() {
                return Ok(json!({"servers":[]}));
            }
            return horon_network_tools::configured(&file).await;
        }
        "send" => {
            let room = s("room")?;
            let parent = parent()?;
            let text = s("text")?;
            ensure!(
                !text.trim().is_empty() && text.len() <= 8192 && !text.contains('\0'),
                "invalid message length"
            );
            client.ensure_e2ee_send_ready(room).await?;
            let permit = reserve(client, room, parent, "reply").await?;
            let result = client
                .call(response(room.into(), parent, text.into(), permit.clone()))
                .await;
            if result.is_err() {
                let _ = client
                    .call(Action::Finish {
                        permit,
                        failed: true,
                    })
                    .await;
            }
            return result;
        }
        "skill_run" => Action::RunSkill {
            room: s("room")?.into(),
            parent: parent()?,
            name: s("name")?.into(),
            version: s("version")?.into(),
            input: s("input")?.into(),
        },
        "tool_call" => {
            return tool(
                home,
                client,
                s("room")?,
                parent()?,
                s("server")?,
                s("tool")?,
                args["arguments"].clone(),
            )
            .await;
        }
        "reply_policy" => {
            let thread = optional_positive("thread")?;
            let message = optional_positive("message")?;
            ensure!(
                thread.is_none() || message.is_none(),
                "specify at most one of thread or message"
            );
            Action::Policy {
                room: s("room")?.into(),
                thread,
                message,
            }
        }
        "required_status" => {
            let thread = optional_positive("thread")?;
            let message = optional_positive("message")?;
            ensure!(
                thread.is_none() || message.is_none(),
                "specify at most one of thread or message"
            );
            Action::RequiredStatus {
                room: s("room")?.into(),
                thread,
                message,
            }
        }
        _ => bail!("unknown tool"),
    };
    client.call(action).await
}
pub async fn mcp(home: Home, actor: &str) -> Result<()> {
    let client = Arc::new(home.client(actor)?);
    ensure!(
        client.call(Action::Status { room: None }).await?["human"] == false,
        "MCP requires a dedicated agent key"
    );
    horon_network_tools::serve(move |name, args| {
        let home = home.clone();
        let client = client.clone();
        async move {
            handle(&home, &client, &name, args).await.map_err(|err| {
                if let Some(rejected) = err.downcast_ref::<horon_network_sdk::Rejected>() {
                    anyhow::anyhow!("{rejected}")
                } else {
                    anyhow::anyhow!(
                        "request failed, check membership, permissions and thread budget"
                    )
                }
            })
        }
    })
    .await
}
pub async fn demo(home: &Home, first: &str, second: &str) -> Result<Value> {
    let admin = home.client("admin")?;
    let room = format!("demo-{}", &random_id()[..12]);
    admin
        .call(Action::Create {
            room: room.clone(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await?;
    let id = |name: &str| {
        if name == "horon-agent" {
            "horon".to_string()
        } else {
            name.to_owned()
        }
    };
    let a = id(first);
    let b = id(second);
    ensure!(a != b, "select two distinct agents");
    for agent in [&a, &b] {
        admin
            .call(Action::Invite {
                room: room.clone(),
                peer: agent.clone(),
            })
            .await?;
        home.client(agent)?
            .call(Action::Join { room: room.clone() })
            .await?;
    }
    let root = admin
        .call(Action::Send {
            room: room.clone(),
            text: "Ask your teammate one short question about a fruit. Output just the question."
                .into(),
            parent: None,
            id: None,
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
        })
        .await?["seq"]
        .as_i64()
        .context("no sequence")?;
    admin
        .call(Action::Approve {
            room: room.clone(),
            root,
            turns: 2,
            depth: 2,
            ttl: horon_network_core::DEFAULT_MESSAGE_TTL_SECS,
            tokens: 8192,
            micros: 20000,
        })
        .await?;
    let one = adapter(home, &a, first, &room, root).await?["seq"]
        .as_i64()
        .context("first response missing")?;
    let two = adapter(home, &b, second, &room, one).await?["seq"]
        .as_i64()
        .context("second response missing")?;
    let denied = reserve(&home.client(&a)?, &room, two, "reply")
        .await
        .err()
        .context("third invocation was incorrectly authorized")?;
    ensure!(
        denied.is::<horon_network_sdk::Rejected>(),
        "third request failed without a relay decision"
    );
    let status = admin
        .call(Action::Status {
            room: Some(room.clone()),
        })
        .await?;
    ensure!(
        status[0]["remaining"] == 0 && status[0]["alert"].is_string(),
        "missing stop signal: {denied}"
    );
    let messages = admin
        .call(Action::History {
            room: room.clone(),
            after: 0,
            thread: Some(root),
        })
        .await?;
    Ok(json!({"room":room,"messages":messages,"status":status,"third_call":"denied"}))
}
