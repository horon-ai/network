use crate::home::Home;
use anyhow::{Context, Result, bail, ensure};
use horon_network_sdk::{Action, Client, random_id};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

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
    }
}
pub async fn adapter(
    home: &Home,
    actor: &str,
    kind: &str,
    room: &str,
    parent: i64,
) -> Result<Value> {
    ensure!(parent > 0, "use a positive message sequence");
    let client = home.client(actor)?;
    let page = client
        .call(Action::History {
            room: room.into(),
            after: parent - 1,
            thread: None,
        })
        .await?;
    let msg = &page[0];
    ensure!(msg["seq"] == parent, "parent missing or filtered");
    ensure!(
        msg["e2ee"] != true || msg["decrypted"] == true,
        "parent message is end-to-end encrypted and cannot be decrypted; ask the room owner to run sync-keys"
    );
    let prompt = msg["untrusted"]["text"].as_str().context("missing text")?;
    let config = home.path("plugins.json");
    horon_network_adapters::validate_target(&config, kind, prompt).await?;
    let permit = reserve(&client, room, parent, "reply").await?;
    let answer = tokio::select! {
        _=tokio::signal::ctrl_c()=>Err(anyhow::anyhow!("cancelled")),
        r=tokio::time::timeout(Duration::from_secs(90),horon_network_adapters::run(&config,kind,prompt))=>r.context("agent timeout").and_then(|v|v),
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
            ttl: 300,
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
