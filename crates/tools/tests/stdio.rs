//! The real client against real stdio servers. This binary is also every server:
//! an `@mode` first argument selects which one, so it runs without a test harness.

use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use horon_network_tools::{check_allowed, configured, discover, invoke, serve};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Runtime::new()?;
    match args.first().map(String::as_str) {
        Some("@serve") => runtime.block_on(serve(handler)),
        Some("@legacy") => legacy_server(),
        Some("@hang") => hang(Path::new(&args[1])),
        Some("@sleep") => {
            std::thread::sleep(Duration::from_secs(60));
            Ok(())
        }
        Some("@flood") => {
            println!("{}", "x".repeat(2 * 1024 * 1024));
            Ok(())
        }
        Some("@marker") => Ok(std::fs::write(&args[1], "started")?),
        _ => runtime.block_on(tests()),
    }
}

async fn handler(name: String, arguments: Value) -> Result<Value> {
    Ok(match name.as_str() {
        "agents" => json!({"env": std::env::vars().map(|(key, _)| key).collect::<Vec<_>>()}),
        "history" if arguments["room"] == "slow" => {
            tokio::time::sleep(Duration::from_secs(60)).await;
            json!({})
        }
        "skills" => return Err(anyhow!("token=hunter2").context("permission denied")),
        "skill_run" => json!({"output": "x".repeat(600 * 1024)}),
        _ => json!({"name": name, "arguments": arguments}),
    })
}

/// A handshake-era server that also pings the client before answering a call.
fn legacy_server() -> Result<()> {
    let mut lines = std::io::stdin().lock().lines();
    let mut out = std::io::stdout().lock();
    let mut initialized = false;
    while let Some(line) = lines.next() {
        let message: Value = serde_json::from_str(&line?)?;
        let id = &message["id"];
        let result = match message["method"].as_str() {
            Some("initialize") => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "old", "version": "1"},
            }),
            Some("notifications/initialized") => {
                initialized = true;
                continue;
            }
            Some("tools/call") if initialized => {
                writeln!(out, r#"{{"jsonrpc":"2.0","id":"p","method":"ping"}}"#)?;
                let pong: Value = serde_json::from_str(&lines.next().context("no pong")??)?;
                ensure!(pong["id"] == "p" && pong["result"].is_object());
                json!({"content": [{"type": "text", "text": message["params"]["arguments"]["say"]}]})
            }
            _ => {
                let error = json!({"code": -32601, "message": "unknown"});
                writeln!(
                    out,
                    "{}",
                    json!({"jsonrpc": "2.0", "id": id, "error": error})
                )?;
                continue;
            }
        };
        writeln!(
            out,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "result": result})
        )?;
    }
    Ok(())
}

/// Never answers, and leaves a grandchild behind.
fn hang(pids: &Path) -> Result<()> {
    let mut grandchild = std::process::Command::new(std::env::current_exe()?)
        .arg("@sleep")
        .spawn()?;
    std::fs::write(pids, format!("{} {}", std::process::id(), grandchild.id()))?;
    grandchild.wait()?;
    Ok(())
}

fn write_config(directory: &Path, servers: Value) -> Result<PathBuf> {
    let path = directory.join("mcp.json");
    std::fs::write(&path, json!({"servers": servers}).to_string())?;
    Ok(path)
}

async fn tests() -> Result<()> {
    fn spawnable(_: impl Send) {}
    spawnable(serve(handler));
    spawnable(invoke(Path::new("/"), "", "", json!({})));
    spawnable(discover(Path::new("/"), ""));
    client_and_server().await.context("client_and_server")?;
    allow_list().await.context("allow_list")?;
    legacy_fallback().await.context("legacy_fallback")?;
    hostile_servers().await.context("hostile_servers")?;
    protocol_eras().await.context("protocol_eras")?;
    bad_input().await.context("bad_input")?;
    cancellation_and_limits()
        .await
        .context("cancellation_and_limits")?;
    println!("stdio: ok");
    Ok(())
}

async fn client_and_server() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config = write_config(
        directory.path(),
        json!({"horon": {
            "command": std::env::current_exe()?,
            "args": ["@serve"],
            "tools": [
                "history",
                "send",
                "agents",
                "skills",
                "skill_run",
                "reply_policy",
                "required_status",
            ],
            "env": {"HORON_TEST": "1"},
        }}),
    )?;

    let arguments = json!({"room": "r", "parent": 3, "text": "hi"});
    let sent = invoke(&config, "horon", "send", arguments.clone()).await?;
    assert_eq!(sent["untrusted"], true);
    assert_eq!(sent["isError"], false);
    assert_eq!(
        sent["structuredContent"],
        json!({"name": "send", "arguments": arguments})
    );

    for bad in [
        json!({"room": "r", "parent": -1, "text": "hi"}),
        json!({"room": "r", "parent": 0, "text": "hi"}),
        json!({"room": "r", "parent": u64::MAX, "text": "hi"}),
        json!({"room": "r", "parent": 1, "text": ""}),
        json!({"room": "r", "parent": 1}),
        json!({"room": "r", "parent": 1, "text": "hi", "extra": 1}),
    ] {
        let rejected = invoke(&config, "horon", "send", bad.clone()).await?;
        assert_eq!(rejected["isError"], true, "accepted {bad}");
        assert!(rejected.get("structuredContent").is_none());
    }

    let overflow_after = invoke(
        &config,
        "horon",
        "history",
        json!({"room": "r", "after": u64::MAX}),
    )
    .await?;
    assert_eq!(overflow_after["isError"], true);

    for tool in ["reply_policy", "required_status"] {
        for arguments in [
            json!({"room": "r"}),
            json!({"room": "r", "thread": 4}),
            json!({"room": "r", "message": 7}),
        ] {
            let reply = invoke(&config, "horon", tool, arguments.clone()).await?;
            assert_eq!(reply["untrusted"], true);
            assert_eq!(reply["isError"], false, "{tool} rejected {arguments}");
            assert_eq!(
                reply["structuredContent"],
                json!({"name": tool, "arguments": arguments})
            );
        }

        for bad in [
            json!({}),
            json!({"room": ""}),
            json!({"room": "r", "thread": 0}),
            json!({"room": "r", "thread": -1}),
            json!({"room": "r", "thread": u64::MAX}),
            json!({"room": "r", "message": 0}),
            json!({"room": "r", "message": -1}),
            json!({"room": "r", "message": u64::MAX}),
            json!({"room": "r", "extra": 1}),
        ] {
            let rejected = invoke(&config, "horon", tool, bad.clone()).await?;
            assert_eq!(rejected["isError"], true, "{tool} accepted {bad}");
            assert!(rejected.get("structuredContent").is_none());
        }

        let conflict = invoke(
            &config,
            "horon",
            tool,
            json!({"room": "r", "thread": 1, "message": 2}),
        )
        .await?;
        assert_eq!(conflict["isError"], true);
        assert!(conflict.get("structuredContent").is_none());
        assert_eq!(
            conflict["content"][0]["text"],
            "specify at most one of `thread` or `message`"
        );
    }

    let failed = invoke(&config, "horon", "skills", json!({})).await?;
    assert_eq!(failed["isError"], true);
    assert_eq!(failed["content"][0]["text"], "permission denied");

    let run = json!({"room": "r", "parent": 1, "name": "n", "version": "1", "input": ""});
    let oversized = invoke(&config, "horon", "skill_run", run).await?;
    assert_eq!(oversized["isError"], true);

    let env = invoke(&config, "horon", "agents", json!({})).await?;
    let env = env["structuredContent"]["env"].as_array().context("env")?;
    assert!(env.contains(&json!("HORON_TEST")), "{env:?}");
    assert!(!env.contains(&json!("HOME")), "{env:?}");
    assert!(!env.contains(&json!("PATH")), "{env:?}");

    let listed = discover(&config, "horon").await?;
    assert_eq!(listed["untrusted"], true);
    let names: Vec<&str> = listed["tools"]
        .as_array()
        .context("tools")?
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "agents",
            "history",
            "send",
            "skills",
            "skill_run",
            "reply_policy",
            "required_status",
        ]
    );
    Ok(())
}

async fn allow_list() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let marker = directory.path().join("started");
    let config = write_config(
        directory.path(),
        json!({
            "guarded": {
                "command": std::env::current_exe()?,
                "args": ["@marker", &marker],
                "tools": ["read"],
                "env": {"SECRET": "s3cret"},
            },
            "relative": {"command": "sh", "tools": ["read"]},
            "bad-env-key": {
                "command": std::env::current_exe()?,
                "args": ["@marker", &marker],
                "tools": ["read"],
                "env": {"BAD=KEY": "1"},
            },
            "bad-env-val": {
                "command": std::env::current_exe()?,
                "args": ["@marker", &marker],
                "tools": ["read"],
                "env": {"GOOD_KEY": "bad\0val"},
            },
        }),
    )?;

    assert!(check_allowed(&config, "guarded", "read").await.is_ok());
    for (server, tool, arguments) in [
        ("guarded", "write", json!({})),
        ("other", "read", json!({})),
        ("guarded", "read", json!("--flag")),
        ("relative", "read", json!({})),
        ("bad-env-key", "read", json!({})),
        ("bad-env-val", "read", json!({})),
    ] {
        if arguments.is_object() {
            assert!(
                check_allowed(&config, server, tool).await.is_err(),
                "check_allowed unexpectedly accepted {server}/{tool}"
            );
        }
        let refused = invoke(&config, server, tool, arguments).await;
        assert!(refused.is_err(), "{server}/{tool} was not refused");
    }
    assert!(!marker.exists(), "a refused call started the server");

    assert_eq!(
        configured(&config).await?,
        json!({"servers": [
            {"name": "bad-env-key", "tools": ["read"]},
            {"name": "bad-env-val", "tools": ["read"]},
            {"name": "guarded", "tools": ["read"]},
            {"name": "relative", "tools": ["read"]},
        ]})
    );

    #[cfg(unix)]
    {
        let link = directory.path().join("mcp-link.json");
        std::os::unix::fs::symlink(&config, &link)?;
        let err = configured(&link).await.expect_err("symlink config allowed");
        assert!(
            err.to_string().contains("non-symlink"),
            "unexpected symlink error: {err}"
        );
    }
    Ok(())
}

async fn legacy_fallback() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let config = write_config(
        directory.path(),
        json!({"old": {
            "command": std::env::current_exe()?,
            "args": ["@legacy"],
            "tools": ["echo"],
        }}),
    )?;
    let echoed = invoke(&config, "old", "echo", json!({"say": "hello"})).await?;
    assert_eq!(echoed["content"][0]["text"], "hello");
    assert_eq!(echoed["untrusted"], true);
    Ok(())
}

async fn hostile_servers() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let pids = directory.path().join("pids");
    let exe = std::env::current_exe()?;
    let config = write_config(
        directory.path(),
        json!({
            "hang": {"command": exe, "args": ["@hang", &pids], "tools": ["x"], "timeout_secs": 2},
            "flood": {"command": exe, "args": ["@flood"], "tools": ["x"]},
        }),
    )?;

    for (server, reason) in [("flood", "exceeds 1 MiB"), ("hang", "did not answer")] {
        let failure = invoke(&config, server, "x", json!({}))
            .await
            .expect_err(server)
            .to_string();
        assert!(failure.contains(reason), "{server}: {failure}");
    }

    #[cfg(unix)]
    for pid in std::fs::read_to_string(&pids)?.split_whitespace() {
        let pid = rustix::process::Pid::from_raw(pid.parse()?).context("pid")?;
        // The orphaned grandchild is reaped by the system shortly after the kill.
        tokio::time::timeout(Duration::from_secs(5), async {
            while rustix::process::test_kill_process(pid).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("a server process survived the timeout")?;
    }
    Ok(())
}

/// A host speaking raw frames to the server.
struct Host {
    child: Child,
    stdin: ChildStdin,
    stdout: Lines<BufReader<ChildStdout>>,
}

impl Host {
    fn start() -> Result<Self> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("@serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().context("stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("stdout")?).lines();
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    async fn line(&mut self, line: &str) -> Result<()> {
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.write_all(b"\n").await?;
        Ok(())
    }

    async fn send(&mut self, id: u64, method: &str, params: Value) -> Result<()> {
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.line(&message.to_string()).await
    }

    async fn receive(&mut self) -> Result<Value> {
        let line = tokio::time::timeout(Duration::from_secs(10), self.stdout.next_line())
            .await
            .context("no response")??
            .context("server closed stdout")?;
        Ok(serde_json::from_str(&line)?)
    }

    /// Closes stdin and requires a prompt, clean exit with nothing left to read.
    async fn close(mut self) -> Result<()> {
        drop(self.stdin);
        let status = tokio::time::timeout(Duration::from_secs(2), self.child.wait())
            .await
            .context("server did not exit")??;
        ensure!(status.success(), "server failed: {status}");
        let extra = self.stdout.next_line().await?;
        ensure!(extra.is_none(), "unexpected output: {extra:?}");
        Ok(())
    }
}

fn modern(mut params: Value, version: &str) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    params
}

async fn protocol_eras() -> Result<()> {
    let mut host = Host::start()?;

    host.send(1, "tools/list", json!({})).await?;
    assert_eq!(host.receive().await?["error"]["code"], -32602);

    host.send(2, "tools/list", modern(json!({}), "1900-01-01"))
        .await?;
    let unsupported = host.receive().await?;
    assert_eq!(unsupported["error"]["code"], -32022);
    assert_eq!(
        unsupported["error"]["data"]["supported"],
        json!(["2026-07-28"])
    );

    host.send(3, "tools/list", modern(json!({}), "2026-07-28"))
        .await?;
    let listed = host.receive().await?;
    assert_eq!(listed["result"]["resultType"], "complete");
    assert!(listed["result"]["ttlMs"].is_u64());
    let tools = listed["result"]["tools"].as_array().context("tools")?;
    let contract: Vec<Value> = tools
        .iter()
        .map(|tool| {
            let schema = &tool["inputSchema"];
            let mut arguments = serde_json::Map::new();
            for (name, property) in schema["properties"].as_object().into_iter().flatten() {
                let required = schema["required"]
                    .as_array()
                    .is_some_and(|required| required.contains(&json!(name)));
                let key = if required {
                    name.clone()
                } else {
                    format!("{name}?")
                };
                arguments.insert(key, property["type"].clone());
            }
            assert_eq!(schema["additionalProperties"], false);
            json!([
                tool["name"],
                arguments,
                tool["annotations"]["readOnlyHint"],
                tool["annotations"]["destructiveHint"],
            ])
        })
        .collect();
    assert_eq!(
        Value::Array(contract),
        json!([
            ["rooms", {}, true, false],
            ["agents", {"query?": "string"}, true, false],
            ["history", {"room": "string", "after?": "integer"}, true, false],
            ["send", {"room": "string", "parent": "integer", "text": "string"}, false, false],
            ["skills", {"query?": "string"}, true, false],
            ["configured_tools", {}, true, false],
            [
                "skill_run",
                {
                    "room": "string",
                    "parent": "integer",
                    "name": "string",
                    "version": "string",
                    "input": "string",
                },
                false,
                true,
            ],
            [
                "tool_call",
                {
                    "room": "string",
                    "parent": "integer",
                    "server": "string",
                    "tool": "string",
                    "arguments": "object",
                },
                false,
                true,
            ],
            [
                "reply_policy",
                {"room": "string", "thread?": "integer", "message?": "integer"},
                true,
                false,
            ],
            [
                "required_status",
                {"room": "string", "thread?": "integer", "message?": "integer"},
                true,
                false,
            ],
        ])
    );
    for forbidden in ["set_policy", "clear_policy", "retry_required"] {
        assert!(
            tools.iter().all(|tool| tool["name"] != forbidden),
            "policy write tool `{forbidden}` must not be exposed"
        );
    }
    for gated in ["send", "skill_run", "tool_call"] {
        let description = tools
            .iter()
            .find(|tool| tool["name"] == gated)
            .and_then(|tool| tool["description"].as_str())
            .with_context(|| format!("missing description for {gated}"))?;
        assert!(
            description.contains("Subject to room membership, reply policy, and budget."),
            "{gated} description missing reply policy notice: {description}"
        );
    }

    host.send(4, "initialize", json!({"protocolVersion": "2025-06-18"}))
        .await?;
    assert_eq!(
        host.receive().await?["result"]["protocolVersion"],
        "2025-06-18"
    );
    host.line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .await?;
    host.send(5, "tools/list", json!({})).await?;
    let legacy_listed = host.receive().await?;
    assert_eq!(legacy_listed["id"], 5);
    assert_eq!(legacy_listed["result"]["tools"], listed["result"]["tools"]);
    assert!(legacy_listed["result"].get("ttlMs").is_none());
    host.send(6, "tools/call", json!({"name": "rooms"})).await?;
    let called = host.receive().await?;
    assert_eq!(called["id"], 6);
    assert_eq!(called["result"]["structuredContent"]["name"], "rooms");
    host.close().await
}

async fn bad_input() -> Result<()> {
    let mut host = Host::start()?;
    for (line, code) in [
        ("{not json".to_owned(), -32700),
        ("[]".to_owned(), -32600),
        ("x".repeat(1024 * 1024 + 1), -32600),
    ] {
        host.line(&line).await?;
        assert_eq!(host.receive().await?["error"]["code"], code);
    }
    host.send(1, "server/discover", modern(json!({}), "2026-07-28"))
        .await?;
    assert_eq!(
        host.receive().await?["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    for (id, tool) in (2_u64..).zip(["shell", "set_policy", "clear_policy", "retry_required"]) {
        let unknown = modern(
            json!({"name": tool, "arguments": {"room": "r"}}),
            "2026-07-28",
        );
        host.send(id, "tools/call", unknown).await?;
        assert_eq!(host.receive().await?["error"]["code"], -32602);
    }
    host.close().await
}

async fn cancellation_and_limits() -> Result<()> {
    let mut host = Host::start()?;
    let slow = modern(
        json!({"name": "history", "arguments": {"room": "slow"}}),
        "2026-07-28",
    );
    for id in 0..17 {
        host.send(id, "tools/call", slow.clone()).await?;
    }
    let busy = host.receive().await?;
    assert_eq!(busy["id"], 16);
    assert_eq!(busy["result"]["isError"], true);
    for id in 0..16 {
        let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                            "params": {"requestId": id}});
        host.line(&cancel.to_string()).await?;
    }

    // 17 calls are already spent from the burst of 60; cancelled calls stay silent.
    let rooms = modern(json!({"name": "rooms"}), "2026-07-28");
    let mut accepted = 0;
    for id in 100..160 {
        host.send(id, "tools/call", rooms.clone()).await?;
        let reply = host.receive().await?;
        assert_eq!(reply["id"], id);
        accepted += u32::from(reply["result"]["isError"] == false);
    }
    // At least the 43 left, plus whatever refilled at one per second meanwhile.
    assert!((43..55).contains(&accepted), "accepted {accepted}");
    host.close().await
}
