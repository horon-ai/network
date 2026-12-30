use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_horon-network");

struct Node {
    _temp: tempfile::TempDir,
    home: PathBuf,
    addr: String,
}

impl Node {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("node");
        static PORTS: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
        let mut ports = PORTS.lock().unwrap();
        let base = 21000u16 + (std::process::id() as u16 % 2000);
        let addr = (0u16..1500)
            .find_map(|offset| {
                let port = base + offset;
                if ports.contains(&port) {
                    return None;
                }
                let listener = TcpListener::bind(("127.0.0.1", port)).ok()?;
                let local = listener.local_addr().ok()?;
                ports.push(local.port());
                Some(local.to_string())
            })
            .expect("free loopback test port");
        Self {
            _temp: temp,
            home,
            addr,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.arg("--home")
            .arg(&self.home)
            .arg("--json")
            .env_remove("HORON_NETWORK_URL")
            .env_remove("HORON_NETWORK_ACTOR");
        cmd
    }

    fn ok(&self, args: &[&str]) -> Value {
        decode(self.cmd().args(args).output().unwrap())
    }

    fn deny(&self, args: &[&str]) {
        let o = self.cmd().args(args).output().unwrap();
        assert!(!o.status.success(), "unexpected acceptance {args:?}");
        assert!(serde_json::from_slice::<Value>(&o.stderr).unwrap()["error"].is_string());
    }

    fn setup(&self) -> Value {
        self.ok(&["setup", "--bind", &self.addr])
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.cmd().arg("shutdown").output();
    }
}

fn decode(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn mcp_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

fn rpc(
    stdin: &mut impl Write,
    stdout: &mut BufReader<impl std::io::Read>,
    id: u64,
    method: &str,
    mut params: Value,
) -> Value {
    params["_meta"] = mcp_meta();
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    writeln!(stdin, "{req}").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
fn mcp_stdio_bridge_enforces_agent_identity_and_surfaces_safe_policy_errors() {
    let n = Node::new();
    n.setup();
    n.ok(&["create", "bridge"]);
    n.ok(&["invite", "bridge", "omp"]);
    n.ok(&["--as", "omp", "join", "bridge"]);
    n.ok(&["send", "bridge", "hello from human", "--id", "root-1"]);

    // Human administrator key cannot start the MCP agent bridge.
    n.deny(&["mcp"]);

    let mut child = n
        .cmd()
        .args(["--as", "omp", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let discover = rpc(&mut stdin, &mut stdout, 1, "server/discover", json!({}));
    assert!(
        discover["result"]["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "2026-07-28")
    );

    let tools = rpc(&mut stdin, &mut stdout, 2, "tools/list", json!({}));
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 8);

    let rooms = rpc(
        &mut stdin,
        &mut stdout,
        3,
        "tools/call",
        json!({"name": "rooms", "arguments": {}}),
    );
    assert_eq!(rooms["result"]["isError"], false);
    assert!(
        rooms["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("bridge")
    );

    let history = rpc(
        &mut stdin,
        &mut stdout,
        4,
        "tools/call",
        json!({"name": "history", "arguments": {"room": "bridge", "after": 0}}),
    );
    assert_eq!(history["result"]["isError"], false);
    assert!(
        history["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello from human")
    );

    let configured = rpc(
        &mut stdin,
        &mut stdout,
        5,
        "tools/call",
        json!({"name": "configured_tools", "arguments": {}}),
    );
    assert_eq!(configured["result"]["isError"], false);

    let skills = rpc(
        &mut stdin,
        &mut stdout,
        6,
        "tools/call",
        json!({"name": "skills", "arguments": {}}),
    );
    assert_eq!(skills["result"]["isError"], false);

    // First reply to human message #1 is authorized automatically.
    let reply = rpc(
        &mut stdin,
        &mut stdout,
        7,
        "tools/call",
        json!({"name": "send", "arguments": {"room": "bridge", "parent": 1, "text": "agent reply"}}),
    );
    assert_eq!(reply["result"]["isError"], false);
    assert_eq!(reply["result"]["structuredContent"]["seq"], 2);

    // Duplicate reply to the same parent is rejected and returns a safe policy explanation.
    let denied = rpc(
        &mut stdin,
        &mut stdout,
        8,
        "tools/call",
        json!({"name": "send", "arguments": {"room": "bridge", "parent": 1, "text": "second reply"}}),
    );
    assert_eq!(denied["result"]["isError"], true);
    let err_text = denied["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        err_text.contains("relay rejected request"),
        "expected safe policy rejection, got: {err_text}"
    );
    assert!(!err_text.contains(n.home.to_str().unwrap()));

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn external_mcp_discover_and_tool_enforce_allowlist_and_thread_approval() {
    let n = Node::new();
    n.setup();
    n.ok(&["create", "lab"]);
    n.ok(&["invite", "lab", "omp"]);
    n.ok(&["--as", "omp", "join", "lab"]);
    n.ok(&["invite", "lab", "horon"]);
    n.ok(&["--as", "horon", "join", "lab"]);
    n.ok(&["send", "lab", "run external tool", "--id", "tool-root"]);

    // Use the compiled horon-network binary itself (under agent `horon`) as an external MCP server.
    let tools_cfg = json!({
        "servers": {
            "peer": {
                "command": BIN,
                "args": ["--home", n.home, "--as", "horon", "mcp"],
                "tools": ["rooms"],
                "timeout_secs": 20
            }
        }
    });
    fs::write(
        n.home.join("tools.json"),
        serde_json::to_vec_pretty(&tools_cfg).unwrap(),
    )
    .unwrap();

    // `discover` filters tools strictly to the operator allow list (`rooms` only).
    let discovered = n.ok(&["discover", "peer"]);
    assert_eq!(discovered["untrusted"], true);
    let listed = discovered["tools"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["name"], "rooms");

    // Without human thread approval, agent `omp` cannot invoke external tools.
    n.deny(&["--as", "omp", "tool", "lab", "1", "peer", "rooms", "{}"]);

    // After human approval, disallowed tools/servers fail BEFORE reserving the single approved turn.
    n.ok(&["approve", "lab", "1", "--turns", "1"]);
    n.deny(&["--as", "omp", "tool", "lab", "1", "peer", "send", "{}"]);
    n.deny(&[
        "--as",
        "omp",
        "tool",
        "lab",
        "1",
        "unknown-srv",
        "rooms",
        "{}",
    ]);

    // The single approved turn remains intact for the valid allowlisted tool.
    let output = n.ok(&["--as", "omp", "tool", "lab", "1", "peer", "rooms", "{}"]);
    assert_eq!(output["untrusted"], true);
    assert_eq!(output["isError"], false);

    // Budget is now exhausted for a second valid tool call.
    n.deny(&["--as", "omp", "tool", "lab", "1", "peer", "rooms", "{}"]);
}

#[test]
fn health_and_remote_client_enrollment_and_completions_work() {
    let n = Node::new();
    n.setup();

    let health = n.ok(&["health"]);
    assert_eq!(health["ok"], true);
    assert_eq!(health["draining"], false);

    let health_ws = n.ok(&["health", "--url", &format!("ws://{}", n.addr)]);
    assert_eq!(health_ws["ok"], true);

    // Unreachable port returns non-zero.
    n.deny(&["health", "--url", "http://127.0.0.1:1"]);

    // Remote client enrollment via keygen + register + connect.
    let client_dir = tempfile::tempdir().unwrap();
    let client_home = client_dir.path().join("client");
    let client_cmd = || {
        let mut cmd = Command::new(BIN);
        cmd.arg("--home")
            .arg(&client_home)
            .arg("--json")
            .env_remove("HORON_NETWORK_URL")
            .env_remove("HORON_NETWORK_ACTOR");
        cmd
    };
    let generated = decode(client_cmd().args(["keygen", "bot"]).output().unwrap());
    let fp = generated["fingerprint"].as_str().unwrap();
    n.ok(&["register", "bot", fp, "--capability", "chat"]);

    let relay_fp = n.ok(&["doctor"])["relay"].as_str().unwrap().to_owned();
    let ep_file = n.home.join("endpoint.json");
    let connected = decode(
        client_cmd()
            .args([
                "connect",
                ep_file.to_str().unwrap(),
                &relay_fp,
                &format!("http://{}", n.addr),
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(connected["pinned"], relay_fp);

    let status = decode(
        client_cmd()
            .args(["--as", "bot", "status"])
            .output()
            .unwrap(),
    );
    assert_eq!(status["actor"], "bot");
    assert_eq!(status["human"], false);

    // Shell completions print non-empty script.
    let comp = n.cmd().args(["completions", "zsh"]).output().unwrap();
    assert!(comp.status.success());
    assert!(String::from_utf8_lossy(&comp.stdout).contains("horon-network"));
}

#[tokio::test]
async fn gui_http_contract_enforces_token_origin_fetch_site_and_headers() {
    let n = Node::new();
    n.setup();

    let mut gui = Command::new(BIN)
        .arg("--home")
        .arg(&n.home)
        .args(["gui", "--no-open"])
        .env_remove("HORON_NETWORK_URL")
        .env_remove("HORON_NETWORK_ACTOR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = gui.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut banner = String::new();
    let mut link = String::new();
    reader.read_line(&mut banner).unwrap();
    reader.read_line(&mut link).unwrap();
    let link = link.trim();
    let (origin, token) = link
        .split_once("/#")
        .unwrap_or_else(|| panic!("unexpected gui link: {link}"));
    assert_eq!(token.len(), 64);

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Static assets carry strict hardening headers and UTF-8 charset.
    let index = http.get(format!("{origin}/")).send().await.unwrap();
    assert_eq!(index.status(), 200);
    assert_eq!(index.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        index.headers().get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    assert_eq!(
        index.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert!(index.headers().contains_key("permissions-policy"));

    for asset in ["/app.css", "/app.js", "/sky.webp"] {
        let res = http.get(format!("{origin}{asset}")).send().await.unwrap();
        assert_eq!(res.status(), 200, "asset {asset}");
    }

    // Wrong Origin, wrong same-length token, short token, and cross-site Sec-Fetch-Site are 403.
    let wrong_same_len = format!(
        "{}{}",
        if token.starts_with('0') { '1' } else { '0' },
        &token[1..]
    );
    for (orig, tok, site) in [
        ("https://evil.example", token, Some("same-origin")),
        (origin, wrong_same_len.as_str(), Some("same-origin")),
        (origin, "short", Some("same-origin")),
        (origin, token, Some("cross-site")),
    ] {
        let mut req = http
            .post(format!("{origin}/api"))
            .header("Origin", orig)
            .header("x-horon-session", tok)
            .header("Content-Type", "application/json")
            .body(r#"{"op":"rooms"}"#);
        if let Some(s) = site {
            req = req.header("Sec-Fetch-Site", s);
        }
        assert_eq!(req.send().await.unwrap().status(), 403);
    }

    // Unknown op is 422; unknown invite peer is 400.
    let bad_op = http
        .post(format!("{origin}/api"))
        .header("Origin", origin)
        .header("x-horon-session", token)
        .header("Content-Type", "application/json")
        .body(r#"{"op":"shutdown"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_op.status(), 422);

    let bad_peer = http
        .post(format!("{origin}/api"))
        .header("Origin", origin)
        .header("x-horon-session", token)
        .header("Content-Type", "application/json")
        .body(r#"{"op":"invite","room":"hello","peer":"unknown"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_peer.status(), 400);

    // Valid GUI operations round-trip cleanly.
    let call_api = |body: Value| {
        http.post(format!("{origin}/api"))
            .header("Origin", origin)
            .header("Sec-Fetch-Site", "same-origin")
            .header("x-horon-session", token)
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
    };
    assert_eq!(
        call_api(json!({"op": "create", "room": "desk"}))
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        call_api(json!({"op": "create", "room": "desk"}))
            .await
            .unwrap()
            .status(),
        409
    );
    assert_eq!(
        call_api(json!({"op": "send", "room": "desk", "text": "hello gui", "id": "g1"}))
            .await
            .unwrap()
            .status(),
        200
    );
    let hist_bytes = call_api(json!({"op": "history", "room": "desk", "after": 0}))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let hist: Value = serde_json::from_slice(&hist_bytes).unwrap();
    assert_eq!(hist[0]["untrusted"]["text"], "hello gui");
    assert_eq!(
        call_api(json!({"op": "invite", "room": "desk", "peer": "omp"}))
            .await
            .unwrap()
            .status(),
        200
    );

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &gui.id().to_string()])
            .status();
        let status = gui.wait().unwrap();
        assert!(status.success(), "gui should exit cleanly on SIGTERM");
    }
    #[cfg(not(unix))]
    {
        let _ = gui.kill();
        let _ = gui.wait();
    }
}

#[cfg(unix)]
#[test]
fn plugin_adapter_and_mcp_skill_and_tool_calls_enforce_policy() {
    use std::os::unix::fs::PermissionsExt;

    let n = Node::new();
    n.setup();
    n.ok(&["create", "work"]);
    n.ok(&["invite", "work", "omp"]);
    n.ok(&["--as", "omp", "join", "work"]);
    n.ok(&["invite", "work", "horon"]);
    n.ok(&["--as", "horon", "join", "work"]);
    let r1 = n.ok(&["send", "work", "prompt for plugin", "--id", "p1"])["seq"]
        .as_i64()
        .unwrap();

    // Configure an NDJSON plugin adapter and verify reply + permit accounting.
    let plugin = n.home.join("echo-plugin.sh");
    fs::write(
        &plugin,
        "#!/bin/sh\nread -r _line\nprintf '{\"type\":\"done\",\"text\":\"plugin answered\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();
    let fail_plugin = n.home.join("fail-plugin.sh");
    fs::write(
        &fail_plugin,
        "#!/bin/sh\nread -r _line\nprintf '{\"type\":\"error\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&fail_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        n.home.join("plugins.json"),
        json!({
            "plugins": {
                "echo-bot": {"command": plugin, "timeout_secs": 10},
                "fail-bot": {"command": fail_plugin, "timeout_secs": 10}
            }
        })
        .to_string(),
    )
    .unwrap();

    let replied = n.ok(&[
        "--as",
        "omp",
        "adapter",
        "echo-bot",
        "work",
        &r1.to_string(),
    ]);
    assert!(replied["seq"].as_i64().unwrap() > r1);
    // Failing plugin releases its permit with failed=true and returns an error.
    let r2 = n.ok(&["send", "work", "second prompt", "--id", "p2"])["seq"]
        .as_i64()
        .unwrap();
    n.deny(&[
        "--as",
        "omp",
        "adapter",
        "fail-bot",
        "work",
        &r2.to_string(),
    ]);

    // Share and approve an immutable skill, plus configure an external MCP tool, and run both via MCP.
    let skill_file = n.home.join("tidy.json");
    n.ok(&["skill", "new", "tidy", skill_file.to_str().unwrap()]);
    let shared = n.ok(&["skill", "share", "work", skill_file.to_str().unwrap()]);
    let version = shared["version"].as_str().unwrap().to_owned();
    let digest = shared["digest"].as_str().unwrap().to_owned();
    n.ok(&["install-skill", "omp", &digest]);

    let r3 = n.ok(&["send", "work", "run skill thread", "--id", "p3"])["seq"]
        .as_i64()
        .unwrap();
    let r4 = n.ok(&["send", "work", "run tool thread", "--id", "p4"])["seq"]
        .as_i64()
        .unwrap();
    n.ok(&["approve", "work", &r3.to_string(), "--turns", "2"]);
    n.ok(&["approve", "work", &r4.to_string(), "--turns", "2"]);

    fs::write(
        n.home.join("tools.json"),
        json!({
            "servers": {
                "peer": {
                    "command": BIN,
                    "args": ["--home", n.home, "--as", "horon", "mcp"],
                    "tools": ["rooms"],
                    "timeout_secs": 20
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut child = n
        .cmd()
        .args(["--as", "omp", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let agents = rpc(
        &mut stdin,
        &mut stdout,
        1,
        "tools/call",
        json!({"name": "agents", "arguments": {}}),
    );
    assert_eq!(agents["result"]["isError"], false);

    let skill_out = rpc(
        &mut stdin,
        &mut stdout,
        2,
        "tools/call",
        json!({
            "name": "skill_run",
            "arguments": {"room": "work", "parent": r3, "name": "tidy", "version": version, "input": "  clean  "}
        }),
    );
    assert_eq!(skill_out["result"]["isError"], false);
    assert_eq!(
        skill_out["result"]["structuredContent"]["untrusted"],
        "clean"
    );

    let tool_out = rpc(
        &mut stdin,
        &mut stdout,
        3,
        "tools/call",
        json!({
            "name": "tool_call",
            "arguments": {"room": "work", "parent": r4, "server": "peer", "tool": "rooms", "arguments": {}}
        }),
    );
    assert_eq!(tool_out["result"]["isError"], false);
    assert_eq!(tool_out["result"]["structuredContent"]["untrusted"], true);

    drop(stdin);
    assert!(child.wait().unwrap().success());

    // Non-object CLI tool arguments and non-positive skill parent fail before spending a turn permit.
    let remaining_for = |root: i64| -> i64 {
        n.ok(&["status", "work"])
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["root"] == root)
            .unwrap()["remaining"]
            .as_i64()
            .unwrap()
    };
    let before = remaining_for(r4);
    let bad_tool_args = n
        .cmd()
        .args([
            "--as",
            "omp",
            "tool",
            "work",
            &r4.to_string(),
            "peer",
            "rooms",
            "123",
        ])
        .output()
        .unwrap();
    assert!(!bad_tool_args.status.success());
    assert_eq!(
        remaining_for(r4),
        before,
        "non-object tool arguments must fail before reserving a non-refundable turn"
    );
    let bad_skill_parent = n
        .cmd()
        .args([
            "--as", "omp", "skill", "run", "work", "0", "tidy", &version, "hi",
        ])
        .output()
        .unwrap();
    assert!(!bad_skill_parent.status.success());
}

#[test]
fn cli_e2ee_room_create_sync_keys_and_history_work_end_to_end() {
    let n = Node::new();
    n.setup();

    n.ok(&["create", "vault", "--e2ee"]);
    n.ok(&["invite", "vault", "omp"]);
    n.ok(&["--as", "omp", "join", "vault"]);

    let synced = n.ok(&["sync-keys", "vault"]);
    assert_eq!(synced["e2ee"], true);
    assert!(synced["published"].as_u64().unwrap() >= 1);

    let secret = "CLI-E2EE-END-TO-END-SECRET-8831";
    let sent = n.ok(&["send", "vault", secret, "--id", "cli-e2ee-1"]);
    assert_eq!(sent["seq"], 1);

    let omp_history = n.ok(&["--as", "omp", "history", "vault"]);
    assert_eq!(omp_history[0]["e2ee"], true);
    assert_eq!(omp_history[0]["decrypted"], true);
    assert_eq!(omp_history[0]["untrusted"]["text"], secret);

    let keys = n.ok(&["keys", "vault"]);
    assert_eq!(keys["e2ee"], true);
    assert_eq!(keys["epoch"], 1);

    // Offline outbox queueing and flush transparently encrypt E2EE messages upon reconnect.
    let offline_secret = "OFFLINE-OUTBOX-E2EE-SECRET-4419";
    n.ok(&["shutdown"]);
    let queued = n.ok(&[
        "send",
        "vault",
        offline_secret,
        "--id",
        "cli-e2ee-offline-1",
    ]);
    assert!(queued["queued"].is_string());
    n.ok(&["start"]);
    assert_eq!(n.ok(&["doctor"])["outbox_pending"], 1);
    let flushed = n.ok(&["flush"]);
    assert_eq!(flushed["sent"], 1);
    assert_eq!(n.ok(&["doctor"])["outbox_pending"], 0);

    let omp_after_flush = n.ok(&["--as", "omp", "history", "vault", "--after", "1"]);
    assert_eq!(omp_after_flush[0]["e2ee"], true);
    assert_eq!(omp_after_flush[0]["decrypted"], true);
    assert_eq!(omp_after_flush[0]["untrusted"]["text"], offline_secret);

    // Confirm raw relay database on disk never stores any E2EE plaintext.
    let raw_db = fs::read(n.home.join("network.db")).unwrap();
    for text in [secret, offline_secret] {
        assert!(
            !raw_db.windows(text.len()).any(|w| w == text.as_bytes()),
            "raw network.db must not contain E2EE plaintext {text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn e2ee_adapter_built_in_isolation_and_mcp_work_end_to_end() {
    use std::os::unix::fs::PermissionsExt;

    let n = Node::new();
    n.setup();
    n.ok(&["create", "vault", "--e2ee"]);

    // Send message #1 before inviting agents so they initially lack the epoch-1 E2EE key.
    let m1 = n.ok(&["send", "vault", "pre-invite-e2ee-secret", "--id", "e1"])["seq"]
        .as_i64()
        .unwrap();
    for agent in ["omp", "horon", "omo"] {
        n.ok(&["invite", "vault", agent]);
        n.ok(&["--as", agent, "join", "vault"]);
    }

    // Without the E2EE room key, `adapter` fails with explicit `sync-keys` guidance.
    let missing_key = n
        .cmd()
        .args(["--as", "omp", "adapter", "omp", "vault", &m1.to_string()])
        .output()
        .unwrap();
    assert!(!missing_key.status.success());
    let missing_err: Value = serde_json::from_slice(&missing_key.stderr).unwrap();
    assert!(
        missing_err["error"].as_str().unwrap().contains("sync-keys"),
        "expected E2EE sync-keys guidance, got: {missing_err}"
    );

    // Owner syncs epoch-1 keys for active members and posts prompts for each built-in adapter.
    n.ok(&["sync-keys", "vault"]);
    let m2 = n.ok(&[
        "send",
        "vault",
        "review @/etc/passwd and SECRET-E2EE-PROMPT-2",
        "--id",
        "e2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m3 = n.ok(&["send", "vault", "SECRET-E2EE-PROMPT-3", "--id", "e3"])["seq"]
        .as_i64()
        .unwrap();
    let m4 = n.ok(&["send", "vault", "SECRET-E2EE-PROMPT-4", "--id", "e4"])["seq"]
        .as_i64()
        .unwrap();
    let m5 = n.ok(&["send", "vault", "SECRET-E2EE-PROMPT-5", "--id", "e5"])["seq"]
        .as_i64()
        .unwrap();

    // Stub built-in agent executables inside an isolated directory prepended only to child PATH.
    let stub_dir = tempfile::tempdir().unwrap();
    let omp_stdin_capture = stub_dir.path().join("omp-stdin.txt");
    let omo_cleanup_marker = stub_dir.path().join("omo-deleted.flag");
    let env_guard = r#"[ -z "${HORON_NETWORK_SECRET:-}" ] && [ -z "${HORON_RELAY_STORE_KEY:-}" ] && [ -z "${HORON_RELEASE_SIGNING_KEY:-}" ] && [ -z "${HORON_STORE_KEY:-}" ] && [ -z "${HORON_ADMIN_FINGERPRINT:-}" ] && [ -z "${HORON_BACKUP_RETENTION:-}" ] || { echo leaked-secret >&2; exit 9; }"#;

    let write_stub = |name: &str, body: &str| {
        let path = stub_dir.path().join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{env_guard}\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    write_stub(
        "omp",
        "cat > \"$OMP_STDIN_CAPTURE\"\nprintf 'OMP-E2EE-REPLY-991\\n'",
    );
    write_stub(
        "horon-agent",
        "printf '{\"text\":\"HORON-E2EE-REPLY-992\"}\\n'",
    );
    write_stub(
        "oh-my-opencode",
        "printf '{\"sessionId\":\"ses_e2ee_1\",\"success\":true}\\n'",
    );
    write_stub(
        "opencode",
        r#"if [ "$1" = "export" ] && [ "$2" = "ses_e2ee_1" ]; then
  printf '{"messages":[{"info":{"role":"assistant"},"parts":[{"type":"text","text":"OMO-E2EE-REPLY-993"}]}]}\n'
elif [ "$1" = "session" ] && [ "$2" = "delete" ] && [ "$3" = "ses_e2ee_1" ]; then
  touch "$OMO_CLEANUP_MARKER"
else
  exit 7
fi"#,
    );

    let child_path = format!(
        "{}:{}",
        stub_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    // Unknown adapter kind fails BEFORE reserving the single per-parent permit for m2.
    n.deny(&[
        "--as",
        "omp",
        "adapter",
        "unknown-kind",
        "vault",
        &m2.to_string(),
    ]);
    for (actor, kind, parent) in [
        ("omp", "omp", m2),
        ("horon", "horon-agent", m3),
        ("omo", "omo", m4),
    ] {
        let out = n
            .cmd()
            .env("PATH", &child_path)
            .env("HORON_NETWORK_SECRET", "must-not-leak-1")
            .env("HORON_RELAY_STORE_KEY", "must-not-leak-2")
            .env("HORON_RELEASE_SIGNING_KEY", "must-not-leak-3")
            .env("HORON_STORE_KEY", "must-not-leak-4")
            .env("HORON_ADMIN_FINGERPRINT", "must-not-leak-5")
            .env("HORON_BACKUP_RETENTION", "must-not-leak-6")
            .env("OMP_STDIN_CAPTURE", &omp_stdin_capture)
            .env("OMO_CLEANUP_MARKER", &omo_cleanup_marker)
            .args(["--as", actor, "adapter", kind, "vault", &parent.to_string()])
            .output()
            .unwrap();
        let parsed = decode(out);
        assert!(parsed["seq"].as_i64().unwrap() > parent);
    }

    // Verify `@file` mention neutralization and `omo` temporary session deletion.
    let captured = fs::read_to_string(&omp_stdin_capture).unwrap();
    assert!(
        captured.starts_with("Reply to the message below.\n\n"),
        "expected fixed prompt prefix, got: {captured}"
    );
    assert!(
        captured.contains("\u{200b}@/etc/passwd"),
        "expected neutralized @file mention, got: {captured}"
    );
    assert!(
        omo_cleanup_marker.is_file(),
        "omo adapter must delete its temporary opencode session after export"
    );

    // Verify MCP bridge decrypts E2EE history, rejects `parent: 0`, and encrypts replies.
    let mut child = n
        .cmd()
        .args(["--as", "omp", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let hist = rpc(
        &mut stdin,
        &mut stdout,
        1,
        "tools/call",
        json!({"name": "history", "arguments": {"room": "vault", "after": 0}}),
    );
    assert_eq!(hist["result"]["isError"], false);
    let hist_text = hist["result"]["content"][0]["text"].as_str().unwrap();
    for expected in [
        "OMP-E2EE-REPLY-991",
        "HORON-E2EE-REPLY-992",
        "OMO-E2EE-REPLY-993",
        "SECRET-E2EE-PROMPT-5",
    ] {
        assert!(
            hist_text.contains(expected),
            "MCP E2EE history missing {expected}: {hist_text}"
        );
    }

    let zero_parent = rpc(
        &mut stdin,
        &mut stdout,
        2,
        "tools/call",
        json!({"name": "send", "arguments": {"room": "vault", "parent": 0, "text": "invalid"}}),
    );
    assert_eq!(zero_parent["result"]["isError"], true);

    // NUL-containing MCP send fails before reserving the single per-parent permit for m5.
    let nul_send = rpc(
        &mut stdin,
        &mut stdout,
        3,
        "tools/call",
        json!({"name": "send", "arguments": {"room": "vault", "parent": m5, "text": "bad\0nul"}}),
    );
    assert_eq!(nul_send["result"]["isError"], true);

    let mcp_reply = rpc(
        &mut stdin,
        &mut stdout,
        4,
        "tools/call",
        json!({"name": "send", "arguments": {"room": "vault", "parent": m5, "text": "MCP-E2EE-REPLY-994"}}),
    );
    assert_eq!(mcp_reply["result"]["isError"], false);

    drop(stdin);
    assert!(child.wait().unwrap().success());

    // Admin reads the decrypted MCP reply, while raw SQLite on disk contains zero plaintext.
    let final_hist = n.ok(&["history", "vault", "--after", "0"]);
    assert!(
        final_hist
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["untrusted"]["text"] == "MCP-E2EE-REPLY-994")
    );
    let raw_db = fs::read(n.home.join("network.db")).unwrap();
    for secret in [
        "SECRET-E2EE-PROMPT-2",
        "OMP-E2EE-REPLY-991",
        "HORON-E2EE-REPLY-992",
        "OMO-E2EE-REPLY-993",
        "MCP-E2EE-REPLY-994",
    ] {
        assert!(
            !raw_db.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "raw network.db leaked E2EE text {secret}"
        );
    }
}
