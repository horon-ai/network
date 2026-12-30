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
        let o = self.cmd().args(args).output().unwrap();
        assert!(
            o.status.success(),
            "command {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).unwrap()
    }

    fn deny(&self, args: &[&str]) {
        let _ = self.deny_err(args);
    }

    fn deny_err(&self, args: &[&str]) -> String {
        let o = self.cmd().args(args).output().unwrap();
        assert!(!o.status.success(), "unexpected acceptance {args:?}");
        let err = serde_json::from_slice::<Value>(&o.stderr).unwrap();
        err["error"]
            .as_str()
            .expect("expected error string")
            .to_owned()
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
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 10);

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

#[cfg(unix)]
#[test]
fn reply_policy_and_collect_required_e2e() {
    use std::os::unix::fs::PermissionsExt;

    let n = Node::new();
    n.setup();

    // Create a room restricted to `omp` and `horon`, and invite `omp`, `horon`, `claude`.
    n.ok(&["create", "desk", "--responders", "omp,horon"]);
    for agent in ["omp", "horon", "claude"] {
        n.ok(&["invite", "desk", agent]);
        n.ok(&["--as", agent, "join", "desk"]);
    }

    // Room policy and audit trail reflect creation settings.
    let room_pol = n.ok(&["policy", "desk"]);
    assert_eq!(room_pol["effective"]["source"], "room");
    assert_eq!(room_pol["effective"]["mode"], "allowlist");
    assert_eq!(room_pol["effective"]["responders"], json!(["horon", "omp"]));
    let initial_audit = n.ok(&["policy-audit", "desk"]);
    assert!(
        initial_audit
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["scope"] == "room" && row["change"] == "set")
    );

    // Thread and message overrides layer properly, and clearing restores inheritance.
    let m1 = n.ok(&["send", "desk", "thread policy root", "--id", "rp-1"])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();
    n.ok(&[
        "set-policy",
        "desk",
        "--thread",
        &m1_s,
        "--responders",
        "omp",
    ]);
    let thread_pol = n.ok(&["policy", "desk", "--thread", &m1_s]);
    assert_eq!(thread_pol["effective"]["source"], "thread");
    assert_eq!(thread_pol["effective"]["responders"], json!(["omp"]));

    let m2 = n.ok(&[
        "send",
        "desk",
        "owner override for claude",
        "--parent",
        &m1_s,
        "--id",
        "rp-2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m2_s = m2.to_string();
    n.ok(&[
        "set-policy",
        "desk",
        "--message",
        &m2_s,
        "--responders",
        "claude",
    ]);
    let msg_pol_claude = n.ok(&["--as", "claude", "policy", "desk", "--message", &m2_s]);
    assert_eq!(msg_pol_claude["effective"]["source"], "message");
    assert_eq!(msg_pol_claude["effective"]["responders"], json!(["claude"]));
    assert_eq!(msg_pol_claude["effective"]["allowed_for_caller"], true);
    let msg_pol_omp = n.ok(&["--as", "omp", "policy", "desk", "--message", &m2_s]);
    assert_eq!(msg_pol_omp["effective"]["allowed_for_caller"], false);

    let cleared_msg = n.ok(&["clear-policy", "desk", "--message", &m2_s]);
    assert_eq!(cleared_msg["cleared"], true);
    let after_clear_msg = n.ok(&["policy", "desk", "--message", &m2_s]);
    assert_eq!(after_clear_msg["effective"]["source"], "thread");
    assert_eq!(after_clear_msg["effective"]["responders"], json!(["omp"]));

    let cleared_thread = n.ok(&["clear-policy", "desk", "--thread", &m1_s]);
    assert_eq!(cleared_thread["cleared"], true);
    let after_clear_thread = n.ok(&["policy", "desk", "--thread", &m1_s]);
    assert_eq!(after_clear_thread["effective"]["source"], "room");
    assert_eq!(
        after_clear_thread["effective"]["responders"],
        json!(["horon", "omp"])
    );

    let audit = n.ok(&["policy-audit", "desk"]);
    let audit_rows = audit.as_array().unwrap();
    assert!(audit_rows.iter().any(|r| r["change"] == "clear"));
    assert!(audit_rows.iter().any(|r| r["scope"] == "message"));
    assert!(audit_rows.iter().any(|r| r["scope"] == "thread"));

    // Write local NDJSON plugin fixtures inside the node tempdir.
    let ok_plugin = n.home.join("ok-plugin.sh");
    fs::write(
        &ok_plugin,
        "#!/bin/sh\nread -r _line\nprintf '{\"type\":\"done\",\"text\":\"%s\"}\\n' \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&ok_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    let flaky_state = n.home.join("flaky-once.flag");
    let flaky_plugin = n.home.join("flaky-plugin.sh");
    fs::write(
        &flaky_plugin,
        "#!/bin/sh\nread -r _line\nif [ ! -f \"$1\" ]; then\n  : > \"$1\"\n  printf '{\"type\":\"error\"}\\n'\nelse\n  printf '{\"type\":\"done\",\"text\":\"zulu omp recovered cleanly after retry\"}\\n'\nfi\n",
    )
    .unwrap();
    fs::set_permissions(&flaky_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    let fail_plugin = n.home.join("always-fail-plugin.sh");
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
                "ok-omp": {
                    "command": ok_plugin,
                    "args": ["bravo omp direct adapter response"],
                    "timeout_secs": 10
                },
                "ok-horon": {
                    "command": ok_plugin,
                    "args": ["alpha horon verification completed independently"],
                    "timeout_secs": 10
                },
                "flaky-omp": {
                    "command": flaky_plugin,
                    "args": [flaky_state],
                    "timeout_secs": 10
                },
                "fail-once": {
                    "command": fail_plugin,
                    "timeout_secs": 10
                },
                "ok-retry": {
                    "command": ok_plugin,
                    "args": ["charlie omp finalized after reopen"],
                    "timeout_secs": 10
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Allowed agent `omp` succeeds through `adapter`.
    let adapted = n.ok(&["--as", "omp", "adapter", "ok-omp", "desk", &m1_s]);
    assert!(adapted["seq"].as_i64().unwrap() > m1);

    // Send a message requiring both `omp` and `horon` with up to 2 attempts.
    let sent_req = n.ok(&[
        "send",
        "desk",
        "collect all required agents",
        "--id",
        "rp-req-1",
        "--responders",
        "omp,horon",
        "--require-all",
        "--max-retries",
        "2",
    ]);
    let m_req = sent_req["seq"].as_i64().unwrap();
    let m_req_s = m_req.to_string();
    assert_eq!(sent_req["required"]["mode"], "all");
    assert_eq!(sent_req["required"]["actors"], json!(["horon", "omp"]));

    // Allowed agent `omp` reads `reply_policy` and `required_status` over real stdio MCP.
    let mut mcp_child = n
        .cmd()
        .args(["--as", "omp", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    let mcp_pol = rpc(
        &mut mcp_in,
        &mut mcp_out,
        1,
        "tools/call",
        json!({"name": "reply_policy", "arguments": {"room": "desk", "message": m_req}}),
    );
    assert_eq!(mcp_pol["result"]["isError"], false);
    assert_eq!(
        mcp_pol["result"]["structuredContent"]["effective"]["allowed_for_caller"],
        true
    );
    assert_eq!(
        mcp_pol["result"]["structuredContent"]["effective"]["responders"],
        json!(["horon", "omp"])
    );

    let mcp_req = rpc(
        &mut mcp_in,
        &mut mcp_out,
        2,
        "tools/call",
        json!({"name": "required_status", "arguments": {"room": "desk", "message": m_req}}),
    );
    assert_eq!(mcp_req["result"]["isError"], false);
    assert_eq!(mcp_req["result"]["structuredContent"]["status"], "pending");
    assert_eq!(mcp_req["result"]["structuredContent"]["complete"], false);
    assert_eq!(
        mcp_req["result"]["structuredContent"]["pending"],
        json!(["horon", "omp"])
    );

    drop(mcp_in);
    assert!(mcp_child.wait().unwrap().success());

    // `collect` runs both agents, retries flaky `omp` after cooldown, and completes cleanly.
    let collected = n.ok(&[
        "collect",
        "desk",
        &m_req_s,
        "--adapter",
        "omp=flaky-omp",
        "--adapter",
        "horon=ok-horon",
        "--retry-wait",
        "2",
    ]);
    assert_eq!(collected["room"], "desk");
    assert_eq!(collected["seq"], m_req);
    assert_eq!(collected["status"]["complete"], true);
    assert_eq!(collected["status"]["status"], "completed");
    let runs = collected["runs"].as_array().unwrap();
    assert_eq!(
        runs.len(),
        3,
        "expected horon ok, omp fail, omp ok: {runs:?}"
    );
    assert_eq!(runs[0]["actor"], "horon");
    assert_eq!(runs[0]["ok"], true);
    assert!(runs[0]["seq"].as_i64().unwrap() > m_req);
    assert_eq!(runs[1]["actor"], "omp");
    assert_eq!(runs[1]["ok"], false);
    assert!(runs[1]["error"].is_string());
    assert_eq!(runs[2]["actor"], "omp");
    assert_eq!(runs[2]["ok"], true);
    assert!(runs[2]["seq"].as_i64().unwrap() > m_req);

    // Verify `required-status`, `receipt`, and `status` reflect completion.
    let req_status = n.ok(&["required-status", "desk", "--message", &m_req_s]);
    assert_eq!(req_status["complete"], true);
    assert_eq!(req_status["status"], "completed");
    assert_eq!(req_status["answered"], json!(["horon", "omp"]));
    assert_eq!(req_status["missing"], json!([]));

    let receipt = n.ok(&["receipt", "desk", &m_req_s]);
    assert_eq!(receipt["required"]["complete"], true);
    assert_eq!(receipt["required"]["status"], "completed");
    assert_eq!(receipt["replies"].as_array().unwrap().len(), 2);

    let room_status = n.ok(&["status", "desk"]);
    let thread_row = room_status
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["root"] == m_req)
        .expect("thread row for required message");
    assert_eq!(thread_row["policy_mode"], "allowlist");
    assert_eq!(thread_row["required_tasks_total"], 1);
    assert_eq!(thread_row["required_tasks_completed"], 1);
    assert_eq!(thread_row["required_tasks_pending"], 0);
    assert_eq!(thread_row["required_tasks_failed"], 0);

    // Failure with `--max-retries 1` marks the turn failed; `retry-required` re-opens it.
    let m_fail = n.ok(&[
        "send",
        "desk",
        "reopen after single failure",
        "--id",
        "rp-req-2",
        "--responders",
        "omp",
        "--require",
        "omp",
        "--max-retries",
        "1",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m_fail_s = m_fail.to_string();

    let first_collect = n.ok(&[
        "collect",
        "desk",
        &m_fail_s,
        "--adapter",
        "omp=fail-once",
        "--retry-wait",
        "2",
    ]);
    assert_eq!(first_collect["status"]["complete"], false);
    assert_eq!(first_collect["status"]["status"], "failed");
    assert_eq!(first_collect["status"]["failed"], json!(["omp"]));

    let reopened = n.ok(&[
        "retry-required",
        "desk",
        &m_fail_s,
        "--actor",
        "omp",
        "--extend-deadline",
        "300",
    ]);
    assert_eq!(reopened["status"], "pending");
    assert_eq!(reopened["max_retries"], 2);
    assert_eq!(reopened["pending"], json!(["omp"]));
    assert_eq!(reopened["failed"], json!([]));

    let second_collect = n.ok(&[
        "collect",
        "desk",
        &m_fail_s,
        "--adapter",
        "omp=ok-retry",
        "--retry-wait",
        "2",
    ]);
    assert_eq!(second_collect["status"]["complete"], true);
    assert_eq!(second_collect["status"]["status"], "completed");
}

#[cfg(unix)]
#[test]
fn reply_policy_denials_e2e() {
    use std::os::unix::fs::PermissionsExt;

    let n = Node::new();
    n.setup();

    // Room policy allows only `omp`; `claude`, `horon`, and human `alice` are joined members.
    n.ok(&["create", "restricted", "--responders", "omp"]);
    for agent in ["omp", "claude", "horon"] {
        n.ok(&["invite", "restricted", agent]);
        n.ok(&["--as", agent, "join", "restricted"]);
    }
    let alice_fp = n.ok(&["keygen", "alice"])["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    n.ok(&["register", "alice", &alice_fp, "--human"]);
    n.ok(&["invite", "restricted", "alice"]);
    n.ok(&["--as", "alice", "join", "restricted"]);

    let m1 = n.ok(&[
        "send",
        "restricted",
        "only omp may answer",
        "--id",
        "den-1",
        "--require",
        "omp",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();
    n.ok(&["approve", "restricted", &m1_s, "--turns", "4"]);

    // Share + install a valid skill for `claude` and configure an allowlisted MCP tool so
    // `skill_run` and `tool_call` reach and fail specifically on reply policy.
    let skill_file = n.home.join("deny-tidy.json");
    n.ok(&["skill", "new", "tidy", skill_file.to_str().unwrap()]);
    let shared = n.ok(&["skill", "share", "restricted", skill_file.to_str().unwrap()]);
    let skill_version = shared["version"].as_str().unwrap().to_owned();
    let skill_digest = shared["digest"].as_str().unwrap().to_owned();
    n.ok(&["install-skill", "claude", &skill_digest]);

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

    // Excluded agent `claude` fails BEFORE spawning its plugin process.
    let marker = n.home.join("claude-spawned.marker");
    let marker_plugin = n.home.join("marker-plugin.sh");
    fs::write(
        &marker_plugin,
        "#!/bin/sh\ntouch \"$1\"\nread -r _line\nprintf '{\"type\":\"done\",\"text\":\"must never run\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&marker_plugin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        n.home.join("plugins.json"),
        json!({
            "plugins": {
                "marker-bot": {
                    "command": marker_plugin,
                    "args": [marker],
                    "timeout_secs": 10
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let adapter_err = n.deny_err(&[
        "--as",
        "claude",
        "adapter",
        "marker-bot",
        "restricted",
        &m1_s,
    ]);
    assert!(
        adapter_err.contains("reply policy denied"),
        "expected reply policy denial, got: {adapter_err}"
    );
    assert!(
        !marker.exists(),
        "excluded agent adapter must fail before spawning plugin process"
    );

    // Excluded agent `claude` over real stdio MCP: read tools succeed, write tools denied.
    let mut child = n
        .cmd()
        .args(["--as", "claude", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let listed = rpc(&mut stdin, &mut stdout, 1, "tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    for read_tool in ["reply_policy", "required_status"] {
        let def = tools
            .iter()
            .find(|t| t["name"] == read_tool)
            .unwrap_or_else(|| panic!("missing MCP tool {read_tool}"));
        assert_eq!(def["annotations"]["readOnlyHint"], true);
    }
    for forbidden in [
        "set_policy",
        "clear_policy",
        "retry_required",
        "policy_audit",
    ] {
        assert!(
            tools.iter().all(|t| t["name"] != forbidden),
            "MCP must not expose policy-write/audit tool {forbidden}"
        );
    }

    let hist = rpc(
        &mut stdin,
        &mut stdout,
        2,
        "tools/call",
        json!({"name": "history", "arguments": {"room": "restricted", "after": 0}}),
    );
    assert_eq!(hist["result"]["isError"], false);
    assert!(
        hist["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("only omp may answer")
    );

    let pol = rpc(
        &mut stdin,
        &mut stdout,
        3,
        "tools/call",
        json!({"name": "reply_policy", "arguments": {"room": "restricted"}}),
    );
    assert_eq!(pol["result"]["isError"], false);
    assert_eq!(
        pol["result"]["structuredContent"]["effective"]["allowed_for_caller"],
        false
    );

    let req = rpc(
        &mut stdin,
        &mut stdout,
        4,
        "tools/call",
        json!({"name": "required_status", "arguments": {"room": "restricted", "message": m1}}),
    );
    assert_eq!(req["result"]["isError"], false);
    assert_eq!(req["result"]["structuredContent"]["status"], "pending");

    let home_str = n.home.to_str().unwrap();
    for (id, call_params) in [
        (
            5u64,
            json!({
                "name": "send",
                "arguments": {"room": "restricted", "parent": m1, "text": "disallowed reply"}
            }),
        ),
        (
            6,
            json!({
                "name": "skill_run",
                "arguments": {
                    "room": "restricted",
                    "parent": m1,
                    "name": "tidy",
                    "version": skill_version,
                    "input": "  hi  "
                }
            }),
        ),
        (
            7,
            json!({
                "name": "tool_call",
                "arguments": {
                    "room": "restricted",
                    "parent": m1,
                    "server": "peer",
                    "tool": "rooms",
                    "arguments": {}
                }
            }),
        ),
    ] {
        let res = rpc(&mut stdin, &mut stdout, id, "tools/call", call_params);
        assert_eq!(res["result"]["isError"], true, "call {id} must be denied");
        let msg = res["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            msg.contains("reply policy denied"),
            "call {id} expected reply policy denial, got: {msg}"
        );
        assert!(
            !msg.contains(home_str),
            "call {id} leaked local path: {msg}"
        );
    }

    let unknown_write = rpc(
        &mut stdin,
        &mut stdout,
        8,
        "tools/call",
        json!({"name": "set_policy", "arguments": {"room": "restricted"}}),
    );
    assert_eq!(unknown_write["error"]["code"], -32602);

    let both_targets = rpc(
        &mut stdin,
        &mut stdout,
        9,
        "tools/call",
        json!({"name": "reply_policy", "arguments": {"room": "restricted", "thread": m1, "message": m1}}),
    );
    assert_eq!(both_targets["result"]["isError"], true);

    drop(stdin);
    assert!(child.wait().unwrap().success());

    // Non-admin running `collect` is denied locally, and invalid `collect` args are rejected.
    let non_admin_collect = n.deny_err(&["--as", "omp", "collect", "restricted", &m1_s]);
    assert!(
        non_admin_collect.contains("select the local administrator"),
        "unexpected collect denial: {non_admin_collect}"
    );
    n.deny(&["collect", "restricted", "0"]);
    n.deny(&["collect", "restricted", &m1_s, "--retry-wait", "31"]);
    n.deny(&["collect", "restricted", &m1_s, "--adapter", "malformed"]);
    n.deny(&[
        "collect",
        "restricted",
        &m1_s,
        "--adapter",
        "omp=a",
        "--adapter",
        "omp=b",
    ]);

    // Agent cannot write policy, read policy audit, retry required, or send with policy flags.
    n.deny(&[
        "--as",
        "omp",
        "set-policy",
        "restricted",
        "--responders",
        "all",
    ]);
    n.deny(&["--as", "omp", "clear-policy", "restricted"]);
    n.deny(&["--as", "omp", "policy-audit", "restricted"]);
    n.deny(&["--as", "omp", "retry-required", "restricted", &m1_s]);
    n.deny(&[
        "--as",
        "omp",
        "send",
        "restricted",
        "agent policy flag attempt",
        "--parent",
        &m1_s,
        "--id",
        "ag-pol-1",
        "--responders",
        "omp",
    ]);
    assert_eq!(
        n.ok(&["--as", "omp", "doctor"])["outbox_pending"],
        0,
        "relay-rejected send must not enqueue into offline outbox"
    );

    // Non-owner human `alice`: denied room set-policy, policy-audit, and widening; allowed narrowing.
    n.deny(&[
        "--as",
        "alice",
        "set-policy",
        "restricted",
        "--responders",
        "all",
    ]);
    n.deny(&["--as", "alice", "policy-audit", "restricted"]);
    n.deny(&[
        "--as",
        "alice",
        "send",
        "restricted",
        "widen attempt",
        "--id",
        "alice-widen",
        "--responders",
        "claude",
    ]);
    let narrowed = n.ok(&[
        "--as",
        "alice",
        "send",
        "restricted",
        "narrowed to omp",
        "--id",
        "alice-narrow",
        "--responders",
        "omp",
    ]);
    let narrowed_seq = narrowed["seq"].as_i64().unwrap().to_string();
    let narrowed_pol = n.ok(&["policy", "restricted", "--message", &narrowed_seq]);
    assert_eq!(narrowed_pol["effective"]["source"], "message");
    assert_eq!(narrowed_pol["effective"]["responders"], json!(["omp"]));
}

#[cfg(unix)]
#[test]
fn collect_aborts_immediately_on_sigint_without_running_remaining_agents() {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    let n = Node::new();
    n.setup();
    n.ok(&["create", "sig-room", "--responders", "horon,omp"]);
    for agent in ["horon", "omp"] {
        n.ok(&["invite", "sig-room", agent]);
        n.ok(&["--as", agent, "join", "sig-room"]);
    }
    let m1 = n.ok(&[
        "send",
        "sig-room",
        "cancel mid-collect",
        "--id",
        "sig-1",
        "--require-all",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    let started_marker = n.home.join("slow-started.flag");
    let second_marker = n.home.join("second-agent-ran.flag");
    let slow_plugin = n.home.join("slow-plugin.sh");
    fs::write(
        &slow_plugin,
        "#!/bin/sh\nread -r _line\ntouch \"$1\"\nsleep 30\nprintf '{\"type\":\"done\",\"text\":\"too late\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&slow_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    let second_plugin = n.home.join("second-plugin.sh");
    fs::write(
        &second_plugin,
        "#!/bin/sh\nread -r _line\ntouch \"$1\"\nprintf '{\"type\":\"done\",\"text\":\"must not run\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&second_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        n.home.join("plugins.json"),
        json!({
            "plugins": {
                "slow-bot": {
                    "command": slow_plugin,
                    "args": [started_marker],
                    "timeout_secs": 30
                },
                "second-bot": {
                    "command": second_plugin,
                    "args": [second_marker],
                    "timeout_secs": 10
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let child = n
        .cmd()
        .args([
            "collect",
            "sig-room",
            &m1_s,
            "--adapter",
            "horon=slow-bot",
            "--adapter",
            "omp=second-bot",
            "--retry-wait",
            "2",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the first adapter (`horon`) has actually spawned its slow plugin.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !started_marker.exists() {
        assert!(
            Instant::now() < deadline,
            "slow plugin never started within 10s"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let sig_status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sig_status.success(), "failed to send SIGINT to collect");

    let output = child.wait_with_output().unwrap();
    assert!(
        !output.status.success(),
        "collect must exit non-zero on SIGINT, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let err: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(
        err["error"].as_str().unwrap().contains("cancelled"),
        "expected cancelled error, got: {err}"
    );
    assert!(
        !second_marker.exists(),
        "collect must abort immediately on SIGINT without invoking remaining agent `omp`"
    );
}

#[cfg(unix)]
#[test]
fn e2ee_missing_epoch_key_blocks_adapter_and_mcp_send_before_claim() {
    use std::os::unix::fs::PermissionsExt;

    let n = Node::new();
    n.setup();
    n.ok(&["create", "vault-rot", "--e2ee"]);
    for agent in ["omp", "horon", "claude"] {
        n.ok(&["invite", "vault-rot", agent]);
        n.ok(&["--as", agent, "join", "vault-rot"]);
    }
    let m1 = n.ok(&["send", "vault-rot", "epoch-1-prompt", "--id", "rot-1"])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    // Start and warm an MCP session for `omp` on epoch 1 BEFORE revoking `claude`.
    let mut mcp_child = n
        .cmd()
        .args(["--as", "omp", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());
    let warm_hist = rpc(
        &mut mcp_in,
        &mut mcp_out,
        1,
        "tools/call",
        json!({"name": "history", "arguments": {"room": "vault-rot", "after": 0}}),
    );
    assert_eq!(warm_hist["result"]["isError"], false);
    assert!(
        warm_hist["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("epoch-1-prompt")
    );

    // Revoking `claude` rotates the room to epoch 2 without running `sync-keys`.
    n.ok(&["revoke", "claude"]);

    let status_row = || -> Value {
        n.ok(&["status", "vault-rot"])
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["root"] == m1)
            .cloned()
            .unwrap()
    };
    let before = status_row();
    let before_remaining = before["remaining"].as_i64().unwrap();
    assert_eq!(before["failures"], 0);

    let marker = n.home.join("e2ee-adapter-spawned.marker");
    let marker_plugin = n.home.join("e2ee-marker-plugin.sh");
    fs::write(
        &marker_plugin,
        "#!/bin/sh\ntouch \"$1\"\nread -r _line\nprintf '{\"type\":\"done\",\"text\":\"must not run\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&marker_plugin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        n.home.join("plugins.json"),
        json!({
            "plugins": {
                "marker-bot": {
                    "command": marker_plugin,
                    "args": [marker],
                    "timeout_secs": 10
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. `adapter` must fail with missing E2EE key BEFORE claiming a permit or spawning the plugin.
    let adapter_err = n.deny_err(&["--as", "omp", "adapter", "marker-bot", "vault-rot", &m1_s]);
    assert!(
        adapter_err.contains("missing E2EE key"),
        "expected missing E2EE key error from adapter, got: {adapter_err}"
    );
    assert!(
        !marker.exists(),
        "adapter must not spawn plugin when current E2EE epoch key is missing"
    );
    let after_adapter = status_row();
    assert_eq!(
        after_adapter["remaining"].as_i64().unwrap(),
        before_remaining,
        "adapter must not spend a permit when E2EE epoch key is missing"
    );
    assert_eq!(after_adapter["failures"], 0);

    // 2. Warmed MCP `send` (with stale epoch-1 cache) must also fail BEFORE claiming a permit.
    let mcp_send = rpc(
        &mut mcp_in,
        &mut mcp_out,
        2,
        "tools/call",
        json!({
            "name": "send",
            "arguments": {"room": "vault-rot", "parent": m1, "text": "must fail pre-claim"}
        }),
    );
    assert_eq!(mcp_send["result"]["isError"], true);
    let mcp_err = mcp_send["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        mcp_err.contains("missing E2EE key"),
        "expected missing E2EE key error from MCP send, got: {mcp_err}"
    );
    let after_mcp = status_row();
    assert_eq!(
        after_mcp["remaining"].as_i64().unwrap(),
        before_remaining,
        "MCP send must not spend a permit when E2EE epoch key is missing"
    );
    assert_eq!(after_mcp["failures"], 0);

    drop(mcp_in);
    assert!(mcp_child.wait().unwrap().success());
}

#[test]
fn collect_rejects_retry_wait_below_relay_cooldown() {
    let n = Node::new();
    n.setup();
    n.ok(&["create", "cool", "--responders", "omp"]);
    n.ok(&["invite", "cool", "omp"]);
    n.ok(&["--as", "omp", "join", "cool"]);
    let m1 = n.ok(&[
        "send",
        "cool",
        "need omp",
        "--id",
        "cool-1",
        "--require",
        "omp",
        "--max-retries",
        "1",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    for wait in ["0", "1"] {
        let err = n.deny_err(&[
            "collect",
            "cool",
            &m1_s,
            "--adapter",
            "omp=missing-plugin",
            "--retry-wait",
            wait,
        ]);
        assert!(
            err.contains("cooldown") && err.contains("2") && err.contains("30"),
            "expected cooldown range error for --retry-wait {wait}, got: {err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn collect_skips_permanent_preclaim_errors_and_does_not_sleep_past_deadline() {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    let n = Node::new();
    n.setup();
    n.ok(&["create", "fast", "--responders", "horon,omp"]);
    for agent in ["horon", "omp"] {
        n.ok(&["invite", "fast", agent]);
        n.ok(&["--as", agent, "join", "fast"]);
    }

    let ok_plugin = n.home.join("ok-fast.sh");
    fs::write(
        &ok_plugin,
        "#!/bin/sh\nread -r _line\nprintf '{\"type\":\"done\",\"text\":\"healthy omp answer\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&ok_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    let fail_plugin = n.home.join("fail-fast.sh");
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
                "ok-omp": {"command": ok_plugin, "timeout_secs": 10},
                "fail-omp": {"command": fail_plugin, "timeout_secs": 10}
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Permanent pre-claim failure (`horon=missing-plugin`) must be attempted once, not 5x,
    //    and must not sleep 5s per round when no retryable actors remain.
    let m1 = n.ok(&[
        "send",
        "fast",
        "preclaim failure check",
        "--id",
        "fast-1",
        "--require-all",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    let t1 = Instant::now();
    let collected = n.ok(&[
        "collect",
        "fast",
        &m1_s,
        "--adapter",
        "omp=ok-omp",
        "--adapter",
        "horon=missing-plugin",
        "--retry-wait",
        "25",
    ]);
    let elapsed_1 = t1.elapsed();
    let runs = collected["runs"].as_array().unwrap();
    let horon_errors = runs
        .iter()
        .filter(|r| r["actor"] == "horon" && r["ok"] == false)
        .count();
    let omp_oks = runs
        .iter()
        .filter(|r| r["actor"] == "omp" && r["ok"] == true)
        .count();
    assert_eq!(
        horon_errors, 1,
        "pre-claim failure for horon must not retry 5x: {runs:?}"
    );
    assert_eq!(omp_oks, 1, "healthy omp must still complete: {runs:?}");
    assert!(
        elapsed_1 < Duration::from_secs(20),
        "collect should return immediately without sleeping 25s when only non-retryable actors remain (took {elapsed_1:?})"
    );

    // 2. When `retry_wait` (30s) exceeds the remaining deadline (10s), collect must break
    //    immediately instead of sleeping past the deadline.
    let m2 = n.ok(&[
        "send",
        "fast",
        "short deadline check",
        "--id",
        "fast-2",
        "--responders",
        "omp",
        "--require",
        "omp",
        "--deadline",
        "10",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m2_s = m2.to_string();

    let t2 = Instant::now();
    let short_collect = n.ok(&[
        "collect",
        "fast",
        &m2_s,
        "--adapter",
        "omp=fail-omp",
        "--retry-wait",
        "30",
    ]);
    let elapsed_2 = t2.elapsed();
    assert_eq!(short_collect["runs"].as_array().unwrap().len(), 1);
    assert!(
        elapsed_2 < Duration::from_secs(20),
        "collect must not sleep 30s past a 10s deadline (took {elapsed_2:?})"
    );
}

#[test]
fn collect_does_not_misclassify_cooldown_named_preclaim_errors_as_relay_cooldown() {
    use std::time::{Duration, Instant};

    let n = Node::new();
    n.setup();
    n.ok(&[
        "create",
        "api-cooldown",
        "--e2ee",
        "--responders",
        "horon,omp",
    ]);
    for agent in ["horon", "omp", "claude"] {
        n.ok(&["invite", "api-cooldown", agent]);
        n.ok(&["--as", agent, "join", "api-cooldown"]);
    }
    let m1 = n.ok(&[
        "send",
        "api-cooldown",
        "preclaim cooldown substring trap",
        "--id",
        "cd-1",
        "--require-all",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    // Rotating room epoch without `sync-keys` causes `omp` to fail pre-claim with a `Rejected`
    // error mentioning room `'api-cooldown'`, while `horon=cooldown-missing` fails local adapter
    // validation with an error mentioning `cooldown-missing`. Neither is a relay cooldown error.
    n.ok(&["revoke", "claude"]);
    fs::write(n.home.join("plugins.json"), r#"{"plugins":{}}"#).unwrap();

    let start = Instant::now();
    let collected = n.ok(&[
        "collect",
        "api-cooldown",
        &m1_s,
        "--adapter",
        "horon=cooldown-missing",
        "--retry-wait",
        "25",
    ]);
    let elapsed = start.elapsed();

    let runs = collected["runs"].as_array().unwrap();
    let horon_errors: Vec<&Value> = runs
        .iter()
        .filter(|r| r["actor"] == "horon" && r["ok"] == false)
        .collect();
    let omp_errors: Vec<&Value> = runs
        .iter()
        .filter(|r| r["actor"] == "omp" && r["ok"] == false)
        .collect();
    assert_eq!(
        horon_errors.len(),
        1,
        "unknown adapter named cooldown-missing must fail once, not retry: {runs:?}"
    );
    assert!(
        horon_errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("cooldown-missing"),
        "expected adapter error naming cooldown-missing, got: {:?}",
        horon_errors[0]
    );
    assert_eq!(
        omp_errors.len(),
        1,
        "missing E2EE key in room api-cooldown must fail once, not retry: {runs:?}"
    );
    assert!(
        omp_errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("api-cooldown"),
        "expected E2EE error naming api-cooldown, got: {:?}",
        omp_errors[0]
    );
    assert_eq!(
        runs.len(),
        2,
        "expected exactly one run per actor: {runs:?}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "collect must return immediately without sleeping 25s per round (took {elapsed:?})"
    );
}

#[cfg(unix)]
#[test]
fn collect_adjusts_deadline_guard_for_relay_clock_skew() {
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{
            Arc, Mutex,
            atomic::{AtomicI64, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };

    struct SkewedRelay {
        skew: Arc<AtomicI64>,
        quit: Option<tokio::sync::oneshot::Sender<()>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl SkewedRelay {
        fn start(home: &std::path::Path, addr: &str, initial_skew: i64) -> Self {
            let store_key: [u8; 32] = fs::read(home.join("store.key"))
                .unwrap()
                .try_into()
                .unwrap();
            let relay_key: horon_network_sdk::Identity =
                serde_json::from_slice(&fs::read(home.join("relay.key")).unwrap()).unwrap();
            let store = Arc::new(Mutex::new(
                horon_network_sdk::Store::load(&home.join("network.db"), store_key).unwrap(),
            ));
            let skew = Arc::new(AtomicI64::new(initial_skew));
            let skew_bg = skew.clone();
            let addr = addr.to_owned();
            let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();
            let (ready_tx, ready_rx) = mpsc::channel::<()>();

            let handle = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
                    let state = Arc::new((relay_key, store, skew_bg));
                    let app = axum::Router::new().route(
                        "/v1/rpc",
                        axum::routing::post(move |body: axum::body::Bytes| {
                            let state = state.clone();
                            async move {
                                let (key, store, skew) = &*state;
                                let packet = serde_json::from_slice(&body)
                                    .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                                let (public, plain, session) =
                                    horon_network_crypto::accept(key, packet)
                                        .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                                let plain = horon_network_crypto::Zeroizing::new(plain);
                                let req: horon_network_sdk::Request =
                                    serde_json::from_slice(&plain)
                                        .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                                let at = horon_network_sdk::now()
                                    .saturating_add(skew.load(Ordering::SeqCst));
                                let result =
                                    store.lock().unwrap().apply_with_public(&public, req, at);
                                let response = match result {
                                    Ok(v) if v.get("error").is_some() => json!({"error": v}),
                                    Ok(v) => json!({"result": v}),
                                    Err(e) => json!({
                                        "error": e.to_string(),
                                        "retryable": e.is::<horon_network_core::Deferred>()
                                    }),
                                };
                                let encoded = horon_network_crypto::Zeroizing::new(
                                    serde_json::to_vec(&response).unwrap(),
                                );
                                session
                                    .reply(&encoded)
                                    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
                            }
                        }),
                    );
                    ready_tx.send(()).unwrap();
                    axum::serve(listener, app)
                        .with_graceful_shutdown(async move {
                            let _ = quit_rx.await;
                        })
                        .await
                        .unwrap();
                });
            });
            ready_rx.recv().unwrap();
            Self {
                skew,
                quit: Some(quit_tx),
                handle: Some(handle),
            }
        }

        fn set_skew(&self, secs: i64) {
            self.skew.store(secs, Ordering::SeqCst);
        }
    }

    impl Drop for SkewedRelay {
        fn drop(&mut self) {
            if let Some(tx) = self.quit.take() {
                let _ = tx.send(());
            }
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    let n = Node::new();
    n.ok(&["setup", "--no-start", "--bind", &n.addr]);
    let relay = SkewedRelay::start(&n.home, &n.addr, -30);

    n.ok(&["create", "skew", "--responders", "omp"]);
    n.ok(&["invite", "skew", "omp"]);
    n.ok(&["--as", "omp", "join", "skew"]);

    let flaky_state = n.home.join("skew-flaky.flag");
    let flaky_plugin = n.home.join("skew-flaky.sh");
    fs::write(
        &flaky_plugin,
        "#!/bin/sh\nread -r _line\nif [ ! -f \"$1\" ]; then\n  : > \"$1\"\n  printf '{\"type\":\"error\"}\\n'\nelse\n  printf '{\"type\":\"done\",\"text\":\"omp recovered under relay clock skew\"}\\n'\nfi\n",
    )
    .unwrap();
    fs::set_permissions(&flaky_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    let fail_plugin = n.home.join("skew-fail.sh");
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
                "flaky-omp": {"command": flaky_plugin, "args": [flaky_state], "timeout_secs": 10},
                "fail-omp": {"command": fail_plugin, "timeout_secs": 10}
            }
        })
        .to_string(),
    )
    .unwrap();

    // 1. Local clock 30s AHEAD of relay (`skew = -30`): a 15s relay deadline looks 15s in the
    //    past on the local clock, yet `collect` must still sleep 2s and retry `omp` to completion.
    let m1 = n.ok(&[
        "send",
        "skew",
        "local ahead of relay",
        "--id",
        "skew-1",
        "--require",
        "omp",
        "--deadline",
        "15",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    let recovered = n.ok(&[
        "collect",
        "skew",
        &m1_s,
        "--adapter",
        "omp=flaky-omp",
        "--retry-wait",
        "2",
    ]);
    assert_eq!(
        recovered["status"]["complete"], true,
        "collect must retry when relay clock still has time before deadline: {recovered:?}"
    );
    assert_eq!(recovered["runs"].as_array().unwrap().len(), 2);

    // 2. Local clock 30s BEHIND relay (`skew = +30`): a 10s relay deadline looks 40s in the
    //    future on the local clock, yet `collect` must break immediately instead of sleeping 20s.
    relay.set_skew(30);
    let m2 = n.ok(&[
        "send",
        "skew",
        "local behind relay",
        "--id",
        "skew-2",
        "--require",
        "omp",
        "--deadline",
        "10",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m2_s = m2.to_string();

    let t2 = Instant::now();
    let stopped = n.ok(&[
        "collect",
        "skew",
        &m2_s,
        "--adapter",
        "omp=fail-omp",
        "--retry-wait",
        "20",
    ]);
    let elapsed_2 = t2.elapsed();
    assert_eq!(
        stopped["runs"].as_array().unwrap().len(),
        1,
        "collect must stop before sleeping past relay deadline: {stopped:?}"
    );
    assert!(
        elapsed_2 < Duration::from_secs(15),
        "collect must not sleep 20s past a 10s relay deadline when local clock is behind (took {elapsed_2:?})"
    );
}

#[cfg(unix)]
#[test]
fn collect_retries_transient_preclaim_errors_and_fast_fails_permanent_rejected() {
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };

    let n = Node::new();
    n.setup();
    n.ok(&["create", "handover", "--responders", "omp,horon"]);
    for agent in ["omp", "horon"] {
        n.ok(&["invite", "handover", agent]);
        n.ok(&["--as", agent, "join", "handover"]);
    }

    let ok_plugin = n.home.join("ok-handover.sh");
    fs::write(
        &ok_plugin,
        "#!/bin/sh\nread -r _line\nprintf '{\"type\":\"done\",\"text\":\"recovered after handover 503\"}\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&ok_plugin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(
        n.home.join("plugins.json"),
        json!({
            "plugins": {
                "ok-bot": {"command": ok_plugin, "timeout_secs": 10}
            }
        })
        .to_string(),
    )
    .unwrap();

    let m1 = n.ok(&[
        "send",
        "handover",
        "transient 503 during claim",
        "--id",
        "ho-1",
        "--require",
        "omp",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m1_s = m1.to_string();

    let m2 = n.ok(&[
        "send",
        "handover",
        "permanent rejected during claim",
        "--id",
        "ho-2",
        "--require",
        "horon",
        "--max-retries",
        "2",
    ])["seq"]
        .as_i64()
        .unwrap();
    let m2_s = m2.to_string();

    // Local HTTP proxy that inspects sealed RPC actions using the node's relay key:
    // - returns HTTP 503 once for `omp`'s first `Action::Claim` (simulating live handover drain)
    // - returns a permanent signed `Rejected` ("reply policy denied") for `horon`'s `Action::Claim`
    // - forwards all other RPCs transparently to the real relay.
    let relay_key: horon_network_sdk::Identity =
        serde_json::from_slice(&fs::read(n.home.join("relay.key")).unwrap()).unwrap();
    let real_url = format!("http://{}/v1/rpc", n.addr);
    let inject_503_once = Arc::new(AtomicBool::new(true));
    let injected_503 = Arc::new(AtomicUsize::new(0));
    let injected_rejected = Arc::new(AtomicUsize::new(0));

    let inject_503_bg = inject_503_once.clone();
    let injected_503_bg = injected_503.clone();
    let injected_rejected_bg = injected_rejected.clone();
    let (ready_tx, ready_rx) = mpsc::channel::<std::net::SocketAddr>();
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel::<()>();

    let proxy_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = listener.local_addr().unwrap();
            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let state = Arc::new((
                relay_key,
                real_url,
                http,
                inject_503_bg,
                injected_503_bg,
                injected_rejected_bg,
            ));
            let app = axum::Router::new().route(
                "/v1/rpc",
                axum::routing::post(move |body: axum::body::Bytes| {
                    let state = state.clone();
                    async move {
                        let (
                            relay_key,
                            real_url,
                            http,
                            inject_503_once,
                            injected_503,
                            injected_rejected,
                        ) = &*state;
                        if let Ok(packet) = serde_json::from_slice(&body)
                            && let Ok((_pub, plain, session)) =
                                horon_network_crypto::accept(relay_key, packet)
                            && let Ok(req) = serde_json::from_slice::<horon_network_sdk::Request>(&plain)
                            && matches!(req.action, horon_network_sdk::Action::Claim { .. })
                        {
                            if req.actor == "omp" && inject_503_once.swap(false, Ordering::SeqCst) {
                                injected_503.fetch_add(1, Ordering::SeqCst);
                                return (
                                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                    Vec::from(b"service draining" as &[u8]),
                                );
                            }
                            if req.actor == "horon" {
                                injected_rejected.fetch_add(1, Ordering::SeqCst);
                                let denied = serde_json::to_vec(&json!({
                                    "error": "reply policy denied: actor 'horon' is not an allowed responder",
                                    "retryable": false
                                }))
                                .unwrap();
                                let reply = session.reply(&denied).unwrap();
                                return (axum::http::StatusCode::OK, reply);
                            }
                        }
                        let resp = http
                            .post(real_url)
                            .header("Content-Type", "application/json")
                            .body(body)
                            .send()
                            .await
                            .unwrap();
                        let status = axum::http::StatusCode::from_u16(resp.status().as_u16())
                            .unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
                        let bytes = resp.bytes().await.unwrap().to_vec();
                        (status, bytes)
                    }
                }),
            );
            ready_tx.send(proxy_addr).unwrap();
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = quit_rx.await;
                })
                .await;
        });
    });

    let proxy_addr = ready_rx.recv().unwrap();
    let proxy_url = format!("http://{proxy_addr}");

    // 1. Transient HTTP 503 on `omp`'s first Claim recovers on retry and exits with complete=true.
    let recovered = decode(
        n.cmd()
            .env("HORON_NETWORK_URL", &proxy_url)
            .args([
                "collect",
                "handover",
                &m1_s,
                "--adapter",
                "omp=ok-bot",
                "--retry-wait",
                "2",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(injected_503.load(Ordering::SeqCst), 1);
    assert_eq!(
        recovered["status"]["complete"], true,
        "collect must retry transient 503 pre-claim error and complete: {recovered:?}"
    );
    let runs_1 = recovered["runs"].as_array().unwrap();
    assert_eq!(
        runs_1.len(),
        2,
        "expected 1 transient 503 + 1 ok: {runs_1:?}"
    );
    assert_eq!(runs_1[0]["ok"], false);
    assert_eq!(runs_1[1]["ok"], true);

    // 2. Permanent `Rejected` on `horon`'s Claim short-circuits on round 0 without sleeping 25s.
    let start = Instant::now();
    let denied = decode(
        n.cmd()
            .env("HORON_NETWORK_URL", &proxy_url)
            .args([
                "collect",
                "handover",
                &m2_s,
                "--adapter",
                "horon=ok-bot",
                "--retry-wait",
                "25",
            ])
            .output()
            .unwrap(),
    );
    let elapsed = start.elapsed();
    assert_eq!(injected_rejected.load(Ordering::SeqCst), 1);
    assert_eq!(denied["status"]["complete"], false);
    let runs_2 = denied["runs"].as_array().unwrap();
    assert_eq!(
        runs_2.len(),
        1,
        "permanent Rejected must fail once on round 0 without retrying: {runs_2:?}"
    );
    assert!(
        runs_2[0]["error"]
            .as_str()
            .unwrap()
            .contains("reply policy denied"),
        "expected reply policy denied error, got: {:?}",
        runs_2[0]
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "permanent Rejected must return immediately without sleeping retry_wait=25s (took {elapsed:?})"
    );

    let _ = quit_tx.send(());
    let _ = proxy_thread.join();
}
