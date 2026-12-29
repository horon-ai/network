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

    // After human approval, allowed tool succeeds and marks output untrusted.
    n.ok(&["approve", "lab", "1", "--turns", "1"]);
    let output = n.ok(&["--as", "omp", "tool", "lab", "1", "peer", "rooms", "{}"]);
    assert_eq!(output["untrusted"], true);
    assert_eq!(output["isError"], false);

    // Non-allowlisted tool is refused even with approval; budget is also exhausted.
    n.deny(&["--as", "omp", "tool", "lab", "1", "peer", "send", "{}"]);
}
