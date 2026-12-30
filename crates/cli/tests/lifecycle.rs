use serde_json::{Value, json};
use std::{
    fs,
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output},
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
        // The child binds later, after writing its keys. Pick a port outside OS
        // ephemeral client port ranges (macOS/Windows 49152..65535, Linux
        // 32768..60999) so outbound test HTTP sockets cannot claim the port
        // while keys are being generated.
        static PORTS: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
        let mut ports = PORTS.lock().unwrap();
        let base = 18000u16 + (std::process::id() as u16 % 4000);
        let addr = (0u16..2000)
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
            .expect("free loopback test port in 18000..24000");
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
#[test]
fn occupied_port_identifies_the_address_and_preserves_the_running_node() {
    let first = Node::new();
    let second = Node::new();
    first.setup();
    let failed = second
        .cmd()
        .args(["setup", "--bind", &first.addr])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let error: Value = serde_json::from_slice(&failed.stderr).unwrap();
    assert!(error["error"].as_str().unwrap().contains(&first.addr));
    assert_eq!(first.ok(&["doctor"])["ok"], true);
}
#[test]
fn recovery_preserves_unreadable_data_and_handles_missing_database() {
    let n = Node::new();
    n.setup();
    n.ok(&["create", "library"]);
    n.ok(&["shutdown"]);
    let backup = n.home.join("clean.hn");
    let snapshot = backup.to_str().unwrap();
    n.ok(&["backup", snapshot]);
    let db = n.home.join("network.db");
    fs::remove_file(&db).unwrap();
    n.ok(&["restore", snapshot]);
    fs::write(&db, b"broken").unwrap();
    let result = n.ok(&["restore", snapshot]);
    let saved = PathBuf::from(result["damaged"].as_str().unwrap()).join("network.db");
    assert_eq!(fs::read(saved).unwrap(), b"broken");
    n.ok(&["start"]);
    assert_eq!(n.ok(&["rooms"])[0]["room"], "library");
}
#[test]
fn shell_signs_with_the_requested_actor() {
    use std::{io::Write, process::Stdio};
    let n = Node::new();
    n.setup();
    let health = n.ok(&["health"]);
    assert_eq!(health["ok"], true);
    assert_eq!(health["draining"], false);
    n.deny(&["health", "--url", "https://user:pass@127.0.0.1:8787"]);
    n.deny(&["health", "--url", "http://127.0.0.1:8787/\\bad"]);
    n.deny(&["health", "--url", "http:///health"]);

    let mut child = n
        .cmd()
        .arg("shell")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let oversized = format!("{}\n--as omp status\nexit\n", "a".repeat(70 * 1024));
    child
        .stdin
        .take()
        .unwrap()
        .write_all(oversized.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("command line exceeds"),
        "expected oversized shell line rejection in stderr: {stderr}"
    );
    let status = decode(output);
    assert_eq!(status["actor"], "omp");
    assert_eq!(status["human"], false);
}
#[test]
fn clean_machine_reinstall_offline_resume_rotation_and_recovery() {
    let n = Node::new();
    let start = n.setup();
    let pin = start["relay"].clone();
    assert_eq!(n.setup()["relay"], pin);
    assert_eq!(n.ok(&["doctor"])["ok"], true);
    let installed = &start["install"];
    let binary = PathBuf::from(installed["binary"].as_str().unwrap());
    assert!(binary.is_file());
    n.deny(&["update", BIN, &"0".repeat(64)]);
    n.ok(&["update", BIN, installed["sha256"].as_str().unwrap()]);
    n.ok(&["create", "lab"]);
    n.ok(&["invite", "lab", "omp"]);
    n.ok(&["--as", "omp", "join", "lab"]);
    let root = n.ok(&[
        "send",
        "lab",
        "private message",
        "--link",
        "https://example.org",
        "--attachment",
        "link.txt",
        "--id",
        "stable",
    ]);
    assert_eq!(root["seq"], 1);
    let page = decode(
        n.cmd()
            .env("HORON_NETWORK_URL", format!("ws://{}", n.addr))
            .args(["--as", "omp", "history", "lab"])
            .output()
            .unwrap(),
    );
    assert_eq!(page[0]["untrusted"]["attachment"], "link.txt");
    n.ok(&["--as", "omp", "read", "lab", "1"]);
    assert_eq!(n.ok(&["receipt", "lab", "1"])["read_by"], json!(["omp"]));
    n.ok(&["role", "lab", "omp", "reader"]);
    n.deny(&["--as", "omp", "claim", "lab", "1"]);
    n.ok(&["role", "lab", "omp", "writer"]);
    n.ok(&["--as", "omp", "filter", "admin", "mute"]);
    assert_eq!(n.ok(&["--as", "omp", "history", "lab"]), json!([]));
    n.ok(&["--as", "omp", "filter", "admin", "allow"]);
    let dm = n.ok(&["dm", "omp"]);
    n.deny(&["invite", dm["room"].as_str().unwrap(), "horon"]);
    n.ok(&["filter", "omp", "block"]);
    n.deny(&["send", dm["room"].as_str().unwrap(), "blocked"]);
    n.ok(&["filter", "omp", "allow"]);
    let old = fs::read(n.home.join("actor-omp.key")).unwrap();
    n.ok(&["rotate", "omp"]);
    let new = fs::read(n.home.join("actor-omp.key")).unwrap();
    fs::write(n.home.join("actor-omp.key"), old).unwrap();
    n.deny(&["--as", "omp", "rooms"]);
    fs::write(n.home.join("actor-omp.key"), new).unwrap();
    n.ok(&["shutdown"]);
    let rejected = n.ok(&["send", "missing", "invalid room"]);
    assert!(n.ok(&["send", "lab", "offline message"])["queued"].is_string());
    n.ok(&["start"]);
    let drained = n.ok(&["flush"]);
    assert_eq!(drained["sent"], 1);
    assert_eq!(drained["rejected"][0]["id"], rejected["queued"]);
    assert_eq!(n.ok(&["flush"])["sent"], 0);
    let snapshot = n.home.join("snapshot");
    let file = snapshot.to_str().unwrap();
    n.ok(&["backup", file]);
    n.deny(&["restore", file]);
    n.ok(&["shutdown"]);
    for p in [&snapshot, &n.home.join("network.db")] {
        assert!(!String::from_utf8_lossy(&fs::read(p).unwrap()).contains("private message"));
    }
    assert_ne!(n.ok(&["restore", file])["new_pin"], pin);
    n.ok(&["start"]);
    n.deny(&["--as", "omp", "rooms"]);
    let rows = n.ok(&["history", "lab", "--after", "1"]);
    assert_eq!(rows[0]["untrusted"]["text"], "offline message");
    n.ok(&["uninstall"]);
    assert!(!binary.exists());
    assert!(n.home.join("actor-admin.key").exists());
}
#[test]
fn immutable_skill_requires_digest_install_and_human_thread_approval() {
    let n = Node::new();
    n.setup();
    n.ok(&["create", "lab"]);
    n.ok(&["invite", "lab", "omp"]);
    n.ok(&["--as", "omp", "join", "lab"]);
    n.ok(&["send", "lab", "trim this"]);
    let path = n.home.join("tidy.json");
    let f = path.to_str().unwrap();
    n.ok(&["skill", "new", "tidy", f]);
    let info = n.ok(&["skill", "share", "lab", f]);
    n.deny(&["skill", "share", "lab", f]);
    let v = info["version"].as_str().unwrap();
    let digest = info["digest"].as_str().unwrap();
    let run = [
        "--as", "omp", "skill", "run", "lab", "1", "tidy", v, "  safe  ",
    ];
    n.deny(&run);
    n.deny(&["--as", "omp", "install-skill", "omp", digest]);
    n.ok(&["install-skill", "omp", digest]);
    n.deny(&run);
    n.ok(&["approve", "lab", "1"]);
    assert_eq!(n.ok(&run)["untrusted"], "safe");
    n.deny(&run);
    n.ok(&["revoke-skill", "omp", digest]);
    assert_eq!(n.ok(&["--as", "omp", "skills"])[0]["installed"], false);
    n.ok(&["stop", "lab", "1"]);
    n.deny(&["--as", "omp", "claim", "lab", "1"]);
}
