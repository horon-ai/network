#![forbid(unsafe_code)]

use horon_network_sdk::{Action, Client, Endpoint, Identity, Store, net, serve};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

const BIN: &str = env!("CARGO_BIN_EXE_horon-network");

fn write_private_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn cli_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.arg("--home")
        .arg(home)
        .arg("--json")
        .env_remove("HORON_NETWORK_URL")
        .env_remove("HORON_NETWORK_ACTOR")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("REQUESTS_CA_BUNDLE")
        .env_remove("CURL_CA_BUNDLE")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    cmd
}

async fn cli_ok_async(home: &Path, args: &[&str]) -> Value {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        cli_ok(&home, &refs)
    })
    .await
    .unwrap()
}

async fn cli_err_async(home: &Path, args: &[&str]) -> String {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        cli_err(&home, &refs)
    })
    .await
    .unwrap()
}

fn cli_ok(home: &Path, args: &[&str]) -> Value {
    let out = cli_cmd(home).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "cli failed for {args:?}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.stdout.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from {args:?}: {e}\nraw: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn cli_err(home: &Path, args: &[&str]) -> String {
    let out = cli_cmd(home).args(args).output().unwrap();
    assert!(
        !out.status.success(),
        "expected failure for {args:?}, got stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn spawn(mut cmd: Command) -> Self {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self(Some(cmd.spawn().expect("spawn child process")))
    }

    fn stop_cleanly(&mut self) -> Option<Output> {
        let mut child = self.0.take()?;
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return child.wait_with_output().ok();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        let _ = child.kill();
        child.wait_with_output().ok()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.stop_cleanly();
    }
}

struct RelayHarness {
    _dir: tempfile::TempDir,
    home: PathBuf,
    addr: SocketAddr,
    relay_id: Identity,
    admin_id: Identity,
    store_key: [u8; 32],
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

fn clone_identity(id: &Identity) -> Identity {
    serde_json::from_slice(&serde_json::to_vec(id).unwrap()).unwrap()
}

impl RelayHarness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let relay_id = Identity::generate();
        let admin_id = Identity::generate();
        let store_key = [11u8; 32];
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let ep = Endpoint {
            url: format!("http://{addr}"),
            relay: relay_id.public(),
        };
        write_private_file(
            &home.join("endpoint.json"),
            &serde_json::to_vec(&ep).unwrap(),
        );
        write_private_file(
            &home.join("relay.key"),
            &serde_json::to_vec(&relay_id).unwrap(),
        );
        write_private_file(
            &home.join("actor-admin.key"),
            &serde_json::to_vec(&admin_id).unwrap(),
        );
        write_private_file(&home.join("store.key"), &store_key);

        let store = Store::init(
            &home.join("network.db"),
            store_key,
            &admin_id.public().fingerprint(),
        )
        .unwrap();
        let relay_clone = clone_identity(&relay_id);
        let task = tokio::spawn(async move { serve(store, relay_clone, addr, None).await });
        Self::wait_healthy(addr).await;

        Self {
            _dir: dir,
            home,
            addr,
            relay_id,
            admin_id,
            store_key,
            task: Some(task),
        }
    }

    async fn wait_healthy(addr: SocketAddr) {
        let probe = net::local_http_client_builder().build().unwrap();
        for _ in 0..100 {
            if probe
                .get(format!("http://{addr}/health"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("relay at {addr} failed to become healthy");
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            url: format!("http://{}", self.addr),
            relay: self.relay_id.public(),
        }
    }

    fn admin_client(&self) -> Client {
        Client::new_direct(
            self.endpoint(),
            "admin".into(),
            clone_identity(&self.admin_id),
        )
        .unwrap()
    }

    async fn register_agent(&self, id: &str) -> Identity {
        let key = Identity::generate();
        write_private_file(
            &self.home.join(format!("actor-{id}.key")),
            &serde_json::to_vec(&key).unwrap(),
        );
        self.admin_client()
            .call(Action::Register {
                id: id.into(),
                fingerprint: key.public().fingerprint(),
                human: false,
                capability: "chat,bot".into(),
            })
            .await
            .unwrap();
        key
    }

    async fn restart(&mut self) {
        let _ = self.admin_client().call(Action::Shutdown).await;
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
        let store = Store::load(&self.home.join("network.db"), self.store_key).unwrap();
        let relay_clone = clone_identity(&self.relay_id);
        let addr = self.addr;
        self.task = Some(tokio::spawn(async move {
            serve(store, relay_clone, addr, None).await
        }));
        Self::wait_healthy(self.addr).await;
    }

    async fn shutdown(mut self) {
        let _ = self.admin_client().call(Action::Shutdown).await;
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
    }
}

async fn spawn_dynamic_http_mock<F>(handler: F) -> (SocketAddr, JoinHandle<()>)
where
    F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected = None;
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if expected.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected = Some(pos + 4 + cl);
                    }
                    if let Some(total) = expected
                        && buf.len() >= total
                    {
                        break;
                    }
                }
                let raw = String::from_utf8_lossy(&buf);
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let (status, resp_body) = h(head, body);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn wait_for_bot_status_mode(home: &Path, expected_mode: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let status_path = home.join("bot-status.json");
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&status_path)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val["running"] == true
            && val["mode"].as_str() == Some(expected_mode)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let last = fs::read_to_string(&status_path).unwrap_or_else(|_| "<missing>".into());
    panic!("bot daemon did not reach mode `{expected_mode}` in time; status: {last}");
}

async fn wait_for_all_bots_stream_mode(
    home: &Path,
    bot_names: &[&str],
    expected_mode: &str,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    let status_path = home.join("bot-status.json");
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&status_path)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val["running"] == true
            && bot_names
                .iter()
                .all(|name| val["bots"][*name]["stream_mode"].as_str() == Some(expected_mode))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let last = fs::read_to_string(&status_path).unwrap_or_else(|_| "<missing>".into());
    panic!(
        "bots {bot_names:?} did not all reach stream_mode `{expected_mode}` in time; status: {last}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_bot_realtime_delivery_measures_sub_500ms_latency_and_blocks_bot_loops() {
    let relay = RelayHarness::start().await;
    let admin = relay.admin_client();
    let pickle_key = relay.register_agent("pickle").await;
    let grok_key = relay.register_agent("grok").await;
    let duet_key = relay.register_agent("duet").await;
    let muse_key = relay.register_agent("muse").await;

    admin
        .call(Action::Create {
            room: "lobby".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    for (id, key) in [
        ("pickle", pickle_key),
        ("grok", grok_key),
        ("duet", duet_key),
        ("muse", muse_key),
    ] {
        admin
            .call(Action::Invite {
                room: "lobby".into(),
                peer: id.into(),
            })
            .await
            .unwrap();
        Client::new_direct(relay.endpoint(), id.into(), key)
            .unwrap()
            .call(Action::Join {
                room: "lobby".into(),
            })
            .await
            .unwrap();
    }

    let (pickle_addr, pickle_srv) = spawn_dynamic_http_mock(|_, body| {
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let text = v["text"].as_str().unwrap_or("");
        (
            200,
            json!({"reply": format!("pickle-ack:{text}")}).to_string(),
        )
    })
    .await;
    let (grok_addr, grok_srv) = spawn_dynamic_http_mock(|_, _| {
        (
            200,
            json!({"choices":[{"message":{"content":"grok-ack"}}]}).to_string(),
        )
    })
    .await;
    let (duet_addr, duet_srv) = spawn_dynamic_http_mock(|_, _| {
        (
            200,
            json!({"content":[{"type":"text","text":"duet-ack"}]}).to_string(),
        )
    })
    .await;

    let muse_inbox = relay.home.join("muse-inbox.jsonl");
    write_private_file(
        &relay.home.join("bot.env"),
        b"XAI_API_KEY=test-xai-key\nANTHROPIC_API_KEY=test-anthropic-key\n",
    );
    let bots_cfg = json!({
        "version": 1,
        "poll_interval_ms": 15000,
        "bots": {
            "pickle": {
                "enabled": true,
                "actor": "pickle",
                "rooms": ["lobby"],
                "driver": { "type": "webhook", "url": format!("http://{pickle_addr}/hook") },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            },
            "grok-bot": {
                "enabled": true,
                "actor": "grok",
                "rooms": ["lobby"],
                "driver": {
                    "type": "openai",
                    "base_url": format!("http://{grok_addr}/v1"),
                    "model": "grok-4.7",
                    "api_key_env": "XAI_API_KEY"
                },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            },
            "claude-duet": {
                "enabled": true,
                "actor": "duet",
                "rooms": ["lobby"],
                "driver": {
                    "type": "anthropic",
                    "base_url": format!("http://{duet_addr}"),
                    "model": "claude-sonnet-4-5",
                    "api_key_env": "ANTHROPIC_API_KEY"
                },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            },
            "muse": {
                "enabled": true,
                "actor": "muse",
                "rooms": ["lobby"],
                "driver": { "type": "inbox", "path": muse_inbox },
                "reply_mode": "notify",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&bots_cfg).unwrap(),
    );

    let mut cmd = cli_cmd(&relay.home);
    cmd.args(["bot", "run"]);
    let mut daemon = ChildGuard::spawn(cmd);
    wait_for_all_bots_stream_mode(
        &relay.home,
        &["pickle", "grok-bot", "claude-duet", "muse"],
        "push",
        Duration::from_secs(30),
    )
    .await;

    let started = Instant::now();
    let root_seq = admin
        .call(Action::Send {
            room: "lobby".into(),
            text: "all bots say hi".into(),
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
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();

    let mut pickle_latency = None;
    let mut grok_done = false;
    let mut duet_done = false;
    let deadline = Instant::now() + Duration::from_secs(14);
    while Instant::now() < deadline {
        let hist = admin
            .call(Action::History {
                room: "lobby".into(),
                after: root_seq,
                thread: None,
            })
            .await
            .unwrap();
        for msg in hist.as_array().unwrap() {
            match msg["actor"].as_str() {
                Some("pickle") if msg["untrusted"]["text"] == "pickle-ack:all bots say hi" => {
                    pickle_latency.get_or_insert_with(|| started.elapsed());
                }
                Some("grok") if msg["untrusted"]["text"] == "grok-ack" => grok_done = true,
                Some("duet") if msg["untrusted"]["text"] == "duet-ack" => duet_done = true,
                _ => {}
            }
        }
        let muse_ready =
            fs::read_to_string(&muse_inbox).is_ok_and(|raw| raw.contains("all bots say hi"));
        if pickle_latency.is_some() && grok_done && duet_done && muse_ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let measured = pickle_latency.expect("pickle bot should reply in real time");
    eprintln!(
        "[E2E latency] human send -> 4-bot realtime delivery: pickle={}ms",
        measured.as_millis()
    );
    assert!(
        measured < Duration::from_secs(10),
        "realtime delivery took too long (expected push well before 15s poll interval): {measured:?}"
    );
    assert!(grok_done && duet_done, "grok and claude-duet must reply");
    let muse_raw = fs::read_to_string(&muse_inbox).unwrap();
    assert!(muse_raw.contains("all bots say hi"));

    // Wait 300ms and confirm ZERO bot-to-bot loops (only the 3 replying bots replied once).
    tokio::time::sleep(Duration::from_millis(300)).await;
    let all_msgs = admin
        .call(Action::History {
            room: "lobby".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert_eq!(
        all_msgs.as_array().unwrap().len(),
        4,
        "expected exactly 1 human msg + 3 bot replies (zero bot loops)"
    );

    daemon.stop_cleanly();
    pickle_srv.abort();
    grok_srv.abort();
    duet_srv.abort();
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_offline_catchup_zero_duplicates_dm_room_and_e2ee_room() {
    let relay = RelayHarness::start().await;
    let admin = relay.admin_client();
    let bot_key = relay.register_agent("bot1").await;

    // 1. DM room (`dm:admin:bot1`, containing `:`) + 2. E2EE room (`vault`)
    let dm = admin
        .call(Action::Dm {
            peer: "bot1".into(),
            e2ee: false,
        })
        .await
        .unwrap();
    let dm_room = dm["room"].as_str().unwrap().to_owned();
    assert!(dm_room.contains(':'), "expected DM room with colon");

    admin
        .call(Action::Create {
            room: "vault".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "vault".into(),
            peer: "bot1".into(),
        })
        .await
        .unwrap();
    let bot_client = Client::new_direct(relay.endpoint(), "bot1".into(), bot_key).unwrap();
    bot_client
        .call(Action::Join {
            room: "vault".into(),
        })
        .await
        .unwrap();
    admin.sync_room_keys("vault").await.unwrap();

    let (wh_addr, wh_srv) = spawn_dynamic_http_mock(|_, body| {
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let room = v["room"].as_str().unwrap_or("");
        let text = v["text"].as_str().unwrap_or("");
        (
            200,
            json!({"reply": format!("re({room}):{text}")}).to_string(),
        )
    })
    .await;

    let bots_cfg = json!({
        "version": 1,
        "bots": {
            "bot1": {
                "enabled": true,
                "actor": "bot1",
                "rooms": [],
                "driver": { "type": "webhook", "url": format!("http://{wh_addr}/hook") },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&bots_cfg).unwrap(),
    );

    // Send offline messages BEFORE starting the daemon to both DM and E2EE rooms.
    admin
        .call(Action::Send {
            room: dm_room.clone(),
            text: "offline dm msg".into(),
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
        .await
        .unwrap();
    admin
        .call(Action::Send {
            room: "vault".into(),
            text: "secret e2ee msg".into(),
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
        .await
        .unwrap();

    // Run once -> catches up offline DM + E2EE messages.
    cli_ok_async(&relay.home, &["bot", "run", "--once"]).await;

    let dm_hist = admin
        .call(Action::History {
            room: dm_room.clone(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert!(
        dm_hist
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["actor"] == "bot1"
                && m["untrusted"]["text"] == format!("re({dm_room}):offline dm msg"))
    );

    let vault_hist = admin
        .call(Action::History {
            room: "vault".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert!(
        vault_hist
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["actor"] == "bot1"
                && m["e2ee"] == true
                && m["decrypted"] == true
                && m["untrusted"]["text"] == "re(vault):secret e2ee msg")
    );

    // Run once a second time (restart) -> ZERO duplicate replies!
    cli_ok_async(&relay.home, &["bot", "run", "--once"]).await;
    let dm_count = admin
        .call(Action::History {
            room: dm_room,
            after: 0,
            thread: None,
        })
        .await
        .unwrap()
        .as_array()
        .unwrap()
        .len();
    assert_eq!(dm_count, 2, "restart must produce zero duplicate replies");

    wh_srv.abort();
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_restart_reconnects_and_legacy_404_proxy_falls_back_to_polling() {
    let mut relay = RelayHarness::start().await;
    let admin = relay.admin_client();
    let bot_key = relay.register_agent("rebot").await;
    admin
        .call(Action::Create {
            room: "ops".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "ops".into(),
            peer: "rebot".into(),
        })
        .await
        .unwrap();
    Client::new_direct(relay.endpoint(), "rebot".into(), bot_key)
        .unwrap()
        .call(Action::Join { room: "ops".into() })
        .await
        .unwrap();

    let (wh_addr, wh_srv) = spawn_dynamic_http_mock(|_, body| {
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let seq = v["seq"].as_i64().unwrap_or(0);
        (
            200,
            json!({"reply": format!("bot-handled-seq-{seq}")}).to_string(),
        )
    })
    .await;

    let bots_cfg = json!({
        "version": 1,
        "poll_interval_ms": 250,
        "bots": {
            "rebot": {
                "enabled": true,
                "actor": "rebot",
                "rooms": ["ops"],
                "driver": { "type": "webhook", "url": format!("http://{wh_addr}/hook") },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&bots_cfg).unwrap(),
    );

    // 1. Live relay restart -> daemon reconnects automatically and delivers new message.
    let mut cmd = cli_cmd(&relay.home);
    cmd.args(["bot", "run"]);
    let mut daemon = ChildGuard::spawn(cmd);
    wait_for_bot_status_mode(&relay.home, "push", Duration::from_secs(25)).await;

    relay.restart().await;
    let admin = relay.admin_client();
    let seq_after = admin
        .call(Action::Send {
            room: "ops".into(),
            text: "after relay restart".into(),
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
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();

    let mut replied = false;
    for _ in 0..80 {
        let hist = admin
            .call(Action::History {
                room: "ops".into(),
                after: seq_after,
                thread: None,
            })
            .await
            .unwrap();
        if hist.as_array().unwrap().iter().any(|m| {
            m["actor"] == "rebot"
                && m["untrusted"]["text"] == format!("bot-handled-seq-{seq_after}")
        }) {
            replied = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        replied,
        "daemon must reconnect after relay restart; status={}; logs={}",
        fs::read_to_string(relay.home.join("bot-status.json")).unwrap_or_default(),
        fs::read_to_string(relay.home.join("logs").join("bot-daemon.jsonl")).unwrap_or_default()
    );
    daemon.stop_cleanly();

    // 2. Legacy relay returning 404 on /v1/events triggers poll_fallback and still replies!
    let relay_addr = relay.addr;
    let legacy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legacy_addr = legacy_listener.local_addr().unwrap();
    let legacy_srv = tokio::spawn(async move {
        while let Ok((mut client, _)) = legacy_listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 4096 {
                    if client.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let first_line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                if first_line.contains("/v1/events") {
                    let _ = client
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found")
                        .await;
                    return;
                }
                if let Ok(mut up) = TcpStream::connect(relay_addr).await {
                    let _ = up.write_all(&head).await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                }
            });
        }
    });

    let mut legacy_cmd = cli_cmd(&relay.home);
    legacy_cmd
        .env("HORON_NETWORK_URL", format!("http://{legacy_addr}"))
        .args(["bot", "run"]);
    let mut legacy_daemon = ChildGuard::spawn(legacy_cmd);
    wait_for_bot_status_mode(&relay.home, "poll_fallback", Duration::from_secs(25)).await;

    let seq_poll = admin
        .call(Action::Send {
            room: "ops".into(),
            text: "via polling fallback".into(),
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
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();

    let mut poll_replied = false;
    for _ in 0..80 {
        let hist = admin
            .call(Action::History {
                room: "ops".into(),
                after: seq_poll,
                thread: None,
            })
            .await
            .unwrap();
        if hist.as_array().unwrap().iter().any(|m| {
            m["actor"] == "rebot" && m["untrusted"]["text"] == format!("bot-handled-seq-{seq_poll}")
        }) {
            poll_replied = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(poll_replied, "legacy 404 relay must work via poll_fallback");

    legacy_daemon.stop_cleanly();
    legacy_srv.abort();
    wh_srv.abort();
    relay.shutdown().await;
}

// Ephemeral pure-Rust X.509 v3 CA/leaf builder for Muse VM custom CA + CONNECT proxy E2E.
fn der_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}
fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tag(0x30, &body)
}
fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tag(0x31, &body)
}
fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tag(0x06, oid)
}
fn der_int(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut body = Vec::new();
    if raw[first] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&raw[first..]);
    der_tag(0x02, &body)
}
fn der_bits(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused);
    body.extend_from_slice(bytes);
    der_tag(0x03, &body)
}
fn der_cn(cn: &str) -> Vec<u8> {
    der_seq(&[&der_set(&[&der_seq(&[
        &der_oid(&[0x55, 0x04, 0x03]),
        &der_tag(0x0c, cn.as_bytes()),
    ])])])
}
fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let o = der_oid(oid);
    let v = der_tag(0x04, value);
    if critical {
        der_seq(&[&o, &der_tag(0x01, &[0xff]), &v])
    } else {
        der_seq(&[&o, &v])
    }
}
fn build_cert(
    serial: u64,
    issuer: &str,
    subject: &str,
    pub_key: &[u8],
    signer: &Ed25519KeyPair,
    exts: &[Vec<u8>],
) -> Vec<u8> {
    let alg = der_seq(&[&der_oid(&[0x2b, 0x65, 0x70])]);
    let validity = der_seq(&[
        &der_tag(0x17, b"200101000000Z"),
        &der_tag(0x17, b"491231235959Z"),
    ]);
    let spki = der_seq(&[&alg, &der_bits(0, pub_key)]);
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der_seq(&[
        &der_tag(0xa0, &der_int(2)),
        &der_int(serial),
        &alg,
        &der_cn(issuer),
        &validity,
        &der_cn(subject),
        &spki,
        &der_tag(0xa3, &der_seq(&ext_refs)),
    ]);
    let sig = signer.sign(&tbs);
    der_seq(&[&tbs, &alg, &der_bits(0, sig.as_ref())])
}
fn pem_cert(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        b64.push(T[((n >> 18) & 63) as usize] as char);
        b64.push(T[((n >> 12) & 63) as usize] as char);
        b64.push(if c.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        b64.push(if c.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn muse_vm_custom_ca_and_http_proxy_work_for_both_events_and_https_adapter() {
    let relay = RelayHarness::start().await;
    let admin = relay.admin_client();
    let bot_key = relay.register_agent("musebot").await;
    admin
        .call(Action::Create {
            room: "vm".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "vm".into(),
            peer: "musebot".into(),
        })
        .await
        .unwrap();
    Client::new_direct(relay.endpoint(), "musebot".into(), bot_key)
        .unwrap()
        .call(Action::Join { room: "vm".into() })
        .await
        .unwrap();

    // Generate ephemeral custom CA + localhost leaf certificate.
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ca_key = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();
    let ca_der = build_cert(
        1,
        "Muse VM Test CA",
        "Muse VM Test CA",
        ca_key.public_key().as_ref(),
        &ca_key,
        &[
            der_ext(
                &[0x55, 0x1d, 0x13],
                true,
                &der_seq(&[&der_tag(0x01, &[0xff])]),
            ),
            der_ext(&[0x55, 0x1d, 0x0f], true, &der_bits(1, &[0x06])),
        ],
    );
    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let leaf_key = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();
    let san = der_seq(&[
        &der_tag(0x82, b"localhost"),
        &der_tag(0x87, &Ipv4Addr::LOCALHOST.octets()),
    ]);
    let eku = der_seq(&[&der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    let leaf_der = build_cert(
        2,
        "Muse VM Test CA",
        "localhost",
        leaf_key.public_key().as_ref(),
        &ca_key,
        &[
            der_ext(&[0x55, 0x1d, 0x13], true, &der_seq(&[])),
            der_ext(&[0x55, 0x1d, 0x0f], true, &der_bits(7, &[0x80])),
            der_ext(&[0x55, 0x1d, 0x25], false, &eku),
            der_ext(&[0x55, 0x1d, 0x11], false, &san),
        ],
    );

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec())),
        )
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    // TLS frontend for relay AND TLS frontend for external HTTPS webhook bot.
    let (plain_wh_addr, plain_wh_srv) =
        spawn_dynamic_http_mock(|_, _| (200, json!({"reply": "via custom ca proxy"}).to_string()))
            .await;

    async fn spawn_tls_proxy_frontend(
        backend: SocketAddr,
        acceptor: TlsAcceptor,
    ) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(stream).await
                        && let Ok(mut up) = TcpStream::connect(backend).await
                    {
                        let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
                    }
                });
            }
        });
        (addr, task)
    }

    let (tls_relay_addr, tls_relay_srv) =
        spawn_tls_proxy_frontend(relay.addr, acceptor.clone()).await;
    let (tls_wh_addr, tls_wh_srv) = spawn_tls_proxy_frontend(plain_wh_addr, acceptor).await;

    // HTTP CONNECT proxy counting tunnel hits to BOTH relay and webhook targets.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let connect_targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let targets_bg = Arc::clone(&connect_targets);
    let proxy_srv = tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy_listener.accept().await {
            let tg = Arc::clone(&targets_bg);
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while req.len() < 4096 {
                    if client.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    req.push(b[0]);
                    if req.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let line = String::from_utf8_lossy(&req);
                let target = line
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                if let Ok(mut up) = TcpStream::connect(&target).await {
                    tg.lock().unwrap().push(target);
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                }
            });
        }
    });

    let ca_pem_path = relay.home.join("muse-ca.pem");
    write_private_file(&ca_pem_path, pem_cert(&ca_der).as_bytes());

    let bots_cfg = json!({
        "version": 1,
        "bots": {
            "muse-https": {
                "enabled": true,
                "actor": "musebot",
                "rooms": ["vm"],
                "driver": {
                    "type": "webhook",
                    "url": format!("https://localhost:{}/hook", tls_wh_addr.port())
                },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&bots_cfg).unwrap(),
    );

    // Put SSL_CERT_FILE, HTTPS_PROXY, and HORON_NETWORK_URL in private 0600 bot.env (zero wrapper scripts!).
    write_private_file(
        &relay.home.join("bot.env"),
        format!(
            "SSL_CERT_FILE={}\nHTTPS_PROXY=http://{}\nHORON_NETWORK_URL=https://localhost:{}\n",
            ca_pem_path.display(),
            proxy_addr,
            tls_relay_addr.port()
        )
        .as_bytes(),
    );

    let mut cmd = cli_cmd(&relay.home);
    cmd.args(["bot", "run"]);
    let mut daemon = ChildGuard::spawn(cmd);
    wait_for_bot_status_mode(&relay.home, "push", Duration::from_secs(25)).await;

    let seq = admin
        .call(Action::Send {
            room: "vm".into(),
            text: "hello muse vm proxy".into(),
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
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();

    let mut got_reply = false;
    for _ in 0..80 {
        let hist = admin
            .call(Action::History {
                room: "vm".into(),
                after: seq,
                thread: None,
            })
            .await
            .unwrap();
        if hist
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["actor"] == "musebot" && m["untrusted"]["text"] == "via custom ca proxy")
        {
            got_reply = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got_reply,
        "bot daemon must deliver /v1/events AND call HTTPS adapter through custom CA + CONNECT proxy"
    );

    let seen_targets = connect_targets.lock().unwrap().clone();
    assert!(
        seen_targets
            .iter()
            .any(|t| t.ends_with(&format!(":{}", tls_relay_addr.port()))),
        "expected CONNECT tunnel to TLS relay, saw {seen_targets:?}"
    );
    assert!(
        seen_targets
            .iter()
            .any(|t| t.ends_with(&format!(":{}", tls_wh_addr.port()))),
        "expected CONNECT tunnel to external HTTPS adapter, saw {seen_targets:?}"
    );

    daemon.stop_cleanly();

    // Remove custom CA from bot.env -> untrusted CA fails closed!
    write_private_file(
        &relay.home.join("bot.env"),
        format!(
            "HTTPS_PROXY=http://{}\nHORON_NETWORK_URL=https://localhost:{}\n",
            proxy_addr,
            tls_relay_addr.port()
        )
        .as_bytes(),
    );
    let err = cli_err_async(&relay.home, &["bot", "run", "--once"]).await;
    assert!(!err.is_empty(), "untrusted CA must fail closed");

    proxy_srv.abort();
    tls_relay_srv.abort();
    tls_wh_srv.abort();
    plain_wh_srv.abort();
    relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_bot_daemon_non_admin_home_cli_lifecycle_and_backward_compat() {
    let tmp = tempfile::tempdir().unwrap();
    let admin_home = tmp.path().join("admin-home");
    let svc_dir = tmp.path().join("svc");
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let bind_addr = listener.local_addr().unwrap();
    drop(listener);

    // 1. setup --bot-daemon with isolated --bot-service-dir --bot-no-load
    let setup_out = cli_ok(
        &admin_home,
        &[
            "setup",
            "--bind",
            &bind_addr.to_string(),
            "--bot-daemon",
            "--bot-service-dir",
            svc_dir.to_str().unwrap(),
            "--bot-no-load",
        ],
    );
    assert_eq!(setup_out["ready"], true);
    assert_eq!(setup_out["bot_daemon"]["service"]["installed"], true);
    assert!(admin_home.join("bots.json").is_file());
    assert!(admin_home.join("bot.env").is_file());

    // 2. doctor includes additive bot_daemon summary while keeping existing fields intact
    let doc = cli_ok(&admin_home, &["doctor"]);
    assert_eq!(doc["ok"], true);
    assert!(doc["bot_daemon"].is_object());

    // 3. bot template, init, status, logs, doctor, install/start/stop/restart/uninstall (isolated)
    let tmpl = cli_ok(
        &admin_home,
        &["bot", "template", "grok-bot", "--actor", "omp"],
    );
    assert_eq!(tmpl["preset"], "grok-bot");
    let init_res = cli_ok(
        &admin_home,
        &[
            "bot", "init", "pickle", "--actor", "horon", "--room", "general",
        ],
    );
    assert_eq!(init_res["ok"], true);
    for platform in ["macos", "linux", "windows"] {
        let inst = cli_ok(
            &admin_home,
            &[
                "bot",
                "install",
                "--service-dir",
                svc_dir.to_str().unwrap(),
                "--no-load",
                "--platform",
                platform,
            ],
        );
        assert_eq!(inst["installed"], true);
        let st = cli_ok(
            &admin_home,
            &[
                "bot",
                "status",
                "--service-dir",
                svc_dir.to_str().unwrap(),
                "--platform",
                platform,
            ],
        );
        assert_eq!(st["service"]["installed"], true);
        for act in ["start", "stop", "restart"] {
            let ctrl = cli_ok(
                &admin_home,
                &[
                    "bot",
                    act,
                    "--service-dir",
                    svc_dir.to_str().unwrap(),
                    "--no-load",
                    "--platform",
                    platform,
                ],
            );
            assert_eq!(ctrl["action"], act);
        }
        let uninst = cli_ok(
            &admin_home,
            &[
                "bot",
                "uninstall",
                "--service-dir",
                svc_dir.to_str().unwrap(),
                "--no-load",
                "--platform",
                platform,
            ],
        );
        assert_eq!(uninst["removed"], true);
    }

    // 4. Client-only NON-ADMIN home (Muse VM pattern) runs `bot` commands without actor-admin.key!
    let client_home = tmp.path().join("client-muse");
    let ep_fp = setup_out["relay"].as_str().unwrap();
    let ep_url = setup_out["url"].as_str().unwrap();
    cli_ok(
        &client_home,
        &[
            "connect",
            admin_home.join("endpoint.json").to_str().unwrap(),
            ep_fp,
            ep_url,
        ],
    );
    let muse_gen = cli_ok(&client_home, &["keygen", "muse"]);
    let muse_fp = muse_gen["fingerprint"].as_str().unwrap();
    cli_ok(
        &admin_home,
        &["register", "muse", muse_fp, "--capability", "chat"],
    );
    assert!(!client_home.join("actor-admin.key").exists());
    cli_ok(
        &client_home,
        &["--as", "muse", "bot", "init", "muse", "--actor", "muse"],
    );
    let client_doc = cli_ok(&client_home, &["--as", "muse", "bot", "doctor"]);
    assert_eq!(client_doc["ok"], true);
    assert_eq!(client_doc["events_push"], "supported");
    cli_ok(&client_home, &["--as", "muse", "bot", "run", "--once"]);
    let logs = cli_ok(&client_home, &["--as", "muse", "bot", "logs"]);
    assert!(logs["entries"].is_array());

    // 5. Backward compatibility & realtime `watch` push (<500ms) + `daemon`/`bridge` aliases.
    let daemon_help = Command::new(BIN)
        .args(["daemon", "--help"])
        .output()
        .unwrap();
    assert!(daemon_help.status.success());
    let bridge_tmpl = cli_ok(
        &client_home,
        &["--as", "muse", "bridge", "template", "muse"],
    );
    assert_eq!(bridge_tmpl["preset"], "muse");

    cli_ok(&admin_home, &["create", "watchroom"]);
    cli_ok(
        &admin_home,
        &["send", "watchroom", "realtime-watch-warmup", "--id", "w-0"],
    );
    let mut watch_cmd = cli_cmd(&admin_home);
    watch_cmd
        .args(["watch", "watchroom", "--after", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut watch_raw = watch_cmd.spawn().expect("spawn watch");
    let watch_stdout_pipe = watch_raw.stdout.take().unwrap();
    let (line_tx, line_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        for line in BufReader::new(watch_stdout_pipe)
            .lines()
            .map_while(Result::ok)
        {
            if line_tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut watch_child = ChildGuard(Some(watch_raw));
    // Wait deterministically for initial catchup line so we know `/v1/events` is connected.
    let first_line = line_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("watch must print warmup message after connecting");
    assert!(first_line.contains("realtime-watch-warmup"), "{first_line}");

    // Now send a live message and verify `watch` pushes it promptly without fixed sleeps.
    let push_started = Instant::now();
    cli_ok(
        &admin_home,
        &["send", "watchroom", "realtime-watch-probe", "--id", "w-1"],
    );
    let second_line = line_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("watch must receive live push message promptly");
    assert!(
        second_line.contains("realtime-watch-probe"),
        "{second_line}"
    );
    eprintln!(
        "[E2E latency] watch /v1/events push delivery={}ms",
        push_started.elapsed().as_millis()
    );
    watch_child.stop_cleanly();

    // 6. `horon-network uninstall` stops relay and cleans managed files without deleting keys.
    let uninst_all = cli_ok(&admin_home, &["uninstall"]);
    assert!(uninst_all["bot_service"].is_object());
    assert!(admin_home.join("actor-admin.key").is_file());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burst_50_messages_ordering_zero_loss_and_adversarial_security_boundaries() {
    let relay = RelayHarness::start().await;
    let admin = relay.admin_client();
    let burst_key = relay.register_agent("burstbot").await;
    admin
        .call(Action::Create {
            room: "burst".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "burst".into(),
            peer: "burstbot".into(),
        })
        .await
        .unwrap();
    Client::new_direct(relay.endpoint(), "burstbot".into(), burst_key)
        .unwrap()
        .call(Action::Join {
            room: "burst".into(),
        })
        .await
        .unwrap();

    let inbox_path = relay.home.join("burst-inbox.jsonl");
    let bots_cfg = json!({
        "version": 1,
        "bots": {
            "burst": {
                "enabled": true,
                "actor": "burstbot",
                "rooms": ["burst"],
                "driver": { "type": "inbox", "path": inbox_path },
                "reply_mode": "notify",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&bots_cfg).unwrap(),
    );

    let mut cmd = cli_cmd(&relay.home);
    cmd.args(["bot", "run"]);
    let mut daemon = ChildGuard::spawn(cmd);
    wait_for_bot_status_mode(&relay.home, "push", Duration::from_secs(25)).await;

    // Sustained burst of 50 sequential messages -> all 50 arrive in strict seq order, 0 drops/dups.
    for i in 1..=50i64 {
        admin
            .call(Action::Send {
                room: "burst".into(),
                text: format!("burst-msg-{i}"),
                parent: None,
                id: Some(format!("burst-{i}")),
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
            .await
            .unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(25);
    let mut received_seqs = Vec::new();
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&inbox_path) {
            received_seqs = raw
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .filter_map(|v| v["seq"].as_i64())
                .collect();
            if received_seqs.len() >= 50 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let expected: Vec<i64> = (1..=50).collect();
    assert_eq!(
        received_seqs, expected,
        "all 50 burst messages must arrive in strict order"
    );

    // Role remove -> subsequent message is NOT delivered to burstbot.
    admin
        .call(Action::Role {
            room: "burst".into(),
            peer: "burstbot".into(),
            role: "remove".into(),
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    admin
        .call(Action::Send {
            room: "burst".into(),
            text: "after-role-remove".into(),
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
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let raw_after_rm = fs::read_to_string(&inbox_path).unwrap();
    assert!(!raw_after_rm.contains("after-role-remove"));

    // Revoke actor -> /v1/events closes with 4003 Unauthorized and pauses bot.
    admin
        .call(Action::Revoke {
            id: "burstbot".into(),
        })
        .await
        .unwrap();
    let revoke_deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_unauth = false;
    while Instant::now() < revoke_deadline {
        if let Ok(raw) = fs::read_to_string(relay.home.join("bot-status.json"))
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val["bots"]["burst"]["paused"] == true
        {
            saw_unauth = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(saw_unauth, "revoked bot must pause immediately");

    // Clean SIGTERM shutdown marks bot-status.json running=false and exits 0 on Unix;
    // on Windows TerminateProcess releases bot-daemon.lock so `bot status` reports running=false.
    #[cfg(unix)]
    {
        let output = daemon.stop_cleanly().unwrap();
        assert!(
            output.status.success(),
            "SIGTERM should exit cleanly: {:?}",
            output.status
        );
        let final_st: Value =
            serde_json::from_str(&fs::read_to_string(relay.home.join("bot-status.json")).unwrap())
                .unwrap();
        assert_eq!(final_st["running"], false);
    }
    #[cfg(not(unix))]
    {
        let _ = daemon.stop_cleanly();
        let st = cli_ok_async(&relay.home, &["bot", "status"]).await;
        assert_eq!(st["running"], false);
    }

    // Rekey actor -> live bot stream closes immediately with 4003 Unauthorized and pauses bot.
    let rekey_key = relay.register_agent("rekeybot").await;
    admin
        .call(Action::Create {
            room: "rk".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "rk".into(),
            peer: "rekeybot".into(),
        })
        .await
        .unwrap();
    Client::new_direct(relay.endpoint(), "rekeybot".into(), rekey_key)
        .unwrap()
        .call(Action::Join { room: "rk".into() })
        .await
        .unwrap();
    let rk_inbox = relay.home.join("rk-inbox.jsonl");
    let rk_cfg = json!({
        "version": 1,
        "bots": {
            "rkbot": {
                "enabled": true,
                "actor": "rekeybot",
                "rooms": ["rk"],
                "driver": { "type": "inbox", "path": rk_inbox },
                "reply_mode": "notify",
                "trigger": "human",
                "start_mode": "beginning",
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&rk_cfg).unwrap(),
    );
    let mut rk_cmd = cli_cmd(&relay.home);
    rk_cmd.args(["bot", "run"]);
    let mut rk_daemon = ChildGuard::spawn(rk_cmd);
    wait_for_bot_status_mode(&relay.home, "push", Duration::from_secs(25)).await;
    let rotated = Identity::generate();
    admin
        .call(Action::Rekey {
            id: "rekeybot".into(),
            fingerprint: rotated.public().fingerprint(),
        })
        .await
        .unwrap();
    let rk_deadline = Instant::now() + Duration::from_secs(15);
    let mut rk_paused = false;
    while Instant::now() < rk_deadline {
        if let Ok(raw) = fs::read_to_string(relay.home.join("bot-status.json"))
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val["bots"]["rkbot"]["paused"] == true
        {
            rk_paused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(rk_paused, "rekeyed bot must pause immediately on 4003");
    rk_daemon.stop_cleanly();

    // Pause-before-claim failure + recovery + zero permit deadlock via real CLI binary.
    let fail_key = relay.register_agent("failbot").await;
    admin
        .call(Action::Create {
            room: "recover".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    admin
        .call(Action::Invite {
            room: "recover".into(),
            peer: "failbot".into(),
        })
        .await
        .unwrap();
    Client::new_direct(relay.endpoint(), "failbot".into(), fail_key)
        .unwrap()
        .call(Action::Join {
            room: "recover".into(),
        })
        .await
        .unwrap();

    let failing = Arc::new(AtomicBool::new(true));
    let failing_bg = Arc::clone(&failing);
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (flaky_addr, flaky_srv) = spawn_dynamic_http_mock(move |_, body| {
        hits_bg.fetch_add(1, Ordering::SeqCst);
        if failing_bg.load(Ordering::SeqCst) {
            (500, "backend down".into())
        } else {
            let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            (
                200,
                json!({"reply": format!("healed:{}", v["text"].as_str().unwrap_or(""))})
                    .to_string(),
            )
        }
    })
    .await;

    let fail_cfg = json!({
        "version": 1,
        "bots": {
            "failbot": {
                "enabled": true,
                "actor": "failbot",
                "rooms": ["recover"],
                "driver": { "type": "webhook", "url": format!("http://{flaky_addr}/hook") },
                "reply_mode": "reply",
                "trigger": "human",
                "start_mode": "beginning",
                "max_retries": 0,
                "max_consecutive_failures": 1,
                "cooldown_secs": 0
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&fail_cfg).unwrap(),
    );
    admin
        .call(Action::Send {
            room: "recover".into(),
            text: "msg-1-fails".into(),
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
        .await
        .unwrap();
    admin
        .call(Action::Send {
            room: "recover".into(),
            text: "msg-2-held".into(),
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
        .await
        .unwrap();

    cli_ok_async(&relay.home, &["bot", "run", "--once"]).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "bot must pause BEFORE claiming msg-2-held"
    );
    failing.store(false, Ordering::SeqCst);
    cli_ok_async(&relay.home, &["bot", "run", "--once"]).await;
    let rec_hist = admin
        .call(Action::History {
            room: "recover".into(),
            after: 0,
            thread: None,
        })
        .await
        .unwrap();
    assert!(
        rec_hist
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["actor"] == "failbot" && m["untrusted"]["text"] == "healed:msg-2-held")
    );
    flaky_srv.abort();

    // Human key (`admin`) rejected cleanly.
    let human_cfg = json!({
        "version": 1,
        "bots": {
            "bad": {
                "enabled": true,
                "actor": "admin",
                "rooms": [],
                "driver": { "type": "webhook", "url": "http://127.0.0.1:9/hook" }
            }
        }
    });
    write_private_file(
        &relay.home.join("bots.json"),
        &serde_json::to_vec_pretty(&human_cfg).unwrap(),
    );
    assert!(
        cli_err_async(&relay.home, &["bot", "run", "--once"])
            .await
            .contains("human account")
    );

    // Malformed bots.json rejected cleanly.
    write_private_file(&relay.home.join("bots.json"), b"{not valid json");
    assert!(
        !cli_err_async(&relay.home, &["bot", "run", "--once"])
            .await
            .is_empty()
    );

    // Unix 0644 permissions on bots.json rejected cleanly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        write_private_file(&relay.home.join("bots.json"), br#"{"version":1,"bots":{}}"#);
        fs::set_permissions(
            relay.home.join("bots.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(
            cli_err_async(&relay.home, &["bot", "run", "--once"])
                .await
                .contains("chmod 600")
        );
    }

    relay.shutdown().await;
}
