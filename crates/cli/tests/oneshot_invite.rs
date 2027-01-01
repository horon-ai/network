use horon_network_sdk::{Action, Client, Endpoint, Identity, Store, net, serve};
use serde_json::Value;
use std::{
    net::TcpListener as StdTcpListener,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_horon-network");

struct DaemonCleanup(Vec<PathBuf>);

impl Drop for DaemonCleanup {
    fn drop(&mut self) {
        for home in &self.0 {
            let status_path = home.join("bot-status.json");
            if let Ok(raw) = std::fs::read_to_string(&status_path)
                && let Ok(v) = serde_json::from_str::<Value>(&raw)
                && let Some(pid) = v["pid"].as_u64()
            {
                kill_pid(pid as u32);
            }
            let _ = Command::new(BIN)
                .arg("--home")
                .arg(home)
                .arg("shutdown")
                .output();
        }
    }
}

#[cfg(unix)]
fn kill_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}

#[cfg(not(unix))]
fn kill_pid(pid: u32) {
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .status();
}

fn run_cli(args: &[&str], envs: &[(&str, &str)], clear_path: bool) -> (bool, String, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env_remove("HORON_NETWORK_HOME")
        .env_remove("HORON_NETWORK_ACTOR")
        .env_remove("HORON_NETWORK_URL")
        .env_remove("HORON_NETWORK_AGENT_PRESET")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    if clear_path {
        cmd.env("PATH", "/usr/bin:/bin");
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to execute horon-network");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_json(args: &[&str], envs: &[(&str, &str)], clear_path: bool) -> Value {
    let (ok, stdout, stderr) = run_cli(args, envs, clear_path);
    assert!(
        ok,
        "horon-network {args:?} failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("invalid JSON from {args:?}: {e}\nstdout: {stdout}"))
}

fn free_loopback_addr() -> std::net::SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn wait_for_file_contains(path: &Path, needle: &str, timeout: Duration) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if let Ok(raw) = std::fs::read_to_string(path)
            && raw.contains(needle)
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[cfg(unix)]
fn write_executable_script(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn oneshot_e2ee_invite_realtime_inbox_wake_confirm_reply_and_bot_ensure() {
    let tmp = TempDir::new().unwrap();
    let admin_home = tmp.path().join("admin-home");
    let agent_home = tmp.path().join("agent-home");
    let mut cleanup = DaemonCleanup(vec![admin_home.clone(), agent_home.clone()]);

    let addr = free_loopback_addr();
    let addr_str = addr.to_string();
    let admin_home_s = admin_home.to_string_lossy().into_owned();
    let agent_home_s = agent_home.to_string_lossy().into_owned();

    // 1. Setup local relay on a free loopback port.
    let setup = run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "setup",
            "--bind",
            &addr_str,
        ],
        &[],
        true,
    );
    assert!(setup["endpoint"].is_object() || setup["relay"].is_string());

    // 2. One-shot invite-link auto-creates an E2EE room and silent welcome anchor.
    let invite = run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "invite-link",
            "team-vault",
            "--e2ee",
        ],
        &[],
        true,
    );
    assert_eq!(invite["room_created"], true);
    assert_eq!(invite["e2ee"], true);
    let invite_url = invite["invite_url"].as_str().unwrap().to_owned();
    let token = invite["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("hni1_"));
    assert!(invite_url.contains(&format!("#{token}")));
    assert!(
        invite["agent_prompt"]
            .as_str()
            .unwrap()
            .contains("horon-network")
    );

    // Fail closed if `--e2ee` is requested for an existing non-E2EE room.
    run_json(
        &["--home", &admin_home_s, "--json", "create", "plain-room"],
        &[],
        true,
    );
    let (e2ee_downgrade_ok, _, _) = run_cli(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "invite-link",
            "plain-room",
            "--e2ee",
        ],
        &[],
        true,
    );
    assert!(
        !e2ee_downgrade_ok,
        "--e2ee on an existing non-E2EE room must fail closed"
    );

    // 3. Empty remote client joins via the public join URL (`#hni1_...`) with a real wake hook.
    #[cfg(unix)]
    let (wake_script_str, wake_log) = {
        let log = tmp.path().join("wake-events.jsonl");
        let script = tmp.path().join("wake-agent.sh");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\nset -eu\ncat >> '{}'\nprintf '\\n' >> '{}'\n",
                log.display(),
                log.display()
            ),
        );
        (script.to_string_lossy().into_owned(), log)
    };

    #[cfg(unix)]
    let joined = run_json(
        &[
            "--home",
            &agent_home_s,
            "--as",
            "gemini-session",
            "--json",
            "join",
            &invite_url,
            "--wake-command",
            &wake_script_str,
            "--no-service",
        ],
        &[],
        true,
    );
    #[cfg(not(unix))]
    let joined = run_json(
        &[
            "--home",
            &agent_home_s,
            "--as",
            "gemini-session",
            "--json",
            "join",
            &invite_url,
            "--no-service",
        ],
        &[],
        true,
    );

    assert_eq!(joined["registered"], true, "{joined}");
    assert_eq!(joined["e2ee"], true, "{joined}");
    assert_eq!(joined["welcome_decrypted"], true, "{joined}");
    assert_eq!(joined["welcome_received_in_inbox"], true, "{joined}");
    assert_eq!(joined["confirmation_sent"], true, "{joined}");
    assert_eq!(joined["driver"], "inbox", "{joined}");
    assert_eq!(joined["realtime"]["daemon"]["running"], true, "{joined}");
    let inbox_path = PathBuf::from(joined["inbox_path"].as_str().unwrap());
    assert!(inbox_path.is_file());
    #[cfg(unix)]
    assert!(
        wait_for_file_contains(&wake_log, "team-vault", Duration::from_secs(3)),
        "wake_command must fire on decrypted welcome event"
    );

    // 4. Admin sees the decrypted automatic confirmation reply.
    let hist1 = run_json(
        &["--home", &admin_home_s, "--json", "history", "team-vault"],
        &[],
        true,
    );
    let rows1 = hist1.as_array().unwrap();
    assert_eq!(rows1.len(), 2, "{hist1}");
    assert_eq!(rows1[1]["actor"], "gemini-session");
    assert_eq!(rows1[1]["decrypted"], true);
    assert!(
        rows1[1]["untrusted"]["text"]
            .as_str()
            .unwrap()
            .contains("connected and listening live")
    );

    // 5. Live two-way conversation round-trip: admin sends follow-up E2EE message -> inbox receives it live -> agent replies via `reply`.
    let followup = run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "send",
            "team-vault",
            "Can you hear me live in E2EE?",
        ],
        &[],
        true,
    );
    let followup_seq = followup["seq"].as_i64().unwrap();
    assert!(
        wait_for_file_contains(
            &inbox_path,
            "Can you hear me live in E2EE?",
            Duration::from_secs(4)
        ),
        "live E2EE follow-up must arrive decrypted in remote inbox"
    );

    let reply_out = run_json(
        &[
            "--home",
            &agent_home_s,
            "--as",
            "gemini-session",
            "--json",
            "reply",
            "team-vault",
            "Loud and clear from remote E2EE agent",
        ],
        &[],
        true,
    );
    assert_eq!(reply_out["ok"], true, "{reply_out}");
    assert_eq!(reply_out["parent"], followup_seq, "{reply_out}");

    let hist2 = run_json(
        &["--home", &admin_home_s, "--json", "history", "team-vault"],
        &[],
        true,
    );
    let rows2 = hist2.as_array().unwrap();
    assert_eq!(rows2.len(), 4, "{hist2}");
    assert_eq!(rows2[3]["actor"], "gemini-session");
    assert_eq!(rows2[3]["decrypted"], true);
    assert_eq!(
        rows2[3]["untrusted"]["text"],
        "Loud and clear from remote E2EE agent"
    );

    // 6. `bot ensure` is idempotent while running and auto-restarts after simulated VM reaping.
    let ensure_noop = run_json(
        &[
            "--home",
            &agent_home_s,
            "--json",
            "bot",
            "ensure",
            "--no-service",
        ],
        &[],
        true,
    );
    assert_eq!(ensure_noop["running"], true);
    assert_eq!(ensure_noop["started"], false);
    let old_pid = ensure_noop["pid"].as_u64().unwrap() as u32;
    kill_pid(old_pid);
    for _ in 0..30 {
        let st = run_json(
            &["--home", &agent_home_s, "--json", "bot", "status"],
            &[],
            true,
        );
        if st["running"] == false {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let ensure_restart = run_json(
        &[
            "--home",
            &agent_home_s,
            "--json",
            "bot",
            "ensure",
            "--no-service",
        ],
        &[],
        true,
    );
    assert_eq!(ensure_restart["running"], true, "{ensure_restart}");
    assert_eq!(ensure_restart["started"], true, "{ensure_restart}");

    // Live message after `bot ensure` recovery still arrives decrypted.
    run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "send",
            "team-vault",
            "Post-restart recovery check",
        ],
        &[],
        true,
    );
    assert!(
        wait_for_file_contains(
            &inbox_path,
            "Post-restart recovery check",
            Duration::from_secs(5)
        ),
        "restarted daemon must resume decrypted live E2EE delivery"
    );

    // 7. Single-use token cannot be reused, and invites/revoke-invite + legacy join <room> work.
    let agent2_home = tmp.path().join("agent2-home");
    cleanup.0.push(agent2_home.clone());
    let agent2_home_s = agent2_home.to_string_lossy().into_owned();
    let (reuse_ok, _, _) = run_cli(
        &[
            "--home",
            &agent2_home_s,
            "--as",
            "intruder",
            "--json",
            "join",
            &token,
            "--no-service",
        ],
        &[],
        true,
    );
    assert!(!reuse_ok, "reusing single-use token must fail");

    let inv2 = run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "invite-link",
            "plain-room",
        ],
        &[],
        true,
    );
    let inv2_id = inv2["invite_id"].as_str().unwrap().to_owned();
    let inv2_tok = inv2["token"].as_str().unwrap().to_owned();
    let listed = run_json(
        &["--home", &admin_home_s, "--json", "invites", "plain-room"],
        &[],
        true,
    );
    assert!(
        listed
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["invite_id"] == inv2_id && r["active"] == true)
    );
    run_json(
        &["--home", &admin_home_s, "--json", "revoke-invite", &inv2_id],
        &[],
        true,
    );
    let (revoked_ok, _, _) = run_cli(
        &[
            "--home",
            &agent2_home_s,
            "--as",
            "late-bot",
            "--json",
            "join",
            &inv2_tok,
            "--no-service",
        ],
        &[],
        true,
    );
    assert!(!revoked_ok, "revoked invite token must fail");

    // Legacy `invite` + `join <room>` compatibility.
    run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "invite",
            "plain-room",
            "horon",
        ],
        &[],
        true,
    );
    let legacy_join = run_json(
        &[
            "--home",
            &admin_home_s,
            "--as",
            "horon",
            "--json",
            "join",
            "plain-room",
        ],
        &[],
        true,
    );
    assert_eq!(legacy_join["ok"], true);
}

#[cfg(unix)]
#[test]
fn oneshot_auto_detects_real_gemini_cli_and_replies_live_without_rule_handler() {
    let tmp = TempDir::new().unwrap();
    let admin_home = tmp.path().join("admin-home");
    let gemini_home = tmp.path().join("gemini-home");
    let _cleanup = DaemonCleanup(vec![admin_home.clone(), gemini_home.clone()]);

    let addr = free_loopback_addr();
    let addr_str = addr.to_string();
    let admin_home_s = admin_home.to_string_lossy().into_owned();
    let gemini_home_s = gemini_home.to_string_lossy().into_owned();

    run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "setup",
            "--bind",
            &addr_str,
        ],
        &[],
        true,
    );
    let invite = run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "invite-link",
            "gemini-live",
            "gemini",
            "--e2ee",
        ],
        &[],
        true,
    );
    let token = invite["token"].as_str().unwrap().to_owned();

    // Place a mock `gemini` CLI executable in an isolated PATH dir to prove real CLI auto-detection & invocation.
    let fake_bin = tmp.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let gemini_bin = fake_bin.join("gemini");
    write_executable_script(
        &gemini_bin,
        "#!/bin/sh\nset -eu\nif [ -n \"${HORON_NETWORK_HOME:-}\" ]; then echo 'LEAKED_ENV' >&2; exit 2; fi\ninput=$(cat)\nprintf 'Gemini CLI real response: received prompt (%s bytes)\\n' \"$(printf '%s' \"$input\" | wc -c | tr -d ' ')\"\n",
    );
    let path_env = format!("{}:/usr/bin:/bin", fake_bin.display());

    // Join WITHOUT passing `--preset`: must auto-detect `gemini` CLI (`builtin:gemini`).
    let joined = run_json(
        &[
            "--home",
            &gemini_home_s,
            "--json",
            "join",
            &token,
            "--no-service",
        ],
        &[("PATH", &path_env)],
        false,
    );
    assert_eq!(joined["actor"], "gemini", "{joined}");
    assert_eq!(joined["detected_agent"], "gemini", "{joined}");
    assert_eq!(joined["driver"], "builtin:gemini", "{joined}");
    assert_eq!(joined["confirmation_sent"], true, "{joined}");

    // Admin sends a live human message -> real-time push daemon invokes the `gemini` CLI process and replies encrypted!
    run_json(
        &[
            "--home",
            &admin_home_s,
            "--json",
            "send",
            "gemini-live",
            "Hello Gemini, reply from your real agent process!",
        ],
        &[],
        true,
    );

    let mut got_real_reply = false;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        let hist = run_json(
            &["--home", &admin_home_s, "--json", "history", "gemini-live"],
            &[],
            true,
        );
        if let Some(rows) = hist.as_array()
            && rows.iter().any(|r| {
                r["actor"] == "gemini"
                    && r["decrypted"] == true
                    && r["untrusted"]["text"]
                        .as_str()
                        .is_some_and(|t| t.contains("Gemini CLI real response"))
            })
        {
            got_real_reply = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        got_real_reply,
        "auto-detected builtin:gemini daemon must invoke real gemini CLI and post encrypted reply"
    );
}

#[tokio::test]
async fn oneshot_http_400_proxy_uses_sse_push_and_protects_local_relay_home() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new().unwrap();
    let relay_dir = tmp.path().join("relay-db");
    std::fs::create_dir_all(&relay_dir).unwrap();
    let relay_id = Identity::generate();
    let relay_pub = relay_id.public();
    let admin_id = Identity::generate();
    let store = Store::init(
        &relay_dir.join("relay.db"),
        [29; 32],
        &admin_id.public().fingerprint(),
    )
    .unwrap();
    let relay_addr = free_loopback_addr();
    let relay_task = tokio::spawn(async move { serve(store, relay_id, relay_addr, None).await });

    let probe = net::local_http_client_builder().build().unwrap();
    for _ in 0..80 {
        if probe
            .get(format!("http://{relay_addr}/health"))
            .send()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Mock VM TCP proxy: returns HTTP 400 Bad Request for `GET /v1/events` (blocking WebSocket
    // upgrade) while transparently tunneling `GET /v1/endpoint`, `POST /v1/rpc`, and `POST /v1/events`.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut client_sock, _)) = proxy_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 4096];
                let Ok(n) = client_sock.read(&mut head).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if head[..n].starts_with(b"GET /v1/events ") {
                    let _ = client_sock
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nServer: vm-mitm-proxy\r\nContent-Length: 18\r\nConnection: close\r\n\r\nws upgrade blocked",
                        )
                        .await;
                    let _ = client_sock.shutdown().await;
                    return;
                }
                let Ok(mut upstream) = tokio::net::TcpStream::connect(relay_addr).await else {
                    return;
                };
                if upstream.write_all(&head[..n]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
            });
        }
    });

    // Admin creates a room & one-shot invite pointing at the HTTP-400-WS proxy URL.
    let admin = Client::new_direct(
        Endpoint {
            url: format!("http://{relay_addr}"),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        admin_id,
    )
    .unwrap();
    admin
        .call(Action::Create {
            room: "proxy-sse".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let welcome = admin
        .call(Action::Send {
            room: "proxy-sse".into(),
            text: "Proxy SSE anchor".into(),
            parent: None,
            id: None,
            permit: None,
            link: None,
            attachment: None,
            ciphertext: None,
            epoch: None,
            responders: Some(vec!["none".into()]),
            require_all: false,
            require: None,
            no_require: true,
            deadline: None,
            max_retries: None,
        })
        .await
        .unwrap();
    let created = admin
        .create_invite(horon_network_sdk::CreateInviteOptions {
            room: "proxy-sse".into(),
            relay_url: format!("http://{proxy_addr}"),
            target_actor: Some("vm-bot".into()),
            allow_register: true,
            capability: "chat".into(),
            role: "writer".into(),
            ttl: 3600,
            max_uses: 1,
            welcome_seq: welcome["seq"].as_i64(),
        })
        .await
        .unwrap();

    // Simulate an existing local relay node at `<fake_user_home>/.horon-network/relay.key`.
    let fake_user_home = tmp.path().join("user-home");
    let local_node_dir = fake_user_home.join(".horon-network");
    std::fs::create_dir_all(&local_node_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&local_node_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(local_node_dir.join("relay.key"), b"existing-local-relay").unwrap();

    let fake_home_s = fake_user_home.to_string_lossy().into_owned();
    let local_node_s = local_node_dir.to_string_lossy().into_owned();
    let token_s = created.token.as_str().to_owned();

    // Explicit `--home` pointing at a local relay node must fail closed.
    let (explicit_collision_ok, _, _) = tokio::task::spawn_blocking({
        let local_node_s = local_node_s.clone();
        let token_s = token_s.clone();
        move || {
            run_cli(
                &[
                    "--home",
                    &local_node_s,
                    "--json",
                    "join",
                    &token_s,
                    "--no-service",
                ],
                &[],
                true,
            )
        }
    })
    .await
    .unwrap();
    assert!(
        !explicit_collision_ok,
        "explicit --home on a local relay home must be refused"
    );

    // Omitting `--home` automatically isolates to `<HOME>/.horon-network-relays/<relay_fp[..12]>`
    // and connects via POST /v1/events SSE push even though GET /v1/events returns HTTP 400!
    let joined = tokio::task::spawn_blocking({
        let fake_home_s = fake_home_s.clone();
        let token_s = token_s.clone();
        move || {
            run_json(
                &[
                    "--json",
                    "join",
                    &token_s,
                    "--preset",
                    "gemini-inbox",
                    "--no-service",
                ],
                &[("HOME", &fake_home_s), ("USERPROFILE", &fake_home_s)],
                true,
            )
        }
    })
    .await
    .unwrap();
    let isolated_home = PathBuf::from(joined["home"].as_str().unwrap());
    let _cleanup = DaemonCleanup(vec![isolated_home.clone()]);
    assert_eq!(joined["home_isolated"], true, "{joined}");
    assert!(
        isolated_home
            .to_string_lossy()
            .contains(".horon-network-relays")
    );
    assert_eq!(
        std::fs::read(local_node_dir.join("relay.key")).unwrap(),
        b"existing-local-relay",
        "existing local relay.key must remain untouched"
    );
    assert_eq!(joined["welcome_received_in_inbox"], true, "{joined}");
    assert_eq!(joined["confirmation_sent"], true, "{joined}");

    // `bot doctor` must report `events_push == "supported"` AND `events_transport == "http_sse"`.
    let isolated_home_s = isolated_home.to_string_lossy().into_owned();
    let doctor = tokio::task::spawn_blocking({
        let isolated_home_s = isolated_home_s.clone();
        move || {
            run_json(
                &["--home", &isolated_home_s, "--json", "bot", "doctor"],
                &[],
                true,
            )
        }
    })
    .await
    .unwrap();
    assert_eq!(doctor["events_push"], "supported", "{doctor}");
    assert_eq!(doctor["events_transport"], "http_sse", "{doctor}");

    // Follow-up live E2EE message is pushed over HTTP SSE in < 2s.
    let inbox_path = PathBuf::from(joined["inbox_path"].as_str().unwrap());
    admin
        .call(Action::Send {
            room: "proxy-sse".into(),
            text: "SSE push live message behind HTTP 400 proxy".into(),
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
    let got = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut found = false;
        while tokio::time::Instant::now() < deadline {
            if std::fs::read_to_string(&inbox_path)
                .map(|s| s.contains("SSE push live message behind HTTP 400 proxy"))
                .unwrap_or(false)
            {
                found = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found
    };
    assert!(
        got,
        "live message must arrive through HTTP 400 proxy via POST /v1/events SSE push"
    );

    proxy_task.abort();
    let _ = admin.call(Action::Shutdown).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), relay_task).await;
}
