use horon_network_adapters::bot::{
    BotConfigFile, BotDriver, BotEvent, BotOutcome, BotSpec, CommandInputFormat, ContextMessage,
    ReplyMode, SecretEnv, StartMode, TriggerMode, invoke_bot, load_bots_config, preset_bot,
    preset_names, required_env_vars, sign_webhook_payload, validate_bot_spec, validate_bots_config,
    validate_invocation,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn fixture_binary() -> PathBuf {
    let name = format!("plugin-fixture{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .expect("test exe")
        .ancestors()
        .map(|dir| dir.join("examples").join(&name))
        .find(|p| p.is_file())
        .expect("cargo test builds plugin-fixture example")
}

fn no_redirect_http() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn sample_event(bot_name: &str, bot_actor: &str, text: &str) -> BotEvent {
    BotEvent {
        bot_name: bot_name.to_owned(),
        bot_actor: bot_actor.to_owned(),
        room: "general".to_owned(),
        seq: 7,
        thread: 7,
        parent: None,
        sender: "admin".to_owned(),
        text: text.to_owned(),
        time: Some(1_700_000_000),
        e2ee: false,
        system_prompt: Some("Be concise.".to_owned()),
        history: vec![ContextMessage {
            seq: 6,
            actor: "admin".to_owned(),
            text: "earlier context".to_owned(),
            parent: None,
            time: Some(1_699_999_900),
        }],
        permit: None,
        retry_epoch: None,
    }
}

fn base_spec(actor: &str, driver: BotDriver) -> BotSpec {
    BotSpec {
        enabled: true,
        actor: actor.to_owned(),
        rooms: vec!["general".to_owned()],
        exclude_rooms: Vec::new(),
        driver,
        reply_mode: None,
        trigger: TriggerMode::Human,
        start_mode: StartMode::Latest,
        system_prompt: Some("Be concise.".to_owned()),
        context_messages: 8,
        timeout_secs: 10,
        max_retries: 1,
        retry_backoff_secs: 1,
        cooldown_secs: 0,
        max_consecutive_failures: 3,
    }
}

async fn spawn_http_mock(
    status: u16,
    extra_headers: &'static str,
    response_body: String,
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = captured.clone();
    let handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut expected_total = None;
            loop {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let head = String::from_utf8_lossy(&buf[..pos]);
                    let content_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(pos + 4 + content_len);
                }
                if let Some(total) = expected_total
                    && buf.len() >= total
                {
                    break;
                }
            }
            cap_bg
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), captured, handle)
}

#[test]
fn shipped_bots_example_and_all_presets_validate_cleanly() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/bots.example.json");
    let raw = std::fs::read(&example_path).unwrap();
    let cfg: BotConfigFile = {
        let parsed: BotConfigFile = serde_json::from_slice(&raw).unwrap();
        #[cfg(windows)]
        let parsed = {
            let mut parsed = parsed;
            if let Some(muse) = parsed.bots.get_mut("muse")
                && let BotDriver::Inbox { path, .. } = &mut muse.driver
            {
                *path = std::env::temp_dir().join("horon-muse-inbox.jsonl");
            }
            parsed
        };
        parsed
    };
    validate_bots_config(&cfg).unwrap();
    for expected in ["pickle", "grok-bot", "muse", "claude-duet", "omp-local"] {
        assert!(cfg.bots.contains_key(expected), "missing {expected}");
    }

    for preset in preset_names() {
        let (name, spec) = preset_bot(preset, "testbot", vec!["general".into()]).unwrap();
        assert_eq!(name, *preset);
        validate_bot_spec(&name, &spec).unwrap();
    }
    let (_, grok) = preset_bot("grok-bot", "grok", vec![]).unwrap();
    assert_eq!(required_env_vars(&grok), vec!["XAI_API_KEY".to_owned()]);
    let (_, duet) = preset_bot("claude-duet", "duet", vec![]).unwrap();
    assert_eq!(
        required_env_vars(&duet),
        vec!["ANTHROPIC_API_KEY".to_owned()]
    );
    let (_, pickle) = preset_bot("pickle", "pickle", vec![]).unwrap();
    assert_eq!(
        required_env_vars(&pickle),
        vec![
            "PICKLE_HMAC_SECRET".to_owned(),
            "PICKLE_WEBHOOK_TOKEN".to_owned()
        ]
    );

    // R1B-18: invalid room name rejected by preset_bot before saving.
    assert!(preset_bot("pickle", "pickle", vec!["invalid room!".into()]).is_err());

    // R1B-8: overlapping enabled Reply-mode bots sharing one actor are rejected; disjoint rooms or Notify bots pass.
    let mut conflict = BotConfigFile::default();
    conflict.bots.insert(
        "alpha".into(),
        base_spec(
            "shared",
            BotDriver::Webhook {
                url: "http://127.0.0.1:9001/a".into(),
                auth_bearer_env: None,
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
        ),
    );
    conflict.bots.insert(
        "beta".into(),
        base_spec(
            "shared",
            BotDriver::Webhook {
                url: "http://127.0.0.1:9002/b".into(),
                auth_bearer_env: None,
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
        ),
    );
    assert!(
        validate_bots_config(&conflict)
            .unwrap_err()
            .to_string()
            .contains("overlapping rooms")
    );
    conflict.bots.get_mut("beta").unwrap().rooms = vec!["other".into()];
    validate_bots_config(&conflict).unwrap();
}

#[tokio::test]
async fn openai_anthropic_and_webhook_drivers_exchange_context_and_sign_hmac() {
    let http = no_redirect_http();
    let env = SecretEnv::from_pairs([
        ("XAI_API_KEY", "xai-test-secret-token"),
        ("ANTHROPIC_API_KEY", "ant-test-secret-token"),
        ("PICKLE_TOKEN", "pickle-bearer-secret"),
        ("PICKLE_HMAC", "pickle-hmac-secret"),
    ]);

    // 1. OpenAI-compatible (Grok Bot)
    let (openai_url, openai_req, openai_srv) = spawn_http_mock(
        200,
        "",
        json!({"choices":[{"message":{"content":"grok reply"}}]}).to_string(),
    )
    .await;
    let grok_spec = base_spec(
        "grok",
        BotDriver::Openai {
            base_url: format!("{openai_url}/v1"),
            model: "grok-4.7".into(),
            api_key_env: Some("XAI_API_KEY".into()),
            extra_headers_env: BTreeMap::new(),
            max_tokens: Some(256),
            temperature: Some(0.2),
        },
    );
    let out = invoke_bot(
        &grok_spec,
        &sample_event("grok-bot", "grok", "hello grok"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out, BotOutcome::Reply("grok reply".into()));
    openai_srv.await.unwrap();
    let captured = openai_req.lock().unwrap()[0].clone();
    assert!(captured.contains("POST /v1/chat/completions HTTP/1.1"));
    assert!(
        captured
            .to_ascii_lowercase()
            .contains("authorization: bearer xai-test-secret-token")
    );
    assert!(captured.contains("Be concise.") && captured.contains("earlier context"));

    // 2. Anthropic Messages API (Claude Duet)
    let (ant_url, ant_req, ant_srv) = spawn_http_mock(
        200,
        "",
        json!({"content":[{"type":"text","text":"claude duet reply"}]}).to_string(),
    )
    .await;
    let duet_spec = base_spec(
        "duet",
        BotDriver::Anthropic {
            base_url: ant_url,
            model: "claude-sonnet-4-5".into(),
            api_key_env: "ANTHROPIC_API_KEY".into(),
            max_tokens: 512,
            anthropic_version: "2023-06-01".into(),
        },
    );
    let out = invoke_bot(
        &duet_spec,
        &sample_event("claude-duet", "duet", "hello duet"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out, BotOutcome::Reply("claude duet reply".into()));
    ant_srv.await.unwrap();
    let ant_captured = ant_req.lock().unwrap()[0].clone();
    assert!(ant_captured.contains("POST /v1/messages HTTP/1.1"));
    assert!(
        ant_captured
            .to_ascii_lowercase()
            .contains("x-api-key: ant-test-secret-token")
    );
    assert!(ant_captured.contains("\"system\":\"Be concise.\""));

    // 3. Webhook sync reply + HMAC-SHA256 `{ts}.{body}` verification (Pickle)
    let (wh_url, wh_req, wh_srv) = spawn_http_mock(
        200,
        "",
        json!({"reply": "pickle instant reply"}).to_string(),
    )
    .await;
    let pickle_spec = base_spec(
        "pickle",
        BotDriver::Webhook {
            url: format!("{wh_url}/hook"),
            auth_bearer_env: Some("PICKLE_TOKEN".into()),
            hmac_secret_env: Some("PICKLE_HMAC".into()),
            headers_env: BTreeMap::new(),
        },
    );
    let out = invoke_bot(
        &pickle_spec,
        &sample_event("pickle", "pickle", "ping pickle"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap();
    assert_eq!(out, BotOutcome::Reply("pickle instant reply".into()));
    wh_srv.await.unwrap();
    let raw_wh = wh_req.lock().unwrap()[0].clone();
    let (head, body) = raw_wh.split_once("\r\n\r\n").unwrap();
    let ts: u64 = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("x-horon-timestamp")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap();
    let sig = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("x-horon-signature-256")
                .then(|| v.trim().to_owned())
        })
        .unwrap();
    // Independent RFC 2104 / HMAC-SHA256 test vectors (computed externally, short & >64-byte keys).
    assert_eq!(
        sign_webhook_payload(
            b"pickle-hmac-secret",
            1_700_000_000,
            br#"{"hello":"world"}"#
        ),
        "d020003480f2455fcd0efe7056a85cd3cfb69725496656b3c1ba29935a7364eb"
    );
    assert_eq!(
        sign_webhook_payload(&[b'k'; 72], 1_700_000_042, br#"{"long":true}"#),
        "5edd0e3732b7f9b3351d3276097f868b3c56a2aafe54fca73bc7e65322ec62ce"
    );

    let expected_sig = format!(
        "sha256={}",
        sign_webhook_payload(b"pickle-hmac-secret", ts, body.as_bytes())
    );
    assert_eq!(sig, expected_sig);

    // 4. Webhook ignore, Reply-mode async HTTP 202 {"accepted": true}, and Notify-mode HTTP 200
    let (ign_url, _, ign_srv) = spawn_http_mock(200, "", json!({"ignore": true}).to_string()).await;
    let ign_spec = base_spec(
        "pickle",
        BotDriver::Webhook {
            url: ign_url,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    assert_eq!(
        invoke_bot(
            &ign_spec,
            &sample_event("pickle", "pickle", "skip"),
            &http,
            &env,
            None
        )
        .await
        .unwrap(),
        BotOutcome::Ignore
    );
    ign_srv.await.unwrap();

    // Reply mode (default) receiving HTTP 202 {"accepted": true} yields BotOutcome::Notified.
    let (async_url, _, async_srv) =
        spawn_http_mock(202, "", json!({"accepted": true}).to_string()).await;
    let async_spec = base_spec(
        "pickle",
        BotDriver::Webhook {
            url: async_url,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    assert_eq!(async_spec.effective_reply_mode(), ReplyMode::Reply);
    assert_eq!(
        invoke_bot(
            &async_spec,
            &sample_event("pickle", "pickle", "wake-202"),
            &http,
            &env,
            None
        )
        .await
        .unwrap(),
        BotOutcome::Notified
    );
    async_srv.await.unwrap();

    // Notify mode receiving HTTP 200 {} yields BotOutcome::Notified without requiring `reply`.
    let (notify_url, _, notify_srv) = spawn_http_mock(200, "", "{}".into()).await;
    let mut notify_spec = base_spec(
        "pickle",
        BotDriver::Webhook {
            url: notify_url,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    notify_spec.reply_mode = Some(ReplyMode::Notify);
    assert_eq!(
        invoke_bot(
            &notify_spec,
            &sample_event("pickle", "pickle", "wake-notify"),
            &http,
            &env,
            None
        )
        .await
        .unwrap(),
        BotOutcome::Notified
    );
    notify_srv.await.unwrap();
}

fn portable_rustc_binary() -> PathBuf {
    let exe = format!("rustc{}", std::env::consts::EXE_SUFFIX);
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|d| d.join(&exe))
        .find(|p| p.is_file())
        .expect("rustc must be available on PATH during cargo test")
}

fn compile_probe_binary(dir: &Path) -> PathBuf {
    let src = dir.join("probe.rs");
    let bin = dir.join(format!("probe{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(
        &src,
        r#"
use std::io::Read;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut stdin = String::new();
    std::io::stdin().read_to_string(&mut stdin).unwrap();
    let allowed = std::env::var("ALLOWED_BOT_VAR").unwrap_or_else(|_| "NONE".into());
    let other = std::env::var("OTHER_BOT_SECRET").unwrap_or_else(|_| "NONE".into());
    match args.get(1).map(String::as_str) {
        Some("ndjson") => {
            println!("{{\"type\":\"done\",\"text\":\"allowed={allowed}|other={other}|bytes={}\"}}", stdin.len());
        }
        Some("cmd") => {
            print!("allowed={allowed}|other={other}|stdin={stdin}");
        }
        Some("wake") => {
            let out = args.get(2).expect("out path");
            std::fs::write(out, format!("allowed={allowed}|other={other}|stdin={stdin}")).unwrap();
        }
        _ => std::process::exit(2),
    }
}
"#,
    )
    .unwrap();
    let status = std::process::Command::new(portable_rustc_binary())
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("compile portable test probe binary");
    assert!(status.success(), "rustc failed to build probe binary");
    bin
}

#[tokio::test]
async fn ndjson_command_and_inbox_drivers_enforce_env_isolation_and_write_events() {
    let http = no_redirect_http();
    let tmp = tempfile::tempdir().unwrap();
    let probe = compile_probe_binary(tmp.path());
    let env = SecretEnv::from_pairs([
        ("ALLOWED_BOT_VAR", "ok-value"),
        ("OTHER_BOT_SECRET", "top-secret-other-bot"),
    ]);

    // NDJSON driver passes declared env var, blocks OTHER_BOT_SECRET, and parses streamed reply.
    let ndjson_spec = base_spec(
        "pluginbot",
        BotDriver::Ndjson {
            command: probe.clone(),
            args: vec!["ndjson".into()],
            env: vec!["ALLOWED_BOT_VAR".into()],
        },
    );
    match invoke_bot(
        &ndjson_spec,
        &sample_event("pluginbot", "pluginbot", "ndjson hello"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap()
    {
        BotOutcome::Reply(text) => {
            assert!(
                text.starts_with("allowed=ok-value|other=NONE|bytes="),
                "unexpected NDJSON probe output: {text}"
            );
        }
        other => panic!("expected Reply, got {other:?}"),
    }

    // Command driver (Text format): delivers formatted prompt on stdin with strict env isolation.
    let cmd_text_spec = base_spec(
        "cmdbot",
        BotDriver::Command {
            command: probe.clone(),
            args: vec!["cmd".into()],
            env: vec!["ALLOWED_BOT_VAR".into()],
            input_format: CommandInputFormat::Text,
        },
    );
    match invoke_bot(
        &cmd_text_spec,
        &sample_event("cmdbot", "cmdbot", "hello cmd text"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap()
    {
        BotOutcome::Reply(text) => {
            assert!(
                text.starts_with("allowed=ok-value|other=NONE|stdin="),
                "{text}"
            );
            assert!(text.contains("Be concise."), "{text}");
            assert!(text.contains("earlier context"), "{text}");
            assert!(text.contains("hello cmd text"), "{text}");
        }
        other => panic!("expected Reply, got {other:?}"),
    }

    // Command driver (Json format): delivers JSON BotEvent on stdin with strict env isolation.
    let cmd_json_spec = base_spec(
        "cmdbot",
        BotDriver::Command {
            command: probe.clone(),
            args: vec!["cmd".into()],
            env: vec!["ALLOWED_BOT_VAR".into()],
            input_format: CommandInputFormat::Json,
        },
    );
    match invoke_bot(
        &cmd_json_spec,
        &sample_event("cmdbot", "cmdbot", "hello cmd json"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap()
    {
        BotOutcome::Reply(text) => {
            let json_part = text
                .strip_prefix("allowed=ok-value|other=NONE|stdin=")
                .expect("expected env isolation prefix");
            let parsed: Value = serde_json::from_str(json_part.trim()).unwrap();
            assert_eq!(parsed["room"], "general");
            assert_eq!(parsed["seq"], 7);
            assert_eq!(parsed["text"], "hello cmd json");
        }
        other => panic!("expected Reply, got {other:?}"),
    }

    // Inbox driver (Muse VM pattern): appends event JSONL and executes isolated wake command.
    let inbox_path = tmp
        .path()
        .join("private-muse-inbox")
        .join("muse-inbox.jsonl");
    let wake_out = tmp.path().join("wake-out.txt");
    let mut muse_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: inbox_path.clone(),
            wake_command: Some(probe),
            wake_args: vec!["wake".into(), wake_out.to_string_lossy().into_owned()],
            wake_env: vec!["ALLOWED_BOT_VAR".into()],
        },
    );
    muse_spec.reply_mode = Some(ReplyMode::Notify);
    let outcome = invoke_bot(
        &muse_spec,
        &sample_event("muse", "muse", "hello muse vm"),
        &http,
        &env,
        None,
    )
    .await
    .unwrap();
    assert_eq!(outcome, BotOutcome::Notified);
    let lines = std::fs::read_to_string(&inbox_path).unwrap();
    let parsed: Value = serde_json::from_str(lines.trim()).unwrap();
    assert_eq!(parsed["room"], "general");
    assert_eq!(parsed["seq"], 7);
    assert_eq!(parsed["text"], "hello muse vm");
    let wake_recorded = std::fs::read_to_string(&wake_out).unwrap();
    assert!(
        wake_recorded.starts_with("allowed=ok-value|other=NONE|stdin="),
        "{wake_recorded}"
    );
    assert!(wake_recorded.contains("hello muse vm"), "{wake_recorded}");
}

#[tokio::test]
async fn unsafe_configs_redirects_non_loopback_http_and_secret_leaks_are_rejected() {
    let http = no_redirect_http();
    let secret = "super-sensitive-api-key-9999";
    let env = SecretEnv::from_pairs([("API_KEY", secret)]);

    // Validation rejections: non-loopback http://, embedded URL creds, batch file, relative cmd, HORON_* env.
    for (spec, expected) in [
        (
            base_spec(
                "b",
                BotDriver::Webhook {
                    url: "http://example.com/hook".into(),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
            ),
            "https://",
        ),
        (
            base_spec(
                "b",
                BotDriver::Openai {
                    base_url: "https://user:pass@api.x.ai/v1".into(),
                    model: "grok-4.7".into(),
                    api_key_env: None,
                    extra_headers_env: BTreeMap::new(),
                    max_tokens: None,
                    temperature: None,
                },
            ),
            "credentials",
        ),
        (
            base_spec(
                "b",
                BotDriver::Command {
                    command: PathBuf::from("relative-bin"),
                    args: vec![],
                    env: vec![],
                    input_format: CommandInputFormat::Text,
                },
            ),
            "absolute path",
        ),
        (
            base_spec(
                "b",
                BotDriver::Command {
                    command: std::env::temp_dir().join("script.BAT"),
                    args: vec![],
                    env: vec![],
                    input_format: CommandInputFormat::Text,
                },
            ),
            "batch file",
        ),
        (
            base_spec(
                "b",
                BotDriver::Ndjson {
                    command: fixture_binary(),
                    args: vec![],
                    env: vec!["HORON_STORE_KEY".into()],
                },
            ),
            "protected Horon",
        ),
        (
            base_spec(
                "b",
                BotDriver::Command {
                    command: fixture_binary(),
                    args: vec![],
                    env: vec!["HORON_HOME".into()],
                    input_format: CommandInputFormat::Text,
                },
            ),
            "protected Horon",
        ),
        (
            base_spec(
                "b",
                BotDriver::Inbox {
                    path: std::env::temp_dir().join("blocked-env.jsonl"),
                    wake_command: Some(fixture_binary()),
                    wake_args: vec![],
                    wake_env: vec!["horon_bot_secret".into()],
                },
            ),
            "protected Horon",
        ),
    ] {
        let err = validate_bot_spec("b", &spec).unwrap_err().to_string();
        assert!(err.contains(expected), "expected `{expected}` in `{err}`");
    }

    // Pre-claim validate_invocation checks extra_headers_env and headers_env secrets.
    let mut openai_headers = BTreeMap::new();
    openai_headers.insert("X-Tenant-Key".into(), "MISSING_OPENAI_HEADER".into());
    let missing_openai_hdr = base_spec(
        "b",
        BotDriver::Openai {
            base_url: "https://api.x.ai/v1".into(),
            model: "grok-4.7".into(),
            api_key_env: Some("API_KEY".into()),
            extra_headers_env: openai_headers,
            max_tokens: None,
            temperature: None,
        },
    );
    assert!(
        validate_invocation(&missing_openai_hdr, &sample_event("b", "b", "hi"), &env)
            .unwrap_err()
            .to_string()
            .contains("MISSING_OPENAI_HEADER")
    );
    let mut webhook_headers = BTreeMap::new();
    webhook_headers.insert("X-Custom-Auth".into(), "MISSING_WEBHOOK_HEADER".into());
    let missing_wh_hdr = base_spec(
        "b",
        BotDriver::Webhook {
            url: "https://hooks.example.com/in".into(),
            auth_bearer_env: Some("API_KEY".into()),
            hmac_secret_env: None,
            headers_env: webhook_headers,
        },
    );
    assert!(
        validate_invocation(&missing_wh_hdr, &sample_event("b", "b", "hi"), &env)
            .unwrap_err()
            .to_string()
            .contains("MISSING_WEBHOOK_HEADER")
    );

    // Empty reply is rejected cleanly without leaking secrets.
    let (empty_url, _, empty_srv) = spawn_http_mock(
        200,
        "",
        json!({"choices":[{"message":{"content":"   \n\t  "}}]}).to_string(),
    )
    .await;
    let empty_spec = base_spec(
        "b",
        BotDriver::Openai {
            base_url: empty_url,
            model: "grok-4.7".into(),
            api_key_env: Some("API_KEY".into()),
            extra_headers_env: BTreeMap::new(),
            max_tokens: None,
            temperature: None,
        },
    );
    let err = format!(
        "{:#}",
        invoke_bot(
            &empty_spec,
            &sample_event("b", "b", "hi"),
            &http,
            &env,
            None
        )
        .await
        .unwrap_err()
    );
    assert!(err.contains("missing assistant content"), "{err}");
    assert!(!err.contains(secret), "secret leaked into error: {err}");
    empty_srv.await.unwrap();

    // Oversized HTTP response (>256 KiB) is rejected cleanly without leaking secrets.
    let huge_body = format!("{{\"reply\":\"{}\"}}", "a".repeat(270 * 1024));
    let (huge_url, _, huge_srv) = spawn_http_mock(200, "", huge_body).await;
    let huge_spec = base_spec(
        "b",
        BotDriver::Webhook {
            url: huge_url,
            auth_bearer_env: Some("API_KEY".into()),
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    let err = format!(
        "{:#}",
        invoke_bot(&huge_spec, &sample_event("b", "b", "hi"), &http, &env, None)
            .await
            .unwrap_err()
    );
    assert!(err.contains("exceeds"), "{err}");
    assert!(!err.contains(secret), "secret leaked into error: {err}");
    huge_srv.await.unwrap();

    // HTTP 302 redirect is refused without following.
    let (redir_url, _, redir_srv) =
        spawn_http_mock(302, "Location: https://evil.example/\r\n", String::new()).await;
    let redir_spec = base_spec(
        "b",
        BotDriver::Webhook {
            url: redir_url,
            auth_bearer_env: Some("API_KEY".into()),
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    let err = format!(
        "{:#}",
        invoke_bot(
            &redir_spec,
            &sample_event("b", "b", "hi"),
            &http,
            &env,
            None
        )
        .await
        .unwrap_err()
    );
    assert!(err.contains("redirect"), "{err}");
    assert!(!err.contains(secret), "secret leaked into error: {err}");
    redir_srv.await.unwrap();

    // HTTP 500 error never leaks secret token.
    let (err_url, _, err_srv) = spawn_http_mock(500, "", "backend error".into()).await;
    let err_spec = base_spec(
        "b",
        BotDriver::Openai {
            base_url: err_url,
            model: "grok-4.7".into(),
            api_key_env: Some("API_KEY".into()),
            extra_headers_env: BTreeMap::new(),
            max_tokens: None,
            temperature: None,
        },
    );
    let err = format!(
        "{:#}",
        invoke_bot(&err_spec, &sample_event("b", "b", "hi"), &http, &env, None)
            .await
            .unwrap_err()
    );
    assert!(err.contains("500"), "{err}");
    assert!(!err.contains(secret), "secret leaked into error: {err}");
    err_srv.await.unwrap();

    // Timeout aborts hung subprocess cleanly.
    let mut hang_spec = base_spec(
        "b",
        BotDriver::Ndjson {
            command: fixture_binary(),
            args: vec!["hang".into()],
            env: vec![],
        },
    );
    hang_spec.timeout_secs = 1;
    let err = invoke_bot(&hang_spec, &sample_event("b", "b", "hi"), &http, &env, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("timed out"), "{err}");
}

#[cfg(unix)]
#[test]
fn unix_permissions_and_symlinks_are_enforced_for_bots_json_and_bot_env() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("bots.json");
    std::fs::write(&cfg_path, r#"{"version":1,"bots":{}}"#).unwrap();
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        load_bots_config(&cfg_path)
            .unwrap_err()
            .to_string()
            .contains("chmod 600")
    );
    std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(load_bots_config(&cfg_path).unwrap().version, 1);

    let cfg_link = tmp.path().join("bots-link.json");
    std::os::unix::fs::symlink(&cfg_path, &cfg_link).unwrap();
    assert!(
        load_bots_config(&cfg_link)
            .unwrap_err()
            .to_string()
            .contains("non-symlink")
    );

    let env_path = tmp.path().join("bot.env");
    std::fs::write(&env_path, "export XAI_API_KEY=\"secret-val\"\n# comment\n").unwrap();
    std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        SecretEnv::load_optional_file(&env_path)
            .unwrap_err()
            .to_string()
            .contains("chmod 600")
    );
    std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let loaded = SecretEnv::load_optional_file(&env_path).unwrap();
    assert_eq!(
        loaded
            .get_file_only("XAI_API_KEY")
            .as_deref()
            .map(String::as_str),
        Some("secret-val")
    );

    let env_link = tmp.path().join("bot-link.env");
    std::os::unix::fs::symlink(&env_path, &env_link).unwrap();
    assert!(
        SecretEnv::load_optional_file(&env_link)
            .unwrap_err()
            .to_string()
            .contains("non-symlink")
    );
}

#[tokio::test]
async fn round2_adapter_security_secret_env_http_semantics_and_inbox_dedup() {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // R2A-1: HTTP drivers must reject HORON_* secret env names (blocks process secret exfil).
    for spec in [
        base_spec(
            "oa",
            BotDriver::Openai {
                base_url: "https://api.x.ai/v1".into(),
                model: "grok-4.7".into(),
                api_key_env: Some("HORON_STORE_KEY".into()),
                extra_headers_env: BTreeMap::new(),
                max_tokens: Some(128),
                temperature: None,
            },
        ),
        base_spec(
            "an",
            BotDriver::Anthropic {
                base_url: "https://api.anthropic.com".into(),
                model: "claude-sonnet-4-5".into(),
                api_key_env: "horon_relay_identity".into(),
                max_tokens: 128,
                anthropic_version: "2023-06-01".into(),
            },
        ),
        base_spec(
            "wh",
            BotDriver::Webhook {
                url: "https://hooks.example.com/in".into(),
                auth_bearer_env: Some("HORON_ADMIN_KEY".into()),
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
        ),
    ] {
        assert!(
            validate_bot_spec("b", &spec)
                .unwrap_err()
                .to_string()
                .contains("protected Horon")
        );
    }

    // R2A-10: Reserved/framing/X-Horon-* headers, Openai max_tokens=0, args NUL, and .bat. bypass.
    let mut bad_hdr = BTreeMap::new();
    bad_hdr.insert("X-Horon-Signature-256".into(), "TOK".into());
    assert!(
        validate_bot_spec(
            "b",
            &base_spec(
                "b",
                BotDriver::Webhook {
                    url: "https://hooks.example.com/in".into(),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: bad_hdr,
                },
            )
        )
        .unwrap_err()
        .to_string()
        .contains("reserved HTTP header")
    );
    assert!(
        validate_bot_spec(
            "b",
            &base_spec(
                "b",
                BotDriver::Openai {
                    base_url: "https://api.x.ai/v1".into(),
                    model: "grok-4.7".into(),
                    api_key_env: None,
                    extra_headers_env: BTreeMap::new(),
                    max_tokens: Some(0),
                    temperature: None,
                },
            )
        )
        .is_err()
    );
    assert!(
        validate_bot_spec(
            "b",
            &base_spec(
                "b",
                BotDriver::Command {
                    command: fixture_binary().with_file_name("evil.bat."),
                    args: vec![],
                    env: vec![],
                    input_format: CommandInputFormat::Text,
                },
            )
        )
        .unwrap_err()
        .to_string()
        .contains("batch file")
    );
    // Header newline rejected pre-claim in validate_invocation.
    let crlf_env = SecretEnv::from_pairs([("BAD_TOK", "abc\r\nX-Inject: 1")]);
    assert!(
        validate_invocation(
            &base_spec(
                "b",
                BotDriver::Anthropic {
                    base_url: "https://api.anthropic.com".into(),
                    model: "claude-sonnet-4-5".into(),
                    api_key_env: "BAD_TOK".into(),
                    max_tokens: 128,
                    anthropic_version: "2023-06-01".into(),
                },
            ),
            &sample_event("b", "b", "hi"),
            &crlf_env,
        )
        .unwrap_err()
        .to_string()
        .contains("invalid HTTP header")
    );

    // R2A-8: SecretEnv strips UTF-8 BOM, supports export\t, quoted inline # comments, escapes,
    // and rejects bare CR.
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("bom.env");
    std::fs::write(
        &env_file,
        "\u{feff}export\tXAI_API_KEY=\"sk-\\\"123\\\"\" # prod\nSINGLE='val#keep' # note\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&env_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let parsed_env = SecretEnv::load_optional_file(&env_file).unwrap();
    assert_eq!(
        parsed_env
            .get_file_only("XAI_API_KEY")
            .as_deref()
            .map(String::as_str),
        Some("sk-\"123\"")
    );
    assert_eq!(
        parsed_env
            .get_file_only("SINGLE")
            .as_deref()
            .map(String::as_str),
        Some("val#keep")
    );
    let cr_file = tmp.path().join("cr.env");
    std::fs::write(&cr_file, "A=1\rB=2\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cr_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(SecretEnv::load_optional_file(&cr_file).is_err());

    // R2A-3: Anthropic normalizes leading assistant + consecutive user turns so messages[0] is user.
    let (an_url, an_rx, an_srv) = spawn_http_mock(
        200,
        "",
        json!({"content":[{"type":"text","text":"normalized ok"}]}).to_string(),
    )
    .await;
    let mut ev = sample_event("claude-duet", "duet", "latest question");
    ev.history = vec![
        ContextMessage {
            seq: 1,
            actor: "duet".into(),
            text: "earlier assistant msg".into(),
            parent: None,
            time: Some(1),
        },
        ContextMessage {
            seq: 2,
            actor: "alice".into(),
            text: "user turn 1".into(),
            parent: None,
            time: Some(2),
        },
        ContextMessage {
            seq: 3,
            actor: "bob".into(),
            text: "user turn 2".into(),
            parent: None,
            time: Some(3),
        },
    ];
    let ok_env = SecretEnv::from_pairs([("TOK", "valid-token")]);
    let an_spec = base_spec(
        "duet",
        BotDriver::Anthropic {
            base_url: an_url,
            model: "claude-sonnet-4-5".into(),
            api_key_env: "TOK".into(),
            max_tokens: 128,
            anthropic_version: "2023-06-01".into(),
        },
    );
    assert_eq!(
        invoke_bot(&an_spec, &ev, &http, &ok_env, None)
            .await
            .unwrap(),
        BotOutcome::Reply("normalized ok".into())
    );
    an_srv.await.unwrap();
    let captured_an = an_rx.lock().unwrap()[0].clone();
    let (_, an_body_raw) = captured_an.split_once("\r\n\r\n").unwrap();
    let an_body: Value = serde_json::from_str(an_body_raw).unwrap();
    let msgs = an_body["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["role"], "user");
    assert!(
        msgs[0]["content"]
            .as_str()
            .unwrap()
            .contains("earlier assistant msg")
    );

    // R2A-7 & R2A-9: OpenAI preserves query strings (Azure), avoids /chat/completions duplication,
    // and excludes reasoning/thinking parts from public replies.
    let (oa_url, oa_rx, oa_srv) = spawn_http_mock(
        200,
        "",
        json!({
            "choices": [{
                "message": {
                    "content": [
                        {"type": "reasoning", "text": "INTERNAL_CHAIN_OF_THOUGHT"},
                        {"type": "text", "text": "public answer"}
                    ]
                }
            }]
        })
        .to_string(),
    )
    .await;
    let oa_spec = base_spec(
        "grok",
        BotDriver::Openai {
            base_url: format!(
                "{oa_url}/openai/deployments/grok/chat/completions?api-version=2024-06-01"
            ),
            model: "grok-4.7".into(),
            api_key_env: Some("TOK".into()),
            extra_headers_env: BTreeMap::new(),
            max_tokens: Some(128),
            temperature: None,
        },
    );
    assert_eq!(
        invoke_bot(
            &oa_spec,
            &sample_event("grok", "grok", "hi"),
            &http,
            &ok_env,
            None
        )
        .await
        .unwrap(),
        BotOutcome::Reply("public answer".into())
    );
    oa_srv.await.unwrap();
    let captured_oa = oa_rx.lock().unwrap()[0].clone();
    let request_line = captured_oa.lines().next().unwrap_or("");
    assert!(
        request_line.contains("/openai/deployments/grok/chat/completions?api-version=2024-06-01"),
        "unexpected request line: {request_line}"
    );

    // R2A-6: Webhook 202 empty body -> Notified, 202 {"accepted":true,"reply":null} -> Notified,
    // 202 {"accepted":true,"text":"sync"} -> Reply("sync").
    for (body, expected) in [
        ("", BotOutcome::Notified),
        (r#"{"accepted":true,"reply":null}"#, BotOutcome::Notified),
        (
            r#"{"accepted":true,"text":"sync"}"#,
            BotOutcome::Reply("sync".into()),
        ),
    ] {
        let (wh_url, _, wh_srv) = spawn_http_mock(202, "", body.to_owned()).await;
        let wh_spec = base_spec(
            "wb",
            BotDriver::Webhook {
                url: wh_url,
                auth_bearer_env: None,
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
        );
        assert_eq!(
            invoke_bot(
                &wh_spec,
                &sample_event("wb", "wb", "hi"),
                &http,
                &ok_env,
                None
            )
            .await
            .unwrap(),
            expected
        );
        wh_srv.await.unwrap();
    }

    // R2A-4 & R2A-2: Inbox deduplicates repeated delivery_id on wake retry and enforces 0600 on Unix.
    let inbox_path = tmp.path().join("private-inbox").join("muse.jsonl");
    let mut inbox_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: inbox_path.clone(),
            wake_command: Some(fixture_binary()),
            wake_args: vec!["fail".into()],
            wake_env: vec![],
        },
    );
    inbox_spec.reply_mode = Some(ReplyMode::Notify);
    let inbox_ev = sample_event("muse", "muse", "wake retry test");
    assert!(
        invoke_bot(&inbox_spec, &inbox_ev, &http, &ok_env, None)
            .await
            .is_err()
    );
    assert!(
        invoke_bot(&inbox_spec, &inbox_ev, &http, &ok_env, None)
            .await
            .is_err()
    );
    let lines: Vec<String> = std::fs::read_to_string(&inbox_path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "failing wake_command retries must not append duplicate inbox JSONL lines"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&inbox_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            invoke_bot(
                &inbox_spec,
                &sample_event("muse", "muse", "second"),
                &http,
                &ok_env,
                None
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("chmod 600")
        );
    }

    // R3A-1: Two distinct bots sharing one actor writing to a shared inbox must NOT collide on delivery_id.
    let shared_inbox = tmp.path().join("shared-actor-inbox").join("shared.jsonl");
    let mut shared_spec = base_spec(
        "shared-actor",
        BotDriver::Inbox {
            path: shared_inbox.clone(),
            wake_command: None,
            wake_args: vec![],
            wake_env: vec![],
        },
    );
    shared_spec.reply_mode = Some(ReplyMode::Notify);
    invoke_bot(
        &shared_spec,
        &sample_event("bot-a", "shared-actor", "same message"),
        &http,
        &ok_env,
        None,
    )
    .await
    .unwrap();
    invoke_bot(
        &shared_spec,
        &sample_event("bot-b", "shared-actor", "same message"),
        &http,
        &ok_env,
        None,
    )
    .await
    .unwrap();
    let shared_lines: Vec<String> = std::fs::read_to_string(&shared_inbox)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        shared_lines.len(),
        2,
        "two bots sharing an actor must both record events in shared inbox"
    );

    // R3A-5: Contended inbox lock cancels promptly on timeout without hanging Tokio shutdown.
    let locked_inbox = tmp.path().join("locked-inbox").join("locked.jsonl");
    std::fs::create_dir_all(locked_inbox.parent().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            locked_inbox.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let lock_holder = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&locked_inbox)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked_inbox, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    lock_holder.lock().unwrap();
    let mut locked_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: locked_inbox.clone(),
            wake_command: None,
            wake_args: vec![],
            wake_env: vec![],
        },
    );
    locked_spec.reply_mode = Some(ReplyMode::Notify);
    locked_spec.timeout_secs = 1;
    let started = std::time::Instant::now();
    let lock_err = invoke_bot(
        &locked_spec,
        &sample_event("muse", "muse", "blocked"),
        &http,
        &ok_env,
        Some(Duration::from_millis(200)),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "contended inbox lock must cancel within budget: {lock_err}"
    );
    drop(lock_holder);
}

#[tokio::test]
async fn round4_input_validation_inbox_hardening_and_url_authority() {
    use horon_network_adapters::bot::PermanentInputError;

    let env = SecretEnv::from_pairs([("TOK", "valid-token")]);
    let spec = base_spec(
        "b",
        BotDriver::Webhook {
            url: "https://hooks.example.com/in".into(),
            auth_bearer_env: Some("TOK".into()),
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );

    // R4A-1: Per-message violations (NUL byte, invalid room) return PermanentInputError,
    // whereas missing config secrets do not.
    let mut nul_ev = sample_event("b", "b", "poison\0text");
    let nul_err = validate_invocation(&spec, &nul_ev, &env).unwrap_err();
    assert!(
        nul_err.is::<PermanentInputError>(),
        "NUL message must classify as PermanentInputError: {nul_err}"
    );
    nul_ev.text = "valid".into();
    nul_ev.room = "../evil".into();
    let room_err = validate_invocation(&spec, &nul_ev, &env).unwrap_err();
    assert!(
        room_err.is::<PermanentInputError>(),
        "invalid room must classify as PermanentInputError: {room_err}"
    );
    let missing_err = validate_invocation(
        &spec,
        &sample_event("b", "b", "valid"),
        &SecretEnv::default(),
    )
    .unwrap_err();
    assert!(
        !missing_err.is::<PermanentInputError>(),
        "missing secret must stay retryable/config error, not PermanentInputError"
    );

    // R4A-5: Inbox paths reject `..`, Windows ADS `:`, reserved device names, and symlink ancestors.
    for bad_path in [
        PathBuf::from("/tmp/a/../b/muse.jsonl"),
        PathBuf::from("/tmp/muse.jsonl:ads"),
        PathBuf::from("/tmp/CON.jsonl"),
    ] {
        let mut s = base_spec(
            "muse",
            BotDriver::Inbox {
                path: bad_path.clone(),
                wake_command: None,
                wake_args: vec![],
                wake_env: vec![],
            },
        );
        s.reply_mode = Some(ReplyMode::Notify);
        assert!(
            validate_bot_spec("muse", &s).is_err(),
            "unsafe inbox path must be rejected: {}",
            bad_path.display()
        );
    }

    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        let sym_dir = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let nested_under_symlink = sym_dir.join("new-sub").join("muse.jsonl");
        let mut s = base_spec(
            "muse",
            BotDriver::Inbox {
                path: nested_under_symlink,
                wake_command: None,
                wake_args: vec![],
                wake_env: vec![],
            },
        );
        s.reply_mode = Some(ReplyMode::Notify);
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let err = invoke_bot(&s, &sample_event("muse", "muse", "hi"), &http, &env, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("symlink"),
            "symlink ancestor must be refused: {err}"
        );
    }

    // R4A-6: Missing `://` userinfo smuggling rejected; `@` inside query string accepted.
    assert!(
        validate_bot_spec(
            "b",
            &base_spec(
                "b",
                BotDriver::Webhook {
                    url: "https:@evil.example/hook".into(),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
            )
        )
        .is_err()
    );
    assert!(
        validate_bot_spec(
            "b",
            &base_spec(
                "b",
                BotDriver::Webhook {
                    url: "https://hooks.example.com?owner=alice@example.com".into(),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
            )
        )
        .is_ok()
    );
}

#[tokio::test]
async fn round5_webhook_empty_reply_inbox_partial_recovery_rotated_dedup_urls_and_blocks() {
    use horon_network_adapters::bot::preset_bot_in_home;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let ok_env = SecretEnv::from_pairs([("TOK", "valid-token")]);

    // R5B-1: Webhook 202 {"accepted":true,"reply":""} -> Notified; 200 {"reply":"  ","text":"ok"} -> Reply("ok").
    let (u202, _, s202) =
        spawn_http_mock(202, "", r#"{"accepted":true,"reply":""}"#.to_owned()).await;
    let wh202 = base_spec(
        "p",
        BotDriver::Webhook {
            url: u202,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    assert_eq!(
        invoke_bot(&wh202, &sample_event("p", "p", "hi"), &http, &ok_env, None)
            .await
            .unwrap(),
        BotOutcome::Notified
    );
    s202.await.unwrap();

    let (u200, _, s200) = spawn_http_mock(
        200,
        "",
        r#"{"reply":"   ","text":"fallback ok"}"#.to_owned(),
    )
    .await;
    let wh200 = base_spec(
        "p",
        BotDriver::Webhook {
            url: u200,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    assert_eq!(
        invoke_bot(&wh200, &sample_event("p", "p", "hi"), &http, &ok_env, None)
            .await
            .unwrap(),
        BotOutcome::Reply("fallback ok".into())
    );
    s200.await.unwrap();

    // R5B-5 & R5B-7: Trailing slashes on full OpenAI/Anthropic endpoints are stripped; OpenAI empty
    // content falls back to `output_text`; Anthropic interleaved thinking+text separates with "\n\n".
    let (oa_url, oa_rx, oa_srv) = spawn_http_mock(
        200,
        "",
        json!({"choices":[{"message":{"content":"  "}}],"output_text":"from output_text"})
            .to_string(),
    )
    .await;
    let oa_spec = base_spec(
        "grok",
        BotDriver::Openai {
            base_url: format!("{oa_url}/v1/chat/completions/"),
            model: "grok-4.7".into(),
            api_key_env: Some("TOK".into()),
            extra_headers_env: BTreeMap::new(),
            max_tokens: Some(64),
            temperature: None,
        },
    );
    assert_eq!(
        invoke_bot(
            &oa_spec,
            &sample_event("grok", "grok", "hi"),
            &http,
            &ok_env,
            None
        )
        .await
        .unwrap(),
        BotOutcome::Reply("from output_text".into())
    );
    oa_srv.await.unwrap();
    let oa_req_line = oa_rx.lock().unwrap()[0].lines().next().unwrap().to_owned();
    assert!(
        oa_req_line.starts_with("POST /v1/chat/completions HTTP/"),
        "expected trailing slash stripped: {oa_req_line}"
    );

    let (an_url, an_rx, an_srv) = spawn_http_mock(
        200,
        "",
        json!({
            "content": [
                {"type": "text", "text": "Step 1."},
                {"type": "thinking", "thinking": "private reasoning"},
                {"type": "text", "text": "Step 2."}
            ]
        })
        .to_string(),
    )
    .await;
    let an_spec = base_spec(
        "duet",
        BotDriver::Anthropic {
            base_url: format!("{an_url}/v1/messages/"),
            model: "claude-sonnet-4-5".into(),
            api_key_env: "TOK".into(),
            max_tokens: 64,
            anthropic_version: "2023-06-01".into(),
        },
    );
    assert_eq!(
        invoke_bot(
            &an_spec,
            &sample_event("duet", "duet", "hi"),
            &http,
            &ok_env,
            None
        )
        .await
        .unwrap(),
        BotOutcome::Reply("Step 1.\n\nStep 2.".into())
    );
    an_srv.await.unwrap();
    let an_req_line = an_rx.lock().unwrap()[0].lines().next().unwrap().to_owned();
    assert!(
        an_req_line.starts_with("POST /v1/messages HTTP/"),
        "expected trailing slash stripped: {an_req_line}"
    );

    // R5A-3, R5A-4 & R5B-3: Inbox recovers trailing partial JSON line, deduplicates large-context
    // lines even after restart clears history, and deduplicates across rotated `.1` sibling file.
    let tmp = tempfile::tempdir().unwrap();
    let priv_inbox_dir = tmp.path().join("inbox");
    std::fs::create_dir(&priv_inbox_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&priv_inbox_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let inbox_path = priv_inbox_dir.join("muse.jsonl");
    std::fs::write(&inbox_path, "{\"protocol\":1,\"partial\":true").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&inbox_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut inbox_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: inbox_path.clone(),
            wake_command: None,
            wake_args: vec![],
            wake_env: vec![],
        },
    );
    inbox_spec.reply_mode = Some(ReplyMode::Notify);
    let mut big_ev = sample_event("muse", "muse", "big context");
    for i in 1..=12 {
        big_ev.history.push(ContextMessage {
            seq: i,
            actor: "alice".into(),
            text: "x".repeat(7500),
            parent: None,
            time: Some(i),
        });
    }
    invoke_bot(&inbox_spec, &big_ev, &http, &ok_env, None)
        .await
        .unwrap();
    let after_recover = std::fs::read_to_string(&inbox_path).unwrap();
    let parsed_lines: Vec<Value> = after_recover
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("partial tail must be truncated cleanly"))
        .collect();
    assert_eq!(parsed_lines.len(), 1);

    // Simulate crash+restart emptying in-memory context_cache: retried event has empty history!
    let small_retry = sample_event("muse", "muse", "big context");
    invoke_bot(&inbox_spec, &small_retry, &http, &ok_env, None)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&inbox_path)
            .unwrap()
            .lines()
            .count(),
        1,
        "large inbox line must deduplicate even when retry has empty history"
    );

    // Simulate rotation by sibling bot into `muse.jsonl.1`, then retry `small_retry`.
    let rotated = priv_inbox_dir.join("muse.jsonl.1");
    std::fs::rename(&inbox_path, &rotated).unwrap();
    std::fs::write(&inbox_path, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&inbox_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    invoke_bot(&inbox_spec, &small_retry, &http, &ok_env, None)
        .await
        .unwrap();
    assert!(
        std::fs::read_to_string(&inbox_path).unwrap().is_empty(),
        "delivery_id present in rotated .1 sibling must not be duplicated into fresh inbox"
    );

    // R5B-4: preset_bot_in_home places muse inbox directly inside explicit inbox_dir.
    let custom_inbox_dir = tmp.path().join("custom-home-inbox");
    let (_, muse_spec) =
        preset_bot_in_home("muse", "muse", vec![], Some(&custom_inbox_dir)).unwrap();
    match muse_spec.driver {
        BotDriver::Inbox { path, .. } => assert_eq!(path, custom_inbox_dir.join("muse.jsonl")),
        other => panic!("expected inbox driver, got {other:?}"),
    }

    // R7A-2 & M-6: >512 KiB partial trailing JSON line truncates all the way back to previous '\n'
    // cleanly, and world/group-readable inbox parent directories are refused on Unix.
    let big_partial_path = priv_inbox_dir.join("big-partial.jsonl");
    let mut big_partial = String::from("{\"protocol\":1,\"delivery_id\":\"prior:1:m:m\"}\n");
    big_partial.push_str("{\"protocol\":1,\"corrupt\":\"");
    big_partial.push_str(&"z".repeat(600 * 1024));
    std::fs::write(&big_partial_path, big_partial).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&big_partial_path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let mut big_partial_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: big_partial_path.clone(),
            wake_command: None,
            wake_args: vec![],
            wake_env: vec![],
        },
    );
    big_partial_spec.reply_mode = Some(ReplyMode::Notify);
    invoke_bot(
        &big_partial_spec,
        &sample_event("muse", "muse", "after 600k partial"),
        &http,
        &ok_env,
        None,
    )
    .await
    .unwrap();
    let recovered: Vec<Value> = std::fs::read_to_string(&big_partial_path)
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l).expect("must be valid JSONL after >512 KiB recovery")
        })
        .collect();
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0]["delivery_id"], "prior:1:m:m");
    assert_eq!(recovered[1]["text"], "after 600k partial");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shared_dir = tmp.path().join("shared-0755");
        std::fs::create_dir(&shared_dir).unwrap();
        std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut bad_dir_spec = base_spec(
            "muse",
            BotDriver::Inbox {
                path: shared_dir.join("muse.jsonl"),
                wake_command: None,
                wake_args: vec![],
                wake_env: vec![],
            },
        );
        bad_dir_spec.reply_mode = Some(ReplyMode::Notify);
        let err = invoke_bot(
            &bad_dir_spec,
            &sample_event("muse", "muse", "hi"),
            &http,
            &ok_env,
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("chmod 700"), "unexpected error: {err}");
    }

    // R9B-1: BotDriver::Builtin supports optional `env` allowlist (validating names & blocking
    // `HORON_*`, surfacing in `required_env_vars`).
    let builtin_spec = base_spec(
        "omp-bot",
        BotDriver::Builtin {
            kind: "omp".into(),
            env: vec!["ANTHROPIC_API_KEY".into()],
        },
    );
    let mut bcfg = BotConfigFile::default();
    bcfg.bots.insert("omp-bot".into(), builtin_spec.clone());
    assert!(validate_bots_config(&bcfg).is_ok());
    assert_eq!(
        required_env_vars(&builtin_spec),
        vec!["ANTHROPIC_API_KEY".to_owned()]
    );
    let mut bad_bcfg = BotConfigFile::default();
    bad_bcfg.bots.insert(
        "omp-bot".into(),
        base_spec(
            "omp-bot",
            BotDriver::Builtin {
                kind: "omp".into(),
                env: vec!["HORON_ADMIN_KEY".into()],
            },
        ),
    );
    assert!(validate_bots_config(&bad_bcfg).is_err());

    // R9A-5: Inbox event with `retry_epoch` appends a distinct `:req:<epoch>` delivery line so
    // `RetryRequired` on a standalone Notify Inbox bot is never silently deduplicated away.
    let retry_inbox_path = priv_inbox_dir.join("retry-req.jsonl");
    let mut retry_inbox_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: retry_inbox_path.clone(),
            wake_command: None,
            wake_args: vec![],
            wake_env: vec![],
        },
    );
    retry_inbox_spec.reply_mode = Some(ReplyMode::Notify);
    let base_ev = sample_event("muse", "muse", "please check");
    invoke_bot(&retry_inbox_spec, &base_ev, &http, &ok_env, None)
        .await
        .unwrap();
    let mut retry_ev = base_ev.clone();
    retry_ev.retry_epoch = Some("0-2-1700000300-0".into());
    invoke_bot(&retry_inbox_spec, &retry_ev, &http, &ok_env, None)
        .await
        .unwrap();
    let lines: Vec<Value> = std::fs::read_to_string(&retry_inbox_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["delivery_id"], "general:7:muse:muse");
    assert_eq!(
        lines[1]["delivery_id"],
        "general:7:muse:muse:req:0-2-1700000300-0"
    );

    // R10A-5: OpenAI preset temperature serializes cleanly as 0.3 (not f32 noise 0.30000001192092896).
    let (_, grok_spec) = preset_bot_in_home("grok-bot", "grok", vec![], None).unwrap();
    let grok_json = serde_json::to_string(&grok_spec).unwrap();
    assert!(
        grok_json.contains("\"temperature\":0.3") && !grok_json.contains("0.3000000"),
        "OpenAI preset temperature must serialize cleanly as 0.3: {grok_json}"
    );

    // R10B-4: Webhook X-Horon-Delivery header includes `:req:<retry_epoch>` when set.
    let (hdr_url, hdr_reqs, hdr_srv) =
        spawn_http_mock(200, "", json!({"reply": "ok"}).to_string()).await;
    let wh_spec = base_spec(
        "pickle",
        BotDriver::Webhook {
            url: hdr_url,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        },
    );
    let mut wh_ev = sample_event("pickle", "pickle", "retry check");
    wh_ev.retry_epoch = Some("1-3-1700000300-0".into());
    invoke_bot(&wh_spec, &wh_ev, &http, &ok_env, None)
        .await
        .unwrap();
    {
        let raw_reqs = hdr_reqs.lock().unwrap();
        assert!(
            raw_reqs.iter().any(|r| r
                .to_ascii_lowercase()
                .contains("x-horon-delivery: general:7:pickle:pickle:req:1-3-1700000300-0")),
            "Webhook X-Horon-Delivery must include retry_epoch, got requests: {raw_reqs:?}"
        );
    }
    hdr_srv.abort();

    // R12B-5: Single >512 KiB Inbox JSONL record (32 messages × 4 KiB C0 escapes expanding ~786 KiB)
    // must still deduplicate on restart when retry `event.history` is empty.
    let huge_inbox_path = priv_inbox_dir.join("huge-dedup.jsonl");
    let mut huge_spec = base_spec(
        "muse",
        BotDriver::Inbox {
            path: huge_inbox_path.clone(),
            wake_command: None,
            wake_args: vec![],
            wake_env: vec![],
        },
    );
    huge_spec.reply_mode = Some(ReplyMode::Notify);
    huge_spec.context_messages = 32;
    let mut huge_ev = sample_event("muse", "muse", "huge context");
    for i in 1..=32i64 {
        huge_ev.history.push(ContextMessage {
            seq: i,
            actor: "alice".into(),
            text: "\x01".repeat(4096),
            parent: None,
            time: Some(i),
        });
    }
    invoke_bot(&huge_spec, &huge_ev, &http, &ok_env, None)
        .await
        .unwrap();
    let written_len = std::fs::metadata(&huge_inbox_path).unwrap().len();
    assert!(
        written_len > 700 * 1024,
        "test setup must exceed 512 KiB MIN_INBOX_DEDUP_WINDOW (got {written_len} bytes)"
    );
    // Restart empties in-memory context_cache -> retry has empty history & <1 KiB line.
    let small_retry = sample_event("muse", "muse", "huge context");
    invoke_bot(&huge_spec, &small_retry, &http, &ok_env, None)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&huge_inbox_path)
            .unwrap()
            .lines()
            .count(),
        1,
        ">512 KiB inbox line must align backwards to newline boundary and deduplicate on restart"
    );

    // R12B-9: Trailing slash/backslash on Inbox path must be rejected at config validation time.
    for bad_inbox in [
        format!("{}/trailing.jsonl/", priv_inbox_dir.display()),
        format!("{}/trailing.jsonl\\", priv_inbox_dir.display()),
    ] {
        let mut bad_cfg = BotConfigFile::default();
        bad_cfg.bots.insert(
            "bad-inbox".into(),
            base_spec(
                "muse",
                BotDriver::Inbox {
                    path: PathBuf::from(bad_inbox),
                    wake_command: None,
                    wake_args: vec![],
                    wake_env: vec![],
                },
            ),
        );
        assert!(
            validate_bots_config(&bad_cfg).is_err(),
            "trailing slash on inbox path must be rejected"
        );
    }

    // R12B-2: Plugin loader must reject symlink configs on Unix.
    #[cfg(unix)]
    {
        let real_plug = tmp.path().join("real-plugins.json");
        std::fs::write(&real_plug, r#"{"plugins":{}}"#).unwrap();
        let sym_plug = tmp.path().join("sym-plugins.json");
        std::os::unix::fs::symlink(&real_plug, &sym_plug).unwrap();
        let plug_err = horon_network_adapters::run(&sym_plug, "custom", "hello")
            .await
            .unwrap_err();
        assert!(
            format!("{plug_err:#}").contains("symlink")
                || format!("{plug_err:#}").contains("regular"),
            "plugin loader must reject symlink config, got: {plug_err:#}"
        );
    }
}
