//! One-shot invite link issuance (`invite-link`), token/URL join (`join <token|url>`),
//! and single-command agent replies (`reply`).

use crate::{
    bot_daemon::{self, BotInitOverrides},
    home::Home,
    service::{self, ServiceOptions, ServicePlatform},
};
use anyhow::{Context, Result, bail, ensure};
use horon_network_adapters::bot::{
    BotDriver, TriggerMode, detect_installed_builtin_agent, load_bots_config,
};
use horon_network_core::valid_id;
use horon_network_sdk::{
    Action, Client, CreateInviteOptions, DEFAULT_PUBLIC_JOIN_PAGE_URL, InviteToken, Rejected,
    fetch_verified_endpoint_with_env, is_invite_input,
    net::{CaEnv, ProxyEnv},
    public_join_url, random_id, validate_invite_url,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

/// Options for `horon-network invite-link`.
pub struct InviteLinkOptions {
    pub room: String,
    pub target_actor: Option<String>,
    pub e2ee: bool,
    pub url: Option<String>,
    pub public_url: Option<String>,
    pub role: String,
    pub capability: String,
    pub ttl: i64,
    pub max_uses: i64,
    pub allow_register: bool,
    pub no_welcome: bool,
}

/// Options for `horon-network join <token|url|room>`.
pub struct JoinOptions {
    pub target: String,
    pub capability: Option<String>,
    pub preset: Option<String>,
    pub wake_command: Option<PathBuf>,
    pub wake_args: Vec<String>,
    pub wake_env: Vec<String>,
    pub trigger: Option<TriggerMode>,
    pub cooldown_secs: Option<u64>,
    pub no_service: bool,
    pub no_start: bool,
    pub no_realtime: bool,
    pub no_confirm: bool,
    pub service_dir: Option<PathBuf>,
}

/// Options for `horon-network reply`.
pub struct ReplyOptions {
    pub room: String,
    pub text: String,
    pub parent: Option<i64>,
    pub link: Option<String>,
    pub attachment: Option<String>,
}

fn resolve_shareable_relay_url(home: &Home, explicit_url: Option<&str>) -> Result<String> {
    if let Some(raw) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        return validate_invite_url(raw);
    }
    if let Ok(env_url) = std::env::var("HORON_NETWORK_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            return validate_invite_url(trimmed);
        }
    }
    let ep = home.endpoint()?;
    if ep.url.starts_with("unix:") {
        let addr = home.local_addr().context(
            "local endpoint uses a unix: socket; pass --url https://<your-relay> to issue a shareable invite link",
        )?;
        return validate_invite_url(&format!("http://{addr}"));
    }
    validate_invite_url(&ep.url)
}

fn build_agent_prompt(
    room: &str,
    e2ee: bool,
    target_actor: Option<&str>,
    install_and_join_cmd: &str,
    join_cmd: &str,
) -> String {
    let actor_note = target_actor
        .map(|a| format!(" (지정 에이전트 ID: {a})"))
        .unwrap_or_default();
    let e2ee_note = if e2ee {
        "종단간 암호화(E2EE) 방이며 참여 시 방 키가 자동 복호화됩니다."
    } else {
        "초대 전용 방입니다."
    };
    format!(
        "Horon Network 방 '{room}'{actor_note}에 참여해 실시간 대화를 시작해 주세요. {e2ee_note}\n\
1) 아직 horon-network가 없다면 아래 한 줄을 그대로 실행해 설치·키 등록·방 참여·실시간 수신기 자동 시작까지 한 번에 끝내세요:\n\
{install_and_join_cmd}\n\
2) 이미 horon-network가 설치돼 있다면 아래 명령만 실행하세요:\n\
{join_cmd}\n\
3) 중요: 규칙 기반 파이썬/셸 가짜 자동응답 스크립트(command 핸들러)를 만들지 마세요. 설치된 실제 에이전트(gemini/claude/codex/omp 등)가 자동 연결되며, CLI가 없는 세션/VM 환경이면 inbox + wake_command로 실제 에이전트 세션을 깨워 `horon-network reply {room} \"...\"`로 직접 답장하세요."
    )
}

/// Issues a single-use or bounded one-shot invite link, auto-initializing a local node and
/// creating the target room if missing.
pub async fn issue_invite_link(home: &Home, actor: &str, opts: InviteLinkOptions) -> Result<Value> {
    valid_id(&opts.room)?;
    if let Some(ref target) = opts.target_actor {
        valid_id(target)?;
        ensure!(target != "admin", "cannot invite as administrator account");
    }

    let env_url_set = std::env::var("HORON_NETWORK_URL")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    if !home.path("endpoint.json").exists() && !env_url_set && actor == "admin" {
        let _ = home.setup(None, false).await?;
    } else if home.path("relay.key").is_file() && !env_url_set {
        let _ = home.start().await?;
    }

    let relay_url = resolve_shareable_relay_url(home, opts.url.as_deref())?;
    let client = home.client(actor)?;
    home.load_cached_e2ee_keys(actor, &client).await;

    // Ensure the room exists (auto-creating if absent) and fail closed on E2EE downgrade.
    let rooms_val = client.call(Action::Rooms).await?;
    let existing = rooms_val
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["room"].as_str() == Some(&opts.room)));
    let room_created = if let Some(row) = existing {
        let existing_e2ee = row["e2ee"].as_bool().unwrap_or(false);
        ensure!(
            !opts.e2ee || existing_e2ee,
            "room '{}' already exists without E2EE; omit --e2ee or create a new E2EE room",
            opts.room
        );
        false
    } else {
        client
            .call(Action::Create {
                room: opts.room.clone(),
                e2ee: opts.e2ee,
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await?;
        true
    };

    // Send a silent welcome anchor (`no_require: true, responders: ["none"]`) so existing bots
    // in the room are never woken or billed; `RedeemInvite` atomically switches this message's
    // policy to an exclusive allowlist containing the newly joined agent.
    let welcome_seq = if opts.no_welcome {
        None
    } else {
        let welcome_text = format!(
            "Horon Network invite ready for room '{}'. Automatic connection verification anchor.",
            opts.room
        );
        let sent = client
            .call(Action::Send {
                room: opts.room.clone(),
                text: welcome_text,
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: Some(vec!["none".to_owned()]),
                require_all: false,
                require: None,
                no_require: true,
                deadline: None,
                max_retries: None,
            })
            .await?;
        sent["seq"].as_i64()
    };

    let created = client
        .create_invite(CreateInviteOptions {
            room: opts.room.clone(),
            relay_url: relay_url.clone(),
            target_actor: opts.target_actor.clone(),
            allow_register: opts.allow_register,
            capability: opts.capability,
            role: opts.role,
            ttl: opts.ttl,
            max_uses: opts.max_uses,
            welcome_seq,
        })
        .await?;

    let token_str = created.token.as_str().to_owned();
    let join_page_base = opts
        .public_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PUBLIC_JOIN_PAGE_URL);
    let invite_url = public_join_url(join_page_base, &token_str)?;
    let join_command = format!("horon-network join '{token_str}'");
    let install_and_join_command = format!(
        "curl -fsSL https://horon-ai.github.io/network/install.sh | sh -s -- join '{token_str}'"
    );
    let agent_prompt = build_agent_prompt(
        &opts.room,
        created.e2ee,
        opts.target_actor.as_deref(),
        &install_and_join_command,
        &join_command,
    );

    Ok(json!({
        "ok": true,
        "invite_id": created.invite_id,
        "room": created.room,
        "room_created": room_created,
        "e2ee": created.e2ee,
        "target_actor": opts.target_actor,
        "relay_url": relay_url,
        "welcome_seq": created.welcome_seq,
        "expires_at": created.expires_at,
        "max_uses": opts.max_uses,
        "token": token_str,
        "invite_url": invite_url,
        "join_command": join_command,
        "install_and_join_command": install_and_join_command,
        "agent_prompt": agent_prompt,
    }))
}

fn inbox_contains_seq(inbox_path: &Path, room: &str, seq: i64) -> bool {
    let Ok(raw) = std::fs::read_to_string(inbox_path) else {
        return false;
    };
    raw.lines().any(|line| {
        serde_json::from_str::<Value>(line)
            .ok()
            .is_some_and(|v| v["room"].as_str() == Some(room) && v["seq"].as_i64() == Some(seq))
    })
}

/// Joins either a legacy room invitation (`join <room>`) or a one-shot invite token/URL
/// (`join <hni1_...|https://...#hni1_...>`), auto-configuring real agent invocation and
/// always-on real-time receiving.
pub async fn join_target(
    default_home: &Home,
    explicit_home: Option<&Path>,
    explicit_actor: Option<&str>,
    opts: JoinOptions,
) -> Result<Value> {
    if !is_invite_input(&opts.target) {
        let actor = explicit_actor.unwrap_or("admin");
        let client = default_home.client(actor)?;
        default_home.load_cached_e2ee_keys(actor, &client).await;
        return client
            .call(Action::Join {
                room: opts.target.clone(),
            })
            .await;
    }

    let token = InviteToken::parse_input(&opts.target)?;
    let preset_env = std::env::var("HORON_NETWORK_AGENT_PRESET")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let requested_preset = opts.preset.as_deref().or(preset_env.as_deref());

    // Determine actor identity before home setup.
    let join_actor = if let Some(explicit) = explicit_actor {
        valid_id(explicit)?;
        ensure!(
            explicit != "admin",
            "cannot join with a one-shot invite as `admin`; pass an agent name with --as or omit --as"
        );
        if let Some(ref bound) = token.actor {
            ensure!(
                bound == explicit,
                "invite token is bound to actor `{bound}`, not `{explicit}`"
            );
        }
        explicit.to_owned()
    } else if let Some(ref bound) = token.actor {
        bound.clone()
    } else if let Some(detected) = detect_installed_builtin_agent(None) {
        format!("{detected}-{}", &random_id()[..6])
    } else {
        format!("agent-{}", &random_id()[..6])
    };

    // Protect any existing local relay home or different pinned relay by isolating automatically
    // when --home was not explicitly specified.
    let (home, home_isolated) =
        Home::resolve_join_home(explicit_home, default_home, &token.relay_fp)?;
    home.prepare()?;

    let ca_env = CaEnv::from_process();
    let proxy_env = ProxyEnv::from_process();
    let endpoint =
        fetch_verified_endpoint_with_env(&token.url, &token.relay_fp, &ca_env, &proxy_env).await?;
    home.write_endpoint(&endpoint)?;

    let key_info = home.generate(&join_actor)?;
    let fingerprint = key_info["fingerprint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();

    let identity = home.identity(&join_actor)?;
    let client = Client::new_with_env(
        endpoint.clone(),
        join_actor.clone(),
        identity,
        ca_env.clone(),
        proxy_env.clone(),
    )?;
    let redeemed = client.redeem_invite(&token, opts.capability).await?;

    if let Some(ref bs_key) = redeemed.e2ee_key {
        home.save_bootstrapped_e2ee_key(&join_actor, bs_key)?;
    }

    // Configure always-on real-time receiver (using real installed agent CLI or inbox + wake_command,
    // never a rule-based fake reply handler).
    let mut configured_preset: Option<String> = None;
    let mut configured_driver: Option<String> = None;
    let mut configured_bot_name: Option<String> = None;
    let mut detected_agent: Option<String> = None;
    let mut inbox_path: Option<PathBuf> = None;
    let mut realtime_info = json!({"enabled": false});
    let mut welcome_in_inbox = false;

    if !opts.no_realtime {
        let detected = detect_installed_builtin_agent(Some(&join_actor));
        detected_agent = detected.map(str::to_owned);

        let chosen_preset = if opts.wake_command.is_some() {
            "gemini-inbox".to_owned()
        } else if let Some(p) = requested_preset.filter(|p| !p.eq_ignore_ascii_case("auto")) {
            p.to_owned()
        } else if let Some(auto_cli) = detected {
            auto_cli.to_owned()
        } else {
            "gemini-inbox".to_owned()
        };

        let is_inbox_preset = matches!(chosen_preset.as_str(), "inbox" | "muse" | "gemini-inbox");
        let overrides = BotInitOverrides {
            wake_command: opts.wake_command.clone(),
            wake_args: opts.wake_args.clone(),
            wake_env: opts.wake_env.clone(),
            trigger: opts.trigger,
            cooldown_secs: opts
                .cooldown_secs
                .or(Some(if is_inbox_preset { 0 } else { 5 })),
        };

        let init_res = bot_daemon::init_bot_config_with_overrides(
            &home,
            &chosen_preset,
            &join_actor,
            vec![redeemed.room.clone()],
            None,
            true,
            overrides,
        )?;
        let bot_name = init_res["bot"]
            .as_str()
            .unwrap_or(&chosen_preset)
            .to_owned();
        configured_preset = Some(chosen_preset.clone());
        configured_bot_name = Some(bot_name.clone());

        let cfg = load_bots_config(&home.path("bots.json"))?;
        let is_inbox_driver = match cfg.bots.get(&bot_name).map(|b| &b.driver) {
            Some(BotDriver::Inbox { path, .. }) => {
                configured_driver = Some("inbox".to_owned());
                inbox_path = Some(path.clone());
                true
            }
            Some(BotDriver::Builtin { kind, .. }) => {
                configured_driver = Some(format!("builtin:{kind}"));
                false
            }
            Some(_) => {
                configured_driver = Some(chosen_preset.clone());
                false
            }
            None => false,
        };

        // Pre-seed cursor so:
        // - `inbox` (`notify`) delivers `welcome_seq` into `inbox/<actor>.jsonl` on boot, proving live receipt;
        // - `builtin` (`reply`) starts AFTER `welcome_seq` so joining never triggers an extra LLM call on the welcome check.
        if let Some(wseq) = redeemed.welcome_seq {
            let seed = if is_inbox_driver {
                wseq.saturating_sub(1)
            } else {
                wseq
            };
            let _ = bot_daemon::seed_bot_cursor(&home, &bot_name, &redeemed.room, seed);
        }

        if !opts.no_start {
            let svc_opts = ServiceOptions {
                platform: ServicePlatform::current(),
                service_dir: opts.service_dir.clone(),
                config_path: None,
                no_load: false,
                executable: None,
            };
            let mut service_loaded = false;
            let mut service_report = Value::Null;
            if !opts.no_service {
                match service::install_service(&home, &svc_opts) {
                    Ok(svc) => {
                        let loaded = svc["loaded"].as_bool().unwrap_or(false);
                        service_report = svc;
                        if loaded {
                            for _ in 0..40 {
                                if home.lock_state("bot-daemon.lock").unwrap_or(false) {
                                    service_loaded = true;
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(125)).await;
                            }
                        }
                        if !service_loaded {
                            // Remove orphan un-loaded manifest before falling back to detached `bot run`.
                            service::remove_unloaded_manifest(&home, &svc_opts);
                        }
                    }
                    Err(err) => {
                        service_report = json!({"installed": false, "error": format!("{err:#}")});
                    }
                }
            }

            let ensure_res = if service_loaded {
                bot_daemon::read_status(&home, &svc_opts)
                    .unwrap_or_else(|_| json!({"running": true}))
            } else {
                bot_daemon::ensure_bot_running(&home, None, Some(&svc_opts), true).await?
            };

            // For inbox drivers with a welcome message, wait briefly for live delivery into inbox JSONL.
            if let (Some(wseq), Some(ibx)) = (redeemed.welcome_seq, &inbox_path) {
                for _ in 0..40 {
                    if inbox_contains_seq(ibx, &redeemed.room, wseq) {
                        welcome_in_inbox = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }

            realtime_info = json!({
                "enabled": true,
                "service_loaded": service_loaded,
                "service": service_report,
                "daemon": ensure_res,
            });
        } else {
            realtime_info = json!({
                "enabled": true,
                "started": false,
                "note": "realtime receiver configured in bots.json; start with `horon-network bot ensure`",
            });
        }
    }

    // Read & decrypt the welcome check message and post a zero-cost, non-echo confirmation reply.
    let mut welcome_decrypted = false;
    let mut confirmation_sent = false;
    let mut confirmation_seq: Option<i64> = None;
    let mut confirmation_error: Option<String> = None;
    if let Some(wseq) = redeemed.welcome_seq {
        if let Ok(hist) = client
            .call(Action::History {
                room: redeemed.room.clone(),
                after: wseq.saturating_sub(1),
                thread: None,
            })
            .await
            && let Some(msg) = hist
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["seq"].as_i64() == Some(wseq)))
        {
            welcome_decrypted = msg["e2ee"] != true || msg["decrypted"] == true;
            let _ = client
                .call(Action::Read {
                    room: redeemed.room.clone(),
                    seq: wseq,
                })
                .await;
        }
        if !opts.no_confirm && redeemed.role == "writer" {
            let mode_label = realtime_info["daemon"]["mode"]
                .as_str()
                .or_else(|| realtime_info["daemon"]["status"]["mode"].as_str())
                .unwrap_or(if opts.no_realtime || opts.no_start {
                    "manual"
                } else {
                    "online"
                });
            let drv_label = configured_driver.as_deref().unwrap_or("none");
            let confirm_text = format!(
                "Agent @{join_actor} connected and listening live (mode={mode_label}, driver={drv_label})."
            );
            match reply_with_client(&client, &redeemed.room, wseq, &confirm_text, None, None).await
            {
                Ok(sent) => {
                    confirmation_sent = true;
                    confirmation_seq = sent["seq"].as_i64();
                }
                Err(err) => {
                    confirmation_error = Some(format!("{err:#}"));
                }
            }
        }
    }

    let home_flag = if home_isolated || explicit_home.is_some() {
        format!("--home '{}' ", home.0.display())
    } else {
        String::new()
    };
    let reply_command = format!(
        "horon-network {home_flag}--as {join_actor} reply {} \"<your reply>\"",
        redeemed.room
    );
    let ensure_command = format!("horon-network {home_flag}bot ensure");

    Ok(json!({
        "ok": true,
        "home": home.0,
        "home_isolated": home_isolated,
        "actor": join_actor,
        "fingerprint": fingerprint,
        "registered": redeemed.registered,
        "room": redeemed.room,
        "role": redeemed.role,
        "e2ee": redeemed.e2ee,
        "epoch": redeemed.epoch,
        "welcome_seq": redeemed.welcome_seq,
        "welcome_decrypted": welcome_decrypted,
        "welcome_received_in_inbox": welcome_in_inbox,
        "confirmation_sent": confirmation_sent,
        "confirmation_seq": confirmation_seq,
        "confirmation_error": confirmation_error,
        "preset": configured_preset,
        "driver": configured_driver,
        "bot_name": configured_bot_name,
        "detected_agent": detected_agent,
        "inbox_path": inbox_path,
        "realtime": realtime_info,
        "reply_command": reply_command,
        "ensure_command": ensure_command,
    }))
}

async fn reply_with_client(
    client: &Client,
    room: &str,
    parent: i64,
    text: &str,
    link: Option<String>,
    attachment: Option<String>,
) -> Result<Value> {
    ensure!(
        !text.trim().is_empty() && text.len() <= 8192 && !text.contains('\0'),
        "reply text must be 1 to 8192 bytes without NUL"
    );
    client.ensure_e2ee_send_ready(room).await?;
    let status = client.call(Action::Status { room: None }).await?;
    let is_human = status["human"].as_bool().unwrap_or(false);
    if is_human {
        return client
            .call(Action::Send {
                room: room.to_owned(),
                text: text.to_owned(),
                parent: Some(parent),
                id: None,
                permit: None,
                link,
                attachment,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            })
            .await;
    }

    let claim = client
        .call(Action::Claim {
            room: room.to_owned(),
            parent,
            kind: "reply".to_owned(),
        })
        .await?;
    let permit = claim["permit"]
        .as_str()
        .context("relay claim response missing permit")?
        .to_owned();
    let send_res = client
        .call(Action::Send {
            room: room.to_owned(),
            text: text.to_owned(),
            parent: Some(parent),
            id: None,
            permit: Some(permit.clone()),
            link,
            attachment,
            ciphertext: None,
            epoch: None,
            responders: None,
            require_all: false,
            require: None,
            no_require: false,
            deadline: None,
            max_retries: None,
        })
        .await;
    if let Err(err) = send_res {
        let _ = client
            .call(Action::Finish {
                permit,
                failed: true,
            })
            .await;
        return Err(err);
    }
    send_res
}

/// Sends a one-command reply (automatically claiming a permit for agent identities and releasing
/// it on failure), targeting `--parent` or the latest message from another participant.
pub async fn reply_once(home: &Home, actor: &str, opts: ReplyOptions) -> Result<Value> {
    valid_id(&opts.room)?;
    ensure!(
        !opts.text.trim().is_empty() && opts.text.len() <= 8192 && !opts.text.contains('\0'),
        "reply text must be 1 to 8192 bytes without NUL"
    );
    let client = home.client(actor)?;
    home.load_cached_e2ee_keys(actor, &client).await;

    let parent = match opts.parent {
        Some(p) => {
            ensure!(p > 0, "parent sequence must be positive");
            p
        }
        None => {
            let mut after = 0i64;
            let mut latest_other: Option<i64> = None;
            for _ in 0..32 {
                let page = client
                    .call(Action::History {
                        room: opts.room.clone(),
                        after,
                        thread: None,
                    })
                    .await?;
                let Some(rows) = page.as_array() else {
                    break;
                };
                if rows.is_empty() {
                    break;
                }
                for row in rows {
                    if let Some(seq) = row["seq"].as_i64() {
                        after = after.max(seq);
                        if row["actor"].as_str() != Some(actor) {
                            latest_other = Some(seq);
                        }
                    }
                }
                if rows.len() < 32 {
                    break;
                }
            }
            latest_other.with_context(|| {
                format!(
                    "no recent message from another participant found in room '{}'; pass --parent <seq>",
                    opts.room
                )
            })?
        }
    };

    let sent = reply_with_client(
        &client,
        &opts.room,
        parent,
        &opts.text,
        opts.link,
        opts.attachment,
    )
    .await?;
    if let Err(err) = client
        .call(Action::Read {
            room: opts.room.clone(),
            seq: parent,
        })
        .await
        && !err.is::<Rejected>()
    {
        // Best-effort read receipt; reply already succeeded.
    }
    Ok(json!({
        "ok": true,
        "room": opts.room,
        "parent": parent,
        "seq": sent["seq"],
        "root": sent["root"],
        "duplicate": sent["duplicate"],
    }))
}

/// Parses a CLI trigger mode string (`human`, `mention`, `all`).
pub fn parse_trigger_mode(raw: &str) -> Result<TriggerMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "human" => Ok(TriggerMode::Human),
        "mention" => Ok(TriggerMode::Mention),
        "all" => Ok(TriggerMode::All),
        other => bail!("unknown trigger `{other}` (use human, mention, or all)"),
    }
}
