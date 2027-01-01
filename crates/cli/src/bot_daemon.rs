//! Always-on real-time bot supervisor daemon (`horon-network bot run`).
//!
//! Features:
//! - Authenticated WebSocket push (`/v1/events`) with automatic polling fallback for legacy
//!   relays (`404` / `unix:`) and periodic reconciliation (`reconcile_interval_secs`).
//! - Startup verification that every configured bot actor is a dedicated non-human agent key
//!   (`Action::Status["human"] == false`) and fail-closed `Action::Agents` cache for `trigger: "human"`.
//! - Persistent room cursors, bounded `(room, seq)` idempotency & exhausted-permit ledgers
//!   (`bot-state.json`), and DM-safe deterministic hash `client_id` (`bot_<sha256[..48]>`).
//! - Pre-claim adapter validation and E2EE decryptability check, single `Claim` lease retry
//!   bounded strictly under the 120-second relay permit TTL, separation of terminal relay policy
//!   rejections (`Rejected`) from backend adapter failures, and pause-before-claim circuit
//!   breaking so messages are never lost when an adapter is down.
//! - Zero `unsafe` code: private `0600` `bot.env` is loaded into `Zeroizing` memory and merged
//!   with process `CaEnv`/`ProxyEnv` for `Client::new_with_env`, `EventStream::connect_with_env`,
//!   and `horon_network_sdk::net::http_client_builder_with` (no redirects).
//! - Metadata-only rotating JSONL logs (`logs/bot-daemon.jsonl`, 5 MiB cap) and live status file
//!   (`bot-status.json`), plus clean `SIGINT`/`SIGTERM` shutdown.

use crate::{
    home::{self, Home},
    service::{self, ServiceOptions},
};
use anyhow::{Context, Result, ensure};
use horon_network_adapters::bot::{
    BotConfigFile, BotEvent, BotOutcome, BotSpec, ContextMessage, PermanentInputError, ReplyMode,
    SecretEnv, StartMode, TriggerMode, invoke_bot, load_bots_config, preset_bot_in_home,
    required_env_vars, validate_bots_config, validate_invocation, validate_room_name,
};
use horon_network_core::valid_id;
use horon_network_sdk::{
    Action, Client, EventStream, EventStreamError, Rejected, RelayPushEvent,
    net::{self, CaEnv, ProxyEnv},
    now,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, watch};

const BOT_STATE_VERSION: u32 = 1;
const MAX_LEDGER_ENTRIES: usize = 1024;
/// Stay strictly below `home::MAX_LOCAL_JSON_BYTES` (1 MiB) so `bot-state.json` never fails reload.
const MAX_STATE_JSON_BYTES: usize = 480 * 1024;
/// Stay strictly below `home::MAX_LOCAL_JSON_BYTES` (1 MiB) so `bot-status.json` never breaks `bot status`.
const MAX_STATUS_JSON_BYTES: usize = 512 * 1024;
const MAX_STATUS_CURSORS_PER_BOT: usize = 256;
const MAX_REPLY_TEXT_BYTES: usize = 8192;
const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
const MAX_LOG_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CONTEXT_CACHE: usize = 32;
const MAX_CONTEXT_CACHE_BUCKETS: usize = 64;
const MAX_AGENTS_CACHE: usize = 2048;
const MAX_ROOM_TRACKING_ENTRIES: usize = 1024;
const MAX_SUPPRESSED_REQUIRED_TURNS: usize = 2048;
const MAX_MESSAGES_PER_ROOM_SLICE: usize = 4;
const DEFAULT_POLL_INTERVAL_MS: u64 = 1000;
const MIN_POLL_INTERVAL_MS: u64 = 250;
const MAX_POLL_INTERVAL_MS: u64 = 60_000;
const DEFAULT_RECONCILE_SECS: u64 = 30;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
/// Keep actor presence fresh (`actors.seen` stays well under the 90s offline threshold).
const ONLINE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);
/// Cooldown before automatically clearing a transient adapter failure pause (never clears `auth_paused`).
const AUTO_UNPAUSE_COOLDOWN_SECS: i64 = 120;
/// Minimum healthy stream uptime before reconnect backoff resets to 250 ms.
const HEALTHY_STREAM_RESET_SECS: u64 = 10;
/// Hard total budget inside a single 120s relay `Claim` lease (retries + adapter execution + Send).
const SINGLE_CLAIM_BUDGET: Duration = Duration::from_secs(110);
/// Hard total retry budget for a single Notify event so one hung endpoint cannot starve siblings.
const NOTIFY_EVENT_BUDGET: Duration = Duration::from_secs(120);
const MAX_RECONNECT_BACKOFF_MS: u64 = 30_000;

/// Options controlling `horon-network bot run`.
#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    pub config_path: Option<PathBuf>,
    pub once: bool,
}

/// Persisted cursor, idempotency, exhausted-permit, and failure state (`bot-state.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BotDaemonState {
    pub version: u32,
    #[serde(default)]
    pub bots: BTreeMap<String, BotRuntimeState>,
}

impl Default for BotDaemonState {
    fn default() -> Self {
        Self {
            version: BOT_STATE_VERSION,
            bots: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BotRuntimeState {
    #[serde(default)]
    pub cursors: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub in_progress_fast_forward: BTreeMap<String, i64>,
    #[serde(default)]
    pub processed: Vec<String>,
    #[serde(default)]
    pub exhausted: Vec<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub auth_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<i64>,
    #[serde(default)]
    pub messages_handled: u64,
    #[serde(default)]
    pub replies_sent: u64,
}

impl BotRuntimeState {
    fn has_processed(&self, key: &str) -> bool {
        self.processed.iter().any(|k| k == key) || self.exhausted.iter().any(|k| k == key)
    }

    fn record_processed(&mut self, key: String) {
        if !self.processed.iter().any(|k| k == &key) {
            self.processed.push(key);
            if self.processed.len() > MAX_LEDGER_ENTRIES {
                let overflow = self.processed.len() - MAX_LEDGER_ENTRIES;
                self.processed.drain(0..overflow);
            }
        }
    }

    fn record_exhausted(&mut self, key: String) {
        if !self.exhausted.iter().any(|k| k == &key) {
            self.exhausted.push(key);
            if self.exhausted.len() > MAX_LEDGER_ENTRIES {
                let overflow = self.exhausted.len() - MAX_LEDGER_ENTRIES;
                self.exhausted.drain(0..overflow);
            }
        }
    }

    fn prune_ledger_through(&mut self, room: &str, cursor: i64) {
        let keep = |entry: &String| -> bool {
            let Some((entry_room, seq_raw)) = entry.rsplit_once(':') else {
                return true;
            };
            if entry_room != room {
                return true;
            }
            seq_raw.parse::<i64>().map_or(true, |seq| seq > cursor)
        };
        self.processed.retain(keep);
        self.exhausted.retain(keep);
    }
}

/// Live daemon status persisted atomically to `bot-status.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BotDaemonStatus {
    pub running: bool,
    pub pid: u32,
    pub started_at: i64,
    pub updated_at: i64,
    pub mode: String,
    pub relay_url: String,
    pub bots: BTreeMap<String, BotLiveStatus>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BotLiveStatus {
    pub actor: String,
    pub enabled: bool,
    pub driver: String,
    pub reply_mode: ReplyMode,
    pub stream_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub messages_handled: u64,
    pub replies_sent: u64,
    pub cursors: BTreeMap<String, i64>,
}

/// Deterministic, DM-safe, `valid_id`-compliant `client_id` (`bot_<48 lowercase hex chars>`).
#[must_use]
pub fn deterministic_reply_client_id(
    bot_name: &str,
    actor: &str,
    room: &str,
    parent_seq: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"horon-bot-reply-v1\0");
    hasher.update(bot_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(actor.as_bytes());
    hasher.update(b"\0");
    hasher.update(room.as_bytes());
    hasher.update(b"\0");
    hasher.update(parent_seq.to_le_bytes());
    let hex_digest = hex::encode(hasher.finalize());
    format!("bot_{}", &hex_digest[..48])
}

/// Checks whether `text` contains a standalone `@<handle>` mention (case-insensitive).
#[must_use]
pub fn matches_mention(text: &str, bot_name: &str, actor: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for handle in [bot_name, actor] {
        let needle = format!("@{}", handle.to_ascii_lowercase());
        let needle_bytes = needle.as_bytes();
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(&needle) {
            let start = search_from + rel;
            let end = start + needle_bytes.len();
            let before_ok = start == 0
                || !bytes[start - 1].is_ascii_alphanumeric()
                    && bytes[start - 1] != b'_'
                    && bytes[start - 1] != b'-';
            let after_ok = end == bytes.len()
                || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_' && bytes[end] != b'-';
            if before_ok && after_ok {
                return true;
            }
            search_from = start + 1;
        }
    }
    false
}

/// Merges process CA/proxy overrides with private `bot.env` (process env takes precedence;
/// `bot.env` supplies any missing values such as proxy credentials omitted from OS service files).
pub fn merged_network_env(secret_env: &SecretEnv) -> (CaEnv, ProxyEnv, Option<String>) {
    let first_file = |names: &[&str]| -> Option<String> {
        names.iter().find_map(|n| {
            secret_env
                .get_file_only(n)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
    };

    let mut ca = CaEnv::from_process();
    if ca.ssl_cert_file.is_none()
        && let Some(val) = first_file(&["SSL_CERT_FILE"])
    {
        ca.ssl_cert_file = Some(PathBuf::from(val));
    }
    if ca.ssl_cert_dir.is_none()
        && let Some(val) = first_file(&["SSL_CERT_DIR"])
    {
        ca.ssl_cert_dir = Some(val.into());
    }
    if ca.requests_ca_bundle.is_none()
        && let Some(val) = first_file(&["REQUESTS_CA_BUNDLE"])
    {
        ca.requests_ca_bundle = Some(PathBuf::from(val));
    }
    if ca.curl_ca_bundle.is_none()
        && let Some(val) = first_file(&["CURL_CA_BUNDLE"])
    {
        ca.curl_ca_bundle = Some(PathBuf::from(val));
    }

    let mut proxy = ProxyEnv::from_process();
    if proxy.http_proxy.is_none() {
        proxy.http_proxy = first_file(&["HTTP_PROXY", "http_proxy"]);
    }
    if proxy.https_proxy.is_none() {
        proxy.https_proxy = first_file(&["HTTPS_PROXY", "https_proxy"]);
    }
    if proxy.all_proxy.is_none() {
        proxy.all_proxy = first_file(&["ALL_PROXY", "all_proxy"]);
    }
    if proxy.no_proxy.is_none() {
        proxy.no_proxy = first_file(&["NO_PROXY", "no_proxy"]);
    }

    let url_override = std::env::var("HORON_NETWORK_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| first_file(&["HORON_NETWORK_URL"]));

    (ca, proxy, url_override)
}

fn driver_label(driver: &horon_network_adapters::bot::BotDriver) -> &'static str {
    use horon_network_adapters::bot::BotDriver;
    match driver {
        BotDriver::Builtin { .. } => "builtin",
        BotDriver::Ndjson { .. } => "ndjson",
        BotDriver::Command { .. } => "command",
        BotDriver::Openai { .. } => "openai",
        BotDriver::Anthropic { .. } => "anthropic",
        BotDriver::Webhook { .. } => "webhook",
        BotDriver::Inbox { .. } => "inbox",
    }
}

fn sanitize_detail(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            // Replace C0, C1 (including 8-bit CSI U+009B), and Unicode Bidi controls.
            if c.is_control()
                || matches!(
                    c,
                    '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .take(240)
        .collect();
    clean.trim().to_owned()
}

struct DaemonLogger {
    path: PathBuf,
    lock: Mutex<()>,
}

impl DaemonLogger {
    fn new(home: &Home) -> Result<Self> {
        let dir = home.path("logs");
        Home::private_dir(&dir)?;
        let path = dir.join("bot-daemon.jsonl");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "bot daemon log must be a regular non-symlink file: {}",
                path.display()
            );
        }
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn log(
        &self,
        level: &str,
        event: &str,
        bot: Option<&str>,
        actor: Option<&str>,
        room: Option<&str>,
        seq: Option<i64>,
        outcome: Option<&str>,
        latency_ms: Option<u64>,
        detail: Option<&str>,
    ) {
        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        let prior_meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return;
                }
                if meta.len() >= MAX_LOG_FILE_BYTES {
                    let rotated = self.path.with_extension("jsonl.1");
                    let rotated_ok = match fs::symlink_metadata(&rotated) {
                        Ok(rm) => !rm.file_type().is_symlink() && rm.is_file(),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    };
                    if rotated_ok && fs::rename(&self.path, &rotated).is_ok() {
                        None
                    } else {
                        Some(meta)
                    }
                } else {
                    Some(meta)
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return,
        };
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
            options.mode(0o600).custom_flags(flags);
        }
        let Ok(mut file) = options.open(&self.path) else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let Ok(fmeta) = file.metadata() else {
                return;
            };
            if !fmeta.is_file() || fmeta.permissions().mode() & 0o077 != 0 {
                return;
            }
            if let Some(ref meta) = prior_meta {
                if fmeta.ino() != meta.ino() || fmeta.dev() != meta.dev() {
                    return;
                }
            } else {
                let Ok(cur) = fs::symlink_metadata(&self.path) else {
                    return;
                };
                if cur.file_type().is_symlink()
                    || !cur.is_file()
                    || fmeta.ino() != cur.ino()
                    || fmeta.dev() != cur.dev()
                {
                    return;
                }
            }
        }
        #[cfg(not(unix))]
        let _ = prior_meta;
        let mut obj = serde_json::Map::new();
        obj.insert("ts".into(), json!(now()));
        obj.insert("level".into(), json!(level));
        obj.insert("event".into(), json!(event));
        if let Some(v) = bot {
            obj.insert("bot".into(), json!(sanitize_detail(v)));
        }
        if let Some(v) = actor {
            obj.insert("actor".into(), json!(sanitize_detail(v)));
        }
        if let Some(v) = room {
            obj.insert("room".into(), json!(sanitize_detail(v)));
        }
        if let Some(v) = seq {
            obj.insert("seq".into(), json!(v));
        }
        if let Some(v) = outcome {
            obj.insert("outcome".into(), json!(v));
        }
        if let Some(v) = latency_ms {
            obj.insert("latency_ms".into(), json!(v));
        }
        if let Some(v) = detail {
            obj.insert("detail".into(), json!(sanitize_detail(v)));
        }
        if let Ok(mut line) = serde_json::to_string(&Value::Object(obj)) {
            line.push('\n');
            let _ = file.write_all(line.as_bytes());
        }
    }
}

fn load_state(home: &Home) -> Result<BotDaemonState> {
    let path = home.path("bot-state.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            let state: BotDaemonState = home::read(&path)?;
            ensure!(
                state.version == BOT_STATE_VERSION,
                "unsupported bot-state.json version {}",
                state.version
            );
            Ok(state)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(BotDaemonState::default()),
        Err(err) => Err(err.into()),
    }
}

fn trim_state_to_budget(state: &mut BotDaemonState) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(state)?;
    while bytes.len() > MAX_STATE_JSON_BYTES {
        let mut shrank = false;
        for rt in state.bots.values_mut() {
            if !rt.processed.is_empty() {
                let drop_n = (rt.processed.len() / 2).max(1);
                rt.processed.drain(0..drop_n);
                shrank = true;
            }
            if !rt.exhausted.is_empty() {
                let drop_n = (rt.exhausted.len() / 2).max(1);
                rt.exhausted.drain(0..drop_n);
                shrank = true;
            }
            if !rt.in_progress_fast_forward.is_empty() {
                rt.in_progress_fast_forward.clear();
                shrank = true;
            }
        }
        if !shrank {
            // Last resort: drop oldest room cursors by key order so `bot-state.json` never exceeds
            // `home::MAX_LOCAL_JSON_BYTES` (1 MiB) and bricks daemon restarts.
            for rt in state.bots.values_mut() {
                let drop_n = (rt.cursors.len() / 4).max(1);
                let keys: Vec<String> = rt.cursors.keys().take(drop_n).cloned().collect();
                for k in keys {
                    rt.cursors.remove(&k);
                    shrank = true;
                }
            }
            if !shrank {
                break;
            }
        }
        bytes = serde_json::to_vec(state)?;
    }
    ensure!(
        bytes.len() <= MAX_STATE_JSON_BYTES,
        "bot-state.json exceeds maximum persisted size ({} bytes)",
        bytes.len()
    );
    Ok(bytes)
}

fn save_state_bytes(home: &Home, bytes: &[u8]) -> Result<()> {
    home::save(&home.path("bot-state.json"), bytes, true)
}

fn save_status(home: &Home, status: &BotDaemonStatus) -> Result<()> {
    let mut bounded = status.clone();
    for live in bounded.bots.values_mut() {
        while live.cursors.len() > MAX_STATUS_CURSORS_PER_BOT {
            live.cursors.pop_first();
        }
    }
    let mut bytes = serde_json::to_vec(&bounded)?;
    // Enforce a total serialized byte budget strictly below `home::MAX_LOCAL_JSON_BYTES` (1 MiB)
    // even when many bots track up to 256 long DM room names simultaneously.
    while bytes.len() > MAX_STATUS_JSON_BYTES {
        let Some(widest_bot) = bounded
            .bots
            .iter()
            .filter(|(_, live)| !live.cursors.is_empty())
            .max_by_key(|(_, live)| live.cursors.len())
            .map(|(name, _)| name.clone())
        else {
            break;
        };
        if let Some(live) = bounded.bots.get_mut(&widest_bot) {
            let drop_n = (live.cursors.len() / 2).max(1);
            for _ in 0..drop_n {
                live.cursors.pop_first();
            }
        }
        bytes = serde_json::to_vec(&bounded)?;
    }
    home::save(&home.path("bot-status.json"), &bytes, true)
}

fn config_path_for(home: &Home, override_path: Option<&Path>) -> PathBuf {
    override_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.path("bots.json"))
}

fn ensure_env_template(home: &Home, vars: &[String]) -> Result<PathBuf> {
    let env_path = home.path("bot.env");
    match fs::symlink_metadata(&env_path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "bot.env must be a regular non-symlink file: {}",
                env_path.display()
            );
            Ok(env_path)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut content = String::from(
                "# Private environment secrets for `horon-network bot` (chmod 600).\n# Fill in only the variables required by your enabled bots.\n",
            );
            for var in vars {
                content.push_str(&format!("# {var}=\n"));
            }
            home::save(&env_path, content.as_bytes(), false)?;
            Ok(env_path)
        }
        Err(err) => Err(err.into()),
    }
}

/// Optional overrides applied when initializing a bot preset in `bots.json`.
#[derive(Clone, Debug, Default)]
pub struct BotInitOverrides {
    pub wake_command: Option<PathBuf>,
    pub wake_args: Vec<String>,
    pub wake_env: Vec<String>,
    pub trigger: Option<TriggerMode>,
    pub cooldown_secs: Option<u64>,
}

/// Initializes or updates `bots.json` with a preset bot definition and creates a private `bot.env` template.
pub fn init_bot_config(
    home: &Home,
    preset: &str,
    actor: &str,
    rooms: Vec<String>,
    config_override: Option<&Path>,
    force: bool,
) -> Result<Value> {
    init_bot_config_with_overrides(
        home,
        preset,
        actor,
        rooms,
        config_override,
        force,
        BotInitOverrides::default(),
    )
}

/// Initializes or updates `bots.json` with a preset plus optional wake/trigger/cooldown overrides.
pub fn init_bot_config_with_overrides(
    home: &Home,
    preset: &str,
    actor: &str,
    rooms: Vec<String>,
    config_override: Option<&Path>,
    force: bool,
    overrides: BotInitOverrides,
) -> Result<Value> {
    home.prepare()?;
    let inbox_dir = home.path("inbox");
    let (bot_name, mut spec) = preset_bot_in_home(preset, actor, rooms, Some(&inbox_dir))?;
    if let Some(trigger) = overrides.trigger {
        spec.trigger = trigger;
    }
    if let Some(cooldown) = overrides.cooldown_secs {
        spec.cooldown_secs = cooldown;
    }
    if overrides.wake_command.is_some()
        || !overrides.wake_args.is_empty()
        || !overrides.wake_env.is_empty()
    {
        match &mut spec.driver {
            horon_network_adapters::bot::BotDriver::Inbox {
                wake_command,
                wake_args,
                wake_env,
                ..
            } => {
                if let Some(cmd) = overrides.wake_command {
                    *wake_command = Some(cmd);
                }
                if !overrides.wake_args.is_empty() {
                    *wake_args = overrides.wake_args;
                }
                if !overrides.wake_env.is_empty() {
                    *wake_env = overrides.wake_env;
                }
            }
            _ => {
                anyhow::bail!(
                    "--wake-command/--wake-arg/--wake-env are only supported for inbox presets (gemini-inbox, muse, inbox)"
                );
            }
        }
    }
    let cfg_path = config_path_for(home, config_override);
    let mut cfg = match fs::symlink_metadata(&cfg_path) {
        Ok(_) => load_bots_config(&cfg_path)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => BotConfigFile::default(),
        Err(err) => return Err(err.into()),
    };
    if cfg.bots.contains_key(&bot_name) && !force {
        anyhow::bail!(
            "bot `{bot_name}` already exists in {}; pass --force to overwrite",
            cfg_path.display()
        );
    }
    let req_vars = required_env_vars(&spec);
    cfg.bots.insert(bot_name.clone(), spec);
    validate_bots_config(&cfg)?;
    let env_path = ensure_env_template(home, &req_vars)?;
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    home::save(&cfg_path, &bytes, true)?;
    Ok(json!({
        "ok": true,
        "bot": bot_name,
        "preset": preset,
        "actor": actor,
        "config": cfg_path,
        "env_file": env_path,
        "required_env": req_vars,
    }))
}

/// Pre-seeds a room cursor in `bot-state.json` before starting the bot daemon so `StartMode::Latest`
/// delivers messages strictly after `cursor` (for example `welcome_seq - 1` for inbox verification).
pub fn seed_bot_cursor(home: &Home, bot_name: &str, room: &str, cursor: i64) -> Result<()> {
    home.prepare()?;
    let mut state = load_state(home)?;
    let entry = state.bots.entry(bot_name.to_owned()).or_default();
    entry.cursors.entry(room.to_owned()).or_insert(cursor);
    let bytes = trim_state_to_budget(&mut state)?;
    save_state_bytes(home, &bytes)?;
    Ok(())
}

/// Ensures the background real-time bot daemon is running for `home` (idempotent).
///
/// If already running (`bot-daemon.lock` held), returns immediately. Otherwise starts the
/// installed OS service when available, or spawns a detached `horon-network bot run` process
/// (with `process_group(0)` on Unix / `CREATE_NO_WINDOW` + `inherit_handles(false)` on Windows)
/// and waits for live startup confirmation in `bot-status.json`.
pub async fn ensure_bot_running(
    home: &Home,
    config_override: Option<&Path>,
    service_opts: Option<&ServiceOptions>,
    no_service: bool,
) -> Result<Value> {
    home.prepare()?;
    let cfg_path = config_path_for(home, config_override);
    let _ = load_bots_config(&cfg_path)?;

    if home.lock_state("bot-daemon.lock")? {
        let status = fs::symlink_metadata(home.path("bot-status.json"))
            .ok()
            .and_then(|_| home::read::<BotDaemonStatus>(&home.path("bot-status.json")).ok());
        return Ok(json!({
            "ok": true,
            "running": true,
            "started": false,
            "launch_mode": "already_running",
            "mode": status.as_ref().map(|s| s.mode.as_str()).unwrap_or("running"),
            "pid": status.as_ref().map(|s| s.pid),
            "status": status,
        }));
    }

    if !no_service && let Some(opts) = service_opts {
        let info = service::service_info(home, opts);
        if info["installed"] == true && service::control_service(home, opts, "start").is_ok() {
            for _ in 0..30 {
                if home.lock_state("bot-daemon.lock").unwrap_or(false) {
                    let status = home::read::<BotDaemonStatus>(&home.path("bot-status.json")).ok();
                    return Ok(json!({
                        "ok": true,
                        "running": true,
                        "started": true,
                        "launch_mode": "service",
                        "mode": status.as_ref().map(|s| s.mode.as_str()).unwrap_or("running"),
                        "pid": status.as_ref().map(|s| s.pid),
                        "status": status,
                    }));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    let logs_dir = home.path("logs");
    Home::private_dir(&logs_dir)?;
    let stderr_path = logs_dir.join("bot-detached.stderr.log");
    let exe = std::env::current_exe().context("cannot determine horon-network executable")?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--home").arg(&home.0).arg("bot").arg("run");
    if let Some(cfg) = config_override {
        cmd.arg("--config").arg(cfg);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::process::CommandExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        let stderr_file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(flags)
            .open(&stderr_path)
            .with_context(|| format!("cannot open {}", stderr_path.display()))?;
        cmd.stderr(std::process::Stdio::from(stderr_file));
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.stderr(std::process::Stdio::null());
        cmd.creation_flags(0x08000000).inherit_handles(false);
    }

    let mut child = cmd
        .spawn()
        .context("failed to spawn detached horon-network bot daemon")?;
    let spawned_pid = child.id();
    let mut settled_status: Option<BotDaemonStatus> = None;
    for attempt in 0..80 {
        if let Some(exit) = child.try_wait()? {
            let reason = fs::read_to_string(&stderr_path)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("exited with {exit}"));
            anyhow::bail!(
                "bot daemon exited during startup: {}",
                sanitize_detail(&reason)
            );
        }
        if home.lock_state("bot-daemon.lock").unwrap_or(false)
            && let Ok(st) = home::read::<BotDaemonStatus>(&home.path("bot-status.json"))
            && st.running
        {
            settled_status = Some(st.clone());
            if st.mode != "starting" || attempt >= 20 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    ensure!(
        settled_status.is_some() || home.lock_state("bot-daemon.lock").unwrap_or(false),
        "timed out waiting for detached bot daemon (pid {spawned_pid}) to start"
    );

    Ok(json!({
        "ok": true,
        "running": true,
        "started": true,
        "launch_mode": "detached",
        "pid": settled_status.as_ref().map(|s| s.pid).unwrap_or(spawned_pid),
        "mode": settled_status.as_ref().map(|s| s.mode.as_str()).unwrap_or("starting"),
        "status": settled_status,
    }))
}

/// Renders a bot preset JSON snippet and required `bot.env` variables without writing files.
pub fn render_template(
    home: &Home,
    preset: &str,
    actor: &str,
    rooms: Vec<String>,
) -> Result<Value> {
    let inbox_dir = home.path("inbox");
    let (bot_name, spec) = preset_bot_in_home(preset, actor, rooms, Some(&inbox_dir))?;
    let req_vars = required_env_vars(&spec);
    let mut cfg = BotConfigFile::default();
    cfg.bots.insert(bot_name.clone(), spec);
    Ok(json!({
        "preset": preset,
        "bot": bot_name,
        "required_env": req_vars,
        "bots_json": cfg,
    }))
}

/// Reads recent metadata-only JSONL records from the tail of `<home>/logs/bot-daemon.jsonl`.
pub fn read_logs(home: &Home, limit: usize) -> Result<Vec<Value>> {
    let logs_dir = home.path("logs");
    match fs::symlink_metadata(&logs_dir) {
        Ok(meta) => ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            "bot daemon logs directory must be a real directory, not a symlink: {}",
            logs_dir.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    }
    let path = logs_dir.join("bot-daemon.jsonl");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "bot daemon log must be a regular non-symlink file: {}",
        path.display()
    );
    let mut file = home::open_regular_nofollow(&path)?;
    let fmeta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
            "bot daemon log changed concurrently or resolved through symlink: {}",
            path.display()
        );
    }
    let truncated_head = if fmeta.len() > MAX_LOG_READ_BYTES {
        file.seek(SeekFrom::End(-(MAX_LOG_READ_BYTES as i64)))?;
        true
    } else {
        false
    };
    let mut bytes = Vec::new();
    file.take(MAX_LOG_READ_BYTES).read_to_end(&mut bytes)?;
    let raw = String::from_utf8_lossy(&bytes);
    let text = if truncated_head {
        raw.find('\n').map_or("", |pos| &raw[pos + 1..])
    } else {
        &raw
    };
    let mut entries: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    if entries.len() > limit {
        entries.drain(0..entries.len() - limit);
    }
    Ok(entries)
}

/// Reports live bot daemon lock state, last persisted `bot-status.json`, and OS service status.
pub fn read_status(home: &Home, service_opts: &ServiceOptions) -> Result<Value> {
    let lock_held = home
        .lock_state("bot-daemon.lock")
        .context("cannot inspect bot-daemon.lock")?;
    let status_path = home.path("bot-status.json");
    let mut status_val = match fs::symlink_metadata(&status_path) {
        Ok(_) => Some(home::read::<BotDaemonStatus>(&status_path)?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    if let Some(ref mut s) = status_val
        && !lock_held
    {
        s.running = false;
        s.mode = "stopped".to_owned();
    }
    let state = load_state(home).ok();
    let bots_cfg_exists = fs::symlink_metadata(home.path("bots.json"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
    Ok(json!({
        "running": lock_held,
        "config_present": bots_cfg_exists,
        "status": status_val,
        "state_bots": state.map(|s| s.bots.len()).unwrap_or(0),
        "service": service::service_info(home, service_opts),
    }))
}

/// Diagnoses `bots.json`, `bot.env`, actor keys (`human == false`), missing secrets, and `/v1/events`.
pub async fn doctor_bots(
    home: &Home,
    config_override: Option<&Path>,
    service_opts: &ServiceOptions,
) -> Result<Value> {
    let cfg_path = config_path_for(home, config_override);
    let env_path = home.path("bot.env");
    let mut issues = Vec::new();
    let mut bot_checks = serde_json::Map::new();

    match fs::symlink_metadata(&home.0) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                issues.push(format!(
                    "home path must be a real non-symlink directory: {}",
                    home.0.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    issues.push(format!(
                        "home directory must be private (chmod 700): {}",
                        home.0.display()
                    ));
                }
            }
        }
        Err(err) => {
            issues.push(format!(
                "home directory unavailable ({}): {err}",
                home.0.display()
            ));
        }
    }

    let cfg = match load_bots_config(&cfg_path) {
        Ok(c) => Some(c),
        Err(err) => {
            issues.push(format!("bots config error: {err:#}"));
            None
        }
    };
    let secret_env = match SecretEnv::load_optional_file(&env_path) {
        Ok(e) => e,
        Err(err) => {
            issues.push(format!("bot.env error: {err:#}"));
            SecretEnv::default()
        }
    };
    if let Err(err) = load_state(home) {
        issues.push(format!("bot-state.json error: {err:#}"));
    }
    let status_path = home.path("bot-status.json");
    match fs::symlink_metadata(&status_path) {
        Ok(_) => {
            if let Err(err) = home::read::<BotDaemonStatus>(&status_path) {
                issues.push(format!("bot-status.json error: {err:#}"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => issues.push(format!("bot-status.json error: {err}")),
    }
    let (ca_env, proxy_env, url_override) = merged_network_env(&secret_env);
    let endpoint = match home.resolved_endpoint(url_override.as_deref()) {
        Ok(ep) => Some(ep),
        Err(err) => {
            issues.push(format!("endpoint error: {err:#}"));
            None
        }
    };
    let svc_info = service::service_info(home, service_opts);
    let service_installed = svc_info["installed"] == true;
    let mut push_support = json!("untested");
    let mut push_transport: Option<&'static str> = None;

    if let Some(cfg) = &cfg {
        let mut checked_actors: HashMap<String, Result<bool, String>> = HashMap::new();
        for (name, spec) in &cfg.bots {
            let mut missing_env = Vec::new();
            let mut shell_only_env = Vec::new();
            for var in required_env_vars(spec) {
                let in_file = secret_env
                    .get_file_only(&var)
                    .is_some_and(|v| !v.trim().is_empty());
                if service_installed {
                    if !in_file {
                        missing_env.push(var.clone());
                        if secret_env.has_non_empty(&var) {
                            shell_only_env.push(var);
                        }
                    }
                } else if !secret_env.has_non_empty(&var) {
                    missing_env.push(var);
                }
            }
            if spec.enabled && !missing_env.is_empty() {
                if service_installed && !shell_only_env.is_empty() {
                    issues.push(format!(
                        "bot `{name}` required secret env vars missing from bot.env (shell-only env vars are not inherited by OS services): {}",
                        missing_env.join(", ")
                    ));
                } else {
                    issues.push(format!(
                        "bot `{name}` missing required secret env vars: {}",
                        missing_env.join(", ")
                    ));
                }
            }
            // Validate HTTP header secret values (matching `validate_invocation`) so invalid
            // header characters in `bot.env` are caught by `bot doctor` before runtime.
            if spec.enabled {
                use horon_network_adapters::bot::BotDriver;
                let check_header_var =
                    |var: &str, prefix: Option<&str>, issues: &mut Vec<String>| {
                        let val = if service_installed {
                            secret_env.get_file_only(var)
                        } else {
                            secret_env.get_for_adapter(var)
                        };
                        if let Some(v) = val.filter(|s| !s.trim().is_empty()) {
                            let candidate = zeroize::Zeroizing::new(match prefix {
                                Some(p) => format!("{p}{}", v.trim()),
                                None => v.trim().to_owned(),
                            });
                            if reqwest::header::HeaderValue::try_from(candidate.as_str()).is_err() {
                                issues.push(format!(
                                "bot `{name}` secret env var `{var}` contains invalid HTTP header characters"
                            ));
                            }
                        }
                    };
                match &spec.driver {
                    BotDriver::Openai {
                        api_key_env,
                        extra_headers_env,
                        ..
                    } => {
                        if let Some(v) = api_key_env {
                            check_header_var(v, Some("Bearer "), &mut issues);
                        }
                        for v in extra_headers_env.values() {
                            check_header_var(v, None, &mut issues);
                        }
                    }
                    BotDriver::Anthropic { api_key_env, .. } => {
                        check_header_var(api_key_env, None, &mut issues);
                    }
                    BotDriver::Webhook {
                        auth_bearer_env,
                        headers_env,
                        ..
                    } => {
                        if let Some(v) = auth_bearer_env {
                            check_header_var(v, Some("Bearer "), &mut issues);
                        }
                        for v in headers_env.values() {
                            check_header_var(v, None, &mut issues);
                        }
                    }
                    _ => {}
                }
            }
            let key_ok = home.identity(&spec.actor).is_ok();
            if spec.enabled && !key_ok {
                issues.push(format!(
                    "bot `{name}` missing local private key for actor `{}`",
                    spec.actor
                ));
            }
            let mut actor_agent_ok = None;
            if spec.enabled && key_ok && endpoint.is_some() {
                let res = if let Some(cached) = checked_actors.get(&spec.actor) {
                    cached.clone()
                } else {
                    let check = match home.client_with_env(
                        &spec.actor,
                        ca_env.clone(),
                        proxy_env.clone(),
                        url_override.as_deref(),
                    ) {
                        Ok(c) => match c.call(Action::Status { room: None }).await {
                            Ok(st) => Ok(st["human"] == false),
                            Err(e) => Err(sanitize_detail(&format!("{e:#}"))),
                        },
                        Err(e) => Err(sanitize_detail(&format!("{e:#}"))),
                    };
                    checked_actors.insert(spec.actor.clone(), check.clone());
                    check
                };
                match res {
                    Ok(true) => {
                        actor_agent_ok = Some(true);
                        if push_support == json!("untested")
                            && let (Some(ep), Ok(id)) = (&endpoint, home.identity(&spec.actor))
                        {
                            match EventStream::connect_with_env(
                                ep,
                                &spec.actor,
                                &id,
                                &ca_env,
                                &proxy_env,
                            )
                            .await
                            {
                                Ok((_, mut stream)) => {
                                    push_transport = Some(stream.transport_kind().as_str());
                                    stream.close().await;
                                    push_support = json!("supported");
                                }
                                Err(EventStreamError::Unsupported(reason)) => {
                                    push_support = json!({
                                        "mode": "poll_fallback",
                                        "reason": sanitize_detail(&reason),
                                    });
                                }
                                Err(err) => {
                                    let detail = sanitize_detail(&err.to_string());
                                    issues.push(format!("/v1/events push probe failed: {detail}"));
                                    push_support = json!({
                                        "mode": "error",
                                        "reason": detail,
                                    });
                                }
                            }
                        }
                    }
                    Ok(false) => {
                        actor_agent_ok = Some(false);
                        issues.push(format!(
                            "bot `{name}` actor `{}` is a human account; bots require a dedicated agent key",
                            spec.actor
                        ));
                    }
                    Err(err) => {
                        actor_agent_ok = Some(false);
                        issues.push(format!(
                            "bot `{name}` actor `{}` relay status check failed: {err}",
                            spec.actor
                        ));
                    }
                }
            }
            bot_checks.insert(
                name.clone(),
                json!({
                    "actor": spec.actor,
                    "enabled": spec.enabled,
                    "driver": driver_label(&spec.driver),
                    "reply_mode": spec.effective_reply_mode(),
                    "key_present": key_ok,
                    "non_human_verified": actor_agent_ok,
                    "missing_env": missing_env,
                }),
            );
        }
    }

    let lock_held = match home.lock_state("bot-daemon.lock") {
        Ok(held) => held,
        Err(err) => {
            issues.push(format!("bot-daemon.lock is invalid or unreadable: {err:#}"));
            false
        }
    };

    Ok(json!({
        "ok": issues.is_empty(),
        "running": lock_held,
        "config": cfg_path,
        "env_file": env_path,
        "events_push": push_support,
        "events_transport": push_transport,
        "bots": bot_checks,
        "service": svc_info,
        "issues": issues,
    }))
}

struct SharedRuntime {
    home: Home,
    secret_env: SecretEnv,
    ca_env: CaEnv,
    proxy_env: ProxyEnv,
    url_override: Option<String>,
    http: reqwest::Client,
    /// Serializes disk persistence outside `state`/`status` locks so in-memory locks are never
    /// held across `fsync` while guaranteeing snapshots never overwrite newer state out of order.
    persist_lock: Mutex<()>,
    state_persist_failed: AtomicBool,
    state: Mutex<BotDaemonState>,
    status: Mutex<BotDaemonStatus>,
    logger: DaemonLogger,
    poll_interval: Duration,
    reconcile_interval: Duration,
}

impl Drop for SharedRuntime {
    fn drop(&mut self) {
        self.proxy_env.zeroize_secrets();
    }
}

impl SharedRuntime {
    fn persist_state_and_status(&self) -> bool {
        let Ok(_io_guard) = self.persist_lock.lock() else {
            return false;
        };
        let (state_bytes_res, status_snapshot) = {
            let Ok(mut state_guard) = self.state.lock() else {
                return false;
            };
            let state_bytes_res = trim_state_to_budget(&mut state_guard);
            let status_snapshot = self.status.lock().ok().map(|mut status_guard| {
                status_guard.updated_at = now();
                for (bot_name, live) in &mut status_guard.bots {
                    if let Some(rt) = state_guard.bots.get(bot_name) {
                        live.paused = rt.paused;
                        live.pause_reason = rt.pause_reason.clone();
                        live.consecutive_failures = rt.consecutive_failures;
                        live.last_error = rt.last_error.clone();
                        live.messages_handled = rt.messages_handled;
                        live.replies_sent = rt.replies_sent;
                        live.cursors = rt.cursors.clone();
                    }
                }
                status_guard.clone()
            });
            (state_bytes_res, status_snapshot)
        };
        let state_ok = match state_bytes_res.and_then(|bytes| save_state_bytes(&self.home, &bytes))
        {
            Ok(()) => {
                self.state_persist_failed.store(false, Ordering::SeqCst);
                true
            }
            Err(err) => {
                self.state_persist_failed.store(true, Ordering::SeqCst);
                let detail = format!("{err:#}");
                self.logger.log(
                    "error",
                    "state_persist_failed",
                    None,
                    None,
                    None,
                    None,
                    Some("io_error"),
                    None,
                    Some(&detail),
                );
                eprintln!(
                    "horon-network bot daemon: failed to persist bot-state.json: {}",
                    sanitize_detail(&detail)
                );
                false
            }
        };
        if let Some(snapshot) = status_snapshot
            && let Err(err) = save_status(&self.home, &snapshot)
        {
            let detail = format!("{err:#}");
            self.logger.log(
                "warn",
                "status_persist_failed",
                None,
                None,
                None,
                None,
                Some("io_error"),
                None,
                Some(&detail),
            );
        }
        state_ok
    }

    fn set_actor_stream_mode(&self, actor: &str, mode: &str) {
        self.set_actor_stream_mode_with_transport(actor, mode, None);
    }

    fn set_actor_stream_mode_with_transport(
        &self,
        actor: &str,
        mode: &str,
        transport: Option<&str>,
    ) {
        let Ok(_io_guard) = self.persist_lock.lock() else {
            return;
        };
        let snapshot = {
            let Ok(mut status_guard) = self.status.lock() else {
                return;
            };
            let mut changed = false;
            for live in status_guard.bots.values_mut() {
                if live.actor == actor {
                    if live.stream_mode != mode {
                        live.stream_mode = mode.to_owned();
                        changed = true;
                    }
                    let next_transport = transport.map(str::to_owned);
                    if live.transport != next_transport {
                        live.transport = next_transport;
                        changed = true;
                    }
                }
            }
            let any_push = status_guard
                .bots
                .values()
                .any(|b| b.enabled && b.stream_mode == "push");
            let any_poll = status_guard
                .bots
                .values()
                .any(|b| b.enabled && b.stream_mode == "poll_fallback");
            let next_mode = if any_push {
                "push"
            } else if any_poll {
                "poll_fallback"
            } else {
                mode
            };
            if status_guard.mode != next_mode {
                status_guard.mode = next_mode.to_owned();
                changed = true;
            }
            if !changed {
                return;
            }
            status_guard.updated_at = now();
            status_guard.clone()
        };
        let _ = save_status(&self.home, &snapshot);
    }
}

pub(crate) async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Runs the always-on real-time bot supervisor daemon until `SIGINT`/`SIGTERM` (or one pass with `--once`).
pub async fn run_daemon(home: &Home, opts: RunOptions) -> Result<Value> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    let signal_task = (!opts.once).then(|| {
        tokio::spawn(async move {
            shutdown_signal().await;
            signal_tx.send_replace(true);
        })
    });
    // Ignore SIGHUP cleanly (without unsafe code) so detached background daemons survive
    // terminal/SSH/VM shell exit while still shutting down cleanly on SIGINT/SIGTERM.
    #[cfg(unix)]
    let sighup_task = (!opts.once).then(|| {
        let mut stop_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Ok(mut hup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                loop {
                    tokio::select! {
                        _ = wait_for_shutdown(&mut stop_rx) => break,
                        _ = hup.recv() => {}
                    }
                }
            }
        })
    });
    let result = run_daemon_with_shutdown(home, opts, shutdown_rx).await;
    shutdown_tx.send_replace(true);
    if let Some(task) = signal_task {
        task.abort();
    }
    #[cfg(unix)]
    if let Some(task) = sighup_task {
        task.abort();
    }
    result
}

/// Runs the real-time bot supervisor driven by an explicit `shutdown_rx` channel (used by both
/// `run_daemon` and in-process unit tests).
pub async fn run_daemon_with_shutdown(
    home: &Home,
    opts: RunOptions,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<Value> {
    Box::pin(async move {
        home.prepare()?;
    let cfg_path = config_path_for(home, opts.config_path.as_deref());
    let cfg = load_bots_config(&cfg_path)?;
    let secret_env = SecretEnv::load_optional_file(&home.path("bot.env"))?;
    let (ca_env, proxy_env, url_override) = merged_network_env(&secret_env);
    let _lock = home
        .exclusive("bot-daemon.lock")
        .context("another bot daemon is already running for this home")?;
    let endpoint = home.resolved_endpoint(url_override.as_deref())?;
    let http = net::http_client_builder_for_adapters(&ca_env, &proxy_env)?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build()
        .context("cannot build external adapter HTTP client")?;
    let logger = DaemonLogger::new(home)?;

    let mut state = load_state(home)?;
    // Prune dead bots removed/renamed from the default `bots.json` so `bot-state.json` stays
    // bounded across years, while preserving default cursors when running an ad-hoc `--config`.
    if opts.config_path.is_none() {
        state.bots.retain(|name, _| cfg.bots.contains_key(name));
    }
    // On fresh daemon startup, reset transient pause state so restarting after fixing a broken
    // adapter or rekeying an actor immediately resumes catching up from frozen cursors.
    for (name, spec) in &cfg.bots {
        let entry = state.bots.entry(name.clone()).or_default();
        if spec.enabled && entry.paused {
            entry.paused = false;
            entry.auth_paused = false;
            entry.paused_at = None;
            entry.pause_reason = None;
            entry.consecutive_failures = 0;
        }
    }

    let enabled_bots: Vec<(String, BotSpec)> = cfg
        .bots
        .iter()
        .filter(|(_, spec)| spec.enabled)
        .map(|(name, spec)| (name.clone(), spec.clone()))
        .collect();

    // Group enabled bots by relay actor and verify EVERY actor BEFORE writing `running: true`
    // to `bot-status.json`, so startup errors never leave stale `running: true` on disk.
    let mut by_actor: BTreeMap<String, Vec<(String, BotSpec)>> = BTreeMap::new();
    for (name, spec) in enabled_bots {
        by_actor
            .entry(spec.actor.clone())
            .or_default()
            .push((name, spec));
    }

    struct ActorGroup {
        actor: String,
        client: Option<Client>,
        bots: Vec<(String, BotSpec)>,
        verified_at_startup: bool,
        initial_relay_time: Option<i64>,
        supports_required_status: bool,
    }
    let mut actor_clients: Vec<ActorGroup> = Vec::new();
    let multi_actor_live = !opts.once && by_actor.len() > 1;
    for (actor, bots) in by_actor {
        let client = match home.client_with_env(
            &actor,
            ca_env.clone(),
            proxy_env.clone(),
            url_override.as_deref(),
        ) {
            Ok(c) => {
                home.load_cached_e2ee_keys(&actor, &c).await;
                c
            }
            Err(err) if multi_actor_live => {
                let reason = format!("missing or unreadable key for actor `{actor}`: {err:#}");
                for (bot_name, _) in &bots {
                    let entry = state.bots.entry(bot_name.clone()).or_default();
                    entry.paused = true;
                    entry.auth_paused = true;
                    entry.pause_reason = Some(sanitize_detail(&reason));
                    entry.last_error = Some(sanitize_detail(&reason));
                }
                logger.log(
                    "error",
                    "actor_startup_key_paused",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("unauthorized"),
                    None,
                    Some(&reason),
                );
                actor_clients.push(ActorGroup {
                    actor,
                    client: None,
                    bots,
                    verified_at_startup: false,
                    initial_relay_time: None,
                    supports_required_status: false,
                });
                continue;
            }
            Err(err) => return Err(err),
        };
        match client.call(Action::Status { room: None }).await {
            Ok(st) => {
                ensure!(
                    st["human"] == false,
                    "bot actor `{actor}` is a human account; bots must use a dedicated non-human agent key"
                );
                let relay_time = st["time"].as_i64();
                let supports_required_status =
                    st["schema_version"].as_i64().is_some_and(|v| v >= 4);
                actor_clients.push(ActorGroup {
                    actor,
                    client: Some(client),
                    bots,
                    verified_at_startup: true,
                    initial_relay_time: relay_time,
                    supports_required_status,
                });
            }
            Err(err) if multi_actor_live && is_auth_rejection(&err) => {
                let reason = format!("relay rejected actor `{actor}` at startup: {err:#}");
                for (bot_name, _) in &bots {
                    let entry = state.bots.entry(bot_name.clone()).or_default();
                    entry.paused = true;
                    entry.auth_paused = true;
                    entry.pause_reason = Some(sanitize_detail(&reason));
                    entry.last_error = Some(sanitize_detail(&reason));
                }
                logger.log(
                    "error",
                    "actor_startup_auth_paused",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("unauthorized"),
                    None,
                    Some(&reason),
                );
                actor_clients.push(ActorGroup {
                    actor,
                    client: Some(client),
                    bots,
                    verified_at_startup: false,
                    initial_relay_time: None,
                    supports_required_status: false,
                });
            }
            Err(err) if !opts.once && !is_auth_rejection(&err) => {
                let detail = format!("transient startup relay error for `{actor}`: {err:#}");
                logger.log(
                    "warn",
                    "actor_startup_deferred",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("retrying"),
                    None,
                    Some(&detail),
                );
                actor_clients.push(ActorGroup {
                    actor,
                    client: Some(client),
                    bots,
                    verified_at_startup: false,
                    initial_relay_time: None,
                    supports_required_status: false,
                });
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to authenticate bot actor `{actor}` with relay")
                });
            }
        }
    }

    let started_at = now();
    let mut live_bots = BTreeMap::new();
    for (name, spec) in &cfg.bots {
        let rt = state.bots.get(name).cloned().unwrap_or_default();
        let stream_mode = if !spec.enabled {
            "disabled"
        } else if rt.auth_paused {
            "unauthorized"
        } else {
            "starting"
        };
        live_bots.insert(
            name.clone(),
            BotLiveStatus {
                actor: spec.actor.clone(),
                enabled: spec.enabled,
                driver: driver_label(&spec.driver).to_owned(),
                reply_mode: spec.effective_reply_mode(),
                stream_mode: stream_mode.to_owned(),
                transport: None,
                paused: rt.paused,
                pause_reason: rt.pause_reason,
                consecutive_failures: rt.consecutive_failures,
                last_error: rt.last_error,
                messages_handled: rt.messages_handled,
                replies_sent: rt.replies_sent,
                cursors: rt.cursors,
            },
        );
    }

    let initial_mode = if actor_clients.is_empty() {
        "idle".to_owned()
    } else {
        "starting".to_owned()
    };
    let status = BotDaemonStatus {
        running: true,
        pid: std::process::id(),
        started_at,
        updated_at: started_at,
        mode: initial_mode.clone(),
        relay_url: endpoint.url.clone(),
        bots: live_bots,
    };

    let poll_ms = cfg
        .poll_interval_ms
        .unwrap_or(DEFAULT_POLL_INTERVAL_MS)
        .clamp(MIN_POLL_INTERVAL_MS, MAX_POLL_INTERVAL_MS);
    let reconcile_secs = cfg
        .reconcile_interval_secs
        .unwrap_or(DEFAULT_RECONCILE_SECS)
        .clamp(5, 3600);

    let shared = Arc::new(SharedRuntime {
        home: home.clone(),
        secret_env,
        ca_env,
        proxy_env,
        url_override,
        http,
        persist_lock: Mutex::new(()),
        state_persist_failed: AtomicBool::new(false),
        state: Mutex::new(state),
        status: Mutex::new(status),
        logger,
        poll_interval: Duration::from_millis(poll_ms),
        reconcile_interval: Duration::from_secs(reconcile_secs),
    });
    shared.persist_state_and_status();

    if actor_clients.is_empty() {
        shared.logger.log(
            "info",
            "daemon_idle",
            None,
            None,
            None,
            None,
            Some("no_enabled_bots"),
            None,
            Some("waiting cleanly with zero enabled bots"),
        );
        if !opts.once && !*shutdown_rx.borrow() {
            wait_for_shutdown(&mut shutdown_rx).await;
        }
        finalize_shutdown(&shared);
        return Ok(json!({"ok": true, "mode": "idle", "enabled_bots": 0}));
    }

    shared.logger.log(
        "info",
        "daemon_started",
        None,
        None,
        None,
        None,
        Some(if opts.once { "once" } else { "running" }),
        None,
        Some(&format!("actors={}", actor_clients.len())),
    );

    let mut handles = Vec::with_capacity(actor_clients.len());
    for group in actor_clients {
        let shared_bg = Arc::clone(&shared);
        let shutdown_bg = shutdown_rx.clone();
        let once = opts.once;
        handles.push(tokio::spawn(async move {
            run_actor_supervisor(
                shared_bg,
                group.actor,
                group.client,
                group.bots,
                group.verified_at_startup,
                group.initial_relay_time,
                group.supports_required_status,
                shutdown_bg,
                once,
            )
            .await
        }));
    }

    for handle in handles {
        let _ = handle.await;
    }

    finalize_shutdown(&shared);
    let final_status = shared.status.lock().ok().map(|s| s.clone());
    Ok(json!({
        "ok": true,
        "once": opts.once,
        "status": final_status,
    }))
    })
    .await
}

fn finalize_shutdown(shared: &SharedRuntime) {
    if let Ok(mut st) = shared.status.lock() {
        st.running = false;
        st.mode = "stopped".to_owned();
        st.updated_at = now();
    }
    shared.persist_state_and_status();
    shared.logger.log(
        "info",
        "daemon_stopped",
        None,
        None,
        None,
        None,
        Some("clean_shutdown"),
        None,
        None,
    );
}

fn normalize_rejected_message(raw: &str) -> String {
    let trimmed = raw.trim();
    serde_json::from_str::<String>(trimmed).unwrap_or_else(|_| trimmed.to_owned())
}

fn is_auth_rejection(err: &anyhow::Error) -> bool {
    let Some(rejected) = err.downcast_ref::<Rejected>() else {
        return false;
    };
    let msg = normalize_rejected_message(&rejected.0);
    msg.eq_ignore_ascii_case("identity rejected") || msg.eq_ignore_ascii_case("unknown identity")
}

fn is_membership_rejection(err: &anyhow::Error) -> bool {
    let Some(rejected) = err.downcast_ref::<Rejected>() else {
        return false;
    };
    let msg = normalize_rejected_message(&rejected.0);
    msg.eq_ignore_ascii_case("room permission denied") || msg.eq_ignore_ascii_case("not a member")
}

fn is_cooldown_rejection(err: &anyhow::Error) -> bool {
    let Some(rejected) = err.downcast_ref::<Rejected>() else {
        return false;
    };
    normalize_rejected_message(&rejected.0)
        .eq_ignore_ascii_case("cooldown, retry after two seconds")
}

fn is_unsupported_action_rejection(err: &anyhow::Error) -> bool {
    let Some(rejected) = err.downcast_ref::<Rejected>() else {
        return false;
    };
    let msg = normalize_rejected_message(&rejected.0).to_ascii_lowercase();
    msg.contains("unknown variant") || msg.contains("unknown action")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingRequiredTurn {
    target_seq: i64,
    attempts: i64,
    max_retries: i64,
    deadline: i64,
    has_last_error: bool,
}

#[derive(Default)]
struct PendingRequiredSnapshot {
    turns: BTreeMap<i64, PendingRequiredTurn>,
    /// Message sequences where this actor currently holds an open `claimed` required turn lease
    /// mapped to the remaining wait duration until lease expiry (preserves `Ignore` suppressions
    /// AND re-arms lease-expiry wake timers across subsequent messages, `RoomsChanged`,
    /// `reconcile_due`, async `202` worker crashes, and daemon restarts).
    claimed_waits: BTreeMap<i64, Duration>,
    /// Populated when `Action::RequiredStatus { room }` returned a saturated 50-row page so
    /// forward sync can probe older messages (`seq < min_seq`).
    truncated_min_seq: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SuppressionReason {
    Standard,
    E2eePastEpoch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SuppressedTurnKey {
    attempts: i64,
    max_retries: i64,
    deadline: i64,
    has_last_error: bool,
    reason: SuppressionReason,
}

impl SuppressedTurnKey {
    fn from_turn(turn: PendingRequiredTurn, reason: SuppressionReason) -> Self {
        Self {
            attempts: turn.attempts,
            max_retries: turn.max_retries,
            deadline: turn.deadline,
            has_last_error: turn.has_last_error,
            reason,
        }
    }

    fn matches(&self, turn: PendingRequiredTurn) -> bool {
        self.attempts == turn.attempts
            && self.max_retries == turn.max_retries
            && self.deadline == turn.deadline
            && self.has_last_error == turn.has_last_error
    }
}

fn parse_single_required_task_for_actor(task: &Value, actor: &str) -> Option<PendingRequiredTurn> {
    if matches!(
        task["status"].as_str(),
        Some("completed" | "expired" | "stopped")
    ) {
        return None;
    }
    if !task["completed_at"].is_null() || !task["closed_reason"].is_null() {
        return None;
    }
    let target_seq = task["target_seq"].as_i64()?;
    if target_seq <= 0 || target_seq == i64::MAX {
        return None;
    }
    let max_retries = task["max_retries"].as_i64()?;
    let deadline = task["deadline"].as_i64().unwrap_or(0);
    for turn in task["turns"].as_array()? {
        if turn["actor"].as_str() == Some(actor)
            && turn["status"].as_str() == Some("pending")
            && let Some(attempts) = turn["attempts"].as_i64()
            && attempts < max_retries
        {
            return Some(PendingRequiredTurn {
                target_seq,
                attempts,
                max_retries,
                deadline,
                has_last_error: !turn["last_error"].is_null(),
            });
        }
    }
    None
}

fn required_task_claimed_wait(task: &Value, actor: &str, relay_now: i64) -> Option<Duration> {
    if matches!(
        task["status"].as_str(),
        Some("completed" | "expired" | "stopped")
    ) {
        return None;
    }
    if !task["completed_at"].is_null() || !task["closed_reason"].is_null() {
        return None;
    }
    let max_retries = task["max_retries"].as_i64()?;
    let turns = task["turns"].as_array()?;
    let turn = turns.iter().find(|turn| {
        turn["actor"].as_str() == Some(actor)
            && turn["status"].as_str() == Some("claimed")
            && turn["attempts"]
                .as_i64()
                .is_some_and(|attempts| attempts < max_retries)
    })?;
    let claimed_at = turn["claimed_at"].as_i64().unwrap_or(relay_now);
    let wait_secs = claimed_at
        .saturating_add(121)
        .saturating_sub(relay_now)
        .clamp(5, 125) as u64;
    Some(Duration::from_secs(wait_secs))
}

fn parse_claimed_required_task_for_actor(task: &Value, actor: &str) -> Option<PendingRequiredTurn> {
    if matches!(
        task["status"].as_str(),
        Some("completed" | "expired" | "stopped")
    ) {
        return None;
    }
    if !task["completed_at"].is_null() || !task["closed_reason"].is_null() {
        return None;
    }
    let target_seq = task["target_seq"].as_i64()?;
    if target_seq <= 0 || target_seq == i64::MAX {
        return None;
    }
    let max_retries = task["max_retries"].as_i64()?;
    let deadline = task["deadline"].as_i64().unwrap_or(0);
    for turn in task["turns"].as_array()? {
        if turn["actor"].as_str() == Some(actor)
            && turn["status"].as_str() == Some("claimed")
            && let Some(attempts) = turn["attempts"].as_i64()
            && attempts < max_retries
        {
            return Some(PendingRequiredTurn {
                target_seq,
                attempts,
                max_retries,
                deadline,
                has_last_error: true,
            });
        }
    }
    None
}

fn parse_required_turns_and_claimed(
    val: &Value,
    actor: &str,
    relay_now: i64,
) -> (BTreeMap<i64, PendingRequiredTurn>, BTreeMap<i64, Duration>) {
    let mut turns = BTreeMap::new();
    let mut claimed = BTreeMap::new();
    let Some(rows) = val.as_array() else {
        return (turns, claimed);
    };
    for task in rows {
        if let Some(turn) = parse_single_required_task_for_actor(task, actor) {
            turns.insert(turn.target_seq, turn);
        } else if let Some(seq) = task["target_seq"].as_i64()
            && seq > 0
            && seq < i64::MAX
            && let Some(wait) = required_task_claimed_wait(task, actor, relay_now)
        {
            claimed
                .entry(seq)
                .and_modify(|cur: &mut Duration| *cur = (*cur).min(wait))
                .or_insert(wait);
        }
    }
    (turns, claimed)
}

fn format_required_retry_epoch(turn: PendingRequiredTurn) -> String {
    format!(
        "{}-{}-{}-{}",
        turn.attempts,
        turn.max_retries,
        turn.deadline,
        u8::from(turn.has_last_error)
    )
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ActorContext {
    actor: String,
    client: Option<Client>,
    bots: Vec<(String, BotSpec)>,
    /// Whether the connected relay supports v0.1.3 `Action::RequiredStatus` (`schema_version >= 4`).
    supports_required_status: bool,
    /// Active joined rooms (`role == "writer" || role == "reader"`), mapping room -> role.
    room_roles: HashMap<String, String>,
    /// Tracks whether the initial startup room snapshot has been captured. Rooms present at
    /// startup live in `startup_rooms` until seeded (so `StartMode::Latest` fast-forwards their
    /// full pre-existing history), while rooms discovered/re-invited/promoted later are never in
    /// `startup_rooms` and preserve fresh messages arriving on/after join time even if a sibling
    /// startup room's initial sync failed and is waiting to retry.
    startup_snapshot_taken: bool,
    startup_rooms: HashSet<String>,
    /// Records when this actor joined or was promoted to `writer` in each room so `StartMode::Latest`
    /// never replays hours of historical messages upon late joins, re-invites, or promotions.
    room_joined_at: HashMap<String, i64>,
    /// Records when this actor left a room so immediate re-invites skip pre-departure history.
    left_rooms_at: HashMap<String, i64>,
    /// Known `actor -> is_human` map from `Action::Agents` (fail-closed: absent == false).
    agents_human: HashMap<String, bool>,
    last_agents_refresh: Option<Instant>,
    /// Recent decrypted messages keyed by `(bot_name, room)` and indexed by `seq`.
    context_cache: HashMap<(String, String), BTreeMap<i64, ContextMessage>>,
    /// Non-blocking per-bot cooldown deadlines so one bot's cooldown never stalls siblings.
    bot_cooldown_until: HashMap<String, Instant>,
    /// Suppresses duplicate reconcile deliveries/skips for a specific required turn epoch
    /// `(bot_name, room, target_seq) -> SuppressedTurnKey`.
    suppressed_required_turns: HashMap<(String, String, i64), SuppressedTurnKey>,
    /// Deduplicates `bot_paused_holding_cursor` warnings per `(bot_name, room)` while paused.
    logged_paused_rooms: HashSet<(String, String)>,
    /// Round-robin rotation offset for fair multi-room syncing.
    room_rr_offset: usize,
    /// Last observed relay server timestamp paired with monotonic `Instant` and wall clock so
    /// cutoff timestamps stay aligned across ±90s clock skew, backward NTP jumps, and OS sleep.
    relay_clock: Option<(i64, Instant, i64)>,
    /// Set to `true` whenever an RPC encounters `is_auth_rejection` mid-sync.
    auth_revoked: bool,
}

fn cap_timestamp_map(map: &mut HashMap<String, i64>, limit: usize) {
    if map.len() <= limit {
        return;
    }
    let mut entries: Vec<(String, i64)> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    entries.sort_by_key(|(_, ts)| *ts);
    let drop_n = entries.len().saturating_sub(limit);
    for (k, _) in entries.into_iter().take(drop_n) {
        map.remove(&k);
    }
}

impl ActorContext {
    fn new(
        actor: String,
        client: Option<Client>,
        bots: Vec<(String, BotSpec)>,
        initial_relay_time: Option<i64>,
        supports_required_status: bool,
    ) -> Self {
        Self {
            actor,
            client,
            bots,
            supports_required_status,
            room_roles: HashMap::new(),
            startup_snapshot_taken: false,
            startup_rooms: HashSet::new(),
            room_joined_at: HashMap::new(),
            left_rooms_at: HashMap::new(),
            agents_human: HashMap::new(),
            last_agents_refresh: None,
            context_cache: HashMap::new(),
            bot_cooldown_until: HashMap::new(),
            suppressed_required_turns: HashMap::new(),
            logged_paused_rooms: HashSet::new(),
            room_rr_offset: 0,
            relay_clock: initial_relay_time.map(|ts| (ts, Instant::now(), now())),
            auth_revoked: false,
        }
    }

    fn record_suppressed_required_turn(
        &mut self,
        bot_name: &str,
        room: &str,
        target_seq: i64,
        key: SuppressedTurnKey,
    ) {
        if self.suppressed_required_turns.len() >= MAX_SUPPRESSED_REQUIRED_TURNS
            && !self.suppressed_required_turns.contains_key(&(
                bot_name.to_owned(),
                room.to_owned(),
                target_seq,
            ))
            && let Some(oldest) = self
                .suppressed_required_turns
                .keys()
                .min_by_key(|(_, _, seq)| *seq)
                .cloned()
        {
            self.suppressed_required_turns.remove(&oldest);
        }
        self.suppressed_required_turns
            .insert((bot_name.to_owned(), room.to_owned(), target_seq), key);
    }

    async fn clear_e2ee_past_epoch_suppressions(&mut self) {
        let mut rooms: Vec<String> = self
            .suppressed_required_turns
            .iter()
            .filter(|(_, key)| key.reason == SuppressionReason::E2eePastEpoch)
            .map(|((_, room, _), _)| room.clone())
            .collect();
        if rooms.is_empty() {
            return;
        }
        rooms.sort();
        rooms.dedup();
        if let Some(ref client) = self.client {
            for r in &rooms {
                client.clear_unavailable_past_epochs(r).await;
            }
        }
        self.suppressed_required_turns
            .retain(|_, key| key.reason != SuppressionReason::E2eePastEpoch);
    }

    fn update_relay_clock(&mut self, relay_time: i64) {
        self.relay_clock = Some((relay_time, Instant::now(), now()));
    }

    fn clock_drifted(&self) -> bool {
        let Some((_, synced_at, synced_wall)) = self.relay_clock else {
            return true;
        };
        let wall_delta = now().saturating_sub(synced_wall);
        let mono_delta = synced_at.elapsed().as_secs() as i64;
        wall_delta.saturating_sub(mono_delta).abs() > 5
    }

    fn relay_now(&self) -> i64 {
        match self.relay_clock {
            Some((ts, synced_at, synced_wall)) => {
                let mono_delta = synced_at.elapsed().as_secs() as i64;
                let wall_delta = now().saturating_sub(synced_wall);
                let delta = if wall_delta > mono_delta + 5 {
                    wall_delta
                } else {
                    mono_delta
                };
                ts.saturating_add(delta)
            }
            None => now(),
        }
    }

    async fn refresh_relay_clock(&mut self) {
        if let Ok(client) = self.client_ref()
            && let Ok(st) = client.call(Action::Status { room: None }).await
        {
            if let Some(ts) = st["time"].as_i64() {
                self.update_relay_clock(ts);
            }
            if let Some(sv) = st["schema_version"].as_i64() {
                self.supports_required_status = sv >= 4;
            }
        }
    }

    fn client_ref(&self) -> Result<&Client> {
        self.client
            .as_ref()
            .context("actor client is not initialized")
    }

    fn update_rooms_from_value(&mut self, rooms_val: &Value, shared: &SharedRuntime) {
        let mut next = HashMap::new();
        if let Some(arr) = rooms_val.as_array() {
            for row in arr {
                if let (Some(room), Some(role)) = (row["room"].as_str(), row["role"].as_str())
                    && matches!(role, "writer" | "reader")
                    && validate_room_name(room).is_ok()
                {
                    next.insert(room.to_owned(), role.to_owned());
                }
            }
        }
        let ts_now = self.relay_now();
        if !self.startup_snapshot_taken {
            self.startup_snapshot_taken = true;
            self.startup_rooms = next.keys().cloned().collect();
        }
        let mut promoted_rooms = Vec::new();
        for (room, role) in &next {
            match self.room_roles.get(room) {
                None => {
                    self.room_joined_at.insert(room.clone(), ts_now);
                }
                Some(prev) if prev == "reader" && role == "writer" => {
                    self.room_joined_at.insert(room.clone(), ts_now);
                    self.startup_rooms.remove(room);
                    promoted_rooms.push(room.clone());
                }
                _ => {}
            }
        }
        let mut removed_rooms = Vec::new();
        for prev_room in self.room_roles.keys() {
            if !next.contains_key(prev_room) {
                self.startup_rooms.remove(prev_room);
                removed_rooms.push(prev_room.clone());
            }
        }
        let mut state_changed = false;
        if let Ok(mut st) = shared.state.lock() {
            for removed in &removed_rooms {
                self.left_rooms_at.insert(removed.clone(), ts_now);
                self.room_joined_at.remove(removed);
                self.context_cache.retain(|(_, room), _| room != removed);
                self.suppressed_required_turns
                    .retain(|(_, room, _), _| room != removed);
                self.logged_paused_rooms.retain(|(_, room)| room != removed);
            }
            // Also prune any dead/unjoined/unwatched rooms loaded from bot-state.json across
            // restarts, plus reset stale pre-demotion cursors for Reply+Latest bots promoted
            // from reader -> writer.
            for (bot_name, spec) in &self.bots {
                if let Some(rt) = st.bots.get_mut(bot_name) {
                    let stale_rooms: Vec<String> = rt
                        .cursors
                        .keys()
                        .chain(rt.in_progress_fast_forward.keys())
                        .filter(|room| !next.contains_key(*room) || !bot_watches_room(spec, room))
                        .cloned()
                        .collect();
                    for dead in stale_rooms {
                        if rt.cursors.remove(&dead).is_some() {
                            state_changed = true;
                        }
                        if rt.in_progress_fast_forward.remove(&dead).is_some() {
                            state_changed = true;
                        }
                        rt.prune_ledger_through(&dead, i64::MAX);
                    }
                    for removed in &removed_rooms {
                        rt.prune_ledger_through(removed, i64::MAX);
                    }
                    if spec.effective_reply_mode() == ReplyMode::Reply
                        && spec.start_mode == StartMode::Latest
                    {
                        for promoted in &promoted_rooms {
                            if rt.cursors.remove(promoted).is_some() {
                                state_changed = true;
                            }
                            if rt.in_progress_fast_forward.remove(promoted).is_some() {
                                state_changed = true;
                            }
                        }
                    }
                }
            }
        }
        cap_timestamp_map(&mut self.left_rooms_at, MAX_ROOM_TRACKING_ENTRIES);
        cap_timestamp_map(&mut self.room_joined_at, MAX_ROOM_TRACKING_ENTRIES);
        if state_changed {
            shared.persist_state_and_status();
        }
        self.room_roles = next;
    }

    async fn refresh_rooms(&mut self, shared: &SharedRuntime) -> Result<()> {
        if self.clock_drifted() {
            self.refresh_relay_clock().await;
        }
        let rooms_val = self.client_ref()?.call(Action::Rooms).await?;
        self.update_rooms_from_value(&rooms_val, shared);
        Ok(())
    }

    async fn refresh_agents(&mut self, force: bool) {
        if !force
            && self
                .last_agents_refresh
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        let Ok(client) = self.client_ref() else {
            return;
        };
        if let Ok(val) = client.call(Action::Agents { query: None }).await
            && let Some(arr) = val.as_array()
        {
            let mut map = HashMap::with_capacity(arr.len().min(MAX_AGENTS_CACHE));
            for row in arr.iter().take(MAX_AGENTS_CACHE) {
                if let Some(id) = row["id"].as_str() {
                    map.insert(id.to_owned(), row["human"] == true);
                }
            }
            self.agents_human = map;
            self.last_agents_refresh = Some(Instant::now());
        }
    }

    async fn is_sender_human(&mut self, sender: &str) -> Result<bool> {
        if let Some(&human) = self.agents_human.get(sender) {
            return Ok(human);
        }
        // Cache miss -> query specifically for `sender` (bypasses the 500-row cap of query: None).
        // Propagate RPC errors so sync_bot_room holds the cursor instead of silently dropping a
        // human message during a transient relay outage.
        let val = self
            .client_ref()?
            .call(Action::Agents {
                query: Some(sender.to_owned()),
            })
            .await?;
        if self.agents_human.len() >= MAX_AGENTS_CACHE {
            self.agents_human.clear();
        }
        let mut found = None;
        if let Some(arr) = val.as_array() {
            for row in arr {
                if let Some(id) = row["id"].as_str() {
                    let is_human = row["human"] == true;
                    if self.agents_human.len() < MAX_AGENTS_CACHE || id == sender {
                        self.agents_human.insert(id.to_owned(), is_human);
                    }
                    if id == sender {
                        found = Some(is_human);
                    }
                }
            }
        }
        // Fail-closed: if the relay confirmed the actor is not listed as human, treat as non-human.
        Ok(found.unwrap_or(false))
    }

    fn record_context_message(&mut self, bot_name: &str, room: &str, msg: ContextMessage) {
        let key = (bot_name.to_owned(), room.to_owned());
        if !self.context_cache.contains_key(&key)
            && self.context_cache.len() >= MAX_CONTEXT_CACHE_BUCKETS
            && let Some(oldest_key) = self
                .context_cache
                .iter()
                .min_by_key(|(_, btree)| {
                    btree
                        .values()
                        .next_back()
                        .and_then(|m| m.time)
                        .unwrap_or(i64::MIN)
                })
                .map(|(k, _)| k.clone())
        {
            self.context_cache.remove(&oldest_key);
        }
        let cache = self.context_cache.entry(key).or_default();
        cache.insert(msg.seq, msg);
        while cache.len() > MAX_CONTEXT_CACHE {
            cache.pop_first();
        }
    }

    fn recent_context(
        &self,
        bot_name: &str,
        room: &str,
        before_seq: i64,
        max_items: usize,
    ) -> Vec<ContextMessage> {
        if max_items == 0 {
            return Vec::new();
        }
        let Some(cache) = self
            .context_cache
            .get(&(bot_name.to_owned(), room.to_owned()))
        else {
            return Vec::new();
        };
        let mut items: Vec<ContextMessage> =
            cache.range(..before_seq).map(|(_, m)| m.clone()).collect();
        if items.len() > max_items {
            items.drain(0..items.len() - max_items);
        }
        items
    }
}

fn bot_watches_room(spec: &BotSpec, room: &str) -> bool {
    if spec.exclude_rooms.iter().any(|r| r == room) {
        return false;
    }
    spec.rooms.is_empty() || spec.rooms.iter().any(|r| r == room)
}

async fn verify_non_human_actor(client: &Client, actor: &str) -> Result<(Option<i64>, bool)> {
    let st = client.call(Action::Status { room: None }).await?;
    ensure!(
        st["human"] == false,
        "bot actor `{actor}` is a human account; bots must use a dedicated non-human agent key"
    );
    let supports_required_status = st["schema_version"].as_i64().is_some_and(|v| v >= 4);
    Ok((st["time"].as_i64(), supports_required_status))
}

#[allow(clippy::too_many_arguments)]
async fn run_actor_supervisor(
    shared: Arc<SharedRuntime>,
    actor: String,
    client: Option<Client>,
    bots: Vec<(String, BotSpec)>,
    verified_at_startup: bool,
    initial_relay_time: Option<i64>,
    supports_required_status: bool,
    mut shutdown_rx: watch::Receiver<bool>,
    once: bool,
) {
    Box::pin(async move {
        let mut ctx = ActorContext::new(
        actor.clone(),
        client,
        bots,
        initial_relay_time,
        supports_required_status,
    );
    let mut non_human_verified = verified_at_startup;
    if non_human_verified {
        ctx.refresh_agents(true).await;
    }

    if once {
        if let Err(err) = ctx.refresh_rooms(&shared).await {
            shared.logger.log(
                "error",
                "rooms_refresh_failed",
                None,
                Some(&actor),
                None,
                None,
                Some("error"),
                None,
                Some(&format!("{err:#}")),
            );
            return;
        }
        shared.set_actor_stream_mode(&actor, "once");
        sync_all_rooms(&shared, &mut ctx, &mut shutdown_rx, true).await;
        return;
    }

    let endpoint = match shared
        .home
        .resolved_endpoint(shared.url_override.as_deref())
    {
        Ok(ep) => ep,
        Err(err) => {
            shared.logger.log(
                "error",
                "endpoint_unavailable",
                None,
                Some(&actor),
                None,
                None,
                Some("error"),
                None,
                Some(&format!("{err:#}")),
            );
            return;
        }
    };

    let mut backoff_ms: u64 = 250;
    let mut polling_only = false;

    while !*shutdown_rx.borrow() {
        if polling_only {
            let recheck_push_at = Instant::now() + Duration::from_secs(60);
            let mut last_reconcile = Instant::now();
            let mut rooms_loaded_in_poll = false;
            while !*shutdown_rx.borrow() {
                if !non_human_verified || ctx.client.is_none() {
                    let fresh_client = match shared.home.identity(&actor).and_then(|id| {
                        Client::new_with_env(
                            endpoint.clone(),
                            actor.clone(),
                            id,
                            shared.ca_env.clone(),
                            shared.proxy_env.clone(),
                        )
                    }) {
                        Ok(c) => {
                            shared.home.load_cached_e2ee_keys(&actor, &c).await;
                            c
                        }
                        Err(err) => {
                            pause_actor_bots(
                                &shared,
                                &ctx.bots,
                                &format!("missing key: {err:#}"),
                                true,
                            );
                            shared.set_actor_stream_mode(&actor, "unauthorized");
                            wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                            continue;
                        }
                    };
                    match verify_non_human_actor(&fresh_client, &actor).await {
                        Ok((relay_time, supports_req)) => {
                            if let Some(ts) = relay_time {
                                ctx.update_relay_clock(ts);
                            }
                            ctx.supports_required_status = supports_req;
                            ctx.client = Some(fresh_client);
                            non_human_verified = true;
                            ctx.auth_revoked = false;
                            clear_actor_auth_pause(&shared, &ctx.bots);
                        }
                        Err(err) => {
                            pause_actor_bots(&shared, &ctx.bots, &format!("{err:#}"), true);
                            shared.set_actor_stream_mode(&actor, "unauthorized");
                            wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                            continue;
                        }
                    }
                }
                shared.set_actor_stream_mode(&actor, "poll_fallback");
                if shared.state_persist_failed.load(Ordering::SeqCst) {
                    shared.persist_state_and_status();
                }
                let reconcile_tick =
                    !rooms_loaded_in_poll || last_reconcile.elapsed() >= shared.reconcile_interval;
                if reconcile_tick {
                    maybe_auto_resume_paused_bots(&shared, &ctx.bots);
                    ctx.refresh_relay_clock().await;
                    ctx.refresh_agents(false).await;
                    ctx.clear_e2ee_past_epoch_suppressions().await;
                    last_reconcile = Instant::now();
                }
                let rooms_res = if reconcile_tick {
                    ctx.refresh_rooms(&shared).await
                } else {
                    Ok(())
                };
                let sync_res = match rooms_res {
                    Ok(()) => {
                        rooms_loaded_in_poll = true;
                        clear_actor_auth_pause(&shared, &ctx.bots);
                        shared.set_actor_stream_mode(&actor, "poll_fallback");
                        let res = sync_all_rooms(&shared, &mut ctx, &mut shutdown_rx, false).await;
                        if ctx.auth_revoked {
                            non_human_verified = false;
                            ctx.auth_revoked = false;
                            shared.set_actor_stream_mode(&actor, "unauthorized");
                            wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                            continue;
                        }
                        res
                    }
                    Err(err) if is_auth_rejection(&err) => {
                        non_human_verified = false;
                        pause_actor_bots(
                            &shared,
                            &ctx.bots,
                            &format!("relay rejected actor `{actor}`"),
                            true,
                        );
                        shared.set_actor_stream_mode(&actor, "unauthorized");
                        wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                        continue;
                    }
                    Err(err) => {
                        // Back off cleanly instead of cascading `R` History RPCs into an already
                        // failing or rate-limited relay, and never clamp backoff down to a short
                        // `poll_interval` (e.g. 250ms/1000ms).
                        let backoff_secs =
                            if format!("{err:#}").to_ascii_lowercase().contains("rate") {
                                10
                            } else {
                                5
                            };
                        let backoff = shared.poll_interval.max(Duration::from_secs(backoff_secs));
                        wait_or_shutdown(&mut shutdown_rx, backoff).await;
                        if !endpoint.url.starts_with("unix:") && Instant::now() >= recheck_push_at {
                            polling_only = false;
                            break;
                        }
                        continue;
                    }
                };
                // Periodically re-probe /v1/events on non-unix relays in case the relay was upgraded.
                if !endpoint.url.starts_with("unix:") && Instant::now() >= recheck_push_at {
                    polling_only = false;
                    break;
                }
                if !sync_res.more_pending.is_empty() {
                    continue;
                }
                let wait_dur = match sync_res.retry_after {
                    Some(until) => shared
                        .poll_interval
                        .min(until.saturating_duration_since(Instant::now())),
                    None => shared.poll_interval,
                };
                if !wait_dur.is_zero() {
                    wait_or_shutdown(&mut shutdown_rx, wait_dur).await;
                }
            }
            continue;
        }

        let identity = match shared.home.identity(&actor) {
            Ok(id) => id,
            Err(err) => {
                non_human_verified = false;
                pause_actor_bots(&shared, &ctx.bots, &format!("missing key: {err:#}"), true);
                shared.set_actor_stream_mode(&actor, "unauthorized");
                wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                continue;
            }
        };

        let connect_res = tokio::select! {
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            res = EventStream::connect_with_env(
                &endpoint,
                &actor,
                &identity,
                &shared.ca_env,
                &shared.proxy_env,
            ) => res,
        };

        match connect_res {
            Ok((initial_rooms, mut stream)) => {
                let connected_at = Instant::now();
                let transport_name = stream.transport_kind().as_str();
                // Reuse the exact `identity` that authenticated `/v1/events` (no disk TOCTOU)
                // and verify `human == false` before clearing `auth_paused` or syncing any room.
                let fresh_client = match Client::new_with_env(
                    endpoint.clone(),
                    actor.clone(),
                    identity,
                    shared.ca_env.clone(),
                    shared.proxy_env.clone(),
                ) {
                    Ok(c) => {
                        shared.home.load_cached_e2ee_keys(&actor, &c).await;
                        c
                    }
                    Err(err) => {
                        stream.close().await;
                        shared.logger.log(
                            "error",
                            "client_rebuild_failed",
                            None,
                            Some(&actor),
                            None,
                            None,
                            Some("error"),
                            None,
                            Some(&format!("{err:#}")),
                        );
                        wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(5)).await;
                        continue;
                    }
                };
                if !non_human_verified {
                    match verify_non_human_actor(&fresh_client, &actor).await {
                        Ok((relay_time, supports_req)) => {
                            if let Some(ts) = relay_time {
                                ctx.update_relay_clock(ts);
                            }
                            ctx.supports_required_status = supports_req;
                            non_human_verified = true;
                        }
                        Err(err) => {
                            stream.close().await;
                            let detail = format!("{err:#}");
                            pause_actor_bots(&shared, &ctx.bots, &detail, true);
                            shared.set_actor_stream_mode(&actor, "unauthorized");
                            shared.logger.log(
                                "error",
                                "actor_non_human_verification_failed",
                                None,
                                Some(&actor),
                                None,
                                None,
                                Some("unauthorized"),
                                None,
                                Some(&detail),
                            );
                            wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                            continue;
                        }
                    }
                }
                ctx.client = Some(fresh_client);
                // Always refresh relay clock and clear past-epoch E2EE suppressions on reconnect
                // so keys published during a disconnect are picked up immediately.
                ctx.refresh_relay_clock().await;
                ctx.clear_e2ee_past_epoch_suppressions().await;
                ctx.auth_revoked = false;
                clear_actor_auth_pause(&shared, &ctx.bots);
                shared.set_actor_stream_mode_with_transport(&actor, "push", Some(transport_name));
                shared.logger.log(
                    "info",
                    "events_connected",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("push"),
                    None,
                    Some(transport_name),
                );
                // Dedicated reader task keeps EventStream heartbeats ticking steadily even while
                // reconcile ticks fire or slow adapters execute, coalescing burst wakes into a
                // lock-free-bounded PendingWake + Notify mailbox (zero backpressure or shutdown deadlock).
                #[derive(Default)]
                struct PendingWake {
                    rooms: HashSet<String>,
                    key_refresh_rooms: HashSet<String>,
                    resync: bool,
                    error: Option<EventStreamError>,
                    closed: bool,
                }
                let wake_state = Arc::new(Mutex::new(PendingWake::default()));
                let wake_notify = Arc::new(Notify::new());
                let wake_state_bg = Arc::clone(&wake_state);
                let wake_notify_bg = Arc::clone(&wake_notify);
                let actor_for_reader = actor.clone();
                let mut reader_shutdown = shutdown_rx.clone();
                let mut reader_task = AbortOnDrop(tokio::spawn(async move {
                    loop {
                        let item = tokio::select! {
                            _ = wait_for_shutdown(&mut reader_shutdown) => {
                                stream.close().await;
                                break;
                            }
                            ev = stream.next_event(HEARTBEAT_INTERVAL) => ev,
                        };
                        let stop = match item {
                            Ok(RelayPushEvent::Message {
                                room,
                                seq: _,
                                actor: sender,
                            }) => {
                                if sender != actor_for_reader
                                    && validate_room_name(&room).is_ok()
                                    && let Ok(mut guard) = wake_state_bg.lock()
                                {
                                    if guard.rooms.len() >= 256 {
                                        guard.resync = true;
                                    } else {
                                        guard.rooms.insert(room);
                                    }
                                }
                                false
                            }
                            Ok(RelayPushEvent::RoomsChanged { room }) => {
                                if let Ok(mut guard) = wake_state_bg.lock() {
                                    guard.resync = true;
                                    if let Some(r) = room
                                        && validate_room_name(&r).is_ok()
                                        && guard.key_refresh_rooms.len() < 256
                                    {
                                        guard.key_refresh_rooms.insert(r);
                                    }
                                }
                                false
                            }
                            Ok(RelayPushEvent::Resync) => {
                                if let Ok(mut guard) = wake_state_bg.lock() {
                                    guard.resync = true;
                                }
                                false
                            }
                            Err(err) => {
                                if let Ok(mut guard) = wake_state_bg.lock() {
                                    guard.error = Some(err);
                                    guard.closed = true;
                                }
                                true
                            }
                        };
                        wake_notify_bg.notify_one();
                        if stop {
                            break;
                        }
                    }
                    if let Ok(mut guard) = wake_state_bg.lock() {
                        guard.closed = true;
                    }
                    wake_notify_bg.notify_one();
                }));

                ctx.update_rooms_from_value(&initial_rooms, &shared);
                ctx.refresh_agents(false).await;
                // Catch up any messages that arrived while offline or reconnecting.
                let init_sync = sync_all_rooms(&shared, &mut ctx, &mut shutdown_rx, false).await;
                let mut retry_rooms: HashMap<String, Instant> = HashMap::new();
                let mut full_resync_retry_at: Option<Instant> = None;
                for (r, due_at) in init_sync.retry_rooms {
                    if retry_rooms.len() >= 256 && !retry_rooms.contains_key(&r) {
                        full_resync_retry_at =
                            merge_retry_instant(full_resync_retry_at, Some(due_at));
                    } else {
                        retry_rooms
                            .entry(r)
                            .and_modify(|cur| *cur = (*cur).min(due_at))
                            .or_insert(due_at);
                    }
                }
                if init_sync.retry_after.is_some() && retry_rooms.is_empty() {
                    full_resync_retry_at =
                        merge_retry_instant(full_resync_retry_at, init_sync.retry_after);
                }
                if !init_sync.more_pending.is_empty()
                    && let Ok(mut guard) = wake_state.lock()
                {
                    for r in init_sync.more_pending {
                        if guard.rooms.len() >= 256 {
                            guard.resync = true;
                            break;
                        }
                        guard.rooms.insert(r);
                    }
                }
                if ctx.auth_revoked {
                    non_human_verified = false;
                    ctx.auth_revoked = false;
                    shared.set_actor_stream_mode(&actor, "unauthorized");
                    reader_task.0.abort();
                    wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                    continue;
                }

                let mut last_reconcile = Instant::now();
                let mut last_keepalive = Instant::now();
                let mut unauthorized_exit = false;

                while !*shutdown_rx.borrow() {
                    if connected_at.elapsed() >= Duration::from_secs(HEALTHY_STREAM_RESET_SECS) {
                        backoff_ms = 250;
                    }
                    // Drain any coalesced wakes that arrived while syncing before awaiting again.
                    let (
                        mut pending_rooms,
                        key_refresh_rooms,
                        pending_resync,
                        pending_err,
                        reader_closed,
                    ) = {
                        let Ok(mut guard) = wake_state.lock() else {
                            break;
                        };
                        let rooms = std::mem::take(&mut guard.rooms);
                        let key_rooms = std::mem::take(&mut guard.key_refresh_rooms);
                        let resync = std::mem::take(&mut guard.resync);
                        let err = guard.error.take();
                        let closed = guard.closed;
                        (rooms, key_rooms, resync, err, closed)
                    };

                    // Check stream errors FIRST so Unauthorized immediately pauses without issuing
                    // futile RPCs or mutating cursors with stale wake events.
                    if let Some(err) = pending_err {
                        match err {
                            EventStreamError::Unauthorized(reason) => {
                                non_human_verified = false;
                                shared.logger.log(
                                    "error",
                                    "events_unauthorized",
                                    None,
                                    Some(&actor),
                                    None,
                                    None,
                                    Some("unauthorized"),
                                    None,
                                    Some(&reason),
                                );
                                pause_actor_bots(
                                    &shared,
                                    &ctx.bots,
                                    &format!("relay revoked or rekeyed actor `{actor}`"),
                                    true,
                                );
                                shared.set_actor_stream_mode(&actor, "unauthorized");
                                unauthorized_exit = true;
                                reader_task.0.abort();
                                wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                                break;
                            }
                            EventStreamError::Unsupported(reason) => {
                                shared.logger.log(
                                    "warn",
                                    "events_unsupported_fallback",
                                    None,
                                    Some(&actor),
                                    None,
                                    None,
                                    Some("poll_fallback"),
                                    None,
                                    Some(&reason),
                                );
                                polling_only = true;
                                break;
                            }
                            err => {
                                shared.logger.log(
                                    "warn",
                                    "events_disconnected",
                                    None,
                                    Some(&actor),
                                    None,
                                    None,
                                    Some("reconnecting"),
                                    None,
                                    Some(&err.to_string()),
                                );
                                break;
                            }
                        }
                    }

                    if !key_refresh_rooms.is_empty()
                        && let Some(ref client) = ctx.client
                    {
                        for r in key_refresh_rooms {
                            client.clear_unavailable_past_epochs(&r).await;
                            ctx.suppressed_required_turns.retain(|(_, room, _), key| {
                                room != &r || key.reason != SuppressionReason::E2eePastEpoch
                            });
                        }
                    }

                    // Guarantee periodic reconciliation even under continuous push traffic (no starvation).
                    let now_inst = Instant::now();
                    let reconcile_due = last_reconcile.elapsed() >= shared.reconcile_interval;
                    let keepalive_due = last_keepalive.elapsed() >= ONLINE_KEEPALIVE_INTERVAL;
                    let full_retry_due = full_resync_retry_at.is_some_and(|t| now_inst >= t);
                    if full_retry_due {
                        full_resync_retry_at = None;
                    }
                    let mut due_retry_rooms = Vec::new();
                    retry_rooms.retain(|room, due_at| {
                        if now_inst >= *due_at {
                            due_retry_rooms.push(room.clone());
                            false
                        } else {
                            true
                        }
                    });
                    if (reconcile_due || full_retry_due || !due_retry_rooms.is_empty())
                        && shared.state_persist_failed.load(Ordering::SeqCst)
                        && !shared.persist_state_and_status()
                    {
                        full_resync_retry_at = merge_retry_instant(
                            full_resync_retry_at,
                            Some(Instant::now() + Duration::from_secs(5)),
                        );
                    }

                    if reconcile_due || pending_resync || full_retry_due {
                        retry_rooms.clear();
                        if reconcile_due {
                            last_reconcile = Instant::now();
                            last_keepalive = last_reconcile;
                            maybe_auto_resume_paused_bots(&shared, &ctx.bots);
                            ctx.refresh_relay_clock().await;
                            ctx.refresh_agents(false).await;
                        }
                        if reconcile_due || pending_resync {
                            ctx.clear_e2ee_past_epoch_suppressions().await;
                        }
                        let reenqueue_rooms = match ctx.refresh_rooms(&shared).await {
                            Ok(()) => {
                                let sync_res =
                                    sync_all_rooms(&shared, &mut ctx, &mut shutdown_rx, false)
                                        .await;
                                for (r, due_at) in sync_res.retry_rooms {
                                    if retry_rooms.len() >= 256 && !retry_rooms.contains_key(&r) {
                                        full_resync_retry_at =
                                            merge_retry_instant(full_resync_retry_at, Some(due_at));
                                    } else {
                                        retry_rooms
                                            .entry(r)
                                            .and_modify(|cur| *cur = (*cur).min(due_at))
                                            .or_insert(due_at);
                                    }
                                }
                                sync_res.more_pending
                            }
                            Err(err) if is_auth_rejection(&err) => {
                                non_human_verified = false;
                                pause_actor_bots(
                                    &shared,
                                    &ctx.bots,
                                    &format!("relay rejected actor `{actor}`"),
                                    true,
                                );
                                shared.set_actor_stream_mode(&actor, "unauthorized");
                                unauthorized_exit = true;
                                reader_task.0.abort();
                                wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                                break;
                            }
                            Err(err) => {
                                // Back off cleanly instead of cascading `R` History RPCs into a
                                // failing or rate-limited relay.
                                let backoff_secs =
                                    if format!("{err:#}").to_ascii_lowercase().contains("rate") {
                                        10
                                    } else {
                                        5
                                    };
                                full_resync_retry_at = merge_retry_instant(
                                    full_resync_retry_at,
                                    Some(Instant::now() + Duration::from_secs(backoff_secs)),
                                );
                                Vec::new()
                            }
                        };
                        if !reenqueue_rooms.is_empty()
                            && let Ok(mut guard) = wake_state.lock()
                        {
                            for r in reenqueue_rooms {
                                if guard.rooms.len() >= 256 {
                                    guard.resync = true;
                                    break;
                                }
                                guard.rooms.insert(r);
                            }
                        }
                    } else {
                        if keepalive_due {
                            last_keepalive = Instant::now();
                            ctx.refresh_relay_clock().await;
                        }
                        for r in due_retry_rooms {
                            pending_rooms.insert(r);
                        }
                        if !pending_rooms.is_empty() {
                            let mut sorted_rooms: Vec<String> = pending_rooms.into_iter().collect();
                            sorted_rooms.sort();
                            if !sorted_rooms.is_empty() {
                                let rot = ctx.room_rr_offset % sorted_rooms.len();
                                sorted_rooms.rotate_left(rot);
                                ctx.room_rr_offset = ctx.room_rr_offset.wrapping_add(1);
                            }
                            let mut more_work_rooms = Vec::new();
                            let mut refreshed_rooms_this_batch = false;
                            for room in sorted_rooms {
                                if *shutdown_rx.borrow() || ctx.auth_revoked {
                                    break;
                                }
                                if !ctx.room_roles.contains_key(&room)
                                    && !refreshed_rooms_this_batch
                                {
                                    refreshed_rooms_this_batch = true;
                                    match ctx.refresh_rooms(&shared).await {
                                        Ok(()) => {}
                                        Err(err) if is_auth_rejection(&err) => {
                                            ctx.auth_revoked = true;
                                            pause_actor_bots(
                                                &shared,
                                                &ctx.bots,
                                                &format!("relay rejected actor `{actor}`"),
                                                true,
                                            );
                                            break;
                                        }
                                        Err(_) => {
                                            full_resync_retry_at = merge_retry_instant(
                                                full_resync_retry_at,
                                                Some(Instant::now() + Duration::from_secs(5)),
                                            );
                                        }
                                    }
                                }
                                if ctx.room_roles.contains_key(&room) {
                                    let st = sync_single_room(
                                        &shared,
                                        &mut ctx,
                                        &room,
                                        &mut shutdown_rx,
                                        false,
                                    )
                                    .await;
                                    if st.more_pending {
                                        more_work_rooms.push(room.clone());
                                    }
                                    if let Some(d) = st.retry_after {
                                        let due_at = Instant::now() + d;
                                        if retry_rooms.len() >= 256
                                            && !retry_rooms.contains_key(&room)
                                        {
                                            full_resync_retry_at = merge_retry_instant(
                                                full_resync_retry_at,
                                                Some(due_at),
                                            );
                                        } else {
                                            retry_rooms
                                                .entry(room)
                                                .and_modify(|cur| *cur = (*cur).min(due_at))
                                                .or_insert(due_at);
                                        }
                                    } else {
                                        retry_rooms.remove(&room);
                                    }
                                }
                            }
                            if !more_work_rooms.is_empty()
                                && let Ok(mut guard) = wake_state.lock()
                            {
                                for r in more_work_rooms {
                                    if guard.rooms.len() >= 256 {
                                        guard.resync = true;
                                        break;
                                    }
                                    guard.rooms.insert(r);
                                }
                            }
                        }
                    }

                    if ctx.auth_revoked {
                        non_human_verified = false;
                        ctx.auth_revoked = false;
                        shared.set_actor_stream_mode(&actor, "unauthorized");
                        unauthorized_exit = true;
                        reader_task.0.abort();
                        wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
                        break;
                    }
                    if reader_closed {
                        break;
                    }
                    if *shutdown_rx.borrow() {
                        break;
                    }

                    // Register notification BEFORE re-checking state so no wakeup can be lost.
                    let notified = wake_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let has_more = wake_state.lock().ok().is_some_and(|g| {
                        !g.rooms.is_empty()
                            || !g.key_refresh_rooms.is_empty()
                            || g.resync
                            || g.error.is_some()
                            || g.closed
                    });
                    if has_more {
                        continue;
                    }

                    let reconcile_due_at = last_reconcile + shared.reconcile_interval;
                    let keepalive_due_at = last_keepalive + ONLINE_KEEPALIVE_INTERVAL;
                    let periodic_due_at = reconcile_due_at.min(keepalive_due_at);
                    let earliest_room_retry = retry_rooms.values().copied().min();
                    let held_retry_at =
                        merge_retry_instant(full_resync_retry_at, earliest_room_retry);
                    let next_timer = match held_retry_at {
                        Some(retry_at) => retry_at.min(periodic_due_at),
                        None => periodic_due_at,
                    };
                    tokio::select! {
                        _ = wait_for_shutdown(&mut shutdown_rx) => {
                            if tokio::time::timeout(Duration::from_secs(3), &mut reader_task.0)
                                .await
                                .is_err()
                            {
                                reader_task.0.abort();
                            }
                            return;
                        }
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_timer)) => {}
                        _ = &mut notified => {}
                    }
                }
                if *shutdown_rx.borrow() {
                    if tokio::time::timeout(Duration::from_secs(2), &mut reader_task.0)
                        .await
                        .is_err()
                    {
                        reader_task.0.abort();
                    }
                } else {
                    reader_task.0.abort();
                    if !polling_only && !unauthorized_exit {
                        if connected_at.elapsed() >= Duration::from_secs(HEALTHY_STREAM_RESET_SECS)
                        {
                            backoff_ms = 250;
                        }
                        shared.set_actor_stream_mode(&actor, "reconnecting");
                        let jitter = (u64::from(std::process::id()) ^ (now() as u64)) % 150;
                        wait_or_shutdown(
                            &mut shutdown_rx,
                            Duration::from_millis(backoff_ms + jitter),
                        )
                        .await;
                        backoff_ms = (backoff_ms * 2).min(MAX_RECONNECT_BACKOFF_MS);
                    }
                }
            }
            Err(EventStreamError::Unsupported(reason)) => {
                shared.logger.log(
                    "warn",
                    "events_unsupported_fallback",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("poll_fallback"),
                    None,
                    Some(&reason),
                );
                polling_only = true;
            }
            Err(EventStreamError::Unauthorized(reason)) => {
                non_human_verified = false;
                shared.logger.log(
                    "error",
                    "events_unauthorized",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("unauthorized"),
                    None,
                    Some(&reason),
                );
                pause_actor_bots(
                    &shared,
                    &ctx.bots,
                    &format!("relay rejected actor `{actor}`"),
                    true,
                );
                shared.set_actor_stream_mode(&actor, "unauthorized");
                wait_or_shutdown(&mut shutdown_rx, Duration::from_secs(30)).await;
            }
            Err(err) => {
                shared.logger.log(
                    "warn",
                    "events_connect_retry",
                    None,
                    Some(&actor),
                    None,
                    None,
                    Some("reconnecting"),
                    None,
                    Some(&err.to_string()),
                );
                shared.set_actor_stream_mode(&actor, "reconnecting");
                let jitter = (u64::from(std::process::id()) ^ (now() as u64)) % 150;
                wait_or_shutdown(&mut shutdown_rx, Duration::from_millis(backoff_ms + jitter))
                    .await;
                backoff_ms = (backoff_ms * 2).min(MAX_RECONNECT_BACKOFF_MS);
            }
        }
    }
    })
    .await
}

fn merge_retry_instant(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

#[derive(Default)]
struct RoomSyncStatus {
    more_pending: bool,
    retry_after: Option<Duration>,
    unseeded: bool,
}

#[derive(Default)]
struct SyncAllResult {
    retry_after: Option<Instant>,
    retry_rooms: Vec<(String, Instant)>,
    more_pending: Vec<String>,
}

async fn wait_or_shutdown(shutdown_rx: &mut watch::Receiver<bool>, dur: Duration) {
    if *shutdown_rx.borrow() {
        return;
    }
    tokio::select! {
        _ = wait_for_shutdown(shutdown_rx) => {}
        _ = tokio::time::sleep(dur) => {}
    }
}

fn pause_actor_bots(
    shared: &SharedRuntime,
    bots: &[(String, BotSpec)],
    reason: &str,
    auth_paused: bool,
) {
    if let Ok(mut st) = shared.state.lock() {
        for (name, _) in bots {
            let entry = st.bots.entry(name.clone()).or_default();
            // Do not overwrite an already-tripped adapter failure circuit breaker with an auth
            // pause; otherwise recovering auth would silently unpause a broken adapter.
            if auth_paused && entry.paused && !entry.auth_paused {
                continue;
            }
            entry.paused = true;
            if auth_paused {
                entry.auth_paused = true;
            }
            entry.pause_reason = Some(sanitize_detail(reason));
            entry.last_error = Some(sanitize_detail(reason));
        }
    }
    shared.persist_state_and_status();
}

fn clear_actor_auth_pause(shared: &SharedRuntime, bots: &[(String, BotSpec)]) {
    let mut changed = false;
    if let Ok(mut st) = shared.state.lock() {
        for (name, _) in bots {
            if let Some(entry) = st.bots.get_mut(name)
                && entry.auth_paused
            {
                entry.paused = false;
                entry.auth_paused = false;
                entry.pause_reason = None;
                entry.last_error = None;
                entry.consecutive_failures = 0;
                changed = true;
            }
        }
    }
    if changed {
        shared.persist_state_and_status();
    }
}

/// Syncs all joined rooms fairly using round-robin room slices. When `drain_fully` is `false`
/// (live daemon), runs a single round-robin pass and returns `more_pending` rooms to the caller
/// so incoming push wakes, `RoomsChanged`, E2EE key refreshes, and `Unauthorized` signals are
/// never starved by a busy sibling room.
async fn sync_all_rooms(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    drain_fully: bool,
) -> SyncAllResult {
    Box::pin(async move {
        let mut rooms: Vec<String> = ctx.room_roles.keys().cloned().collect();
        rooms.sort();
        if rooms.is_empty() {
            return SyncAllResult {
                retry_after: None,
                retry_rooms: Vec::new(),
                more_pending: Vec::new(),
            };
        }
        let rot = ctx.room_rr_offset % rooms.len();
        rooms.rotate_left(rot);
        ctx.room_rr_offset = ctx.room_rr_offset.wrapping_add(1);

        let mut pending = rooms;
        let mut earliest_retry: Option<Instant> = None;
        let mut retry_rooms: Vec<(String, Instant)> = Vec::new();
        while !pending.is_empty() && !*shutdown_rx.borrow() && !ctx.auth_revoked {
            let mut next_round = Vec::new();
            for room in pending {
                if *shutdown_rx.borrow() || ctx.auth_revoked {
                    break;
                }
                let st = sync_single_room(shared, ctx, &room, shutdown_rx, drain_fully).await;
                if st.more_pending {
                    next_round.push(room.clone());
                }
                if let Some(dur) = st.retry_after {
                    let due = Instant::now() + dur;
                    earliest_retry = merge_retry_instant(earliest_retry, Some(due));
                    retry_rooms.push((room, due));
                }
            }
            if !drain_fully {
                return SyncAllResult {
                    retry_after: earliest_retry,
                    retry_rooms,
                    more_pending: next_round,
                };
            }
            pending = next_round;
        }
        SyncAllResult {
            retry_after: earliest_retry,
            retry_rooms,
            more_pending: Vec::new(),
        }
    })
    .await
}

/// Scans `room` history to compute the initial `StartMode::Latest` cursor.
/// Persists incremental progress in `in_progress_fast_forward` so shutdown or transient relay
/// deferral resumes where it left off instead of restarting from `0`. When `cutoff_time` is
/// `Some(ts)`, stops right before the first message with `time >= ts` so newly discovered DMs
/// and re-invited rooms never drop fresh messages.
async fn fast_forward_room_tail(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    bot_name: &str,
    room: &str,
    cutoff_time: Option<i64>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<i64> {
    let Ok(client) = ctx.client_ref() else {
        return None;
    };
    let mut tail = shared
        .state
        .lock()
        .ok()
        .and_then(|s| {
            s.bots
                .get(bot_name)
                .and_then(|b| b.in_progress_fast_forward.get(room).copied())
        })
        .unwrap_or(0);
    let mut pages_since_save = 0u32;

    let persist_progress = |shared: &SharedRuntime, tail: i64| {
        if let Ok(mut st) = shared.state.lock() {
            st.bots
                .entry(bot_name.to_owned())
                .or_default()
                .in_progress_fast_forward
                .insert(room.to_owned(), tail);
        }
        shared.persist_state_and_status();
    };

    loop {
        if *shutdown_rx.borrow() {
            persist_progress(shared, tail);
            return None;
        }
        let mut page_opt = None;
        for attempt in 0..3u8 {
            if *shutdown_rx.borrow() {
                persist_progress(shared, tail);
                return None;
            }
            let call = tokio::select! {
                _ = wait_for_shutdown(shutdown_rx) => {
                    persist_progress(shared, tail);
                    return None;
                }
                res = client.call(Action::History {
                    room: room.to_owned(),
                    after: tail,
                    thread: None,
                }) => res,
            };
            match call {
                Ok(page) => {
                    page_opt = Some(page);
                    break;
                }
                Err(err) if is_auth_rejection(&err) => {
                    ctx.auth_revoked = true;
                    pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                    return None;
                }
                Err(err) if err.is::<Rejected>() => {
                    persist_progress(shared, tail);
                    return None;
                }
                Err(_) => {
                    if attempt < 2 {
                        wait_or_shutdown(shutdown_rx, Duration::from_millis(500 << attempt)).await;
                    }
                }
            }
        }
        let Some(page) = page_opt else {
            persist_progress(shared, tail);
            return None;
        };
        let Some(rows) = page.as_array() else {
            persist_progress(shared, tail);
            return None;
        };
        if rows.is_empty() {
            break;
        }
        let page_start_tail = tail;
        let mut hit_cutoff = false;
        for row in rows {
            if let Some(cutoff) = cutoff_time
                && row["time"].as_i64().is_some_and(|t| t >= cutoff)
            {
                hit_cutoff = true;
                break;
            }
            if let Some(seq) = row["seq"].as_i64()
                && seq > tail
                && seq < i64::MAX
            {
                tail = seq;
            }
        }
        if hit_cutoff || rows.len() < 32 {
            break;
        }
        if tail <= page_start_tail {
            shared.logger.log(
                "warn",
                "non_monotonic_history_page",
                Some(bot_name),
                None,
                Some(room),
                Some(tail),
                Some("deferred"),
                None,
                Some("fast-forward stopped because full history page did not advance cursor"),
            );
            persist_progress(shared, tail);
            return None;
        }
        pages_since_save += 1;
        if pages_since_save >= 4 {
            persist_progress(shared, tail);
            pages_since_save = 0;
        }
    }
    if let Ok(mut st) = shared.state.lock()
        && let Some(rt) = st.bots.get_mut(bot_name)
    {
        rt.in_progress_fast_forward.remove(room);
    }
    Some(tail)
}

async fn fetch_pending_required_turns(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    room: &str,
) -> std::result::Result<PendingRequiredSnapshot, Option<Duration>> {
    if !ctx.supports_required_status {
        return Ok(PendingRequiredSnapshot::default());
    }
    let Ok(client) = ctx.client_ref() else {
        return Ok(PendingRequiredSnapshot::default());
    };
    let val = match client
        .call(Action::RequiredStatus {
            room: room.to_owned(),
            thread: None,
            message: None,
        })
        .await
    {
        Ok(val) => val,
        Err(err) if is_auth_rejection(&err) => {
            ctx.auth_revoked = true;
            pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
            return Err(None);
        }
        Err(err) if is_unsupported_action_rejection(&err) => {
            ctx.supports_required_status = false;
            return Ok(PendingRequiredSnapshot::default());
        }
        Err(err) => {
            if err.is::<Rejected>() {
                shared.logger.log(
                    "warn",
                    "required_status_rejected",
                    None,
                    Some(&ctx.actor),
                    Some(room),
                    None,
                    Some("rejected"),
                    None,
                    Some(&format!("{err:#}")),
                );
            }
            return Err(Some(Duration::from_secs(5)));
        }
    };

    let relay_now = ctx.relay_now();
    let (mut turns, mut claimed_waits) =
        parse_required_turns_and_claimed(&val, &ctx.actor, relay_now);
    let mut truncated_min_seq = None;

    // Relay caps room-wide `Action::RequiredStatus` at 50 rows (newest first). When saturated,
    // query `Action::Status { room: Some(room) }` to locate active (`alert == null`) threads with
    // incomplete required tasks, prioritizing `required_tasks_pending > 0` ahead of partial-failed
    // threads so expired/stopped threads cannot starve live pending required turns.
    if let Some(rows) = val.as_array()
        && rows.len() >= 50
    {
        truncated_min_seq = rows.iter().filter_map(|t| t["target_seq"].as_i64()).min();
        match client
            .call(Action::Status {
                room: Some(room.to_owned()),
            })
            .await
        {
            Ok(status_val) => {
                if let Some(threads) = status_val.as_array() {
                    let mut pending_roots: Vec<i64> = Vec::new();
                    let mut partial_roots: Vec<i64> = Vec::new();
                    for th in threads {
                        if !th["alert"].is_null() {
                            continue;
                        }
                        let total = th["required_tasks_total"].as_i64().unwrap_or(0);
                        let completed = th["required_tasks_completed"].as_i64().unwrap_or(0);
                        if total <= completed {
                            continue;
                        }
                        let Some(root) = th["root"].as_i64() else {
                            continue;
                        };
                        if th["required_tasks_pending"].as_i64().unwrap_or(0) > 0 {
                            pending_roots.push(root);
                        } else {
                            partial_roots.push(root);
                        }
                    }
                    for root in pending_roots.into_iter().chain(partial_roots).take(20) {
                        match client
                            .call(Action::RequiredStatus {
                                room: room.to_owned(),
                                thread: Some(root),
                                message: None,
                            })
                            .await
                        {
                            Ok(th_val) => {
                                let (th_turns, th_claimed) = parse_required_turns_and_claimed(
                                    &th_val, &ctx.actor, relay_now,
                                );
                                turns.extend(th_turns);
                                for (seq, wait) in th_claimed {
                                    claimed_waits
                                        .entry(seq)
                                        .and_modify(|cur| *cur = (*cur).min(wait))
                                        .or_insert(wait);
                                }
                            }
                            Err(err) if is_auth_rejection(&err) => {
                                ctx.auth_revoked = true;
                                pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                                return Err(None);
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            Err(err) if is_auth_rejection(&err) => {
                ctx.auth_revoked = true;
                pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                return Err(None);
            }
            Err(_) => {}
        }
    }

    Ok(PendingRequiredSnapshot {
        turns,
        claimed_waits,
        truncated_min_seq,
    })
}

async fn finish_permit_with_retry(
    client: &Client,
    permit: String,
    failed: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    for attempt in 0..2u8 {
        match tokio::time::timeout(
            Duration::from_secs(2),
            client.call(Action::Finish {
                permit: permit.clone(),
                failed,
            }),
        )
        .await
        {
            Ok(Ok(_)) => return true,
            Ok(Err(err)) if err.is::<Rejected>() => return true,
            _ => {
                if attempt == 0 && !*shutdown_rx.borrow() {
                    wait_or_shutdown(shutdown_rx, Duration::from_millis(300)).await;
                }
            }
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequiredRetryState {
    Exhausted,
    RetrySoon(Duration),
    /// `Action::Finish` did not land yet so the relay still holds the 120s `claimed` permit lease;
    /// advance the forward cursor without marking exhausted/suppressed and re-check after lease
    /// expiry so `retroactive_turns` retries cleanly without freezing the room or tripping
    /// `already claimed this parent`.
    ClaimedLeasePending(Duration),
}

async fn required_turn_retry_available(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    room: &str,
    seq: i64,
    finish_confirmed: bool,
) -> RequiredRetryState {
    if !ctx.supports_required_status {
        return RequiredRetryState::Exhausted;
    }
    let relay_now = ctx.relay_now();
    let Ok(client) = ctx.client_ref() else {
        return RequiredRetryState::RetrySoon(Duration::from_secs(5));
    };
    match tokio::time::timeout(
        Duration::from_secs(2),
        client.call(Action::RequiredStatus {
            room: room.to_owned(),
            thread: None,
            message: Some(seq),
        }),
    )
    .await
    {
        Ok(Ok(task)) => {
            if parse_single_required_task_for_actor(&task, &ctx.actor).is_some() {
                RequiredRetryState::RetrySoon(Duration::from_secs(2))
            } else if let Some(lease_wait) =
                required_task_claimed_wait(&task, &ctx.actor, relay_now)
            {
                RequiredRetryState::ClaimedLeasePending(lease_wait)
            } else {
                RequiredRetryState::Exhausted
            }
        }
        Ok(Err(err)) if is_auth_rejection(&err) => {
            ctx.auth_revoked = true;
            pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
            RequiredRetryState::Exhausted
        }
        Ok(Err(err)) if is_unsupported_action_rejection(&err) => {
            ctx.supports_required_status = false;
            RequiredRetryState::Exhausted
        }
        Ok(Err(err)) if err.is::<Rejected>() => RequiredRetryState::Exhausted,
        Ok(Err(_)) | Err(_) => {
            if finish_confirmed {
                RequiredRetryState::RetrySoon(Duration::from_secs(5))
            } else {
                RequiredRetryState::ClaimedLeasePending(Duration::from_secs(125))
            }
        }
    }
}

async fn sync_single_room(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    room: &str,
    shutdown_rx: &mut watch::Receiver<bool>,
    drain_fully: bool,
) -> RoomSyncStatus {
    Box::pin(async move {
        let Some(role) = ctx.room_roles.get(room).cloned() else {
            return RoomSyncStatus::default();
        };
        let bots_snapshot = ctx.bots.clone();
        let has_reply_bot = bots_snapshot.iter().any(|(_, spec)| {
            bot_watches_room(spec, room)
                && spec.effective_reply_mode() == ReplyMode::Reply
                && role == "writer"
        });
        let mut agg = RoomSyncStatus::default();
        let mut active_bots = Vec::new();
        let mut has_unseeded_bot = false;

        // Check pause and per-bot cooldown BEFORE making any History/RequiredStatus RPCs so
        // paused bots and burst traffic never amplify RPC load toward the 240 RPM relay limit.
        for (bot_name, spec) in bots_snapshot {
            if !bot_watches_room(&spec, room) {
                continue;
            }
            if spec.effective_reply_mode() == ReplyMode::Reply && role != "writer" {
                continue;
            }
            let (existing_cursor, is_paused) = shared
                .state
                .lock()
                .ok()
                .and_then(|s| {
                    s.bots
                        .get(&bot_name)
                        .map(|b| (b.cursors.get(room).copied(), b.paused))
                })
                .unwrap_or((None, false));
            if !is_paused {
                ctx.logged_paused_rooms
                    .remove(&(bot_name.clone(), room.to_owned()));
            }
            if existing_cursor.is_some() && is_paused {
                let key = (bot_name.clone(), room.to_owned());
                if !ctx.logged_paused_rooms.contains(&key) {
                    if ctx.logged_paused_rooms.len() >= MAX_ROOM_TRACKING_ENTRIES {
                        ctx.logged_paused_rooms.clear();
                    }
                    ctx.logged_paused_rooms.insert(key);
                    shared.logger.log(
                        "warn",
                        "bot_paused_holding_cursor",
                        Some(&bot_name),
                        Some(&spec.actor),
                        Some(room),
                        existing_cursor,
                        Some("paused"),
                        None,
                        Some("cursor held before unclaimed message while bot is paused"),
                    );
                }
                continue;
            }
            if existing_cursor.is_some()
                && !drain_fully
                && let Some(&until) = ctx.bot_cooldown_until.get(&bot_name)
                && let Some(rem) = until.checked_duration_since(Instant::now())
            {
                agg.retry_after = match agg.retry_after {
                    Some(a) => Some(a.min(rem)),
                    None => Some(rem),
                };
                continue;
            }
            if existing_cursor.is_none() {
                has_unseeded_bot = true;
            }
            active_bots.push((bot_name, spec));
        }

        if active_bots.is_empty() {
            if !has_unseeded_bot && role == "writer" {
                ctx.startup_rooms.remove(room);
            }
            return agg;
        }

        let mut all_bots_looped = true;
        for (bot_name, spec) in active_bots {
            if *shutdown_rx.borrow() || ctx.auth_revoked {
                all_bots_looped = false;
                break;
            }
            // When a `Reply` bot shares this actor and room with an auxiliary `Notify` bot (e.g.
            // audit webhook/inbox), scope required-turn retries strictly to the `Reply` bot so the
            // `Notify` observer never receives duplicate notifications per retry or stale snapshots.
            let use_required_status =
                !has_reply_bot || spec.effective_reply_mode() == ReplyMode::Reply;
            let st = Box::pin(sync_bot_room(
                shared,
                ctx,
                &bot_name,
                &spec,
                room,
                use_required_status,
                shutdown_rx,
                drain_fully,
            ))
            .await;
            agg.more_pending |= st.more_pending;
            agg.unseeded |= st.unseeded;
            agg.retry_after = match (agg.retry_after, st.retry_after) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
        }
        if all_bots_looped && !agg.unseeded {
            ctx.startup_rooms.remove(room);
        }
        agg
    })
    .await
}

fn fold_claimed_waits(
    deferred_retry_after: &mut Option<Duration>,
    claimed_waits: &BTreeMap<i64, Duration>,
    suppressed: &HashMap<(String, String, i64), SuppressedTurnKey>,
    bot_name: &str,
    room: &str,
) {
    for (&claimed_seq, &wait) in claimed_waits {
        if !suppressed.contains_key(&(bot_name.to_owned(), room.to_owned(), claimed_seq)) {
            *deferred_retry_after = match *deferred_retry_after {
                Some(cur) => Some(cur.min(wait)),
                None => Some(wait),
            };
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sync_bot_room(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    bot_name: &str,
    spec: &BotSpec,
    room: &str,
    use_required_status: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
    drain_fully: bool,
) -> RoomSyncStatus {
    // Check if this bot already has a cursor for `room`; initialize according to `start_mode`.
    let existing_cursor = shared.state.lock().ok().and_then(|s| {
        s.bots
            .get(bot_name)
            .and_then(|b| b.cursors.get(room).copied())
    });
    let mut cursor = match existing_cursor {
        Some(c) => c,
        None => {
            let init_cursor = match spec.start_mode {
                StartMode::Latest => {
                    let cutoff_time = if ctx.startup_rooms.contains(room) {
                        None
                    } else {
                        let joined = ctx
                            .room_joined_at
                            .get(room)
                            .copied()
                            .unwrap_or_else(|| ctx.relay_now());
                        let left = ctx.left_rooms_at.get(room).copied().unwrap_or(0);
                        Some(joined.saturating_sub(2).max(left))
                    };
                    match fast_forward_room_tail(
                        shared,
                        ctx,
                        bot_name,
                        room,
                        cutoff_time,
                        shutdown_rx,
                    )
                    .await
                    {
                        Some(tail) => tail,
                        None => {
                            let retry_after = (!*shutdown_rx.borrow() && !ctx.auth_revoked)
                                .then_some(Duration::from_secs(5));
                            return RoomSyncStatus {
                                more_pending: false,
                                retry_after,
                                unseeded: true,
                            };
                        }
                    }
                }
                StartMode::Beginning => 0,
            };
            if let Ok(mut st) = shared.state.lock() {
                st.bots
                    .entry(bot_name.to_owned())
                    .or_default()
                    .cursors
                    .insert(room.to_owned(), init_cursor);
            }
            if !shared.persist_state_and_status() {
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after: Some(Duration::from_secs(5)),
                    unseeded: false,
                };
            }
            init_cursor
        }
    };

    if *shutdown_rx.borrow() || ctx.auth_revoked {
        return RoomSyncStatus::default();
    }

    // Fetch page 1 of `Action::History` BEFORE `Action::RequiredStatus` so every message visible
    // on page 1 is already committed when `RequiredStatus` runs — eliminating the race window
    // where a newly sent `--require` message appears in `History` with `required_turn == None`.
    let first_page = {
        let Ok(client) = ctx.client_ref() else {
            return RoomSyncStatus::default();
        };
        match client
            .call(Action::History {
                room: room.to_owned(),
                after: cursor,
                thread: None,
            })
            .await
        {
            Ok(p) => p,
            Err(err) if is_auth_rejection(&err) => {
                ctx.auth_revoked = true;
                pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                return RoomSyncStatus::default();
            }
            Err(err) => {
                if err.is::<Rejected>() {
                    shared.logger.log(
                        "warn",
                        "history_rejected",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(room),
                        None,
                        Some("rejected"),
                        None,
                        Some(&format!("{err:#}")),
                    );
                }
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after: Some(Duration::from_secs(5)),
                    unseeded: false,
                };
            }
        }
    };

    let mut pending_required = if use_required_status {
        match fetch_pending_required_turns(shared, ctx, room).await {
            Ok(snap) => snap,
            Err(retry_after) => {
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after,
                    unseeded: false,
                };
            }
        }
    } else {
        PendingRequiredSnapshot::default()
    };

    let mut handled_in_slice: usize = 0;
    let mut deferred_retry_after: Option<Duration> = None;

    // Drop suppression entries for required turns that are no longer active on the relay so
    // any future `RetryRequired` reopening the turn is picked up immediately, while preserving
    // entries that are currently `claimed` (open lease) or below a 50-row truncated snapshot.
    ctx.suppressed_required_turns.retain(|(b, r, seq), _| {
        b != bot_name
            || r != room
            || pending_required.turns.contains_key(seq)
            || pending_required.claimed_waits.contains_key(seq)
            || pending_required
                .truncated_min_seq
                .is_some_and(|min_seq| *seq < min_seq)
    });

    if spec.effective_reply_mode() == ReplyMode::Reply {
        fold_claimed_waits(
            &mut deferred_retry_after,
            &pending_required.claimed_waits,
            &ctx.suppressed_required_turns,
            bot_name,
            room,
        );
    }

    // Process pending required turns at or below `cursor` (e.g., `Action::RetryRequired`,
    // retroactive `Action::SetPolicy --require/--require-all`, or `StartMode::Latest` fast-forward
    // / `reader -> writer` promotion) without regressing `cursor`.
    let retroactive_turns: Vec<PendingRequiredTurn> = pending_required
        .turns
        .values()
        .copied()
        .filter(|turn| turn.target_seq <= cursor)
        .collect();
    for turn in retroactive_turns {
        if *shutdown_rx.borrow() || ctx.auth_revoked {
            return RoomSyncStatus::default();
        }
        if ctx
            .suppressed_required_turns
            .get(&(bot_name.to_owned(), room.to_owned(), turn.target_seq))
            .is_some_and(|key| key.matches(turn))
        {
            continue;
        }
        if shared.state_persist_failed.load(Ordering::SeqCst) && !shared.persist_state_and_status()
        {
            return RoomSyncStatus {
                more_pending: false,
                retry_after: Some(Duration::from_secs(5)),
                unseeded: false,
            };
        }
        if !drain_fully
            && let Some(&until) = ctx.bot_cooldown_until.get(bot_name)
            && let Some(rem) = until.checked_duration_since(Instant::now())
        {
            let retry_after = match deferred_retry_after {
                Some(a) => Some(a.min(rem)),
                None => Some(rem),
            };
            return RoomSyncStatus {
                more_pending: false,
                retry_after,
                unseeded: false,
            };
        }
        if !drain_fully && handled_in_slice >= MAX_MESSAGES_PER_ROOM_SLICE {
            return RoomSyncStatus {
                more_pending: true,
                retry_after: None,
                unseeded: false,
            };
        }
        let is_paused = shared
            .state
            .lock()
            .ok()
            .is_some_and(|s| s.bots.get(bot_name).is_some_and(|b| b.paused));
        if is_paused {
            let key = (bot_name.to_owned(), room.to_owned());
            if ctx.logged_paused_rooms.insert(key) {
                shared.logger.log(
                    "warn",
                    "bot_paused_holding_cursor",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(room),
                    Some(turn.target_seq),
                    Some("paused"),
                    None,
                    Some("cursor held before unclaimed required message while bot is paused"),
                );
            }
            return RoomSyncStatus::default();
        }
        let Ok(client) = ctx.client_ref() else {
            return RoomSyncStatus::default();
        };
        let page = match client
            .call(Action::History {
                room: room.to_owned(),
                after: turn.target_seq.saturating_sub(1),
                thread: None,
            })
            .await
        {
            Ok(p) => p,
            Err(err) if is_auth_rejection(&err) => {
                ctx.auth_revoked = true;
                pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                return RoomSyncStatus::default();
            }
            Err(_) => {
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after: Some(Duration::from_secs(5)),
                    unseeded: false,
                };
            }
        };
        let Some(msg) = page.as_array().and_then(|rows| {
            rows.iter()
                .find(|r| r["seq"].as_i64() == Some(turn.target_seq))
        }) else {
            ctx.record_suppressed_required_turn(
                bot_name,
                room,
                turn.target_seq,
                SuppressedTurnKey::from_turn(turn, SuppressionReason::Standard),
            );
            continue;
        };
        let sender = msg["actor"].as_str().unwrap_or("");
        let is_e2ee = msg["e2ee"] == true;
        if is_e2ee && msg["decrypted"] != true {
            let decrypt_error = msg["decrypt_error"].as_str();
            if matches!(
                decrypt_error,
                Some("unavailable_past_epoch" | "malformed_ciphertext")
            ) {
                shared.logger.log(
                    "warn",
                    "e2ee_permanently_undecryptable",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(room),
                    Some(turn.target_seq),
                    decrypt_error,
                    None,
                    Some("skipping permanently undecryptable E2EE required message"),
                );
                let reason = if decrypt_error == Some("unavailable_past_epoch") {
                    SuppressionReason::E2eePastEpoch
                } else {
                    SuppressionReason::Standard
                };
                ctx.record_suppressed_required_turn(
                    bot_name,
                    room,
                    turn.target_seq,
                    SuppressedTurnKey::from_turn(turn, reason),
                );
                continue;
            }
            shared.logger.log(
                "warn",
                "e2ee_undecryptable",
                Some(bot_name),
                Some(&spec.actor),
                Some(room),
                Some(turn.target_seq),
                Some("deferred"),
                None,
                Some("required message is E2EE and room key is not yet synced"),
            );
            return RoomSyncStatus {
                more_pending: false,
                retry_after: Some(Duration::from_secs(5)),
                unseeded: false,
            };
        }
        let text = msg["untrusted"]["text"].as_str().unwrap_or("").to_owned();
        let valid_sender = valid_id(sender).is_ok();
        let clean_text = !text.contains('\0') && text.len() <= MAX_REPLY_TEXT_BYTES;
        if !valid_sender || !clean_text || sender == spec.actor || text.trim().is_empty() {
            ctx.record_suppressed_required_turn(
                bot_name,
                room,
                turn.target_seq,
                SuppressedTurnKey::from_turn(turn, SuppressionReason::Standard),
            );
            continue;
        }
        let event = BotEvent {
            bot_name: bot_name.to_owned(),
            bot_actor: spec.actor.clone(),
            room: room.to_owned(),
            seq: turn.target_seq,
            thread: msg["root"].as_i64().unwrap_or(turn.target_seq),
            parent: msg["parent"].as_i64(),
            sender: sender.to_owned(),
            text,
            time: msg["time"].as_i64(),
            e2ee: is_e2ee,
            permit: None,
            retry_epoch: Some(format_required_retry_epoch(turn)),
            system_prompt: spec.system_prompt.clone(),
            history: ctx.recent_context(bot_name, room, turn.target_seq, spec.context_messages),
        };
        let res = Box::pin(process_bot_event(
            shared,
            ctx,
            bot_name,
            spec,
            &event,
            shutdown_rx,
        ))
        .await;
        match res.action {
            EventAction::Advance => {
                if let RequiredTurnSuppression::Suppress {
                    attempts_override,
                    expect_last_error,
                    ..
                } = res.suppression
                {
                    ctx.record_suppressed_required_turn(
                        bot_name,
                        room,
                        turn.target_seq,
                        SuppressedTurnKey {
                            attempts: attempts_override.unwrap_or(turn.attempts),
                            max_retries: turn.max_retries,
                            deadline: turn.deadline,
                            has_last_error: expect_last_error.unwrap_or(turn.has_last_error),
                            reason: SuppressionReason::Standard,
                        },
                    );
                }
                handled_in_slice += 1;
                if !shared.persist_state_and_status() {
                    return RoomSyncStatus {
                        more_pending: false,
                        retry_after: Some(Duration::from_secs(5)),
                        unseeded: false,
                    };
                }
            }
            EventAction::AdvanceAndRetryAfter(wait) => {
                deferred_retry_after = match deferred_retry_after {
                    Some(a) => Some(a.min(wait)),
                    None => Some(wait),
                };
                handled_in_slice += 1;
                if !shared.persist_state_and_status() {
                    return RoomSyncStatus {
                        more_pending: false,
                        retry_after: Some(Duration::from_secs(5)),
                        unseeded: false,
                    };
                }
            }
            EventAction::Hold { retry_after } => {
                let merged = match (deferred_retry_after, retry_after) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after: merged,
                    unseeded: false,
                };
            }
        }
    }

    let mut prefetched_page = Some(first_page);
    loop {
        if *shutdown_rx.borrow() || ctx.auth_revoked {
            return RoomSyncStatus::default();
        }
        let page = match prefetched_page.take() {
            Some(p) => p,
            None => {
                let Ok(client) = ctx.client_ref() else {
                    return RoomSyncStatus::default();
                };
                let fetched = match client
                    .call(Action::History {
                        room: room.to_owned(),
                        after: cursor,
                        thread: None,
                    })
                    .await
                {
                    Ok(p) => p,
                    Err(err) if is_auth_rejection(&err) => {
                        ctx.auth_revoked = true;
                        pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                        return RoomSyncStatus::default();
                    }
                    Err(err) => {
                        if err.is::<Rejected>() {
                            shared.logger.log(
                                "warn",
                                "history_rejected",
                                Some(bot_name),
                                Some(&spec.actor),
                                Some(room),
                                None,
                                Some("rejected"),
                                None,
                                Some(&format!("{err:#}")),
                            );
                        }
                        return RoomSyncStatus {
                            more_pending: false,
                            retry_after: Some(Duration::from_secs(5)),
                            unseeded: false,
                        };
                    }
                };
                // Refresh `pending_required` AFTER fetching page 2+ so any `--require` message
                // committed while page 1 was being processed is visible with exact metadata.
                if use_required_status
                    && ctx.supports_required_status
                    && fetched.as_array().is_some_and(|rows| !rows.is_empty())
                {
                    match fetch_pending_required_turns(shared, ctx, room).await {
                        Ok(snap) => {
                            pending_required = snap;
                            if spec.effective_reply_mode() == ReplyMode::Reply {
                                fold_claimed_waits(
                                    &mut deferred_retry_after,
                                    &pending_required.claimed_waits,
                                    &ctx.suppressed_required_turns,
                                    bot_name,
                                    room,
                                );
                            }
                        }
                        Err(retry_after) => {
                            return RoomSyncStatus {
                                more_pending: false,
                                retry_after,
                                unseeded: false,
                            };
                        }
                    }
                }
                fetched
            }
        };
        let Some(rows) = page.as_array() else {
            return RoomSyncStatus {
                more_pending: false,
                retry_after: deferred_retry_after,
                unseeded: false,
            };
        };
        if rows.is_empty() {
            return RoomSyncStatus {
                more_pending: false,
                retry_after: deferred_retry_after,
                unseeded: false,
            };
        }
        let full_page = rows.len() >= 32;
        let page_start_cursor = cursor;
        let mut dirty_cursor = false;

        for msg in rows {
            if *shutdown_rx.borrow() || ctx.auth_revoked {
                if dirty_cursor {
                    shared.persist_state_and_status();
                }
                return RoomSyncStatus::default();
            }
            let Some(seq) = msg["seq"].as_i64() else {
                continue;
            };
            if seq <= cursor || seq == i64::MAX {
                continue;
            }
            let ledger_key = format!("{room}:{seq}");
            let mut required_turn = pending_required.turns.get(&seq).copied();
            let mut probed_required = false;
            if required_turn.is_none()
                && use_required_status
                && ctx.supports_required_status
                && pending_required
                    .truncated_min_seq
                    .is_some_and(|min_seq| seq < min_seq)
                && shared.state.lock().ok().is_some_and(|s| {
                    s.bots
                        .get(bot_name)
                        .is_some_and(|b| b.has_processed(&ledger_key))
                })
            {
                // Room-wide `RequiredStatus` was truncated at 50 rows; probe before letting a
                // prior `processed`/`exhausted` entry skip a reopened `RetryRequired` turn.
                probed_required = true;
                let Ok(client) = ctx.client_ref() else {
                    return RoomSyncStatus::default();
                };
                match client
                    .call(Action::RequiredStatus {
                        room: room.to_owned(),
                        thread: None,
                        message: Some(seq),
                    })
                    .await
                {
                    Ok(task) => {
                        required_turn = parse_single_required_task_for_actor(&task, &ctx.actor);
                        if required_turn.is_none()
                            && let Some(wait) =
                                required_task_claimed_wait(&task, &ctx.actor, ctx.relay_now())
                        {
                            pending_required
                                .claimed_waits
                                .entry(seq)
                                .and_modify(|cur| *cur = (*cur).min(wait))
                                .or_insert(wait);
                            if spec.effective_reply_mode() == ReplyMode::Reply
                                && !ctx.suppressed_required_turns.contains_key(&(
                                    bot_name.to_owned(),
                                    room.to_owned(),
                                    seq,
                                ))
                            {
                                deferred_retry_after = match deferred_retry_after {
                                    Some(cur) => Some(cur.min(wait)),
                                    None => Some(wait),
                                };
                            }
                        }
                    }
                    Err(err) if is_auth_rejection(&err) => {
                        if dirty_cursor {
                            shared.persist_state_and_status();
                        }
                        ctx.auth_revoked = true;
                        pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                        return RoomSyncStatus::default();
                    }
                    Err(err) if err.is::<Rejected>() => {}
                    Err(_) => {
                        if dirty_cursor {
                            shared.persist_state_and_status();
                        }
                        return RoomSyncStatus {
                            more_pending: false,
                            retry_after: Some(Duration::from_secs(5)),
                            unseeded: false,
                        };
                    }
                }
            }
            let already_done = match required_turn {
                Some(turn) => ctx
                    .suppressed_required_turns
                    .get(&(bot_name.to_owned(), room.to_owned(), seq))
                    .is_some_and(|key| key.matches(turn)),
                None => shared.state.lock().ok().is_some_and(|s| {
                    s.bots
                        .get(bot_name)
                        .is_some_and(|b| b.has_processed(&ledger_key))
                }),
            };
            if already_done {
                advance_cursor_mem(shared, bot_name, room, seq);
                cursor = seq;
                dirty_cursor = true;
                continue;
            }

            let sender = msg["actor"].as_str().unwrap_or("");
            let is_e2ee = msg["e2ee"] == true;
            if is_e2ee && msg["decrypted"] != true {
                let decrypt_error = msg["decrypt_error"].as_str();
                if matches!(
                    decrypt_error,
                    Some("unavailable_past_epoch" | "malformed_ciphertext")
                ) {
                    shared.logger.log(
                        "warn",
                        "e2ee_permanently_undecryptable",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(room),
                        Some(seq),
                        decrypt_error,
                        None,
                        Some("skipping permanently undecryptable E2EE message"),
                    );
                    advance_cursor_mem(shared, bot_name, room, seq);
                    cursor = seq;
                    dirty_cursor = true;
                    continue;
                }
                if dirty_cursor {
                    shared.persist_state_and_status();
                }
                shared.logger.log(
                    "warn",
                    "e2ee_undecryptable",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(room),
                    Some(seq),
                    Some("deferred"),
                    None,
                    Some("message is E2EE and room key is not yet synced"),
                );
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after: Some(Duration::from_secs(5)),
                    unseeded: false,
                };
            }
            let text = msg["untrusted"]["text"].as_str().unwrap_or("").to_owned();
            let valid_sender = valid_id(sender).is_ok();
            let clean_text = !text.contains('\0') && text.len() <= MAX_REPLY_TEXT_BYTES;
            if valid_sender && clean_text && !text.trim().is_empty() {
                ctx.record_context_message(
                    bot_name,
                    room,
                    ContextMessage {
                        seq,
                        actor: sender.to_owned(),
                        text: text.clone(),
                        parent: msg["parent"].as_i64(),
                        time: msg["time"].as_i64(),
                    },
                );
            }

            // Never reply to self, empty text, invalid sender, or malformed NUL/oversized text.
            if !valid_sender || !clean_text || sender == spec.actor || text.trim().is_empty() {
                if !clean_text || !valid_sender {
                    shared.logger.log(
                        "warn",
                        "malformed_message_skipped",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(room),
                        Some(seq),
                        Some("skipped"),
                        None,
                        Some("skipped message with invalid sender, NUL byte, or oversized text"),
                    );
                }
                advance_cursor_mem(shared, bot_name, room, seq);
                cursor = seq;
                dirty_cursor = true;
                continue;
            }

            // Apply trigger policy (default Human uses Action::Agents; RPC error holds cursor).
            let triggered = match spec.trigger {
                TriggerMode::Human => match ctx.is_sender_human(sender).await {
                    Ok(h) => h,
                    Err(err) if is_auth_rejection(&err) => {
                        if dirty_cursor {
                            shared.persist_state_and_status();
                        }
                        ctx.auth_revoked = true;
                        pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                        return RoomSyncStatus::default();
                    }
                    Err(err) => {
                        if dirty_cursor {
                            shared.persist_state_and_status();
                        }
                        shared.logger.log(
                            "warn",
                            "agents_lookup_failed",
                            Some(bot_name),
                            Some(&spec.actor),
                            Some(room),
                            Some(seq),
                            Some("retry_later"),
                            None,
                            Some(&format!("{err:#}")),
                        );
                        return RoomSyncStatus {
                            more_pending: false,
                            retry_after: Some(Duration::from_secs(5)),
                            unseeded: false,
                        };
                    }
                },
                TriggerMode::Mention => {
                    if matches_mention(&text, bot_name, &spec.actor) || required_turn.is_some() {
                        true
                    } else if !probed_required
                        && use_required_status
                        && ctx.supports_required_status
                        && pending_required
                            .truncated_min_seq
                            .is_some_and(|min_seq| seq < min_seq)
                    {
                        // Room-wide `RequiredStatus` was truncated at 50 rows; probe this older
                        // message directly before skipping an unmentioned `--require` turn.
                        probed_required = true;
                        let Ok(client) = ctx.client_ref() else {
                            return RoomSyncStatus::default();
                        };
                        match client
                            .call(Action::RequiredStatus {
                                room: room.to_owned(),
                                thread: None,
                                message: Some(seq),
                            })
                            .await
                        {
                            Ok(task) => {
                                required_turn =
                                    parse_single_required_task_for_actor(&task, &ctx.actor);
                                if required_turn.is_none()
                                    && let Some(wait) = required_task_claimed_wait(
                                        &task,
                                        &ctx.actor,
                                        ctx.relay_now(),
                                    )
                                {
                                    pending_required
                                        .claimed_waits
                                        .entry(seq)
                                        .and_modify(|cur| *cur = (*cur).min(wait))
                                        .or_insert(wait);
                                    if spec.effective_reply_mode() == ReplyMode::Reply
                                        && !ctx.suppressed_required_turns.contains_key(&(
                                            bot_name.to_owned(),
                                            room.to_owned(),
                                            seq,
                                        ))
                                    {
                                        deferred_retry_after = match deferred_retry_after {
                                            Some(cur) => Some(cur.min(wait)),
                                            None => Some(wait),
                                        };
                                    }
                                }
                                required_turn.is_some()
                            }
                            Err(err) if is_auth_rejection(&err) => {
                                if dirty_cursor {
                                    shared.persist_state_and_status();
                                }
                                ctx.auth_revoked = true;
                                pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                                return RoomSyncStatus::default();
                            }
                            Err(err) if err.is::<Rejected>() => false,
                            Err(_) => {
                                if dirty_cursor {
                                    shared.persist_state_and_status();
                                }
                                return RoomSyncStatus {
                                    more_pending: false,
                                    retry_after: Some(Duration::from_secs(5)),
                                    unseeded: false,
                                };
                            }
                        }
                    } else {
                        false
                    }
                }
                TriggerMode::All => true,
            };
            if !triggered {
                advance_cursor_mem(shared, bot_name, room, seq);
                cursor = seq;
                dirty_cursor = true;
                continue;
            }

            // When room-wide `RequiredStatus` was truncated at 50 rows, probe older triggered
            // messages (`Human`/`All`/mentioned) so `retry_epoch` and suppression stay exact.
            if required_turn.is_none()
                && !probed_required
                && use_required_status
                && ctx.supports_required_status
                && pending_required
                    .truncated_min_seq
                    .is_some_and(|min_seq| seq < min_seq)
            {
                let Ok(client) = ctx.client_ref() else {
                    return RoomSyncStatus::default();
                };
                match client
                    .call(Action::RequiredStatus {
                        room: room.to_owned(),
                        thread: None,
                        message: Some(seq),
                    })
                    .await
                {
                    Ok(task) => {
                        required_turn = parse_single_required_task_for_actor(&task, &ctx.actor);
                        if required_turn.is_none()
                            && let Some(wait) =
                                required_task_claimed_wait(&task, &ctx.actor, ctx.relay_now())
                        {
                            pending_required
                                .claimed_waits
                                .entry(seq)
                                .and_modify(|cur| *cur = (*cur).min(wait))
                                .or_insert(wait);
                            if spec.effective_reply_mode() == ReplyMode::Reply
                                && !ctx.suppressed_required_turns.contains_key(&(
                                    bot_name.to_owned(),
                                    room.to_owned(),
                                    seq,
                                ))
                            {
                                deferred_retry_after = match deferred_retry_after {
                                    Some(cur) => Some(cur.min(wait)),
                                    None => Some(wait),
                                };
                            }
                        }
                    }
                    Err(err) if is_auth_rejection(&err) => {
                        if dirty_cursor {
                            shared.persist_state_and_status();
                        }
                        ctx.auth_revoked = true;
                        pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                        return RoomSyncStatus::default();
                    }
                    Err(err) if err.is::<Rejected>() => {}
                    Err(_) => {
                        if dirty_cursor {
                            shared.persist_state_and_status();
                        }
                        return RoomSyncStatus {
                            more_pending: false,
                            retry_after: Some(Duration::from_secs(5)),
                            unseeded: false,
                        };
                    }
                }
            }

            // If this actor already holds an open `claimed` required-turn lease on `seq` (e.g.,
            // crash after `Claim` or async `202` worker holding the lease), advance forward cursor
            // without calling a doomed `Claim` and keep the lease-expiry wake timer armed.
            if required_turn.is_none()
                && spec.effective_reply_mode() == ReplyMode::Reply
                && let Some(&lease_wait) = pending_required.claimed_waits.get(&seq)
            {
                if !ctx.suppressed_required_turns.contains_key(&(
                    bot_name.to_owned(),
                    room.to_owned(),
                    seq,
                )) {
                    deferred_retry_after = match deferred_retry_after {
                        Some(cur) => Some(cur.min(lease_wait)),
                        None => Some(lease_wait),
                    };
                }
                advance_cursor_mem(shared, bot_name, room, seq);
                cursor = seq;
                dirty_cursor = true;
                continue;
            }

            // Flush any batched skipped cursors before taking action on a triggered event.
            if dirty_cursor {
                if !shared.persist_state_and_status() {
                    return RoomSyncStatus {
                        more_pending: false,
                        retry_after: Some(Duration::from_secs(5)),
                        unseeded: false,
                    };
                }
                dirty_cursor = false;
            }

            // Fail closed on disk persistence failure so cursors cannot drift in memory.
            if shared.state_persist_failed.load(Ordering::SeqCst)
                && !shared.persist_state_and_status()
            {
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after: Some(Duration::from_secs(5)),
                    unseeded: false,
                };
            }

            // Non-blocking per-bot cooldown check so sibling bots and rooms keep progressing.
            if !drain_fully
                && let Some(&until) = ctx.bot_cooldown_until.get(bot_name)
                && let Some(rem) = until.checked_duration_since(Instant::now())
            {
                let retry_after = match deferred_retry_after {
                    Some(a) => Some(a.min(rem)),
                    None => Some(rem),
                };
                return RoomSyncStatus {
                    more_pending: false,
                    retry_after,
                    unseeded: false,
                };
            }

            // Fair multi-room slicing: yield after MAX_MESSAGES_PER_ROOM_SLICE triggered messages
            // so a burst in one room never starves sibling rooms sharing this actor.
            if !drain_fully && handled_in_slice >= MAX_MESSAGES_PER_ROOM_SLICE {
                return RoomSyncStatus {
                    more_pending: true,
                    retry_after: None,
                    unseeded: false,
                };
            }

            // Pause-before-claim guard: if this bot is paused due to consecutive adapter failures,
            // leave cursor strictly BEFORE `seq` so no permit is burned and zero messages are lost.
            let is_paused = shared
                .state
                .lock()
                .ok()
                .is_some_and(|s| s.bots.get(bot_name).is_some_and(|b| b.paused));
            if is_paused {
                shared.logger.log(
                    "warn",
                    "bot_paused_holding_cursor",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(room),
                    Some(seq),
                    Some("paused"),
                    None,
                    Some("cursor held before unclaimed message while bot is paused"),
                );
                return RoomSyncStatus::default();
            }

            let event = BotEvent {
                bot_name: bot_name.to_owned(),
                bot_actor: spec.actor.clone(),
                room: room.to_owned(),
                seq,
                thread: msg["root"].as_i64().unwrap_or(seq),
                parent: msg["parent"].as_i64(),
                sender: sender.to_owned(),
                text,
                time: msg["time"].as_i64(),
                e2ee: is_e2ee,
                permit: None,
                retry_epoch: required_turn.map(format_required_retry_epoch),
                system_prompt: spec.system_prompt.clone(),
                history: ctx.recent_context(bot_name, room, seq, spec.context_messages),
            };

            let res = Box::pin(process_bot_event(
                shared,
                ctx,
                bot_name,
                spec,
                &event,
                shutdown_rx,
            ))
            .await;
            match res.action {
                EventAction::Advance => {
                    if let RequiredTurnSuppression::Suppress {
                        attempts_override,
                        expect_last_error,
                        probe_if_missing,
                    } = res.suppression
                    {
                        if let Some(turn) = required_turn {
                            ctx.record_suppressed_required_turn(
                                bot_name,
                                room,
                                seq,
                                SuppressedTurnKey {
                                    attempts: attempts_override.unwrap_or(turn.attempts),
                                    max_retries: turn.max_retries,
                                    deadline: turn.deadline,
                                    has_last_error: expect_last_error
                                        .unwrap_or(turn.has_last_error),
                                    reason: SuppressionReason::Standard,
                                },
                            );
                        } else if use_required_status
                            && ctx.supports_required_status
                            && (attempts_override.is_some() || probe_if_missing)
                            && let Ok(client) = ctx.client_ref()
                        {
                            // A retroactive `SetPolicy --require` may have turned `seq` into a
                            // required turn after `RequiredStatus` ran; probe once so `Ignore` /
                            // `Claim` rejection / `PermanentInputError` suppresses the exact turn.
                            match client
                                .call(Action::RequiredStatus {
                                    room: room.to_owned(),
                                    thread: None,
                                    message: Some(seq),
                                })
                                .await
                            {
                                Ok(task) => {
                                    if let Some(fresh) =
                                        parse_single_required_task_for_actor(&task, &ctx.actor)
                                    {
                                        ctx.record_suppressed_required_turn(
                                            bot_name,
                                            room,
                                            seq,
                                            SuppressedTurnKey::from_turn(
                                                fresh,
                                                SuppressionReason::Standard,
                                            ),
                                        );
                                    } else if (attempts_override.is_some()
                                        || expect_last_error == Some(true))
                                        && let Some(claimed) =
                                            parse_claimed_required_task_for_actor(&task, &ctx.actor)
                                    {
                                        ctx.record_suppressed_required_turn(
                                            bot_name,
                                            room,
                                            seq,
                                            SuppressedTurnKey {
                                                attempts: attempts_override
                                                    .unwrap_or(claimed.attempts),
                                                max_retries: claimed.max_retries,
                                                deadline: claimed.deadline,
                                                has_last_error: expect_last_error.unwrap_or(true),
                                                reason: SuppressionReason::Standard,
                                            },
                                        );
                                    }
                                }
                                Err(err) if is_auth_rejection(&err) => {
                                    ctx.auth_revoked = true;
                                    pause_actor_bots(shared, &ctx.bots, &format!("{err:#}"), true);
                                    return RoomSyncStatus::default();
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    let persisted = advance_cursor(shared, bot_name, room, seq);
                    cursor = seq;
                    handled_in_slice += 1;
                    if !persisted {
                        return RoomSyncStatus {
                            more_pending: false,
                            retry_after: Some(Duration::from_secs(5)),
                            unseeded: false,
                        };
                    }
                }
                EventAction::AdvanceAndRetryAfter(wait) => {
                    deferred_retry_after = match deferred_retry_after {
                        Some(a) => Some(a.min(wait)),
                        None => Some(wait),
                    };
                    let persisted = advance_cursor(shared, bot_name, room, seq);
                    cursor = seq;
                    handled_in_slice += 1;
                    if !persisted {
                        return RoomSyncStatus {
                            more_pending: false,
                            retry_after: Some(Duration::from_secs(5)),
                            unseeded: false,
                        };
                    }
                }
                EventAction::Hold { retry_after } => {
                    let merged = match (deferred_retry_after, retry_after) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    return RoomSyncStatus {
                        more_pending: false,
                        retry_after: merged,
                        unseeded: false,
                    };
                }
            }
        }

        if dirty_cursor && !shared.persist_state_and_status() {
            return RoomSyncStatus {
                more_pending: false,
                retry_after: Some(Duration::from_secs(5)),
                unseeded: false,
            };
        }
        if !full_page {
            return RoomSyncStatus {
                more_pending: false,
                retry_after: deferred_retry_after,
                unseeded: false,
            };
        }
        if cursor <= page_start_cursor {
            shared.logger.log(
                "warn",
                "non_monotonic_history_page",
                Some(bot_name),
                Some(&spec.actor),
                Some(room),
                Some(cursor),
                Some("deferred"),
                None,
                Some("sync stopped because full history page did not advance cursor"),
            );
            return RoomSyncStatus {
                more_pending: false,
                retry_after: Some(Duration::from_secs(5)),
                unseeded: false,
            };
        }
    }
}

enum EventAction {
    Advance,
    /// Advance the forward cursor without marking the message exhausted/suppressed, and schedule
    /// a room retry after the open required-turn permit lease expires.
    AdvanceAndRetryAfter(Duration),
    Hold {
        retry_after: Option<Duration>,
    },
}

fn advance_cursor_mem(shared: &SharedRuntime, bot_name: &str, room: &str, seq: i64) {
    if let Ok(mut st) = shared.state.lock() {
        let entry = st.bots.entry(bot_name.to_owned()).or_default();
        let current = entry.cursors.entry(room.to_owned()).or_insert(0);
        if seq > *current {
            *current = seq;
        }
        let head = *current;
        // Prune superseded ledger entries strictly older than `head` while keeping the current
        // head entry for immediate diagnostics and crash consistency.
        entry.prune_ledger_through(room, head.saturating_sub(1));
    }
}

fn advance_cursor(shared: &SharedRuntime, bot_name: &str, room: &str, seq: i64) -> bool {
    advance_cursor_mem(shared, bot_name, room, seq);
    shared.persist_state_and_status()
}

fn record_adapter_failure(
    shared: &SharedRuntime,
    bot_name: &str,
    spec: &BotSpec,
    err_msg: &str,
) -> bool {
    let mut now_paused = false;
    if let Ok(mut st) = shared.state.lock() {
        let entry = st.bots.entry(bot_name.to_owned()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = Some(sanitize_detail(err_msg));
        entry.last_activity_at = Some(now());
        if entry.consecutive_failures >= spec.max_consecutive_failures {
            entry.paused = true;
            entry.paused_at = Some(now());
            entry.pause_reason = Some(format!(
                "paused after {} consecutive adapter failures",
                entry.consecutive_failures
            ));
            now_paused = true;
        }
    }
    shared.persist_state_and_status();
    now_paused
}

fn maybe_auto_resume_paused_bots(shared: &SharedRuntime, bots: &[(String, BotSpec)]) {
    let cur = now();
    let mut resumed = Vec::new();
    if let Ok(mut st) = shared.state.lock() {
        for (bot_name, _) in bots {
            if let Some(entry) = st.bots.get_mut(bot_name)
                && entry.paused
                && !entry.auth_paused
                && let Some(since) = entry.paused_at
                && cur.saturating_sub(since) >= AUTO_UNPAUSE_COOLDOWN_SECS
            {
                entry.paused = false;
                entry.paused_at = None;
                entry.pause_reason = None;
                entry.consecutive_failures = 0;
                resumed.push(bot_name.clone());
            }
        }
    }
    if !resumed.is_empty() {
        shared.persist_state_and_status();
        for bot_name in resumed {
            shared.logger.log(
                "info",
                "bot_auto_resumed",
                Some(&bot_name),
                None,
                None,
                None,
                Some("resumed"),
                None,
                Some("cleared transient adapter failure pause after cooldown"),
            );
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RequiredTurnSuppression {
    None,
    Suppress {
        attempts_override: Option<i64>,
        expect_last_error: Option<bool>,
        probe_if_missing: bool,
    },
}

struct ProcessResult {
    action: EventAction,
    suppression: RequiredTurnSuppression,
}

impl ProcessResult {
    fn advance() -> Self {
        Self {
            action: EventAction::Advance,
            suppression: RequiredTurnSuppression::None,
        }
    }

    fn advance_suppressed(
        attempts_override: Option<i64>,
        expect_last_error: Option<bool>,
        probe_if_missing: bool,
    ) -> Self {
        Self {
            action: EventAction::Advance,
            suppression: RequiredTurnSuppression::Suppress {
                attempts_override,
                expect_last_error,
                probe_if_missing,
            },
        }
    }

    fn advance_and_retry_after(wait: Duration) -> Self {
        Self {
            action: EventAction::AdvanceAndRetryAfter(wait),
            suppression: RequiredTurnSuppression::None,
        }
    }

    fn hold(retry_after: Option<Duration>) -> Self {
        Self {
            action: EventAction::Hold { retry_after },
            suppression: RequiredTurnSuppression::None,
        }
    }
}

async fn process_bot_event(
    shared: &SharedRuntime,
    ctx: &mut ActorContext,
    bot_name: &str,
    spec: &BotSpec,
    event: &BotEvent,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ProcessResult {
    let started = Instant::now();
    let ledger_key = format!("{}:{}", event.room, event.seq);

    // Pre-claim validation (bounds, config, required secrets): NEVER burn a permit if invalid!
    if let Err(err) = validate_invocation(spec, event, &shared.secret_env) {
        let msg = format!("{err:#}");
        if err.is::<PermanentInputError>() {
            // Unrecoverable per-message input error (e.g., NUL byte or prompt exceeding OS argv
            // cap): skip without incrementing adapter failure counters so a single poison pill
            // can never pause the bot across all rooms.
            if let Ok(mut st) = shared.state.lock() {
                st.bots
                    .entry(bot_name.to_owned())
                    .or_default()
                    .record_processed(ledger_key);
            }
            shared.logger.log(
                "warn",
                "permanent_input_skipped",
                Some(bot_name),
                Some(&spec.actor),
                Some(&event.room),
                Some(event.seq),
                Some("skipped"),
                Some(started.elapsed().as_millis() as u64),
                Some(&msg),
            );
            return ProcessResult::advance_suppressed(None, None, true);
        }
        let paused = record_adapter_failure(shared, bot_name, spec, &msg);
        shared.logger.log(
            "error",
            "pre_claim_validation_failed",
            Some(bot_name),
            Some(&spec.actor),
            Some(&event.room),
            Some(event.seq),
            Some(if paused { "paused" } else { "failed" }),
            Some(started.elapsed().as_millis() as u64),
            Some(&msg),
        );
        return ProcessResult::hold((!paused).then_some(Duration::from_secs(5)));
    }

    // Notify mode: no relay Claim permit needed. Retry up to max_retries within NOTIFY_EVENT_BUDGET;
    // on failure hold cursor strictly before `event.seq` so ZERO messages are lost.
    if spec.effective_reply_mode() == ReplyMode::Notify {
        let notify_started = Instant::now();
        let mut last_err = String::new();
        for attempt in 0..=spec.max_retries {
            if *shutdown_rx.borrow() {
                return ProcessResult::hold(None);
            }
            let Some(remaining) = NOTIFY_EVENT_BUDGET.checked_sub(notify_started.elapsed()) else {
                last_err = "notify delivery budget exhausted".to_owned();
                break;
            };
            if remaining < Duration::from_secs(1) {
                last_err = "notify delivery budget exhausted".to_owned();
                break;
            }
            let call_limit = remaining.min(Duration::from_secs(spec.timeout_secs));
            let call_res = tokio::select! {
                _ = wait_for_shutdown(shutdown_rx) => return ProcessResult::hold(None),
                res = invoke_bot(spec, event, &shared.http, &shared.secret_env, Some(call_limit)) => res,
            };
            match call_res {
                Ok(_) => {
                    if let Ok(mut st) = shared.state.lock() {
                        let entry = st.bots.entry(bot_name.to_owned()).or_default();
                        entry.consecutive_failures = 0;
                        entry.last_error = None;
                        entry.last_activity_at = Some(now());
                        entry.messages_handled = entry.messages_handled.saturating_add(1);
                        entry.record_processed(ledger_key);
                    }
                    shared.logger.log(
                        "info",
                        "message_notified",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        Some(event.seq),
                        Some("notified"),
                        Some(started.elapsed().as_millis() as u64),
                        None,
                    );
                    if spec.cooldown_secs > 0 {
                        ctx.bot_cooldown_until.insert(
                            bot_name.to_owned(),
                            Instant::now() + Duration::from_secs(spec.cooldown_secs),
                        );
                    }
                    return ProcessResult::advance_suppressed(None, None, false);
                }
                Err(err) => {
                    last_err = format!("{err:#}");
                    if attempt < spec.max_retries {
                        let delay = Duration::from_secs(
                            spec.retry_backoff_secs
                                .saturating_mul(1u64 << attempt.min(5))
                                .min(30),
                        );
                        let rem_after = NOTIFY_EVENT_BUDGET
                            .saturating_sub(notify_started.elapsed())
                            .saturating_sub(Duration::from_secs(1));
                        if rem_after < Duration::from_secs(1) {
                            break;
                        }
                        wait_or_shutdown(shutdown_rx, delay.min(rem_after)).await;
                    }
                }
            }
        }
        let paused = record_adapter_failure(shared, bot_name, spec, &last_err);
        shared.logger.log(
            "error",
            "notify_delivery_failed",
            Some(bot_name),
            Some(&spec.actor),
            Some(&event.room),
            Some(event.seq),
            Some(if paused { "paused" } else { "failed" }),
            Some(started.elapsed().as_millis() as u64),
            Some(&last_err),
        );
        return ProcessResult::hold((!paused).then_some(Duration::from_secs(5)));
    }

    // Reply mode: verify current E2EE epoch key BEFORE acquiring a non-refundable Claim permit
    // (if the room epoch rotated before the owner ran `sync-keys`, hold without burning `Claim`).
    let Ok(client) = ctx.client_ref() else {
        return ProcessResult::hold(Some(Duration::from_secs(5)));
    };
    if event.e2ee {
        match client.has_current_e2ee_key(&event.room).await {
            Ok(true) => {}
            Ok(false) => {
                shared.logger.log(
                    "warn",
                    "e2ee_key_missing_pre_claim",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(&event.room),
                    Some(event.seq),
                    Some("deferred"),
                    Some(started.elapsed().as_millis() as u64),
                    Some("current E2EE room epoch key unavailable; holding before Claim"),
                );
                return ProcessResult::hold(Some(Duration::from_secs(5)));
            }
            Err(err) if is_auth_rejection(&err) => {
                let err_str = format!("{err:#}");
                ctx.auth_revoked = true;
                pause_actor_bots(shared, &ctx.bots, &err_str, true);
                return ProcessResult::hold(None);
            }
            Err(err) => {
                shared.logger.log(
                    "warn",
                    "e2ee_key_check_failed",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(&event.room),
                    Some(event.seq),
                    Some("retry_later"),
                    Some(started.elapsed().as_millis() as u64),
                    Some(&format!("{err:#}")),
                );
                return ProcessResult::hold(Some(Duration::from_secs(5)));
            }
        }
    }

    // Acquire ONE relay Claim permit, retrying the relay's 2-second per-thread cooldown cleanly
    // before classifying terminal policy denials (`Rejected`).
    let mut permit_opt = None;
    let mut claimed_attempt: Option<i64> = None;
    let mut claim_started = Instant::now();
    for claim_try in 0..3u8 {
        if *shutdown_rx.borrow() {
            return ProcessResult::hold(None);
        }
        claim_started = Instant::now();
        match client
            .call(Action::Claim {
                room: event.room.clone(),
                parent: event.seq,
                kind: "reply".to_owned(),
            })
            .await
        {
            Ok(lease) => match lease["permit"].as_str() {
                Some(p) => {
                    permit_opt = Some(p.to_owned());
                    claimed_attempt = lease.get("attempt").and_then(Value::as_i64);
                    break;
                }
                None => {
                    return ProcessResult::hold(Some(Duration::from_secs(5)));
                }
            },
            Err(err) if err.is::<Rejected>() => {
                let err_str = format!("{err:#}");
                if is_auth_rejection(&err) {
                    ctx.auth_revoked = true;
                    pause_actor_bots(shared, &ctx.bots, &err_str, true);
                    shared.logger.log(
                        "error",
                        "claim_auth_rejected",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        Some(event.seq),
                        Some("unauthorized"),
                        Some(started.elapsed().as_millis() as u64),
                        Some(&err_str),
                    );
                    return ProcessResult::hold(None);
                }
                if is_membership_rejection(&err) {
                    shared.logger.log(
                        "warn",
                        "claim_membership_lost",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        Some(event.seq),
                        Some("membership_lost"),
                        Some(started.elapsed().as_millis() as u64),
                        Some(&err_str),
                    );
                    return ProcessResult::hold(Some(Duration::from_secs(5)));
                }
                if is_cooldown_rejection(&err) {
                    if claim_try < 2 {
                        wait_or_shutdown(shutdown_rx, Duration::from_secs(2)).await;
                        continue;
                    }
                    shared.logger.log(
                        "info",
                        "claim_cooldown_deferred",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        Some(event.seq),
                        Some("cooldown_hold"),
                        Some(started.elapsed().as_millis() as u64),
                        Some(&err_str),
                    );
                    return ProcessResult::hold(Some(Duration::from_secs(2)));
                }
                if err.downcast_ref::<Rejected>().is_some_and(|r| {
                    normalize_rejected_message(&r.0)
                        .eq_ignore_ascii_case("already claimed this parent")
                }) {
                    match required_turn_retry_available(shared, ctx, &event.room, event.seq, false)
                        .await
                    {
                        RequiredRetryState::ClaimedLeasePending(wait) => {
                            shared.logger.log(
                                "info",
                                "claim_lease_pending_retry",
                                Some(bot_name),
                                Some(&spec.actor),
                                Some(&event.room),
                                Some(event.seq),
                                Some("claimed_lease_pending"),
                                Some(started.elapsed().as_millis() as u64),
                                Some(&err_str),
                            );
                            return if ctx.auth_revoked {
                                ProcessResult::hold(None)
                            } else {
                                ProcessResult::advance_and_retry_after(wait)
                            };
                        }
                        RequiredRetryState::RetrySoon(delay) => {
                            return ProcessResult::hold((!ctx.auth_revoked).then_some(delay));
                        }
                        RequiredRetryState::Exhausted => {}
                    }
                }
                // Terminal relay policy denial (already claimed, stopped thread, budget/depth/policy,
                // expired message): NOT an adapter failure and must never pause the bot.
                if let Ok(mut st) = shared.state.lock() {
                    let entry = st.bots.entry(bot_name.to_owned()).or_default();
                    entry.record_processed(ledger_key);
                }
                shared.logger.log(
                    "info",
                    "claim_rejected_by_relay",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(&event.room),
                    Some(event.seq),
                    Some("rejected"),
                    Some(started.elapsed().as_millis() as u64),
                    Some(&err_str),
                );
                return ProcessResult::advance_suppressed(None, None, true);
            }
            Err(err) => {
                // Transient transport error before Claim succeeded -> hold cursor and retry soon.
                shared.logger.log(
                    "warn",
                    "claim_transport_error",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(&event.room),
                    Some(event.seq),
                    Some("retry_later"),
                    Some(started.elapsed().as_millis() as u64),
                    Some(&format!("{err:#}")),
                );
                return ProcessResult::hold(Some(Duration::from_secs(5)));
            }
        }
    }
    let Some(permit) = permit_opt else {
        return ProcessResult::hold(Some(Duration::from_secs(2)));
    };
    let is_required_turn = claimed_attempt.is_some();

    let mut claimed_event = event.clone();
    claimed_event.permit = Some(permit.clone());

    // Reserve at least 10 seconds inside the 120s relay permit TTL for Action::Send retries.
    let adapter_budget = SINGLE_CLAIM_BUDGET.saturating_sub(Duration::from_secs(10));
    let mut last_err = String::new();
    let mut outcome_opt = None;
    let mut shutdown_aborted = false;

    for attempt in 0..=spec.max_retries {
        if *shutdown_rx.borrow() {
            shutdown_aborted = true;
            last_err = "daemon shutting down".to_owned();
            break;
        }
        let Some(remaining) = adapter_budget.checked_sub(claim_started.elapsed()) else {
            last_err = "single claim lease budget exhausted".to_owned();
            break;
        };
        if remaining < Duration::from_secs(1) {
            last_err = "single claim lease budget exhausted".to_owned();
            break;
        }
        let call_limit = remaining.min(Duration::from_secs(spec.timeout_secs));
        let call_res = tokio::select! {
            _ = wait_for_shutdown(shutdown_rx) => {
                shutdown_aborted = true;
                last_err = "daemon shutting down".to_owned();
                break;
            }
            res = invoke_bot(
                spec,
                &claimed_event,
                &shared.http,
                &shared.secret_env,
                Some(call_limit),
            ) => res,
        };
        match call_res {
            Ok(outcome) => {
                outcome_opt = Some(outcome);
                break;
            }
            Err(err) => {
                last_err = format!("{err:#}");
                if attempt < spec.max_retries {
                    let backoff = Duration::from_secs(
                        spec.retry_backoff_secs
                            .saturating_mul(1u64 << attempt.min(5))
                            .min(30),
                    );
                    let remaining_after = adapter_budget
                        .saturating_sub(claim_started.elapsed())
                        .saturating_sub(Duration::from_secs(2));
                    if remaining_after < Duration::from_secs(1) {
                        break;
                    }
                    wait_or_shutdown(shutdown_rx, backoff.min(remaining_after)).await;
                }
            }
        }
    }

    match outcome_opt {
        Some(BotOutcome::Reply(reply_text)) => {
            if reply_text.trim().is_empty()
                || reply_text.len() > MAX_REPLY_TEXT_BYTES
                || reply_text.contains('\0')
            {
                let detail = "adapter returned invalid reply text (empty, NUL, or >8192 bytes)";
                let finish_ok = finish_permit_with_retry(client, permit, false, shutdown_rx).await;
                let paused = record_adapter_failure(shared, bot_name, spec, detail);
                let retry_state = if is_required_turn {
                    required_turn_retry_available(shared, ctx, &event.room, event.seq, finish_ok)
                        .await
                } else {
                    RequiredRetryState::Exhausted
                };
                if retry_state == RequiredRetryState::Exhausted
                    && let Ok(mut st) = shared.state.lock()
                {
                    st.bots
                        .entry(bot_name.to_owned())
                        .or_default()
                        .record_exhausted(ledger_key);
                }
                shared.logger.log(
                    "error",
                    "reply_validation_failed",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(&event.room),
                    Some(event.seq),
                    Some(if paused {
                        "paused"
                    } else if matches!(retry_state, RequiredRetryState::RetrySoon(_)) {
                        "retry_required"
                    } else {
                        "invalid_reply"
                    }),
                    Some(started.elapsed().as_millis() as u64),
                    Some(detail),
                );
                match retry_state {
                    RequiredRetryState::RetrySoon(delay) => {
                        return ProcessResult::hold(
                            (!paused && !ctx.auth_revoked).then_some(delay),
                        );
                    }
                    RequiredRetryState::ClaimedLeasePending(wait) => {
                        if paused || ctx.auth_revoked {
                            return ProcessResult::hold(None);
                        }
                        return ProcessResult::advance_and_retry_after(wait);
                    }
                    RequiredRetryState::Exhausted => return ProcessResult::advance(),
                }
            }

            let client_id =
                deterministic_reply_client_id(bot_name, &spec.actor, &event.room, event.seq);
            let mut send_res = None;
            let mut send_try: u32 = 0;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let res = tokio::select! {
                    _ = wait_for_shutdown(shutdown_rx) => {
                        break;
                    }
                    r = client.call(Action::Send {
                        room: event.room.clone(),
                        text: reply_text.clone(),
                        parent: Some(event.seq),
                        id: Some(client_id.clone()),
                        permit: Some(permit.clone()),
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
                    }) => r,
                };
                match res {
                    Ok(sent) => {
                        send_res = Some(Ok(sent));
                        break;
                    }
                    Err(err) if is_auth_rejection(&err) => {
                        send_res = Some(Err(err));
                        break;
                    }
                    Err(err)
                        if err.is::<Rejected>()
                            && !format!("{err:#}").contains("missing E2EE key")
                            && !format!("{err:#}").contains("E2EE key sync required") =>
                    {
                        send_res = Some(Err(err));
                        break;
                    }
                    Err(err) => {
                        // Retry across the entire remaining single-claim permit lease (capped at
                        // 5s backoff) so transient delivery issues complete under the active permit.
                        let remaining = SINGLE_CLAIM_BUDGET.saturating_sub(claim_started.elapsed());
                        if remaining > Duration::from_secs(2) {
                            let delay = Duration::from_secs((1u64 << send_try.min(3)).min(5))
                                .min(remaining.saturating_sub(Duration::from_secs(1)));
                            send_try = send_try.saturating_add(1);
                            wait_or_shutdown(shutdown_rx, delay).await;
                            continue;
                        }
                        send_res = Some(Err(err));
                        break;
                    }
                }
            }
            match send_res {
                Some(Ok(sent)) => {
                    let _ = client
                        .call(Action::Read {
                            room: event.room.clone(),
                            seq: event.seq,
                        })
                        .await;
                    if let Ok(mut st) = shared.state.lock() {
                        let entry = st.bots.entry(bot_name.to_owned()).or_default();
                        entry.consecutive_failures = 0;
                        entry.last_error = None;
                        entry.last_activity_at = Some(now());
                        entry.messages_handled = entry.messages_handled.saturating_add(1);
                        entry.replies_sent = entry.replies_sent.saturating_add(1);
                        entry.record_processed(ledger_key);
                    }
                    shared.logger.log(
                        "info",
                        "reply_sent",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        sent["seq"].as_i64().or(Some(event.seq)),
                        Some("replied"),
                        Some(started.elapsed().as_millis() as u64),
                        None,
                    );
                    if spec.cooldown_secs > 0 {
                        ctx.bot_cooldown_until.insert(
                            bot_name.to_owned(),
                            Instant::now() + Duration::from_secs(spec.cooldown_secs),
                        );
                    }
                    ProcessResult::advance()
                }
                None => {
                    // Interrupted by shutdown while sending; release permit cleanly without
                    // tripping the relay thread failure circuit breaker or marking exhausted
                    // (so reply-policy required retries remain available upon restart).
                    let _ = finish_permit_with_retry(client, permit, false, shutdown_rx).await;
                    shared.persist_state_and_status();
                    ProcessResult::hold(None)
                }
                Some(Err(err)) if is_auth_rejection(&err) => {
                    let detail = format!("{err:#}");
                    ctx.auth_revoked = true;
                    pause_actor_bots(shared, &ctx.bots, &detail, true);
                    shared.logger.log(
                        "error",
                        "reply_send_auth_rejected",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        Some(event.seq),
                        Some("unauthorized"),
                        Some(started.elapsed().as_millis() as u64),
                        Some(&detail),
                    );
                    ProcessResult::hold(None)
                }
                Some(Err(err)) => {
                    let detail = format!("{err:#}");
                    let missing_e2ee_key = detail.contains("missing E2EE key")
                        || detail.contains("E2EE key sync required");
                    let is_policy_reject = err.is::<Rejected>();
                    // Never trip the relay's 2-failure thread circuit breaker for E2EE key sync
                    // lag or relay policy rejections (e.g., reply-policy / expired deadline).
                    let finish_ok = finish_permit_with_retry(
                        client,
                        permit,
                        !missing_e2ee_key && !is_policy_reject,
                        shutdown_rx,
                    )
                    .await;
                    let retry_state = if is_required_turn {
                        required_turn_retry_available(
                            shared,
                            ctx,
                            &event.room,
                            event.seq,
                            finish_ok,
                        )
                        .await
                    } else {
                        RequiredRetryState::Exhausted
                    };
                    if let Ok(mut st) = shared.state.lock() {
                        let entry = st.bots.entry(bot_name.to_owned()).or_default();
                        if retry_state == RequiredRetryState::Exhausted {
                            entry.record_exhausted(ledger_key);
                        }
                        entry.last_error = Some(sanitize_detail(&detail));
                    }
                    shared.logger.log(
                        "error",
                        "reply_send_failed",
                        Some(bot_name),
                        Some(&spec.actor),
                        Some(&event.room),
                        Some(event.seq),
                        Some(if missing_e2ee_key {
                            "e2ee_key_missing"
                        } else if matches!(retry_state, RequiredRetryState::RetrySoon(_)) {
                            "retry_required"
                        } else {
                            "send_failed"
                        }),
                        Some(started.elapsed().as_millis() as u64),
                        Some(&detail),
                    );
                    match retry_state {
                        RequiredRetryState::RetrySoon(delay) => {
                            let wait = if missing_e2ee_key {
                                delay.max(Duration::from_secs(5))
                            } else {
                                delay
                            };
                            ProcessResult::hold((!ctx.auth_revoked).then_some(wait))
                        }
                        RequiredRetryState::ClaimedLeasePending(wait) => {
                            if ctx.auth_revoked {
                                ProcessResult::hold(None)
                            } else {
                                ProcessResult::advance_and_retry_after(wait)
                            }
                        }
                        RequiredRetryState::Exhausted => ProcessResult::advance(),
                    }
                }
            }
        }
        Some(BotOutcome::Notified) => {
            // Async webhook `202 {"accepted":true}` in Reply mode received `event.permit` and
            // now owns the lease until it replies or calls `finish` directly. Do NOT suppress
            // required turns here: the relay already marks the turn `claimed` while the lease is
            // active, and if the async worker later fails via `Finish`, the daemon must retry.
            if let Ok(mut st) = shared.state.lock() {
                let entry = st.bots.entry(bot_name.to_owned()).or_default();
                entry.consecutive_failures = 0;
                entry.last_error = None;
                entry.last_activity_at = Some(now());
                entry.messages_handled = entry.messages_handled.saturating_add(1);
                entry.record_processed(ledger_key);
            }
            shared.logger.log(
                "info",
                "message_handed_off_with_permit",
                Some(bot_name),
                Some(&spec.actor),
                Some(&event.room),
                Some(event.seq),
                Some("accepted_async"),
                Some(started.elapsed().as_millis() as u64),
                None,
            );
            if spec.cooldown_secs > 0 {
                ctx.bot_cooldown_until.insert(
                    bot_name.to_owned(),
                    Instant::now() + Duration::from_secs(spec.cooldown_secs),
                );
            }
            if is_required_turn {
                let wait = Duration::from_secs(121)
                    .saturating_sub(claim_started.elapsed())
                    .max(Duration::from_secs(5));
                ProcessResult::advance_and_retry_after(wait)
            } else {
                ProcessResult::advance()
            }
        }
        Some(BotOutcome::Ignore) => {
            let _ = finish_permit_with_retry(client, permit, false, shutdown_rx).await;
            if let Ok(mut st) = shared.state.lock() {
                let entry = st.bots.entry(bot_name.to_owned()).or_default();
                entry.consecutive_failures = 0;
                entry.last_error = None;
                entry.last_activity_at = Some(now());
                entry.messages_handled = entry.messages_handled.saturating_add(1);
                entry.record_processed(ledger_key);
            }
            shared.logger.log(
                "info",
                "message_completed_no_reply",
                Some(bot_name),
                Some(&spec.actor),
                Some(&event.room),
                Some(event.seq),
                Some("ignored"),
                Some(started.elapsed().as_millis() as u64),
                None,
            );
            // Relay records `last_error = "closed without reply; retry available"` when Finish
            // closes a required turn without reply; `RetryRequired` clears `last_error` to NULL,
            // which breaks suppression even when `--extend-deadline` is omitted. Always probe
            // `RequiredStatus` if missing so a retroactive `SetPolicy --require` applied while
            // holding a normal `Claim` (`claimed_attempt == None`) still suppresses duplicate runs.
            ProcessResult::advance_suppressed(claimed_attempt, Some(true), true)
        }
        None => {
            // Release permit promptly on failure or shutdown; on clean shutdown use `failed: false`
            // so `SIGTERM`/`bot restart` never trips the relay's 2-failure circuit breaker.
            let finish_ok =
                finish_permit_with_retry(client, permit, !shutdown_aborted, shutdown_rx).await;
            if shutdown_aborted {
                shared.persist_state_and_status();
                shared.logger.log(
                    "info",
                    "adapter_aborted_on_shutdown",
                    Some(bot_name),
                    Some(&spec.actor),
                    Some(&event.room),
                    Some(event.seq),
                    Some("shutdown_aborted"),
                    Some(started.elapsed().as_millis() as u64),
                    None,
                );
                return ProcessResult::hold(None);
            }
            let paused = record_adapter_failure(shared, bot_name, spec, &last_err);
            let retry_state = if is_required_turn {
                required_turn_retry_available(shared, ctx, &event.room, event.seq, finish_ok).await
            } else {
                RequiredRetryState::Exhausted
            };
            if retry_state == RequiredRetryState::Exhausted
                && let Ok(mut st) = shared.state.lock()
            {
                st.bots
                    .entry(bot_name.to_owned())
                    .or_default()
                    .record_exhausted(ledger_key);
            }
            shared.logger.log(
                "error",
                "adapter_failed_exhausted",
                Some(bot_name),
                Some(&spec.actor),
                Some(&event.room),
                Some(event.seq),
                Some(if paused {
                    "paused"
                } else if matches!(retry_state, RequiredRetryState::RetrySoon(_)) {
                    "retry_required"
                } else {
                    "exhausted"
                }),
                Some(started.elapsed().as_millis() as u64),
                Some(&last_err),
            );
            match retry_state {
                RequiredRetryState::RetrySoon(delay) => {
                    ProcessResult::hold((!paused && !ctx.auth_revoked).then_some(delay))
                }
                RequiredRetryState::ClaimedLeasePending(wait) => {
                    if paused || ctx.auth_revoked {
                        ProcessResult::hold(None)
                    } else {
                        ProcessResult::advance_and_retry_after(wait)
                    }
                }
                RequiredRetryState::Exhausted => ProcessResult::advance(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use horon_network_adapters::bot::BotDriver;
    use horon_network_core::valid_id;
    use horon_network_sdk::{Endpoint, Identity, Store, serve};
    use std::net::TcpListener as StdTcpListener;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct MiniRelay {
        _dir: tempfile::TempDir,
        home: Home,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    impl MiniRelay {
        async fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let home_dir = dir.path().join("home");
            let home = Home(home_dir.clone());
            home.prepare().unwrap();
            let relay_id = Identity::generate();
            let admin_id = Identity::generate();
            let bot_id = Identity::generate();
            let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);

            let ep = Endpoint {
                url: format!("http://{addr}"),
                relay: relay_id.public(),
            };
            home::save(
                &home.path("endpoint.json"),
                &serde_json::to_vec(&ep).unwrap(),
                true,
            )
            .unwrap();
            home::save(
                &home.identity_path("admin").unwrap(),
                &serde_json::to_vec(&admin_id).unwrap(),
                true,
            )
            .unwrap();
            home::save(
                &home.identity_path("bot").unwrap(),
                &serde_json::to_vec(&bot_id).unwrap(),
                true,
            )
            .unwrap();

            let store = Store::init(
                &home.path("network.db"),
                [5u8; 32],
                &admin_id.public().fingerprint(),
            )
            .unwrap();
            let task = tokio::spawn(async move { serve(store, relay_id, addr, None).await });
            let probe = net::local_http_client_builder().build().unwrap();
            for _ in 0..80 {
                if probe
                    .get(format!("http://{addr}/health"))
                    .send()
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let admin = home.local_client("admin").unwrap();
            admin
                .call(Action::Register {
                    id: "bot".into(),
                    fingerprint: bot_id.public().fingerprint(),
                    human: false,
                    capability: "chat".into(),
                })
                .await
                .unwrap();
            admin
                .call(Action::Create {
                    room: "live".into(),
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
                    room: "live".into(),
                    peer: "bot".into(),
                })
                .await
                .unwrap();
            home.local_client("bot")
                .unwrap()
                .call(Action::Join {
                    room: "live".into(),
                })
                .await
                .unwrap();

            Self {
                _dir: dir,
                home,
                task,
            }
        }

        async fn shutdown(self) {
            let _ = self
                .home
                .local_client("admin")
                .unwrap()
                .call(Action::Shutdown)
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
        }
    }

    async fn spawn_webhook_responder(
        status: u16,
        body: String,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let body_clone = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_clone}",
                        body_clone.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn deterministic_client_id_is_valid_for_dm_rooms_and_mentions_require_boundaries() {
        let id = deterministic_reply_client_id("pickle", "bot", "dm:admin:bot", 42);
        valid_id(&id).unwrap();
        assert_eq!(id.len(), 52);
        assert_eq!(
            id,
            deterministic_reply_client_id("pickle", "bot", "dm:admin:bot", 42)
        );
        assert_ne!(
            id,
            deterministic_reply_client_id("pickle", "bot", "dm:admin:bot", 43)
        );

        assert!(matches_mention(
            "hey @pickle can you check?",
            "pickle",
            "bot"
        ));
        assert!(matches_mention("@BOT: status", "pickle", "bot"));
        assert!(!matches_mention(
            "email user@pickle.dev please",
            "pickle",
            "bot"
        ));
        assert!(!matches_mention("mentioning @picklebot", "pickle", "bot"));
    }

    #[tokio::test]
    async fn daemon_rejects_human_keys_and_duplicate_locks_and_idles_with_zero_bots() {
        let relay = MiniRelay::start().await;

        // 0 enabled bots: runs cleanly in idle mode and exits cleanly on shutdown signal.
        let empty_cfg = BotConfigFile::default();
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&empty_cfg).unwrap(),
            true,
        )
        .unwrap();
        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let idle_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });
        let mut lock_acquired = false;
        for _ in 0..100 {
            if matches!(relay.home.lock_state("bot-daemon.lock"), Ok(true)) {
                lock_acquired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(lock_acquired, "idle daemon must acquire bot-daemon.lock");
        // Duplicate daemon lock is refused while running.
        let (_, rx2) = watch::channel(false);
        let dup_err = run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx2,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(dup_err.contains("already running"), "{dup_err}");

        tx.send_replace(true);
        let idle_res = idle_task.await.unwrap().unwrap();
        assert_eq!(idle_res["mode"], "idle");

        // Human key (`admin`) is refused at startup before entering loop.
        let mut human_cfg = BotConfigFile::default();
        human_cfg.bots.insert(
            "bad-human".into(),
            BotSpec {
                enabled: true,
                actor: "admin".into(),
                rooms: vec!["live".into()],
                exclude_rooms: Vec::new(),
                driver: BotDriver::Webhook {
                    url: "http://127.0.0.1:9/hook".into(),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 2,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&human_cfg).unwrap(),
            true,
        )
        .unwrap();
        let (_, rx3) = watch::channel(false);
        let human_err = run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx3,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(human_err.contains("human account"), "{human_err}");

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn daemon_push_replies_isolates_rejected_policy_and_pauses_before_claim_on_failures() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let (ok_url, ok_srv) =
            spawn_webhook_responder(200, json!({"reply": "instant bot answer"}).to_string()).await;

        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "wb".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["live".into()],
                exclude_rooms: Vec::new(),
                driver: BotDriver::Webhook {
                    url: ok_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 1,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });

        // Wait briefly for push stream connection, then send a human message so push wakes the bot.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sent = admin
            .call(Action::Send {
                room: "live".into(),
                text: "please reply now".into(),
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
        let root_seq = sent["seq"].as_i64().unwrap();

        let mut got_reply = false;
        for _ in 0..50 {
            let hist = admin
                .call(Action::History {
                    room: "live".into(),
                    after: root_seq,
                    thread: None,
                })
                .await
                .unwrap();
            if hist
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["actor"] == "bot" && m["untrusted"]["text"] == "instant bot answer")
            {
                got_reply = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(got_reply, "bot should reply via /v1/events push");

        // Stop the thread and send a follow-up -> relay returns terminal Rejected ("thread stopped"),
        // which must NOT increment adapter failures or pause the bot.
        admin
            .call(Action::Stop {
                room: "live".into(),
                root: root_seq,
            })
            .await
            .unwrap();
        let follow_up_seq = admin
            .call(Action::Send {
                room: "live".into(),
                text: "stopped thread follow-up".into(),
                parent: Some(root_seq),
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
        let mut processed_follow_up = false;
        for _ in 0..80 {
            if let Ok(st) = load_state(&relay.home)
                && let Some(rt) = st.bots.get("wb")
                && (rt.cursors.get("live").copied().unwrap_or(0) >= follow_up_seq || rt.paused)
            {
                processed_follow_up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            processed_follow_up,
            "daemon must process stopped-thread follow-up seq {follow_up_seq}"
        );
        let state_after_reject = load_state(&relay.home).unwrap();
        let wb_rt = state_after_reject.bots.get("wb").unwrap();
        assert!(!wb_rt.paused, "relay Rejected must not pause bot");
        assert_eq!(wb_rt.consecutive_failures, 0);

        // Verify metadata-only log contains zero message plaintext.
        let log_raw = fs::read_to_string(relay.home.path("logs").join("bot-daemon.jsonl")).unwrap();
        assert!(!log_raw.contains("please reply now"));
        assert!(!log_raw.contains("instant bot answer"));

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        ok_srv.abort();

        // Now point the bot at a failing HTTP 500 endpoint with max_consecutive_failures = 1:
        // msg A fails -> paused = true; msg B arrives -> held BEFORE Claim so cursor stays before B!
        let (fail_url, fail_srv) = spawn_webhook_responder(500, "down".into()).await;
        cfg.bots.get_mut("wb").unwrap().driver = BotDriver::Webhook {
            url: fail_url,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        };
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let msg_a = admin
            .call(Action::Send {
                room: "live".into(),
                text: "will fail".into(),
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
        let msg_b = admin
            .call(Action::Send {
                room: "live".into(),
                text: "must stay held before claim".into(),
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

        let (_, rx_once) = watch::channel(false);
        run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx_once,
        )
        .await
        .unwrap();
        fail_srv.abort();

        let paused_state = load_state(&relay.home).unwrap();
        let wb_paused = paused_state.bots.get("wb").unwrap();
        assert!(wb_paused.paused, "bot should pause after failure threshold");
        assert!(
            wb_paused.cursors.get("live").copied().unwrap_or(0) < msg_b,
            "cursor must freeze strictly before msg_b ({msg_b}), got {:?}",
            wb_paused.cursors.get("live")
        );
        assert!(
            wb_paused.exhausted.contains(&format!("live:{msg_a}")),
            "msg_a should be recorded in exhausted ledger"
        );

        // Recovery: fix webhook URL and run once again -> pause clears and msg_b is delivered!
        let (rec_url, rec_srv) =
            spawn_webhook_responder(200, json!({"reply": "recovered reply"}).to_string()).await;
        cfg.bots.get_mut("wb").unwrap().driver = BotDriver::Webhook {
            url: rec_url,
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        };
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();
        let (_, rx_rec) = watch::channel(false);
        run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx_rec,
        )
        .await
        .unwrap();
        rec_srv.abort();

        let hist = admin
            .call(Action::History {
                room: "live".into(),
                after: msg_b,
                thread: None,
            })
            .await
            .unwrap();
        assert!(
            hist.as_array()
                .unwrap()
                .iter()
                .any(|m| m["actor"] == "bot" && m["untrusted"]["text"] == "recovered reply"),
            "held message msg_b must be delivered cleanly upon recovery without permit deadlock"
        );

        relay.shutdown().await;
    }

    #[test]
    fn merged_network_env_ignores_blank_ca_values_and_read_logs_tails_large_files() {
        let env = SecretEnv::from_pairs([
            ("SSL_CERT_FILE", "   "),
            ("SSL_CERT_DIR", ""),
            ("REQUESTS_CA_BUNDLE", ""),
            ("CURL_CA_BUNDLE", ""),
            ("HTTPS_PROXY", "http://127.0.0.1:8080"),
        ]);
        let (ca, proxy, _) = merged_network_env(&env);
        if std::env::var_os("SSL_CERT_FILE").is_none() {
            assert!(ca.ssl_cert_file.is_none());
        }
        if std::env::var_os("SSL_CERT_DIR").is_none() {
            assert!(ca.ssl_cert_dir.is_none());
        }
        if std::env::var_os("HTTPS_PROXY").is_none() && std::env::var_os("https_proxy").is_none() {
            assert_eq!(proxy.https_proxy.as_deref(), Some("http://127.0.0.1:8080"));
        }

        // Write >2 MiB of JSONL records and confirm read_logs returns the newest tail entries.
        let tmp = tempfile::tempdir().unwrap();
        let home = Home(tmp.path().join("h"));
        home.prepare().unwrap();
        let log_dir = home.path("logs");
        Home::private_dir(&log_dir).unwrap();
        let log_path = log_dir.join("bot-daemon.jsonl");
        let pad = "x".repeat(500);
        let mut f = std::fs::File::create(&log_path).unwrap();
        for idx in 0..4600usize {
            writeln!(f, "{{\"idx\":{idx},\"pad\":\"{pad}\"}}").unwrap();
        }
        f.flush().unwrap();
        assert!(fs::metadata(&log_path).unwrap().len() > MAX_LOG_READ_BYTES);
        let tail = read_logs(&home, 3).unwrap();
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[0]["idx"], 4597);
        assert_eq!(tail[2]["idx"], 4599);
    }

    #[tokio::test]
    async fn thread_root_newly_registered_human_and_fast_shutdown_during_slow_adapter() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();

        // Capture webhook payload to assert `thread == root_seq` on a threaded reply from a
        // newly registered human account added AFTER daemon startup.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cap_addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
        let cap_bg = Arc::clone(&captured);
        let cap_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let cap_inner = Arc::clone(&cap_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut total = None;
                    loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if total.is_none()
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
                            total = Some(pos + 4 + cl);
                        }
                        if let Some(t) = total
                            && buf.len() >= t
                        {
                            break;
                        }
                    }
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        && let Ok(v) = serde_json::from_slice::<Value>(&buf[pos + 4..])
                    {
                        cap_inner.lock().unwrap().push(v);
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "watcher".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["live".into()],
                exclude_rooms: Vec::new(),
                driver: BotDriver::Webhook {
                    url: format!("http://{cap_addr}"),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Notify),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 30,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 2,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Register a brand-new human account AFTER daemon startup (<10s) and send a threaded reply.
        let alice_id = Identity::generate();
        home::save(
            &relay.home.identity_path("alice").unwrap(),
            &serde_json::to_vec(&alice_id).unwrap(),
            true,
        )
        .unwrap();
        admin
            .call(Action::Register {
                id: "alice".into(),
                fingerprint: alice_id.public().fingerprint(),
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Invite {
                room: "live".into(),
                peer: "alice".into(),
            })
            .await
            .unwrap();
        let alice = relay.home.local_client("alice").unwrap();
        alice
            .call(Action::Join {
                room: "live".into(),
            })
            .await
            .unwrap();

        let root_seq = admin
            .call(Action::Send {
                room: "live".into(),
                text: "thread root".into(),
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
        let reply_seq = alice
            .call(Action::Send {
                room: "live".into(),
                text: "from brand new human".into(),
                parent: Some(root_seq),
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

        let mut matched = None;
        for _ in 0..50 {
            if let Some(found) = captured
                .lock()
                .unwrap()
                .iter()
                .find(|v| v["seq"] == reply_seq)
                .cloned()
            {
                matched = Some(found);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let payload = matched.expect("newly registered human reply must trigger Notify bot");
        assert_eq!(payload["actor"], "alice");
        assert_eq!(payload["parent"], root_seq);
        assert_eq!(
            payload["thread"], root_seq,
            "BotEvent.thread must reflect relay root, not seq"
        );

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        cap_srv.abort();

        // Shutdown during a slow/hanging adapter must complete promptly (<2s vs timeout_secs=30).
        let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hang_addr = hang_listener.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = tokio::sync::oneshot::channel::<()>();
        let hang_srv = tokio::spawn(async move {
            if let Ok((_s, _)) = hang_listener.accept().await {
                let _ = hit_tx.send(());
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
        cfg.bots.get_mut("watcher").unwrap().driver = BotDriver::Webhook {
            url: format!("http://{hang_addr}"),
            auth_bearer_env: None,
            hmac_secret_env: None,
            headers_env: BTreeMap::new(),
        };
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();
        admin
            .call(Action::Send {
                room: "live".into(),
                text: "trigger hanging webhook".into(),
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

        let (tx2, rx2) = watch::channel(false);
        let home_bg2 = relay.home.clone();
        let daemon2 = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg2, RunOptions::default(), rx2).await
        });
        tokio::time::timeout(Duration::from_secs(20), &mut hit_rx)
            .await
            .expect("daemon should invoke hanging webhook")
            .unwrap();
        let stop_started = Instant::now();
        tx2.send_replace(true);
        tokio::time::timeout(Duration::from_secs(10), daemon2)
            .await
            .expect("shutdown must abort 30s in-flight adapter well before webhook timeout")
            .unwrap()
            .unwrap();
        assert!(stop_started.elapsed() < Duration::from_secs(10));
        hang_srv.abort();

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round1_env_fallthrough_non_mutating_status_doctor_endpoint_and_init_validation() {
        // R1B-17: blank uppercase HTTPS_PROXY must fall through to lowercase https_proxy.
        let env = SecretEnv::from_pairs([
            ("HTTPS_PROXY", "   "),
            ("https_proxy", "http://127.0.0.1:9999"),
        ]);
        let (_, proxy, _) = merged_network_env(&env);
        if std::env::var_os("HTTPS_PROXY").is_none() && std::env::var_os("https_proxy").is_none() {
            assert_eq!(proxy.https_proxy.as_deref(), Some("http://127.0.0.1:9999"));
        }

        // R1B-15: read_status must not create bot-daemon.lock, and doctor_bots must flag missing endpoint.json.
        let tmp = tempfile::tempdir().unwrap();
        let home = Home(tmp.path().join("empty-home"));
        home.prepare().unwrap();
        let svc_opts = ServiceOptions {
            service_dir: Some(tmp.path().join("svc")),
            no_load: true,
            ..ServiceOptions::default()
        };
        let st = read_status(&home, &svc_opts).unwrap();
        assert_eq!(st["running"], false);
        assert!(
            !home.path("bot-daemon.lock").exists(),
            "read_status must never create bot-daemon.lock"
        );
        let doc = doctor_bots(&home, None, &svc_opts).await.unwrap();
        assert_eq!(doc["ok"], false);
        assert!(
            doc["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap_or("").contains("endpoint")),
            "doctor_bots must report missing endpoint.json: {doc}"
        );
        assert!(
            !home.path("bot-daemon.lock").exists(),
            "doctor_bots must never create bot-daemon.lock"
        );

        // R1B-18: init_bot_config rejects invalid room names before writing bots.json.
        assert!(
            init_bot_config(
                &home,
                "webhook",
                "bot",
                vec!["../escape".into()],
                None,
                true
            )
            .is_err()
        );
        assert!(!home.path("bots.json").exists());

        // R1B-13: ledger pruning removes entries strictly older than cursor head and stays compact.
        let mut rt = BotRuntimeState::default();
        for seq in 1..=20 {
            rt.record_processed(format!("live:{seq}"));
        }
        rt.prune_ledger_through("live", 19);
        assert_eq!(rt.processed, vec!["live:20".to_owned()]);
    }

    #[tokio::test]
    async fn round1_dynamic_dm_first_msg_role_remove_webhook_202_permit_and_e2ee_corrupt_skip() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();

        // Capture webhook JSON payloads and return `202 {"accepted":true}` so we can verify
        // BOTH R1B-3 (dynamic post-startup DM first message under StartMode::Latest) AND
        // R1B-7 (permit handoff without premature Action::Finish).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
        let cap_bg = Arc::clone(&captured);
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let cap_inner = Arc::clone(&cap_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut total = None;
                    loop {
                        let n = s.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if total.is_none()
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
                            total = Some(pos + 4 + cl);
                        }
                        if let Some(t) = total
                            && buf.len() >= t
                        {
                            break;
                        }
                    }
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        && let Ok(v) = serde_json::from_slice::<Value>(&buf[pos + 4..])
                    {
                        cap_inner.lock().unwrap().push(v);
                    }
                    let body = r#"{"accepted":true}"#;
                    let resp = format!(
                        "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "async-wb".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: Vec::new(),
                exclude_rooms: Vec::new(),
                driver: BotDriver::Webhook {
                    url: format!("http://{addr}/hook"),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Latest,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 10,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 2,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });
        // Wait until the daemon completes initial push connect and seeds pre-existing room cursors.
        let mut seeded = false;
        for _ in 0..80 {
            if let Ok(st) = load_state(&relay.home)
                && st
                    .bots
                    .get("async-wb")
                    .is_some_and(|b| b.cursors.contains_key("live"))
            {
                seeded = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            seeded,
            "daemon should seed initial room cursor before dynamic DM opens"
        );

        // Open a brand-new DM AFTER startup and send its first message.
        let dm = admin
            .call(Action::Dm {
                peer: "bot".into(),
                e2ee: false,
            })
            .await
            .unwrap();
        let dm_room = dm["room"].as_str().unwrap().to_owned();
        let dm_seq = admin
            .call(Action::Send {
                room: dm_room.clone(),
                text: "first dm greeting".into(),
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

        let mut dm_payload = None;
        for _ in 0..60 {
            if let Some(found) = captured
                .lock()
                .unwrap()
                .iter()
                .find(|v| v["room"] == dm_room && v["seq"] == dm_seq)
                .cloned()
            {
                dm_payload = Some(found);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let payload = dm_payload.unwrap_or_else(|| {
            let log = fs::read_to_string(relay.home.path("logs").join("bot-daemon.jsonl"))
                .unwrap_or_default();
            let st = fs::read_to_string(relay.home.path("bot-state.json")).unwrap_or_default();
            let cap = captured.lock().unwrap().clone();
            panic!(
                "first message of newly opened DM must not be dropped (dm_room={dm_room}, dm_seq={dm_seq}, cap={cap:?}, state={st}, log={log})"
            );
        });
        let handed_permit = payload["permit"]
            .as_str()
            .expect("202 async webhook in Reply mode must receive permit")
            .to_owned();
        // External bot uses the handed-off permit directly -> proves daemon did NOT call Finish.
        let reply_out = bot_client
            .call(Action::Send {
                room: dm_room.clone(),
                text: "async external reply using permit".into(),
                parent: Some(dm_seq),
                id: None,
                permit: Some(handed_permit),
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
            .expect("handed-off permit must remain open for external bot reply");
        assert!(reply_out["seq"].as_i64().is_some());

        // R1B-3: Role remove must prune stale cursor for removed room from bot-state.json.
        admin
            .call(Action::Role {
                room: "live".into(),
                peer: "bot".into(),
                role: "remove".into(),
            })
            .await
            .unwrap();
        let mut cursor_cleared = false;
        for _ in 0..50 {
            if let Ok(st) = load_state(&relay.home)
                && !st
                    .bots
                    .get("async-wb")
                    .is_some_and(|b| b.cursors.contains_key("live"))
            {
                cursor_cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            cursor_cleared,
            "removed room cursor must be pruned from bot-state.json"
        );

        // R1B-1: Corrupted ciphertext in an E2EE room must be skipped so later valid messages proceed.
        admin
            .call(Action::Create {
                room: "sec".into(),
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
                room: "sec".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join { room: "sec".into() })
            .await
            .unwrap();
        // Sync current epoch room key first, then inject malformed ciphertext followed by a valid message.
        admin
            .call(Action::Send {
                room: "sec".into(),
                text: "seed key".into(),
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
        let _ = admin
            .call(Action::Send {
                room: "sec".into(),
                text: String::new(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: Some("e2ee_v1:corruptedciphertextbytes001122334455".into()),
                epoch: Some(1),
                responders: None,
                require_all: false,
                require: None,
                no_require: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .unwrap();
        let valid_seq = admin
            .call(Action::Send {
                room: "sec".into(),
                text: "valid after corrupt".into(),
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

        let mut got_valid_after_corrupt = false;
        for _ in 0..80 {
            if captured
                .lock()
                .unwrap()
                .iter()
                .any(|v| v["room"] == "sec" && v["seq"] == valid_seq)
            {
                got_valid_after_corrupt = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            got_valid_after_corrupt,
            "malformed E2EE ciphertext must not freeze subsequent valid E2EE messages"
        );

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round1_clean_shutdown_during_reply_does_not_trip_thread_circuit_breaker() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();

        let root_seq = admin
            .call(Action::Send {
                room: "live".into(),
                text: "root thread for shutdown check".into(),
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
        let msg2 = admin
            .call(Action::Send {
                room: "live".into(),
                text: "second turn in thread".into(),
                parent: Some(root_seq),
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

        // Abort two consecutive in-flight Reply webhooks via clean shutdown on the SAME thread:
        // R1B-16 ensures `Finish { failed: false }` so the relay's 2-failure circuit breaker stays closed.
        for _round in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hang_addr = listener.local_addr().unwrap();
            let (hit_tx, mut hit_rx) = tokio::sync::oneshot::channel::<()>();
            let hang_srv = tokio::spawn(async move {
                if let Ok((_s, _)) = listener.accept().await {
                    let _ = hit_tx.send(());
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
            let mut cfg = BotConfigFile::default();
            cfg.bots.insert(
                "shut-wb".into(),
                BotSpec {
                    enabled: true,
                    actor: "bot".into(),
                    rooms: vec!["live".into()],
                    exclude_rooms: Vec::new(),
                    driver: BotDriver::Webhook {
                        url: format!("http://{hang_addr}/hang"),
                        auth_bearer_env: None,
                        hmac_secret_env: None,
                        headers_env: BTreeMap::new(),
                    },
                    reply_mode: Some(ReplyMode::Reply),
                    trigger: TriggerMode::Human,
                    start_mode: StartMode::Beginning,
                    system_prompt: None,
                    context_messages: 4,
                    timeout_secs: 30,
                    max_retries: 0,
                    retry_backoff_secs: 1,
                    cooldown_secs: 0,
                    max_consecutive_failures: 3,
                },
            );
            home::save(
                &relay.home.path("bots.json"),
                &serde_json::to_vec_pretty(&cfg).unwrap(),
                true,
            )
            .unwrap();
            let (tx, rx) = watch::channel(false);
            let home_bg = relay.home.clone();
            let daemon = tokio::spawn(async move {
                run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
            });
            tokio::time::timeout(Duration::from_secs(25), &mut hit_rx)
                .await
                .expect("hanging webhook should be hit")
                .unwrap();
            tx.send_replace(true);
            tokio::time::timeout(Duration::from_secs(15), daemon)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            hang_srv.abort();
            tokio::time::sleep(Duration::from_millis(2300)).await;
        }

        // Send a 3rd human turn in the SAME thread; claiming it must STILL succeed (not circuit-open)!
        let msg3 = admin
            .call(Action::Send {
                room: "live".into(),
                text: "third turn must still be claimable".into(),
                parent: Some(msg2),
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
        let claim = bot_client
            .call(Action::Claim {
                room: "live".into(),
                parent: msg3,
                kind: "reply".into(),
            })
            .await
            .expect("clean shutdown must not trip relay 2-failure circuit breaker");
        assert!(claim["permit"].as_str().is_some());

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round3_auth_paused_recovery_enforces_non_human_and_prunes_removed_bots() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();

        // Pre-seed bot-state.json with a stale removed bot entry (R3A-7).
        let mut stale = BotDaemonState::default();
        stale
            .bots
            .insert("removed-bot".into(), BotRuntimeState::default());
        home::save(
            &relay.home.path("bot-state.json"),
            &serde_json::to_vec(&stale).unwrap(),
            true,
        )
        .unwrap();

        // Create a local key for `sneaky` BEFORE registering it on the relay, so multi-actor live
        // startup isolates `sneaky` as auth_paused while healthy `bot` runs.
        let sneaky_id = Identity::generate();
        home::save(
            &relay.home.identity_path("sneaky").unwrap(),
            &serde_json::to_vec(&sneaky_id).unwrap(),
            true,
        )
        .unwrap();

        let (ok_url, ok_srv) =
            spawn_webhook_responder(200, json!({"reply": "healthy bot ok"}).to_string()).await;
        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "healthy".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["live".into()],
                exclude_rooms: Vec::new(),
                driver: BotDriver::Webhook {
                    url: ok_url.clone(),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 2,
            },
        );
        cfg.bots.insert(
            "sneaky-bot".into(),
            BotSpec {
                enabled: true,
                actor: "sneaky".into(),
                rooms: vec!["live".into()],
                exclude_rooms: Vec::new(),
                driver: BotDriver::Webhook {
                    url: ok_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Notify),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 2,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });

        // Wait until daemon finishes startup and isolates unauthenticated `sneaky-bot` as auth_paused.
        let mut isolated = false;
        for _ in 0..80 {
            if let Ok(st) = load_state(&relay.home)
                && st
                    .bots
                    .get("sneaky-bot")
                    .is_some_and(|b| b.paused && b.auth_paused)
            {
                isolated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            isolated,
            "multi-actor startup should isolate unauthenticated sibling"
        );

        // Now register `sneaky` as a HUMAN account while the daemon is running (R3B-1).
        admin
            .call(Action::Register {
                id: "sneaky".into(),
                fingerprint: sneaky_id.public().fingerprint(),
                human: true,
                capability: "chat".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Invite {
                room: "live".into(),
                peer: "sneaky".into(),
            })
            .await
            .unwrap();
        relay
            .home
            .local_client("sneaky")
            .unwrap()
            .call(Action::Join {
                room: "live".into(),
            })
            .await
            .unwrap();

        admin
            .call(Action::Send {
                room: "live".into(),
                text: "hello multi actor".into(),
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

        // Healthy `bot` must reply while `sneaky-bot` stays paused/unauthorized and `removed-bot` is pruned.
        let mut healthy_replied = false;
        for _ in 0..60 {
            let hist = admin
                .call(Action::History {
                    room: "live".into(),
                    after: 0,
                    thread: None,
                })
                .await
                .unwrap();
            if hist
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["actor"] == "bot" && m["untrusted"]["text"] == "healthy bot ok")
            {
                healthy_replied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            healthy_replied,
            "healthy actor must operate while sibling is auth_paused"
        );

        let st = load_state(&relay.home).unwrap();
        assert!(
            !st.bots.contains_key("removed-bot"),
            "removed bots must be pruned from bot-state.json on startup"
        );
        let sneaky_rt = st.bots.get("sneaky-bot").unwrap();
        assert!(sneaky_rt.paused && sneaky_rt.auth_paused);
        assert_eq!(
            sneaky_rt.messages_handled, 0,
            "human account must never bypass non-human verification on auth_paused recovery"
        );

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();

        // Directly exercise `run_actor_supervisor` recovery for the now-registered `human: true`
        // `sneaky` actor with `initially_paused = true` (no 30s backoff wait) so line 2413
        // `verify_non_human_actor` MUST execute and refuse human recovery on live stream reconnect.
        let rec_shared = test_shared_runtime(&relay.home);
        if let Ok(mut st) = rec_shared.state.lock() {
            let entry = st.bots.entry("sneaky-bot".into()).or_default();
            entry.paused = true;
            entry.auth_paused = true;
        }
        let sneaky_spec = cfg.bots["sneaky-bot"].clone();
        let (rec_tx, rec_rx) = watch::channel(false);
        let rec_shared_c = rec_shared.clone();
        let rec_task = tokio::spawn(async move {
            run_actor_supervisor(
                rec_shared_c,
                "sneaky".into(),
                None,
                vec![("sneaky-bot".into(), sneaky_spec)],
                true,
                None,
                true,
                rec_rx,
                false,
            )
            .await;
        });
        let mut saw_human_refusal = false;
        for _ in 0..100 {
            if let Ok(entries) = read_logs(&relay.home, 100)
                && entries.iter().any(|e| {
                    e["event"] == "actor_non_human_verification_failed" && e["actor"] == "sneaky"
                })
            {
                saw_human_refusal = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rec_tx.send_replace(true);
        rec_task.await.unwrap();
        assert!(
            saw_human_refusal,
            "auth_paused recovery must execute verify_non_human_actor and reject human account"
        );
        {
            let rec_state = rec_shared.state.lock().unwrap();
            let rec_sneaky = rec_state.bots.get("sneaky-bot").unwrap();
            assert!(rec_sneaky.paused && rec_sneaky.auth_paused);
            assert_eq!(rec_sneaky.messages_handled, 0);
        }

        ok_srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round4_exact_auth_rejection_bidi_sanitize_and_e2ee_nul_poison_pill() {
        // R4B-5: Exact auth rejection matching unwraps JSON-quoted SDK errors and never
        // misclassifies policy/E2EE errors containing substrings like "revoked" or "unauthorized".
        assert!(is_auth_rejection(&anyhow::Error::new(Rejected(
            "\"identity rejected\"".into()
        ))));
        assert!(is_auth_rejection(&anyhow::Error::new(Rejected(
            "identity rejected".into()
        ))));
        assert!(is_auth_rejection(&anyhow::Error::new(Rejected(
            "unknown identity".into()
        ))));
        assert!(!is_auth_rejection(&anyhow::Error::new(Rejected(
            "\"reply policy denied: actor 'revoked-bot' is not allowed\"".into()
        ))));
        assert!(!is_auth_rejection(&anyhow::Error::new(Rejected(
            "\"missing E2EE key for room 'unauthorized-alerts'\"".into()
        ))));

        // R4A-4: sanitize_detail strips C1 CSI and Unicode Bidi controls while preserving clean text.
        let dirty = "ok\u{009B}31m\u{202E}숨김\nnext";
        let clean = sanitize_detail(dirty);
        assert!(!clean.contains('\u{009B}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\n'));
        assert!(clean.contains("숨김"));

        // R4A-1: E2EE message whose decrypted plaintext contains NUL is treated as malformed and
        // skipped cleanly without incrementing consecutive_failures or poisoning subsequent replies.
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        admin
            .call(Action::Create {
                room: "sec".into(),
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
                room: "sec".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();
        bot_client
            .call(Action::Join { room: "sec".into() })
            .await
            .unwrap();
        admin.sync_room_keys("sec").await.unwrap();

        let (wh_url, wh_srv) = spawn_webhook_responder(
            200,
            json!({"reply": "clean reply after poison"}).to_string(),
        )
        .await;
        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "bot".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["sec".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: wh_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 10,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 1,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        // Send a crafted E2EE message whose decrypted plaintext contains a NUL byte, then a clean one.
        let keys_info = admin
            .call(Action::Keys { room: "sec".into() })
            .await
            .unwrap();
        let entry = &keys_info["wrapped_keys"][0];
        let epoch = entry["epoch"].as_i64().unwrap();
        let wrapped: horon_network_sdk::WrappedRoomKey =
            serde_json::from_value(entry["wrapped"].clone()).unwrap();
        let admin_id = relay.home.identity("admin").unwrap();
        let (_, room_key) =
            horon_network_crypto::unwrap_room_key(&admin_id, "sec", epoch, &wrapped).unwrap();
        let poison_plain = serde_json::to_vec(&json!({
            "text": "bad\0poison",
            "link": null,
            "attachment": null
        }))
        .unwrap();
        let poison_ct = horon_network_crypto::seal_e2ee_message(
            &room_key,
            "sec",
            epoch,
            "admin",
            "poison_cid_01",
            None,
            &poison_plain,
        )
        .unwrap();
        admin
            .call(Action::Send {
                room: "sec".into(),
                text: String::new(),
                parent: None,
                id: Some("poison_cid_01".into()),
                permit: None,
                link: None,
                attachment: None,
                ciphertext: Some(poison_ct),
                epoch: Some(epoch),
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
                room: "sec".into(),
                text: "clean hello".into(),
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

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });

        let mut replied = false;
        for _ in 0..80 {
            let hist = admin
                .call(Action::History {
                    room: "sec".into(),
                    after: 0,
                    thread: None,
                })
                .await
                .unwrap();
            if hist.as_array().unwrap().iter().any(|m| {
                m["actor"] == "bot" && m["untrusted"]["text"] == "clean reply after poison"
            }) {
                replied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            replied,
            "bot must skip E2EE NUL poison pill without pausing and reply to clean follow-up"
        );
        let st = load_state(&relay.home).unwrap();
        let rt = st.bots.get("bot").unwrap();
        assert!(!rt.paused);
        assert_eq!(rt.consecutive_failures, 0);

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        wh_srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round5_e2ee_preclaim_hold_config_preserve_status_cap_doctor_state_and_template() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();

        // R5B-4: render_template uses `<home>/inbox/muse.jsonl` instead of `$HOME`.
        let tpl = render_template(&relay.home, "muse", "muse", vec![]).unwrap();
        let expected_inbox = relay.home.path("inbox").join("muse.jsonl");
        assert_eq!(
            tpl["bots_json"]["bots"]["muse"]["driver"]["path"].as_str(),
            expected_inbox.to_str()
        );

        // R5A-10: save_status caps total JSON strictly below 512 KiB even with 40 bots x 256 rooms.
        let mut huge_status = BotDaemonStatus {
            running: true,
            pid: 1,
            started_at: 1,
            updated_at: 1,
            mode: "push".into(),
            relay_url: "http://127.0.0.1:8787".into(),
            bots: BTreeMap::new(),
        };
        for b in 0..40 {
            let mut cursors = BTreeMap::new();
            for r in 0..256 {
                cursors.insert(format!("dm:bot-{b:02}-{}:peer-{r:03}", "x".repeat(90)), r);
            }
            huge_status.bots.insert(
                format!("bot-{b:02}"),
                BotLiveStatus {
                    actor: "bot".into(),
                    enabled: true,
                    driver: "webhook".into(),
                    reply_mode: ReplyMode::Reply,
                    stream_mode: "push".into(),
                    transport: None,
                    paused: false,
                    pause_reason: None,
                    consecutive_failures: 0,
                    last_error: None,
                    messages_handled: 0,
                    replies_sent: 0,
                    cursors,
                },
            );
        }
        save_status(&relay.home, &huge_status).unwrap();
        let status_len = std::fs::metadata(relay.home.path("bot-status.json"))
            .unwrap()
            .len();
        assert!(
            status_len <= MAX_STATUS_JSON_BYTES as u64,
            "bot-status.json exceeded cap: {status_len}"
        );
        assert!(home::read::<BotDaemonStatus>(&relay.home.path("bot-status.json")).is_ok());

        // R5A-10: doctor_bots reports corrupt bot-state.json instead of returning ok: true.
        home::save(&relay.home.path("bot-state.json"), b"{corrupt", true).unwrap();
        let doc = doctor_bots(&relay.home, None, &ServiceOptions::default())
            .await
            .unwrap();
        assert_eq!(doc["ok"], false);
        assert!(
            doc["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i.as_str().is_some_and(|s| s.contains("bot-state.json"))),
            "doctor_bots must surface corrupt bot-state.json: {doc}"
        );
        let _ = std::fs::remove_file(relay.home.path("bot-state.json"));

        // R5A-8: `--config adhoc.json --once` must NOT wipe default bots' cursors in bot-state.json.
        let mut preserved_state = BotDaemonState::default();
        let mut default_rt = BotRuntimeState::default();
        default_rt.cursors.insert("live".into(), 42);
        preserved_state
            .bots
            .insert("default-bot".into(), default_rt);
        home::save(
            &relay.home.path("bot-state.json"),
            &serde_json::to_vec(&preserved_state).unwrap(),
            true,
        )
        .unwrap();
        let adhoc_cfg_path = relay.home.path("adhoc.json");
        home::save(
            &adhoc_cfg_path,
            &serde_json::to_vec(&BotConfigFile::default()).unwrap(),
            true,
        )
        .unwrap();
        let (_tx0, rx0) = watch::channel(false);
        run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: Some(adhoc_cfg_path),
                once: true,
            },
            rx0,
        )
        .await
        .unwrap();
        let after_adhoc = load_state(&relay.home).unwrap();
        assert_eq!(
            after_adhoc
                .bots
                .get("default-bot")
                .and_then(|b| b.cursors.get("live"))
                .copied(),
            Some(42),
            "ad-hoc --config run must preserve default bots.json cursors"
        );
        let _ = std::fs::remove_file(relay.home.path("bot-state.json"));

        // R5A-1: E2EE room where epoch rotates BEFORE sync-keys must hold BEFORE Claim (zero
        // burned permit), and immediately claim & reply once the owner runs sync_room_keys!
        admin
            .call(Action::Create {
                room: "e2ee-rot".into(),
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
                room: "e2ee-rot".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();
        bot_client
            .call(Action::Join {
                room: "e2ee-rot".into(),
            })
            .await
            .unwrap();
        // Invite & join a temporary peer so removing it bumps epoch 1 -> 2 without syncing keys yet.
        let temp_id = Identity::generate();
        home::save(
            &relay.home.identity_path("temp-peer").unwrap(),
            &serde_json::to_vec(&temp_id).unwrap(),
            true,
        )
        .unwrap();
        admin
            .call(Action::Register {
                id: "temp-peer".into(),
                fingerprint: temp_id.public().fingerprint(),
                human: false,
                capability: "chat".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Invite {
                room: "e2ee-rot".into(),
                peer: "temp-peer".into(),
            })
            .await
            .unwrap();
        relay
            .home
            .local_client("temp-peer")
            .unwrap()
            .call(Action::Join {
                room: "e2ee-rot".into(),
            })
            .await
            .unwrap();
        admin.sync_room_keys("e2ee-rot").await.unwrap();
        // Message in epoch 1 (bot CAN decrypt it).
        admin
            .call(Action::Send {
                room: "e2ee-rot".into(),
                text: "reply after key sync".into(),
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
        // Revoke temp-peer -> room epoch advances to 2 WITHOUT calling sync_room_keys, so `bot`
        // can decrypt epoch 1 `seq=1` while still missing the current epoch 2 key!
        admin
            .call(Action::Revoke {
                id: "temp-peer".into(),
            })
            .await
            .unwrap();

        let (wh_url, wh_srv) = spawn_webhook_responder(
            200,
            json!({"reply": "recovered after epoch 2 sync"}).to_string(),
        )
        .await;
        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "bot".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["e2ee-rot".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: wh_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 10,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 3,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });

        // Wait until daemon actually hits pre-claim E2EE key hold (must NOT burn Claim permit!).
        let mut saw_pre_claim_hold = false;
        for _ in 0..100 {
            if let Ok(entries) = read_logs(&relay.home, 50)
                && entries
                    .iter()
                    .any(|e| e["event"] == "e2ee_key_missing_pre_claim" && e["room"] == "e2ee-rot")
            {
                saw_pre_claim_hold = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            saw_pre_claim_hold,
            "daemon must log e2ee_key_missing_pre_claim before epoch 2 key is synced; logs={:?} status={:?}",
            read_logs(&relay.home, 50),
            read_status(&relay.home, &ServiceOptions::default())
        );
        // Now owner publishes epoch 2 key -> triggers PublishKey push -> daemon claims & replies!
        admin.sync_room_keys("e2ee-rot").await.unwrap();

        let mut replied = false;
        for _ in 0..80 {
            let hist = admin
                .call(Action::History {
                    room: "e2ee-rot".into(),
                    after: 0,
                    thread: None,
                })
                .await
                .unwrap();
            if hist.as_array().unwrap().iter().any(|m| {
                m["actor"] == "bot" && m["untrusted"]["text"] == "recovered after epoch 2 sync"
            }) {
                replied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            replied,
            "daemon must hold before Claim while epoch 2 key is missing, then reply once synced"
        );

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        wh_srv.abort();

        // R6A-10: doctor_bots catches invalid HTTP header characters in bot.env secrets AND
        // refuses secrets missing from bot.env when an OS service manifest is installed.
        let mut hdr_cfg = BotConfigFile::default();
        hdr_cfg.bots.insert(
            "grok".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["live".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Openai {
                    base_url: "https://api.x.ai/v1".into(),
                    model: "grok-4.7".into(),
                    api_key_env: Some("XAI_BAD_HEADER_KEY".into()),
                    extra_headers_env: BTreeMap::new(),
                    max_tokens: Some(64),
                    temperature: None,
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Latest,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 10,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 3,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&hdr_cfg).unwrap(),
            true,
        )
        .unwrap();
        home::save(
            &relay.home.path("bot.env"),
            "XAI_BAD_HEADER_KEY=한글비ASCII토큰\n".as_bytes(),
            true,
        )
        .unwrap();
        let hdr_doc = doctor_bots(&relay.home, None, &ServiceOptions::default())
            .await
            .unwrap();
        assert_eq!(hdr_doc["ok"], false);
        assert!(
            hdr_doc["issues"].as_array().unwrap().iter().any(|i| i
                .as_str()
                .is_some_and(|s| s.contains("invalid HTTP header"))),
            "doctor_bots must flag invalid HTTP header characters in bot.env: {hdr_doc}"
        );

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round8_reply_policy_required_retry_set_policy_mention_latest_cooldown_name_and_scoped_burst()
     {
        use std::sync::atomic::AtomicUsize;

        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();

        // Register a bot actor literally containing "cooldown" in its ID (R8A-2).
        let cooldown_id = Identity::generate();
        home::save(
            &relay.home.identity_path("cooldown-bot").unwrap(),
            &serde_json::to_vec(&cooldown_id).unwrap(),
            true,
        )
        .unwrap();
        admin
            .call(Action::Register {
                id: "cooldown-bot".into(),
                fingerprint: cooldown_id.public().fingerprint(),
                human: false,
                capability: "chat".into(),
            })
            .await
            .unwrap();

        admin
            .call(Action::Create {
                room: "pol".into(),
                e2ee: false,
                responders: Some(vec!["bot".into()]),
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .unwrap();
        admin
            .call(Action::Create {
                room: "cd-ok".into(),
                e2ee: false,
                responders: None,
                require_all: false,
                deadline: None,
                max_retries: None,
            })
            .await
            .unwrap();
        for peer in ["bot", "cooldown-bot"] {
            for room in ["pol", "cd-ok"] {
                admin
                    .call(Action::Invite {
                        room: room.into(),
                        peer: peer.into(),
                    })
                    .await
                    .unwrap();
                relay
                    .home
                    .local_client(peer)
                    .unwrap()
                    .call(Action::Join { room: room.into() })
                    .await
                    .unwrap();
            }
        }
        // Create 5 extra idle rooms so `bot` has 7 total rooms (R8B-6 scoped retry test).
        let bot_client = relay.home.local_client("bot").unwrap();
        for idx in 0..5 {
            let room = format!("idle-{idx}");
            admin
                .call(Action::Create {
                    room: room.clone(),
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
                    room: room.clone(),
                    peer: "bot".into(),
                })
                .await
                .unwrap();
            bot_client.call(Action::Join { room }).await.unwrap();
        }

        // R8A-4: Send a `--require bot` message WITHOUT `@bot` BEFORE the StartMode::Latest +
        // TriggerMode::Mention bot starts.
        let seq_prestart_req = admin
            .call(Action::Send {
                room: "pol".into(),
                text: "status check without mention".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        // Also send a message in `cd-ok` for cooldown-bot so we can verify it doesn't livelock
        // in `pol` (where `responders: ["bot"]` rejects `cooldown-bot`).
        let _seq_cd_ok = admin
            .call(Action::Send {
                room: "cd-ok".into(),
                text: "hello cooldown-bot".into(),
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

        // Stateful programmable webhook driving all scenarios:
        // - text containing "fail-once": 500 on call 1, 200 on call 2+ (R8A-3)
        // - text containing "fail-twice": 500 on calls 1..=2, 200 on call 3+ (R8A-1 RetryRequired)
        // - all other texts: 200 immediately with deterministic reply containing seq
        let fail_once_calls = Arc::new(AtomicUsize::new(0));
        let fail_twice_calls = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = listener.local_addr().unwrap();
        let f1 = Arc::clone(&fail_once_calls);
        let f2 = Arc::clone(&fail_twice_calls);
        let wh_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let f1 = Arc::clone(&f1);
                let f2 = Arc::clone(&f2);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len: usize = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body: Value =
                        serde_json::from_slice(&buf[header_end..]).unwrap_or_default();
                    let text = body["text"].as_str().unwrap_or("");
                    let seq = body["seq"].as_i64().unwrap_or(0);
                    let (status, resp_body) = if text.contains("fail-once") {
                        let n = f1.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            ("500 Internal Server Error", json!({"error": "transient 1"}))
                        } else {
                            ("200 OK", json!({"reply": format!("ok-after-retry:{seq}")}))
                        }
                    } else if text.contains("fail-twice") {
                        let n = f2.fetch_add(1, Ordering::SeqCst);
                        if n < 2 {
                            ("500 Internal Server Error", json!({"error": "exhausted"}))
                        } else {
                            ("200 OK", json!({"reply": format!("reopened-ok:{seq}")}))
                        }
                    } else {
                        ("200 OK", json!({"reply": format!("ack:{seq}")}))
                    };
                    let payload = resp_body.to_string();
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(raw.as_bytes()).await;
                });
            }
        });

        let mut cfg = BotConfigFile {
            reconcile_interval_secs: Some(60),
            ..Default::default()
        };
        cfg.bots.insert(
            "bot".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec![],
                exclude_rooms: vec!["cd-ok".into()],
                driver: BotDriver::Webhook {
                    url: format!("http://{wh_addr}/hook"),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Mention,
                start_mode: StartMode::Latest,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 1,
                max_consecutive_failures: 10,
            },
        );
        cfg.bots.insert(
            "cooldown-bot".into(),
            BotSpec {
                enabled: true,
                actor: "cooldown-bot".into(),
                rooms: vec!["pol".into(), "cd-ok".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: format!("http://{wh_addr}/hook"),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });

        let wait_for_reply = |room: &'static str, actor: &'static str, needle: String| {
            let admin = relay.home.local_client("admin").unwrap();
            async move {
                for _ in 0..160 {
                    let hist = admin
                        .call(Action::History {
                            room: room.into(),
                            after: 0,
                            thread: None,
                        })
                        .await
                        .unwrap();
                    if hist.as_array().unwrap().iter().any(|m| {
                        m["actor"] == actor
                            && m["untrusted"]["text"].as_str().is_some_and(|t| t == needle)
                    }) {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                false
            }
        };

        // 1. R8A-4: Pre-start `--require bot` message without `@bot` is fulfilled despite
        // StartMode::Latest + TriggerMode::Mention!
        assert!(
            wait_for_reply("pol", "bot", format!("ack:{seq_prestart_req}")).await,
            "StartMode::Latest + TriggerMode::Mention bot must fulfill pre-existing --require task"
        );
        // 2. R8A-2: `cooldown-bot` is denied in `pol` (must advance past `seq_prestart_req` without
        // 2s cooldown livelock!) and replies cleanly in `cd-ok`.
        assert!(
            wait_for_reply("cd-ok", "cooldown-bot", format!("ack:{_seq_cd_ok}")).await,
            "cooldown-bot must reply in allowed room without being stalled by policy denial"
        );
        let st_cd = load_state(&relay.home).unwrap();
        assert!(
            st_cd
                .bots
                .get("cooldown-bot")
                .and_then(|b| b.cursors.get("pol"))
                .copied()
                .unwrap_or(0)
                >= seq_prestart_req,
            "cooldown-bot must advance cursor past reply-policy denial instead of livelocking"
        );

        // 3. R8A-3: Required turn (`max_retries = 2`) where adapter fails on attempt 1 retries
        // automatically after 2s cooldown and succeeds on attempt 2!
        let seq_fail_once = admin
            .call(Action::Send {
                room: "pol".into(),
                text: "fail-once required task".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        assert!(
            wait_for_reply("pol", "bot", format!("ok-after-retry:{seq_fail_once}")).await,
            "required turn with remaining max_retries must retry after attempt 1 failure"
        );

        // 4. R8A-1 (RetryRequired): Adapter fails BOTH initial attempts (`max_retries = 2`), turn
        // becomes `failed` and cursor advances; then admin calls `Action::RetryRequired` -> live
        // push wakes daemon immediately and fulfills attempt 3!
        let seq_retry_req = admin
            .call(Action::Send {
                room: "pol".into(),
                text: "fail-twice reopen me".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        let mut turn_failed = false;
        for _ in 0..160 {
            let rs = admin
                .call(Action::RequiredStatus {
                    room: "pol".into(),
                    thread: None,
                    message: Some(seq_retry_req),
                })
                .await
                .unwrap();
            if rs["status"] == "failed" {
                turn_failed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            turn_failed,
            "required task should reach `failed` after 2 failed attempts"
        );
        admin
            .call(Action::RetryRequired {
                room: "pol".into(),
                seq: seq_retry_req,
                actor: Some("bot".into()),
                extend_deadline: Some(300),
            })
            .await
            .unwrap();
        assert!(
            wait_for_reply("pol", "bot", format!("reopened-ok:{seq_retry_req}")).await,
            "Action::RetryRequired must wake live daemon via push and fulfill reopened past seq"
        );

        // 5. R8A-1 (Retroactive SetPolicy): Send a normal non-mention message (skipped by
        // TriggerMode::Mention so cursor advances past it), then retroactively attach `--require bot`.
        let seq_retro = admin
            .call(Action::Send {
                room: "pol".into(),
                text: "plain message retroactively required".into(),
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
        let mut cursor_passed = false;
        for _ in 0..80 {
            let st = load_state(&relay.home).unwrap();
            if st
                .bots
                .get("bot")
                .and_then(|b| b.cursors.get("pol"))
                .copied()
                .unwrap_or(0)
                >= seq_retro
            {
                cursor_passed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(cursor_passed, "mention bot should advance past plain msg");
        admin
            .call(Action::SetPolicy {
                room: "pol".into(),
                thread: None,
                message: Some(seq_retro),
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap();
        assert!(
            wait_for_reply("pol", "bot", format!("ack:{seq_retro}")).await,
            "retroactive SetPolicy --require must wake live daemon and fulfill past seq"
        );

        // 6. R8B-6: Burst of 3 messages in `pol` with cooldown_secs=1 across 7 joined rooms
        // completes via scoped per-room retries without polling idle rooms or hitting rate limit.
        let mut burst_seqs = Vec::new();
        for idx in 0..3 {
            let s = admin
                .call(Action::Send {
                    room: "pol".into(),
                    text: format!("@bot burst {idx}"),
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
            burst_seqs.push(s);
        }
        for s in burst_seqs {
            assert!(
                wait_for_reply("pol", "bot", format!("ack:{s}")).await,
                "burst message seq={s} must be answered cleanly under scoped per-room retry"
            );
        }

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        wh_srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round9_async_202_required_retry_ignore_reopen_without_deadline_and_coexisting_notify()
    {
        use std::sync::atomic::AtomicUsize;

        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();

        admin
            .call(Action::Create {
                room: "r9".into(),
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
                room: "r9".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join { room: "r9".into() })
            .await
            .unwrap();

        // Track invocations for:
        // - `async-202`: returns 202 {"accepted": true} on call 1 (and captures `permit`), then
        //   returns 200 {"reply": "recovered-from-202"} on call 2 (R9A-1).
        // - `ignore-then-reopen`: returns 200 {"ignore": true} on call 1, then 200
        //   {"reply": "reopened-no-deadline"} on call 2 after RetryRequired without
        //   --extend-deadline (R9A-4a).
        // - `audit` Notify webhook sharing actor `bot` in room `r9` counts calls per seq (R9A-5).
        let async_202_calls = Arc::new(AtomicUsize::new(0));
        let ignore_calls = Arc::new(AtomicUsize::new(0));
        let captured_permit: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let notify_seen: Arc<Mutex<HashMap<i64, usize>>> = Arc::new(Mutex::new(HashMap::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = listener.local_addr().unwrap();
        let a202 = Arc::clone(&async_202_calls);
        let ign = Arc::clone(&ignore_calls);
        let cap_p = Arc::clone(&captured_permit);
        let n_seen = Arc::clone(&notify_seen);
        let wh_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let a202 = Arc::clone(&a202);
                let ign = Arc::clone(&ign);
                let cap_p = Arc::clone(&cap_p);
                let n_seen = Arc::clone(&n_seen);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let is_audit = headers.lines().next().unwrap_or("").contains("/audit");
                    let content_len: usize = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body: Value =
                        serde_json::from_slice(&buf[header_end..]).unwrap_or_default();
                    let seq = body["seq"].as_i64().unwrap_or(0);
                    let text = body["text"].as_str().unwrap_or("");
                    let (status, resp_body) = if is_audit {
                        *n_seen.lock().unwrap().entry(seq).or_insert(0) += 1;
                        ("200 OK", json!({"ok": true}))
                    } else if text.contains("async-202") {
                        let n = a202.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            if let Some(p) = body["permit"].as_str() {
                                *cap_p.lock().unwrap() = Some(p.to_owned());
                            }
                            ("202 Accepted", json!({"accepted": true}))
                        } else {
                            ("200 OK", json!({"reply": format!("recovered-202:{seq}")}))
                        }
                    } else if text.contains("ignore-reopen") {
                        let n = ign.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            ("200 OK", json!({"ignore": true}))
                        } else {
                            ("200 OK", json!({"reply": format!("reopened-no-ext:{seq}")}))
                        }
                    } else {
                        ("200 OK", json!({"reply": format!("ok:{seq}")}))
                    };
                    let payload = resp_body.to_string();
                    let raw = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(raw.as_bytes()).await;
                });
            }
        });

        let mut cfg = BotConfigFile {
            reconcile_interval_secs: Some(5),
            ..Default::default()
        };
        // Notice lexicographical ordering: `audit` (Notify) runs BEFORE `responder` (Reply) on
        // the SAME actor `bot` in the SAME room `r9` (R9A-5).
        cfg.bots.insert(
            "audit".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["r9".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: format!("http://{wh_addr}/audit"),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Notify),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        cfg.bots.insert(
            "responder".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["r9".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: format!("http://{wh_addr}/reply"),
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let home_bg = relay.home.clone();
        let daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(&home_bg, RunOptions::default(), rx).await
        });

        // 1. R9A-1 & R9A-5: Required turn handed off to 202 async webhook -> async worker fails
        // via Finish { failed: true } -> daemon MUST retry attempt 2 (not suppressed!) AND
        // coexisting `audit` Notify bot MUST only receive the message ONCE.
        let seq_202 = admin
            .call(Action::Send {
                room: "r9".into(),
                text: "async-202 required".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(3),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        let mut permit = None;
        for _ in 0..80 {
            if let Some(p) = captured_permit.lock().unwrap().clone() {
                permit = Some(p);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let permit = permit.expect("async 202 webhook must receive active permit");
        // Simulate async worker failing and releasing the permit -> relay resets turn to pending.
        bot_client
            .call(Action::Finish {
                permit,
                failed: true,
            })
            .await
            .unwrap();
        // Wait for cooldown (2s) + reconcile tick (5s) -> attempt 2 must succeed!
        let mut recovered_202 = false;
        for _ in 0..220 {
            let hist = admin
                .call(Action::History {
                    room: "r9".into(),
                    after: 0,
                    thread: None,
                })
                .await
                .unwrap();
            if hist.as_array().unwrap().iter().any(|m| {
                m["actor"] == "bot" && m["untrusted"]["text"] == format!("recovered-202:{seq_202}")
            }) {
                recovered_202 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            recovered_202,
            "Reply-mode 202 async webhook required turn must retry after async Finish(failed:true)"
        );
        assert_eq!(
            notify_seen.lock().unwrap().get(&seq_202).copied(),
            Some(1),
            "coexisting Notify bot must not receive duplicate notifications when Reply bot retries"
        );

        // 2. R9A-4a: Required turn where adapter returns `Ignore` on attempt 1 -> admin calls
        // `Action::RetryRequired` WITHOUT `--extend-deadline` -> daemon MUST retry and fulfill!
        let seq_ign = admin
            .call(Action::Send {
                room: "r9".into(),
                text: "ignore-reopen required".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(3),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        for _ in 0..80 {
            if ignore_calls.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(ignore_calls.load(Ordering::SeqCst), 1);
        // Wait briefly for relay 2s cooldown before RetryRequired wakes the daemon.
        tokio::time::sleep(Duration::from_millis(300)).await;
        admin
            .call(Action::RetryRequired {
                room: "r9".into(),
                seq: seq_ign,
                actor: Some("bot".into()),
                extend_deadline: None,
            })
            .await
            .unwrap();
        let mut reopened_ok = false;
        for _ in 0..160 {
            let hist = admin
                .call(Action::History {
                    room: "r9".into(),
                    after: 0,
                    thread: None,
                })
                .await
                .unwrap();
            if hist.as_array().unwrap().iter().any(|m| {
                m["actor"] == "bot"
                    && m["untrusted"]["text"] == format!("reopened-no-ext:{seq_ign}")
            }) {
                reopened_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            reopened_ok,
            "RetryRequired without --extend-deadline must break Ignore suppression via last_error=NULL"
        );

        tx.send_replace(true);
        daemon.await.unwrap().unwrap();
        wh_srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round10_standalone_notify_inbox_required_restart_dedup_and_retry_required_append() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();

        admin
            .call(Action::Create {
                room: "r10".into(),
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
                room: "r10".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join { room: "r10".into() })
            .await
            .unwrap();

        let seq_req = admin
            .call(Action::Send {
                room: "r10".into(),
                text: "please handle via inbox".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();

        let inbox_path = relay.home.path("inbox").join("muse-r10.jsonl");
        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "muse".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["r10".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Inbox {
                    path: inbox_path.clone(),
                    wake_command: None,
                    wake_args: vec![],
                    wake_env: vec![],
                },
                reply_mode: Some(ReplyMode::Notify),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        home::save(
            &relay.home.path("bots.json"),
            &serde_json::to_vec_pretty(&cfg).unwrap(),
            true,
        )
        .unwrap();

        // Pass 1 (forward arrival): writes 1 inbox line with `:req:` delivery_id.
        let (_tx1, rx1) = watch::channel(false);
        run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx1,
        )
        .await
        .unwrap();
        let after_pass1: Vec<Value> = std::fs::read_to_string(&inbox_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        assert_eq!(after_pass1.len(), 1);
        assert!(
            after_pass1[0]["delivery_id"]
                .as_str()
                .is_some_and(|d| d.starts_with(&format!("r10:{seq_req}:bot:muse:req:0-2-"))),
            "forward Notify required turn must use consistent `:req:` delivery_id: {:?}",
            after_pass1[0]
        );

        // Pass 2 (fresh daemon restart before external worker replies): retroactive scan computes
        // the EXACT same `:req:` delivery_id so Inbox deduplication appends 0 duplicate lines!
        let (_tx2, rx2) = watch::channel(false);
        run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx2,
        )
        .await
        .unwrap();
        let after_restart: Vec<Value> = std::fs::read_to_string(&inbox_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        assert_eq!(
            after_restart.len(),
            1,
            "restart before worker replies must NOT duplicate the required turn in inbox.jsonl"
        );

        // Admin explicitly calls `RetryRequired --extend-deadline 600` -> deadline changes ->
        // fresh `:req:` delivery_id appends a 2nd actionable line to inbox.jsonl!
        admin
            .call(Action::RetryRequired {
                room: "r10".into(),
                seq: seq_req,
                actor: Some("bot".into()),
                extend_deadline: Some(600),
            })
            .await
            .unwrap();
        let (_tx3, rx3) = watch::channel(false);
        run_daemon_with_shutdown(
            &relay.home,
            RunOptions {
                config_path: None,
                once: true,
            },
            rx3,
        )
        .await
        .unwrap();
        let after_retry: Vec<Value> = std::fs::read_to_string(&inbox_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        assert_eq!(
            after_retry.len(),
            2,
            "RetryRequired with extended deadline must append a new inbox record"
        );
        assert_ne!(after_retry[0]["delivery_id"], after_retry[1]["delivery_id"]);

        relay.shutdown().await;
    }

    fn test_shared_runtime(home: &Home) -> Arc<SharedRuntime> {
        Arc::new(SharedRuntime {
            home: home.clone(),
            secret_env: SecretEnv::default(),
            ca_env: CaEnv::default(),
            proxy_env: ProxyEnv::default(),
            url_override: None,
            http: net::http_client_builder_for_adapters(&CaEnv::default(), &ProxyEnv::default())
                .unwrap()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            persist_lock: Mutex::new(()),
            state_persist_failed: AtomicBool::new(false),
            state: Mutex::new(BotDaemonState::default()),
            status: Mutex::new(BotDaemonStatus {
                running: true,
                pid: std::process::id(),
                started_at: now(),
                updated_at: now(),
                mode: "test".into(),
                relay_url: String::new(),
                bots: BTreeMap::new(),
            }),
            logger: DaemonLogger::new(home).unwrap(),
            poll_interval: Duration::from_secs(1),
            reconcile_interval: Duration::from_secs(30),
        })
    }

    #[tokio::test]
    async fn round11_startup_rooms_and_page2_required_ignore() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();

        // --- R11B-1: Startup room `room-a` remains unseeded in `startup_rooms`, while a newly
        // opened DM after the initial snapshot is NOT in `startup_rooms` and preserves `seq=1`.
        admin
            .call(Action::Create {
                room: "room-a".into(),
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
                room: "room-a".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join {
                room: "room-a".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Send {
                room: "room-a".into(),
                text: "old startup history".into(),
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

        let dm_wh_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dm_wh_hits_c = dm_wh_hits.clone();
        let dm_wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dm_wh_url = format!("http://{}/dm", dm_wh_listener.local_addr().unwrap());
        let dm_wh_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = dm_wh_listener.accept().await {
                dm_wh_hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).await;
                let body = r#"{"reply":"dm-ok"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let mut cfg = BotConfigFile::default();
        cfg.bots.insert(
            "latest-bot".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: Vec::new(),
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: dm_wh_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Latest,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        let shared = test_shared_runtime(&relay.home);
        let mut ctx = ActorContext::new(
            "bot".into(),
            Some(relay.home.local_client("bot").unwrap()),
            vec![("latest-bot".into(), cfg.bots["latest-bot"].clone())],
            None,
            true,
        );
        ctx.refresh_relay_clock().await;
        ctx.refresh_agents(true).await;
        // Initial startup room snapshot captures `room-a` into `startup_rooms`, WITHOUT seeding it.
        ctx.refresh_rooms(&shared).await.unwrap();
        assert!(ctx.startup_rooms.contains("room-a"));

        // Human opens a brand-new DM and sends `seq=1` while `room-a` is still unseeded!
        let dm_room = admin
            .call(Action::Dm {
                peer: "bot".into(),
                e2ee: false,
            })
            .await
            .unwrap()["room"]
            .as_str()
            .unwrap()
            .to_owned();
        admin
            .call(Action::Send {
                room: dm_room.clone(),
                text: "fresh first DM message".into(),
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
        ctx.refresh_rooms(&shared).await.unwrap();
        assert!(
            ctx.startup_rooms.contains("room-a") && !ctx.startup_rooms.contains(&dm_room),
            "new DM discovered after startup snapshot must NOT inherit startup fast-forward"
        );
        let (_s_tx, mut s_rx) = watch::channel(false);
        let _ = sync_single_room(&shared, &mut ctx, &dm_room, &mut s_rx, true).await;
        assert_eq!(
            dm_wh_hits.load(Ordering::SeqCst),
            1,
            "StartMode::Latest must reply to new DM seq=1 even while sibling room-a is unseeded"
        );
        // Meanwhile seeding `room-a` still skips its pre-existing startup history and removes it.
        let _ = sync_single_room(&shared, &mut ctx, "room-a", &mut s_rx, true).await;
        assert_eq!(
            dm_wh_hits.load(Ordering::SeqCst),
            1,
            "startup room-a pre-existing history must still be fast-forwarded"
        );
        assert!(!ctx.startup_rooms.contains("room-a"));
        dm_wh_srv.abort();

        // --- R11B-2: Page-2 `--require` message arriving DURING page-1 processing must be
        // seen with exact `required_turn` (no duplicate Ignore re-claim).
        admin
            .call(Action::Create {
                room: "r11p2".into(),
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
                room: "r11p2".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join {
                room: "r11p2".into(),
            })
            .await
            .unwrap();
        // Seed exactly 32 messages on page 1: seq=1 mentions `@p2-reply` (triggering webhook which
        // sends unmentioned `--require bot` seq=33 mid-page-1!) followed by 31 unmentioned human
        // messages (seq=2..32).
        let trigger_seq = admin
            .call(Action::Send {
                room: "r11p2".into(),
                text: "@p2-reply trigger page 1".into(),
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
        for i in 0..31 {
            admin
                .call(Action::Send {
                    room: "r11p2".into(),
                    text: format!("pad {i}"),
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
        }

        let seq33_holder = Arc::new(std::sync::Mutex::new(None::<i64>));
        let seq33_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2_wh_url = format!("http://{}/hook", wh_listener.local_addr().unwrap());
        let admin_for_wh = relay.home.local_client("admin").unwrap();
        let seq33_holder_c = seq33_holder.clone();
        let seq33_hits_c = seq33_hits.clone();
        let p2_wh_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = wh_listener.accept().await {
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
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + cl);
                    }
                    if let Some(t) = expected_total
                        && buf.len() >= t
                    {
                        break;
                    }
                }
                let body = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| &buf[p + 4..])
                    .unwrap_or(&[]);
                let ev: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let seq = ev["seq"].as_i64().unwrap_or(0);
                if seq == trigger_seq {
                    let sent = admin_for_wh
                        .call(Action::Send {
                            room: "r11p2".into(),
                            text: "page 2 required ignore".into(),
                            parent: None,
                            id: None,
                            permit: None,
                            link: None,
                            attachment: None,
                            ciphertext: None,
                            epoch: None,
                            responders: None,
                            require_all: false,
                            require: Some(vec!["bot".into()]),
                            no_require: false,
                            deadline: Some(300),
                            max_retries: Some(3),
                        })
                        .await
                        .unwrap();
                    *seq33_holder_c.lock().unwrap() = sent["seq"].as_i64();
                } else {
                    seq33_hits_c.fetch_add(1, Ordering::SeqCst);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let mut p2_cfg = BotConfigFile::default();
        p2_cfg.bots.insert(
            "p2-reply".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["r11p2".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: p2_wh_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Mention,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        let p2_shared = test_shared_runtime(&relay.home);
        let mut p2_ctx = ActorContext::new(
            "bot".into(),
            Some(relay.home.local_client("bot").unwrap()),
            vec![("p2-reply".into(), p2_cfg.bots["p2-reply"].clone())],
            None,
            true,
        );
        p2_ctx.refresh_relay_clock().await;
        p2_ctx.refresh_agents(true).await;
        p2_ctx.refresh_rooms(&p2_shared).await.unwrap();
        let _ = sync_single_room(&p2_shared, &mut p2_ctx, "r11p2", &mut s_rx, true).await;
        // Second sync (simulating incoming Message push / reconcile) must NOT re-claim seq=33!
        let _ = sync_single_room(&p2_shared, &mut p2_ctx, "r11p2", &mut s_rx, true).await;
        assert!(seq33_holder.lock().unwrap().is_some());
        assert_eq!(
            seq33_hits.load(Ordering::SeqCst),
            1,
            "page-2 required Ignore must be suppressed on first pass without consuming attempt 2"
        );
        p2_wh_srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round11_claimed_lease_timer_and_polling_backoff() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();
        let (_s_tx, mut s_rx) = watch::channel(false);

        // --- R11B-3: `ClaimedLeasePending` retry timer survives subsequent room messages!
        admin
            .call(Action::Create {
                room: "r11lease".into(),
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
                room: "r11lease".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join {
                room: "r11lease".into(),
            })
            .await
            .unwrap();
        let seq_claimed = admin
            .call(Action::Send {
                room: "r11lease".into(),
                text: "claimed lease turn".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(3),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        let _lease = bot_client
            .call(Action::Claim {
                room: "r11lease".into(),
                parent: seq_claimed,
                kind: "reply".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Send {
                room: "r11lease".into(),
                text: "later normal message".into(),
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
        let lease_wh_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lease_wh_hits_c = lease_wh_hits.clone();
        let lease_wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lease_wh_url = format!("http://{}/lease", lease_wh_listener.local_addr().unwrap());
        let lease_wh_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = lease_wh_listener.accept().await {
                lease_wh_hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).await;
                let body = r#"{"reply":"replied-normal"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let mut lease_cfg = BotConfigFile::default();
        lease_cfg.bots.insert(
            "lease-bot".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: vec!["r11lease".into()],
                exclude_rooms: vec![],
                driver: BotDriver::Webhook {
                    url: lease_wh_url,
                    auth_bearer_env: None,
                    hmac_secret_env: None,
                    headers_env: BTreeMap::new(),
                },
                reply_mode: Some(ReplyMode::Reply),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Beginning,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        let lease_shared = test_shared_runtime(&relay.home);
        let mut lease_ctx = ActorContext::new(
            "bot".into(),
            Some(relay.home.local_client("bot").unwrap()),
            vec![("lease-bot".into(), lease_cfg.bots["lease-bot"].clone())],
            None,
            true,
        );
        lease_ctx.refresh_relay_clock().await;
        lease_ctx.refresh_agents(true).await;
        lease_ctx.refresh_rooms(&lease_shared).await.unwrap();
        let lease_st =
            sync_single_room(&lease_shared, &mut lease_ctx, "r11lease", &mut s_rx, true).await;
        assert_eq!(
            lease_wh_hits.load(Ordering::SeqCst),
            1,
            "normal subsequent message must still be replied to without calling doomed Claim on claimed seq"
        );
        assert!(
            lease_st
                .retry_after
                .is_some_and(|d| d >= Duration::from_secs(5) && d <= Duration::from_secs(125)),
            "claimed lease wake timer must remain armed across subsequent room messages, got {:?}",
            lease_st.retry_after
        );
        assert!(
            !lease_ctx.suppressed_required_turns.contains_key(&(
                "lease-bot".into(),
                "r11lease".into(),
                seq_claimed
            )),
            "open claimed lease must NOT be falsely suppressed"
        );
        lease_wh_srv.abort();

        // --- R11B-4: `polling_only` error/rate-limit backoff must NOT clamp down to `poll_interval_ms`!
        let mock_dir = tempfile::tempdir().unwrap();
        let mock_home = Home(mock_dir.path().join("home"));
        mock_home.prepare().unwrap();
        let mock_relay_id = Identity::generate();
        let mock_bot_id = Identity::generate();
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        home::save(
            &mock_home.path("endpoint.json"),
            &serde_json::to_vec(&Endpoint {
                url: format!("http://{mock_addr}"),
                relay: mock_relay_id.public(),
            })
            .unwrap(),
            true,
        )
        .unwrap();
        home::save(
            &mock_home.identity_path("bot").unwrap(),
            &serde_json::to_vec(&mock_bot_id).unwrap(),
            true,
        )
        .unwrap();
        let rooms_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rooms_attempts_c = rooms_attempts.clone();
        let mock_relay_bytes = serde_json::to_vec(&mock_relay_id).unwrap();
        let mock_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = mock_listener.accept().await {
                let rooms_attempts_conn = rooms_attempts_c.clone();
                let relay_id_conn: Identity = serde_json::from_slice(&mock_relay_bytes).unwrap();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut expected_total = None;
                    loop {
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        if expected_total.is_none()
                            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let head = String::from_utf8_lossy(&raw[..pos]);
                            let cl = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected_total = Some(pos + 4 + cl);
                        }
                        if let Some(t) = expected_total
                            && raw.len() >= t
                        {
                            break;
                        }
                    }
                    if raw.is_empty() {
                        return;
                    }
                    let header_end = raw
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|p| p + 4)
                        .unwrap_or(raw.len());
                    let head = String::from_utf8_lossy(&raw[..header_end]);
                    if head.starts_with("GET /v1/events") || head.starts_with("GET /v1/ws") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let body = &raw[header_end..];
                    let Ok(pkt) = serde_json::from_slice::<horon_network_crypto::Packet>(body)
                    else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    };
                    let Ok((_, plain, session)) = horon_network_crypto::accept(&relay_id_conn, pkt)
                    else {
                        return;
                    };
                    let req: horon_network_core::Request = serde_json::from_slice(&plain).unwrap();
                    let resp_json = match req.action {
                        Action::Status { .. } => {
                            serde_json::json!({"result": {"human": false, "time": now(), "schema_version": 4}})
                        }
                        Action::Agents { .. } => {
                            serde_json::json!({"result": [{"id": "bot", "human": false}]})
                        }
                        Action::Rooms => {
                            rooms_attempts_conn.fetch_add(1, Ordering::SeqCst);
                            serde_json::json!({"error": "rate limit exceeded", "retryable": false})
                        }
                        _ => serde_json::json!({"result": []}),
                    };
                    let reply = session
                        .reply(&serde_json::to_vec(&resp_json).unwrap())
                        .unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&reply).await;
                });
            }
        });
        let mut poll_cfg = BotConfigFile {
            poll_interval_ms: Some(250),
            ..BotConfigFile::default()
        };
        poll_cfg.bots.insert(
            "poll-bot".into(),
            BotSpec {
                enabled: true,
                actor: "bot".into(),
                rooms: Vec::new(),
                exclude_rooms: vec![],
                driver: BotDriver::Inbox {
                    path: mock_home.path("inbox").join("poll.jsonl"),
                    wake_command: None,
                    wake_args: vec![],
                    wake_env: vec![],
                },
                reply_mode: Some(ReplyMode::Notify),
                trigger: TriggerMode::Human,
                start_mode: StartMode::Latest,
                system_prompt: None,
                context_messages: 4,
                timeout_secs: 5,
                max_retries: 0,
                retry_backoff_secs: 1,
                cooldown_secs: 0,
                max_consecutive_failures: 5,
            },
        );
        home::save(
            &mock_home.path("bots.json"),
            &serde_json::to_vec_pretty(&poll_cfg).unwrap(),
            true,
        )
        .unwrap();
        let (poll_tx, poll_rx) = watch::channel(false);
        let poll_home_c = mock_home.clone();
        let poll_daemon = tokio::spawn(async move {
            run_daemon_with_shutdown(
                &poll_home_c,
                RunOptions {
                    config_path: None,
                    once: false,
                },
                poll_rx,
            )
            .await
        });
        for _ in 0..100 {
            if rooms_attempts.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            rooms_attempts.load(Ordering::SeqCst),
            1,
            "polling_only daemon must reach initial Action::Rooms attempt"
        );
        tokio::time::sleep(Duration::from_millis(1200)).await;
        poll_tx.send_replace(true);
        poll_daemon.await.unwrap().unwrap();
        mock_srv.abort();
        let attempts = rooms_attempts.load(Ordering::SeqCst);
        assert_eq!(
            attempts, 1,
            "polling_only rate-limit backoff must wait 10s instead of clamping to 250ms poll_interval (saw {attempts} Rooms attempts in 1.2s)"
        );

        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round12_already_claimed_lease_and_async_202_timer() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();
        let (_s_tx, mut s_rx) = watch::channel(false);

        admin
            .call(Action::Create {
                room: "r12".into(),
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
                room: "r12".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join { room: "r12".into() })
            .await
            .unwrap();

        // --- R12A-1: `already claimed this parent` on an active required turn must return
        // `AdvanceAndRetryAfter(wait)` WITHOUT suppressing or marking processed.
        let seq_preclaimed = admin
            .call(Action::Send {
                room: "r12".into(),
                text: "preclaimed required turn".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap()["seq"]
            .as_i64()
            .unwrap();
        let _held_lease = bot_client
            .call(Action::Claim {
                room: "r12".into(),
                parent: seq_preclaimed,
                kind: "reply".into(),
            })
            .await
            .unwrap();

        let (wh_202_url, wh_202_srv) =
            spawn_webhook_responder(202, r#"{"accepted":true}"#.to_owned()).await;
        let spec = BotSpec {
            enabled: true,
            actor: "bot".into(),
            rooms: vec!["r12".into()],
            exclude_rooms: vec![],
            driver: BotDriver::Webhook {
                url: wh_202_url,
                auth_bearer_env: None,
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
            reply_mode: Some(ReplyMode::Reply),
            trigger: TriggerMode::Human,
            start_mode: StartMode::Beginning,
            system_prompt: None,
            context_messages: 4,
            timeout_secs: 5,
            max_retries: 0,
            retry_backoff_secs: 1,
            cooldown_secs: 0,
            max_consecutive_failures: 5,
        };
        let shared = test_shared_runtime(&relay.home);
        let mut ctx = ActorContext::new(
            "bot".into(),
            Some(relay.home.local_client("bot").unwrap()),
            vec![("b12".into(), spec.clone())],
            None,
            true,
        );
        ctx.refresh_relay_clock().await;
        ctx.refresh_agents(true).await;
        ctx.refresh_rooms(&shared).await.unwrap();

        let direct_ev = BotEvent {
            bot_name: "b12".into(),
            bot_actor: "bot".into(),
            room: "r12".into(),
            seq: seq_preclaimed,
            thread: seq_preclaimed,
            parent: None,
            sender: "admin".into(),
            text: "preclaimed required turn".into(),
            time: Some(now()),
            e2ee: false,
            permit: None,
            retry_epoch: None,
            system_prompt: None,
            history: Vec::new(),
        };
        let preclaimed_res = Box::pin(process_bot_event(
            &shared, &mut ctx, "b12", &spec, &direct_ev, &mut s_rx,
        ))
        .await;
        match preclaimed_res.action {
            EventAction::AdvanceAndRetryAfter(wait) => {
                assert!(
                    wait >= Duration::from_secs(5) && wait <= Duration::from_secs(125),
                    "unexpected claimed lease wait: {wait:?}"
                );
            }
            _ => panic!(
                "expected AdvanceAndRetryAfter when Claim hits already-claimed required lease"
            ),
        }
        assert!(
            matches!(preclaimed_res.suppression, RequiredTurnSuppression::None),
            "already-claimed required turn must NOT suppress future retry after lease expiry"
        );
        let was_processed = shared
            .state
            .lock()
            .unwrap()
            .bots
            .get("b12")
            .is_some_and(|b| b.has_processed(&format!("r12:{seq_preclaimed}")));
        assert!(
            !was_processed,
            "already-claimed required turn must NOT be recorded as processed"
        );

        // --- R12A-2: Reply-mode async `202` (`BotOutcome::Notified`) on a required turn must
        // immediately arm a ~121s lease-expiry retry timer on `sync_single_room` return.
        admin
            .call(Action::Create {
                room: "r12async".into(),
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
                room: "r12async".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join {
                room: "r12async".into(),
            })
            .await
            .unwrap();
        admin
            .call(Action::Send {
                room: "r12async".into(),
                text: "async 202 required".into(),
                parent: None,
                id: None,
                permit: None,
                link: None,
                attachment: None,
                ciphertext: None,
                epoch: None,
                responders: None,
                require_all: false,
                require: Some(vec!["bot".into()]),
                no_require: false,
                deadline: Some(300),
                max_retries: Some(2),
            })
            .await
            .unwrap();
        let mut async_spec = spec.clone();
        async_spec.rooms = vec!["r12async".into()];
        let async_shared = test_shared_runtime(&relay.home);
        let mut async_ctx = ActorContext::new(
            "bot".into(),
            Some(relay.home.local_client("bot").unwrap()),
            vec![("async12".into(), async_spec)],
            None,
            true,
        );
        async_ctx.refresh_relay_clock().await;
        async_ctx.refresh_agents(true).await;
        async_ctx.refresh_rooms(&async_shared).await.unwrap();
        let async_st =
            sync_single_room(&async_shared, &mut async_ctx, "r12async", &mut s_rx, true).await;
        assert!(
            async_st
                .retry_after
                .is_some_and(|d| d >= Duration::from_secs(5) && d <= Duration::from_secs(125)),
            "async 202 handoff on required turn must immediately arm lease-expiry timer, got {:?}",
            async_st.retry_after
        );
        wh_202_srv.abort();
        relay.shutdown().await;
    }

    #[tokio::test]
    async fn round12_fail_closed_locks_and_retroactive_ignore() {
        let relay = MiniRelay::start().await;
        let admin = relay.home.local_client("admin").unwrap();
        let bot_client = relay.home.local_client("bot").unwrap();
        let (_s_tx, mut s_rx) = watch::channel(false);

        // --- R12B-1 & R12B-8: Fail-closed lock checks on symlink lock files & logs/ 0700 preflight.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let lock_dir = tempfile::tempdir().unwrap();
            let lock_home = Home(lock_dir.path().join("h"));
            lock_home.prepare().unwrap();
            let decoy = lock_dir.path().join("decoy");
            std::fs::write(&decoy, "").unwrap();
            std::os::unix::fs::symlink(&decoy, lock_home.path("daemon.lock")).unwrap();
            assert!(
                !lock_home.is_daemon_stopped(),
                "symlink daemon.lock must fail closed (is_daemon_stopped == false)"
            );
            std::os::unix::fs::symlink(&decoy, lock_home.path("bot-daemon.lock")).unwrap();
            assert!(
                read_status(&lock_home, &ServiceOptions::default()).is_err(),
                "read_status must reject symlink bot-daemon.lock"
            );
            assert!(
                crate::service::uninstall_managed_if_present(&lock_home).is_err(),
                "uninstall_managed_if_present must fail closed on symlink bot-daemon.lock"
            );
            let doc = doctor_bots(&lock_home, None, &ServiceOptions::default())
                .await
                .unwrap();
            assert_eq!(doc["ok"], false);
            assert!(
                doc["issues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| i.as_str().unwrap_or("").contains("bot-daemon.lock")),
                "doctor must report symlink bot-daemon.lock issue: {doc}"
            );

            // R12B-8: `logs/` with 0755 permissions must be rejected by preflight before setup.
            let logs_dir = lock_home.path("logs");
            std::fs::create_dir_all(&logs_dir).unwrap();
            std::fs::set_permissions(&logs_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let pf_err =
                crate::service::validate_install_preflight(&lock_home, &ServiceOptions::default())
                    .unwrap_err();
            assert!(
                format!("{pf_err:#}").contains("chmod 700"),
                "preflight must reject group/world-readable logs/ dir, got: {pf_err:#}"
            );
        }

        // --- R13A-3: Retroactive `SetPolicy --require` applied while holding a normal `Claim`
        // (`claimed_attempt == None`) must still suppress `BotOutcome::Ignore` on subsequent wake.
        admin
            .call(Action::Create {
                room: "r13retro".into(),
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
                room: "r13retro".into(),
                peer: "bot".into(),
            })
            .await
            .unwrap();
        bot_client
            .call(Action::Join {
                room: "r13retro".into(),
            })
            .await
            .unwrap();
        let retro_seq = admin
            .call(Action::Send {
                room: "r13retro".into(),
                text: "ordinary message turned required mid-claim".into(),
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
        let retro_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retro_hits_c = retro_hits.clone();
        let retro_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let retro_url = format!("http://{}/hook", retro_listener.local_addr().unwrap());
        let admin_retro = relay.home.local_client("admin").unwrap();
        let retro_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = retro_listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected_total = None;
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if expected_total.is_none()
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
                        expected_total = Some(pos + 4 + cl);
                    }
                    if let Some(t) = expected_total
                        && buf.len() >= t
                    {
                        break;
                    }
                }
                let hit = retro_hits_c.fetch_add(1, Ordering::SeqCst);
                if hit == 0 {
                    // Retroactively promote this open permit into a required turn while adapter runs!
                    admin_retro
                        .call(Action::SetPolicy {
                            room: "r13retro".into(),
                            thread: None,
                            message: Some(retro_seq),
                            responders: None,
                            require_all: false,
                            require: Some(vec!["bot".into()]),
                            no_require: false,
                            deadline: Some(300),
                            max_retries: Some(3),
                        })
                        .await
                        .unwrap();
                }
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let retro_spec = BotSpec {
            enabled: true,
            actor: "bot".into(),
            rooms: vec!["r13retro".into()],
            exclude_rooms: vec![],
            driver: BotDriver::Webhook {
                url: retro_url,
                auth_bearer_env: None,
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
            reply_mode: Some(ReplyMode::Reply),
            trigger: TriggerMode::Human,
            start_mode: StartMode::Beginning,
            system_prompt: None,
            context_messages: 4,
            timeout_secs: 5,
            max_retries: 0,
            retry_backoff_secs: 1,
            cooldown_secs: 0,
            max_consecutive_failures: 5,
        };
        let retro_shared = test_shared_runtime(&relay.home);
        let mut retro_ctx = ActorContext::new(
            "bot".into(),
            Some(relay.home.local_client("bot").unwrap()),
            vec![("retro13".into(), retro_spec)],
            None,
            true,
        );
        retro_ctx.refresh_relay_clock().await;
        retro_ctx.refresh_agents(true).await;
        retro_ctx.refresh_rooms(&retro_shared).await.unwrap();
        let _ = sync_single_room(&retro_shared, &mut retro_ctx, "r13retro", &mut s_rx, true).await;
        // Simulate follow-up `RoomsChanged` wake from `SetPolicy --require`: must NOT re-claim!
        let _ = sync_single_room(&retro_shared, &mut retro_ctx, "r13retro", &mut s_rx, true).await;
        assert_eq!(
            retro_hits.load(Ordering::SeqCst),
            1,
            "BotOutcome::Ignore during retroactive SetPolicy --require must suppress duplicate claim"
        );
        retro_srv.abort();

        relay.shutdown().await;
    }
}
