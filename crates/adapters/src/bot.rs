//! Universal pluggable bot adapters for the Horon Network real-time daemon.
//!
//! Supports seven transport drivers (`builtin`, `ndjson`, `command`, `openai`, `anthropic`,
//! `webhook`, `inbox`), preset templates for Pickle, Grok Bot, Muse, Claude Duet, and the five
//! built-in CLI agents, plus in-memory [`SecretEnv`] loading from private `bot.env` files so
//! secret values never appear in `bots.json`, OS service manifests, or error messages.

use crate::agents::Agent;
use crate::process::execute;
use crate::{MAX_PROMPT_BYTES, MAX_RESPONSE_BYTES};
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::process::Command;
use zeroize::Zeroizing;

/// Per-message input error that is permanently non-retryable and should skip the message
/// without counting against the adapter's circuit breaker.
#[derive(Clone, Debug)]
pub struct PermanentInputError(pub String);

impl std::fmt::Display for PermanentInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PermanentInputError {}

/// Current `bots.json` schema version.
pub const BOTS_CONFIG_VERSION: u32 = 1;
const MAX_BOTS_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_ENV_FILE_BYTES: u64 = 64 * 1024;
const MAX_INBOX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MIN_INBOX_DEDUP_WINDOW: u64 = 512 * 1024;
const MAX_SYSTEM_PROMPT_BYTES: usize = 16 * 1024;
const MAX_CONTEXT_MESSAGES: usize = 32;
const MAX_TIMEOUT_SECS: u64 = 3600;
#[cfg(windows)]
const BASE_SUBPROCESS_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "SystemDrive",
    "PATHEXT",
    "WINDIR",
];
#[cfg(not(windows))]
const BASE_SUBPROCESS_ENV: &[&str] = &["PATH", "HOME", "TMPDIR"];

const fn default_true() -> bool {
    true
}
const fn default_context_messages() -> usize {
    8
}
const fn default_timeout_secs() -> u64 {
    90
}
const fn default_max_retries() -> u32 {
    2
}
const fn default_retry_backoff_secs() -> u64 {
    2
}
const fn default_cooldown_secs() -> u64 {
    2
}
const fn default_max_consecutive_failures() -> u32 {
    5
}
fn default_anthropic_base_url() -> String {
    "https://api.anthropic.com".to_owned()
}
const fn default_anthropic_max_tokens() -> u32 {
    1024
}
fn default_anthropic_version() -> String {
    "2023-06-01".to_owned()
}

/// Top-level `bots.json` declaration file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfigFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconcile_interval_secs: Option<u64>,
    #[serde(default)]
    pub bots: BTreeMap<String, BotSpec>,
}

impl Default for BotConfigFile {
    fn default() -> Self {
        Self {
            version: BOTS_CONFIG_VERSION,
            poll_interval_ms: None,
            reconcile_interval_secs: None,
            bots: BTreeMap::new(),
        }
    }
}

/// Whether the daemon claims a permit and sends the adapter's reply, or delivers a notification
/// for an autonomous bot (such as Muse VM, Pickle, or Claude Duet) to reply via its own CLI/MCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplyMode {
    Reply,
    Notify,
}

/// Which incoming messages trigger a bot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TriggerMode {
    /// Only human-authored messages trigger this bot (default; prevents bot-to-bot loops).
    #[default]
    Human,
    /// Only messages mentioning `@<actor>` or `@<bot_name>` trigger this bot.
    Mention,
    /// Any non-self message triggers this bot (still bounded by relay `Approve`/`Claim` budgets).
    All,
}

/// Initial cursor placement for a room that has never been tracked before.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StartMode {
    /// Fast-forward to the current tail sequence on initial attach to an already-populated room.
    #[default]
    Latest,
    /// Process from sequence 0 (including historical messages in existing rooms).
    Beginning,
}

/// Input payload format fed on stdin to a `command` driver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CommandInputFormat {
    #[default]
    Text,
    Json,
}

/// One configured bot entry in `bots.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub actor: String,
    #[serde(default)]
    pub rooms: Vec<String>,
    #[serde(default)]
    pub exclude_rooms: Vec<String>,
    pub driver: BotDriver,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_mode: Option<ReplyMode>,
    #[serde(default)]
    pub trigger: TriggerMode,
    #[serde(default)]
    pub start_mode: StartMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default = "default_context_messages")]
    pub context_messages: usize,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_retry_backoff_secs")]
    pub retry_backoff_secs: u64,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default = "default_max_consecutive_failures")]
    pub max_consecutive_failures: u32,
}

impl BotSpec {
    /// Effective reply mode for this bot (`Notify` by default for `Inbox`, `Reply` otherwise).
    #[must_use]
    pub fn effective_reply_mode(&self) -> ReplyMode {
        self.reply_mode.unwrap_or(match self.driver {
            BotDriver::Inbox { .. } => ReplyMode::Notify,
            _ => ReplyMode::Reply,
        })
    }

    /// Returns `true` if this bot subscribes to `room`.
    #[must_use]
    pub fn watches_room(&self, room: &str) -> bool {
        if self.exclude_rooms.iter().any(|r| r == room) {
            return false;
        }
        self.rooms.is_empty() || self.rooms.iter().any(|r| r == room)
    }
}

/// Transport driver describing how the daemon delivers a message to a bot.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BotDriver {
    /// Built-in CLI assistant (`horon-agent`, `omp`, `claude`, `codex`, `omo`).
    Builtin {
        kind: String,
        #[serde(default)]
        env: Vec<String>,
    },
    /// Existing Horon NDJSON protocol v1 executable (with additive metadata fields).
    Ndjson {
        command: PathBuf,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
    },
    /// Universal shell-free executable receiving stdin text/JSON and printing reply on stdout.
    Command {
        command: PathBuf,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
        #[serde(default)]
        input_format: CommandInputFormat,
    },
    /// OpenAI-compatible Chat Completions endpoint (Grok Bot / xAI, OpenAI, Magpie, Ollama).
    Openai {
        base_url: String,
        model: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_key_env: Option<String>,
        #[serde(default)]
        extra_headers_env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_tokens: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        temperature: Option<f64>,
    },
    /// Anthropic Messages API (`POST /v1/messages`, Claude / Claude Duet API).
    Anthropic {
        #[serde(default = "default_anthropic_base_url")]
        base_url: String,
        model: String,
        api_key_env: String,
        #[serde(default = "default_anthropic_max_tokens")]
        max_tokens: u32,
        #[serde(default = "default_anthropic_version")]
        anthropic_version: String,
    },
    /// Generic HTTPS/loopback JSON webhook (Pickle, Muse, Claude Duet, custom bridges).
    Webhook {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_bearer_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hmac_secret_env: Option<String>,
        #[serde(default)]
        headers_env: BTreeMap<String, String>,
    },
    /// Atomic NDJSON inbox file + optional wake-up executable (Muse VM, Pickle, autonomous loops).
    Inbox {
        path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wake_command: Option<PathBuf>,
        #[serde(default)]
        wake_args: Vec<String>,
        #[serde(default)]
        wake_env: Vec<String>,
    },
}

/// Recent conversation message passed as read-only context to a bot adapter.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContextMessage {
    pub seq: i64,
    pub actor: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<i64>,
}

/// Structured message event dispatched from the daemon to a bot adapter.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BotEvent {
    pub bot_name: String,
    pub bot_actor: String,
    pub room: String,
    pub seq: i64,
    pub thread: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<i64>,
    pub sender: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<i64>,
    pub e2ee: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub history: Vec<ContextMessage>,
    /// Active relay turn-reservation permit (present in `reply` mode so async `202` webhooks
    /// can submit their own `Action::Send { permit }` or `Action::Finish { permit }`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit: Option<String>,
    /// Present when re-delivering a required reply turn (e.g. `RetryRequired` or retroactive
    /// `SetPolicy`) in `notify` mode so `Inbox` deduplication appends a new actionable line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_epoch: Option<String>,
}

/// Outcome returned by [`invoke_bot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BotOutcome {
    /// Adapter produced a reply string to send back to the room.
    Reply(String),
    /// Adapter explicitly declined to answer (release permit cleanly without failure).
    Ignore,
    /// Event was delivered in `notify` mode; the external bot owns any follow-up reply.
    Notified,
}

/// In-memory secret environment loaded from an optional mode-`0600` `bot.env` file.
///
/// Never mutates process-wide environment variables, preventing cross-bot leakage and avoiding
/// `unsafe std::env::set_var`.
#[derive(Clone, Default)]
pub struct SecretEnv {
    vars: BTreeMap<String, Zeroizing<String>>,
}

impl std::fmt::Debug for SecretEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.vars.keys().map(String::as_str).collect();
        f.debug_struct("SecretEnv").field("keys", &keys).finish()
    }
}

fn open_regular_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        opts.custom_flags(flags);
    }
    opts.open(path)
}

impl SecretEnv {
    /// Constructs a `SecretEnv` directly from key/value pairs (useful for tests or callers).
    #[must_use]
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let vars = pairs
            .into_iter()
            .map(|(k, v)| (k.into(), Zeroizing::new(v.into())))
            .collect();
        Self { vars }
    }

    /// Loads `KEY=VALUE` entries from a private regular non-symlink file (`chmod 600` on Unix).
    ///
    /// Returns an empty `SecretEnv` when `path` does not exist.
    pub fn load_optional_file(path: &Path) -> Result<Self> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => {
                return Err(err).with_context(|| format!("cannot inspect {}", path.display()));
            }
        };
        ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "bot env file must be a regular non-symlink file: {}",
            path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "bot env file must be private (chmod 600): {}",
                path.display()
            );
        }
        ensure!(
            meta.len() <= MAX_ENV_FILE_BYTES,
            "bot env file exceeds {MAX_ENV_FILE_BYTES} bytes"
        );
        let file = open_regular_nofollow(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let fmeta = file.metadata()?;
            ensure!(
                fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                "bot env file changed concurrently or resolved through symlink: {}",
                path.display()
            );
            ensure!(
                fmeta.permissions().mode() & 0o077 == 0,
                "bot env file must be private (chmod 600): {}",
                path.display()
            );
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
        file.take(MAX_ENV_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .with_context(|| format!("cannot read {}", path.display()))?;
        ensure!(
            raw.len() as u64 <= MAX_ENV_FILE_BYTES,
            "bot env file exceeds {MAX_ENV_FILE_BYTES} bytes"
        );
        let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|err| {
            let _ = Zeroizing::new(err.into_bytes());
            anyhow!("bot env file is not valid UTF-8")
        })?);
        Self::parse(&text)
    }

    fn parse(text: &str) -> Result<Self> {
        let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut vars = BTreeMap::new();
        for (idx, raw_line) in stripped.lines().enumerate() {
            let line_no = idx + 1;
            ensure!(
                !raw_line.contains('\r'),
                "bot env contains bare carriage return at line {line_no}"
            );
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let body = if let Some(rest) = line.strip_prefix("export") {
                if rest.starts_with([' ', '\t']) {
                    rest.trim_start_matches([' ', '\t'])
                } else {
                    line
                }
            } else {
                line
            };
            let Some((raw_key, raw_val)) = body.split_once('=') else {
                bail!("invalid bot env entry at line {line_no}");
            };
            let key = raw_key.trim();
            validate_env_name(key)?;
            let parsed_val = parse_env_value(raw_val.trim(), line_no)?;
            ensure!(
                !parsed_val.contains(['\0', '\r', '\n']),
                "bot env value contains invalid control character at line {line_no}"
            );
            vars.insert(key.to_owned(), parsed_val);
        }
        Ok(Self { vars })
    }

    /// Resolves `name` from the loaded `bot.env` map first, then from the process environment.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Zeroizing<String>> {
        if let Some(val) = self.vars.get(name) {
            return Some(Zeroizing::new((**val).clone()));
        }
        std::env::var(name).ok().map(Zeroizing::new)
    }

    /// Resolves `name` for external bot adapters, refusing protected `HORON_*` variables.
    #[must_use]
    pub fn get_for_adapter(&self, name: &str) -> Option<Zeroizing<String>> {
        if is_blocked_env(name) {
            return None;
        }
        self.get(name)
    }

    /// Resolves `name` ONLY from this `SecretEnv` map (ignoring process env).
    #[must_use]
    pub fn get_file_only(&self, name: &str) -> Option<Zeroizing<String>> {
        self.vars.get(name).map(|v| Zeroizing::new((**v).clone()))
    }

    /// Returns `true` if `name` is present and non-empty in `bot.env` or process environment.
    #[must_use]
    pub fn has_non_empty(&self, name: &str) -> bool {
        self.get(name).is_some_and(|v| !v.trim().is_empty())
    }
}

/// Validates and parses `bots.json` from bytes (useful for shipped example configs and tests).
pub fn parse_bots_config_bytes(bytes: &[u8]) -> Result<BotConfigFile> {
    ensure!(
        bytes.len() as u64 <= MAX_BOTS_CONFIG_BYTES,
        "bot config exceeds {MAX_BOTS_CONFIG_BYTES} bytes"
    );
    let config: BotConfigFile = serde_json::from_slice(bytes).map_err(|error| {
        anyhow!(
            "invalid bot config at line {} column {}",
            error.line(),
            error.column()
        )
    })?;
    validate_bots_config(&config)?;
    Ok(config)
}

/// Loads and validates `bots.json` from disk, rejecting symlinks and group/world-readable modes.
pub fn load_bots_config(path: &Path) -> Result<BotConfigFile> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "bot config must be a regular non-symlink file: {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "bot config must be private (chmod 600): {}",
            path.display()
        );
    }
    ensure!(
        meta.len() <= MAX_BOTS_CONFIG_BYTES,
        "bot config exceeds {MAX_BOTS_CONFIG_BYTES} bytes"
    );
    let file =
        open_regular_nofollow(path).with_context(|| format!("cannot open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fmeta = file.metadata()?;
        ensure!(
            fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
            "bot config changed concurrently or resolved through symlink: {}",
            path.display()
        );
        ensure!(
            fmeta.permissions().mode() & 0o077 == 0,
            "bot config must be private (chmod 600): {}",
            path.display()
        );
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_BOTS_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    parse_bots_config_bytes(&bytes)
}

/// Validates a full [`BotConfigFile`].
pub fn validate_bots_config(config: &BotConfigFile) -> Result<()> {
    ensure!(
        config.version == BOTS_CONFIG_VERSION,
        "unsupported bot config version {} (expected {BOTS_CONFIG_VERSION})",
        config.version
    );
    if let Some(ms) = config.poll_interval_ms {
        ensure!(
            (250..=60_000).contains(&ms),
            "poll_interval_ms must be between 250 and 60000"
        );
    }
    if let Some(secs) = config.reconcile_interval_secs {
        ensure!(
            (5..=3600).contains(&secs),
            "reconcile_interval_secs must be between 5 and 3600"
        );
    }
    for (name, spec) in &config.bots {
        validate_identifier(name, "bot name")?;
        validate_bot_spec(name, spec)?;
    }
    // Reject enabled Reply-mode bots sharing the same relay actor with overlapping room scopes,
    // because relay permits enforce UNIQUE(actor, parent, kind) and would starve the second bot.
    let reply_bots: Vec<(&String, &BotSpec)> = config
        .bots
        .iter()
        .filter(|(_, spec)| spec.enabled && spec.effective_reply_mode() == ReplyMode::Reply)
        .collect();
    for (idx, (name_a, spec_a)) in reply_bots.iter().enumerate() {
        for (name_b, spec_b) in &reply_bots[idx + 1..] {
            if spec_a.actor == spec_b.actor && room_scopes_overlap(spec_a, spec_b) {
                bail!(
                    "enabled reply bots `{name_a}` and `{name_b}` share actor `{}` with overlapping rooms; assign each reply bot a dedicated actor key or disjoint rooms",
                    spec_a.actor
                );
            }
        }
    }
    Ok(())
}

fn room_scopes_overlap(a: &BotSpec, b: &BotSpec) -> bool {
    match (a.rooms.is_empty(), b.rooms.is_empty()) {
        // Both are wildcards: overlap always exists for any non-excluded room.
        (true, true) => true,
        // `a` is wildcard, `b` has explicit rooms: overlaps if any explicit room in `b` is watched by `a`.
        (true, false) => b
            .rooms
            .iter()
            .any(|room| b.watches_room(room) && a.watches_room(room)),
        // `b` is wildcard, `a` has explicit rooms.
        (false, true) => a
            .rooms
            .iter()
            .any(|room| a.watches_room(room) && b.watches_room(room)),
        // Both explicit: overlaps if any room is watched by both.
        (false, false) => a
            .rooms
            .iter()
            .any(|room| a.watches_room(room) && b.watches_room(room)),
    }
}

/// Validates a single [`BotSpec`].
pub fn validate_bot_spec(name: &str, spec: &BotSpec) -> Result<()> {
    validate_identifier(&spec.actor, "bot actor")?;
    for room in spec.rooms.iter().chain(spec.exclude_rooms.iter()) {
        validate_room_name(room)?;
    }
    if let Some(prompt) = &spec.system_prompt {
        ensure!(
            prompt.len() <= MAX_SYSTEM_PROMPT_BYTES && !prompt.contains('\0'),
            "bot `{name}` system_prompt exceeds {MAX_SYSTEM_PROMPT_BYTES} bytes or contains NUL"
        );
    }
    ensure!(
        spec.context_messages <= MAX_CONTEXT_MESSAGES,
        "bot `{name}` context_messages must be at most {MAX_CONTEXT_MESSAGES}"
    );
    ensure!(
        (1..=MAX_TIMEOUT_SECS).contains(&spec.timeout_secs),
        "bot `{name}` timeout_secs must be between 1 and {MAX_TIMEOUT_SECS}"
    );
    ensure!(
        spec.max_retries <= 5,
        "bot `{name}` max_retries must be between 0 and 5"
    );
    ensure!(
        (1..=60).contains(&spec.retry_backoff_secs),
        "bot `{name}` retry_backoff_secs must be between 1 and 60"
    );
    ensure!(
        spec.cooldown_secs <= 60,
        "bot `{name}` cooldown_secs must be between 0 and 60"
    );
    ensure!(
        (1..=50).contains(&spec.max_consecutive_failures),
        "bot `{name}` max_consecutive_failures must be between 1 and 50"
    );

    match &spec.driver {
        BotDriver::Builtin { kind, env } => {
            ensure!(
                Agent::from_kind(kind).is_some(),
                "bot `{name}` unknown built-in agent kind `{kind}`"
            );
            for var in env {
                validate_subprocess_env_name(var, name)?;
            }
        }
        BotDriver::Ndjson {
            command, args, env, ..
        }
        | BotDriver::Command {
            command, args, env, ..
        } => {
            validate_command_path(command, name)?;
            for arg in args {
                ensure!(!arg.contains('\0'), "bot `{name}` argument contains NUL");
            }
            for var in env {
                validate_subprocess_env_name(var, name)?;
            }
        }
        BotDriver::Openai {
            base_url,
            model,
            api_key_env,
            extra_headers_env,
            max_tokens,
            temperature,
        } => {
            validate_http_endpoint(base_url, "openai base_url")?;
            ensure!(
                !model.trim().is_empty()
                    && model.len() <= 128
                    && !model.chars().any(char::is_control),
                "bot `{name}` openai model must be a non-empty single line"
            );
            if let Some(env_name) = api_key_env {
                validate_subprocess_env_name(env_name, name)?;
            }
            for (header_name, env_name) in extra_headers_env {
                validate_header_name(header_name)?;
                validate_subprocess_env_name(env_name, name)?;
            }
            if let Some(limit) = max_tokens {
                ensure!(
                    (1..=1_000_000).contains(limit),
                    "bot `{name}` openai max_tokens must be between 1 and 1000000"
                );
            }
            if let Some(temp) = temperature {
                ensure!(
                    (0.0..=2.0).contains(temp),
                    "bot `{name}` temperature must be between 0.0 and 2.0"
                );
            }
        }
        BotDriver::Anthropic {
            base_url,
            model,
            api_key_env,
            max_tokens,
            anthropic_version,
        } => {
            validate_http_endpoint(base_url, "anthropic base_url")?;
            ensure!(
                !model.trim().is_empty()
                    && model.len() <= 128
                    && !model.chars().any(char::is_control),
                "bot `{name}` anthropic model must be a non-empty single line"
            );
            validate_subprocess_env_name(api_key_env, name)?;
            ensure!(
                (1..=65_536).contains(max_tokens),
                "bot `{name}` anthropic max_tokens must be between 1 and 65536"
            );
            ensure!(
                !anthropic_version.trim().is_empty()
                    && anthropic_version.len() <= 64
                    && !anthropic_version.chars().any(char::is_control)
                    && HeaderValue::try_from(anthropic_version.as_str()).is_ok(),
                "bot `{name}` invalid anthropic_version"
            );
        }
        BotDriver::Webhook {
            url,
            auth_bearer_env,
            hmac_secret_env,
            headers_env,
        } => {
            validate_http_endpoint(url, "webhook url")?;
            if let Some(env_name) = auth_bearer_env {
                validate_subprocess_env_name(env_name, name)?;
            }
            if let Some(env_name) = hmac_secret_env {
                validate_subprocess_env_name(env_name, name)?;
            }
            for (header_name, env_name) in headers_env {
                validate_header_name(header_name)?;
                validate_subprocess_env_name(env_name, name)?;
            }
        }
        BotDriver::Inbox {
            path,
            wake_command,
            wake_args,
            wake_env,
        } => {
            ensure!(
                spec.reply_mode != Some(ReplyMode::Reply),
                "bot `{name}` inbox driver supports notify mode only"
            );
            validate_inbox_path(path, name)?;
            if let Some(cmd) = wake_command {
                validate_command_path(cmd, name)?;
            }
            for arg in wake_args {
                ensure!(
                    !arg.contains('\0'),
                    "bot `{name}` wake_args entry contains NUL"
                );
            }
            for var in wake_env {
                validate_subprocess_env_name(var, name)?;
            }
        }
    }
    Ok(())
}

/// Lists all environment variable names referenced by `spec` (never values).
#[must_use]
pub fn required_env_vars(spec: &BotSpec) -> Vec<String> {
    let mut vars = Vec::new();
    match &spec.driver {
        BotDriver::Builtin { env, .. } => {
            vars.extend(env.iter().cloned());
        }
        BotDriver::Ndjson { env, .. } | BotDriver::Command { env, .. } => {
            vars.extend(env.iter().cloned());
        }
        BotDriver::Openai {
            api_key_env,
            extra_headers_env,
            ..
        } => {
            if let Some(v) = api_key_env {
                vars.push(v.clone());
            }
            vars.extend(extra_headers_env.values().cloned());
        }
        BotDriver::Anthropic { api_key_env, .. } => {
            vars.push(api_key_env.clone());
        }
        BotDriver::Webhook {
            auth_bearer_env,
            hmac_secret_env,
            headers_env,
            ..
        } => {
            if let Some(v) = auth_bearer_env {
                vars.push(v.clone());
            }
            if let Some(v) = hmac_secret_env {
                vars.push(v.clone());
            }
            vars.extend(headers_env.values().cloned());
        }
        BotDriver::Inbox { wake_env, .. } => {
            vars.extend(wake_env.iter().cloned());
        }
    }
    vars.sort();
    vars.dedup();
    vars
}

/// Returns all built-in preset identifiers accepted by [`preset_bot`].
#[must_use]
pub const fn preset_names() -> &'static [&'static str] {
    &[
        "pickle",
        "grok-bot",
        "muse",
        "gemini",
        "gemini-inbox",
        "claude-duet",
        "omp",
        "horon-agent",
        "claude",
        "codex",
        "omo",
        "openai",
        "anthropic",
        "webhook",
        "ndjson",
        "command",
        "inbox",
    ]
}

/// Ordered list of `(preset_name, executable_name)` pairs for built-in real agent CLIs.
pub const BUILTIN_AGENT_CLIS: &[(&str, &str)] = &[
    ("gemini", "gemini"),
    ("claude", "claude"),
    ("codex", "codex"),
    ("omp", "omp"),
    ("horon-agent", "horon-agent"),
    ("omo", "oh-my-opencode"),
];

fn program_in_path(program: &str) -> bool {
    let suffix = std::env::consts::EXE_SUFFIX;
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            let candidate = dir.join(format!("{program}{suffix}"));
            candidate.is_file()
        })
    })
}

/// Auto-detects an installed built-in real agent CLI on `PATH`, prioritizing any match with
/// `actor_hint` (and returning `None` for explicit `muse*` actors so Muse VMs default to `inbox`).
#[must_use]
pub fn detect_installed_builtin_agent(actor_hint: Option<&str>) -> Option<&'static str> {
    if let Some(hint) = actor_hint {
        let lower = hint.to_ascii_lowercase();
        if lower == "muse" || lower.starts_with("muse-") || lower.starts_with("muse_") {
            return None;
        }
        for &(preset, exe) in BUILTIN_AGENT_CLIS {
            if (lower == preset
                || lower.starts_with(&format!("{preset}-"))
                || lower.starts_with(&format!("{preset}_")))
                && program_in_path(exe)
            {
                return Some(preset);
            }
        }
    }
    for &(preset, exe) in BUILTIN_AGENT_CLIS {
        if program_in_path(exe) {
            return Some(preset);
        }
    }
    None
}

fn default_plugin_path(name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(format!(r"C:\Program Files\horon-network\{name}.exe"))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!("/usr/local/bin/{name}"))
    }
}

fn resolve_inbox_path(filename: &str, inbox_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = inbox_dir {
        return Ok(dir.join(filename));
    }
    let home = std::env::home_dir().ok_or_else(|| {
        anyhow!("cannot resolve default inbox path without a home directory; pass --home or set an explicit inbox path")
    })?;
    ensure!(
        home.is_absolute()
            && !home
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        "HOME must be an absolute path without `..` segments when deriving default inbox path"
    );
    Ok(home.join(".horon-network").join("inbox").join(filename))
}

/// Builds a ready-to-customize `(bot_name, BotSpec)` preset for the named bot or driver.
pub fn preset_bot(preset: &str, actor: &str, rooms: Vec<String>) -> Result<(String, BotSpec)> {
    preset_bot_in_home(preset, actor, rooms, None)
}

/// Builds a ready-to-customize `(bot_name, BotSpec)` preset, placing `inbox` presets inside
/// `inbox_dir` when provided (preventing reliance on `$HOME`).
pub fn preset_bot_in_home(
    preset: &str,
    actor: &str,
    rooms: Vec<String>,
    inbox_dir: Option<&Path>,
) -> Result<(String, BotSpec)> {
    validate_identifier(actor, "bot actor")?;
    let base =
        |driver: BotDriver, reply_mode: Option<ReplyMode>, system_prompt: Option<&str>| BotSpec {
            enabled: true,
            actor: actor.to_owned(),
            rooms: rooms.clone(),
            exclude_rooms: Vec::new(),
            driver,
            reply_mode,
            trigger: TriggerMode::Human,
            start_mode: StartMode::Latest,
            system_prompt: system_prompt.map(str::to_owned),
            context_messages: default_context_messages(),
            timeout_secs: default_timeout_secs(),
            max_retries: default_max_retries(),
            retry_backoff_secs: default_retry_backoff_secs(),
            cooldown_secs: default_cooldown_secs(),
            max_consecutive_failures: default_max_consecutive_failures(),
        };

    let spec = match preset {
        "pickle" => base(
            BotDriver::Webhook {
                url: "http://127.0.0.1:8791/horon/pickle".to_owned(),
                auth_bearer_env: Some("PICKLE_WEBHOOK_TOKEN".to_owned()),
                hmac_secret_env: Some("PICKLE_HMAC_SECRET".to_owned()),
                headers_env: BTreeMap::new(),
            },
            Some(ReplyMode::Reply),
            Some(
                "You are Pickle connected to a Horon Network room. Reply concisely and accurately.",
            ),
        ),
        "grok-bot" => base(
            BotDriver::Openai {
                base_url: "https://api.x.ai/v1".to_owned(),
                model: "grok-4.7".to_owned(),
                api_key_env: Some("XAI_API_KEY".to_owned()),
                extra_headers_env: BTreeMap::new(),
                max_tokens: Some(1024),
                temperature: Some(0.3),
            },
            Some(ReplyMode::Reply),
            Some("You are Grok Bot replying inside a Horon Network room. Be direct and concise."),
        ),
        "muse" => base(
            BotDriver::Inbox {
                path: resolve_inbox_path("muse.jsonl", inbox_dir)?,
                wake_command: None,
                wake_args: Vec::new(),
                wake_env: Vec::new(),
            },
            Some(ReplyMode::Notify),
            Some(
                "You are Muse running inside a VM. Read incoming room events and reply via horon-network.",
            ),
        ),
        "gemini-inbox" => base(
            BotDriver::Inbox {
                path: resolve_inbox_path(&format!("{actor}.jsonl"), inbox_dir)?,
                wake_command: None,
                wake_args: Vec::new(),
                wake_env: Vec::new(),
            },
            Some(ReplyMode::Notify),
            Some(
                "You are a Gemini agent connected to a Horon Network room. Read incoming inbox events and reply directly via horon-network reply.",
            ),
        ),
        "claude-duet" => base(
            BotDriver::Anthropic {
                base_url: default_anthropic_base_url(),
                model: "claude-sonnet-4-5".to_owned(),
                api_key_env: "ANTHROPIC_API_KEY".to_owned(),
                max_tokens: default_anthropic_max_tokens(),
                anthropic_version: default_anthropic_version(),
            },
            Some(ReplyMode::Reply),
            Some(
                "You are Claude Duet connected to a Horon Network room. Reply clearly and concisely.",
            ),
        ),
        "omp" | "horon-agent" | "claude" | "codex" | "omo" | "gemini" => base(
            BotDriver::Builtin {
                kind: preset.to_owned(),
                env: Vec::new(),
            },
            Some(ReplyMode::Reply),
            None,
        ),
        "openai" => base(
            BotDriver::Openai {
                base_url: "https://api.openai.com/v1".to_owned(),
                model: "gpt-4o-mini".to_owned(),
                api_key_env: Some("OPENAI_API_KEY".to_owned()),
                extra_headers_env: BTreeMap::new(),
                max_tokens: Some(1024),
                temperature: Some(0.3),
            },
            Some(ReplyMode::Reply),
            None,
        ),
        "anthropic" => base(
            BotDriver::Anthropic {
                base_url: default_anthropic_base_url(),
                model: "claude-sonnet-4-5".to_owned(),
                api_key_env: "ANTHROPIC_API_KEY".to_owned(),
                max_tokens: default_anthropic_max_tokens(),
                anthropic_version: default_anthropic_version(),
            },
            Some(ReplyMode::Reply),
            None,
        ),
        "webhook" => base(
            BotDriver::Webhook {
                url: "http://127.0.0.1:8790/webhook".to_owned(),
                auth_bearer_env: Some("BOT_WEBHOOK_TOKEN".to_owned()),
                hmac_secret_env: None,
                headers_env: BTreeMap::new(),
            },
            Some(ReplyMode::Reply),
            None,
        ),
        "ndjson" => base(
            BotDriver::Ndjson {
                command: default_plugin_path("horon-bot-ndjson"),
                args: Vec::new(),
                env: Vec::new(),
            },
            Some(ReplyMode::Reply),
            None,
        ),
        "command" => base(
            BotDriver::Command {
                command: default_plugin_path("horon-bot-cmd"),
                args: Vec::new(),
                env: Vec::new(),
                input_format: CommandInputFormat::Text,
            },
            Some(ReplyMode::Reply),
            None,
        ),
        "inbox" => base(
            BotDriver::Inbox {
                path: resolve_inbox_path("inbox.jsonl", inbox_dir)?,
                wake_command: None,
                wake_args: Vec::new(),
                wake_env: Vec::new(),
            },
            Some(ReplyMode::Notify),
            None,
        ),
        other => bail!(
            "unknown preset `{other}` (choose one of: {})",
            preset_names().join(", ")
        ),
    };
    validate_bot_spec(preset, &spec)?;
    Ok((preset.to_owned(), spec))
}

/// Validates prompt bounds and driver declaration before claiming a non-refundable relay permit.
pub fn validate_invocation(spec: &BotSpec, event: &BotEvent, env: &SecretEnv) -> Result<()> {
    validate_bot_spec(&event.bot_name, spec)?;
    if validate_room_name(&event.room).is_err() {
        return Err(PermanentInputError("incoming event room name is invalid".to_owned()).into());
    }
    if validate_identifier(&event.sender, "event sender").is_err() {
        return Err(PermanentInputError("incoming event sender is invalid".to_owned()).into());
    }
    if event.text.trim().is_empty() {
        return Err(PermanentInputError("incoming message text is empty".to_owned()).into());
    }
    if event.text.contains('\0') {
        return Err(PermanentInputError("incoming message contains NUL".to_owned()).into());
    }
    if event.text.len() > MAX_PROMPT_BYTES {
        return Err(PermanentInputError(format!(
            "incoming message exceeds {MAX_PROMPT_BYTES} bytes"
        ))
        .into());
    }
    if let Some(sys) = &event.system_prompt {
        ensure!(
            !sys.contains('\0') && sys.len() <= MAX_SYSTEM_PROMPT_BYTES,
            "system_prompt exceeds {MAX_SYSTEM_PROMPT_BYTES} bytes or contains NUL"
        );
    }
    for item in &event.history {
        if item.text.contains('\0') || item.actor.contains('\0') {
            return Err(PermanentInputError("history entry contains NUL".to_owned()).into());
        }
    }
    let require_header_secret = |var: &str, prefix: Option<&str>| -> Result<()> {
        let val = env
            .get_for_adapter(var)
            .filter(|v| !v.trim().is_empty())
            .with_context(|| format!("missing required secret environment variable `{var}`"))?;
        let candidate = Zeroizing::new(match prefix {
            Some(p) => format!("{p}{}", val.trim()),
            None => val.trim().to_owned(),
        });
        HeaderValue::try_from(candidate.as_str()).map_err(|_| {
            anyhow!("secret environment variable `{var}` contains invalid HTTP header characters")
        })?;
        Ok(())
    };
    match &spec.driver {
        BotDriver::Builtin { kind, .. } => {
            let agent = Agent::from_kind(kind).context("unknown built-in agent kind")?;
            let _ = format_bounded_text_prompt(event, agent.passes_prompt_as_argv())?;
        }
        BotDriver::Command {
            input_format: CommandInputFormat::Text,
            ..
        } => {
            let _ = format_bounded_text_prompt(event, false)?;
        }
        BotDriver::Anthropic { api_key_env, .. } => {
            require_header_secret(api_key_env, None)?;
        }
        BotDriver::Openai {
            api_key_env,
            extra_headers_env,
            ..
        } => {
            if let Some(var) = api_key_env {
                require_header_secret(var, Some("Bearer "))?;
            }
            for var in extra_headers_env.values() {
                require_header_secret(var, None)?;
            }
        }
        BotDriver::Webhook {
            auth_bearer_env,
            hmac_secret_env,
            headers_env,
            ..
        } => {
            if let Some(var) = auth_bearer_env {
                require_header_secret(var, Some("Bearer "))?;
            }
            if let Some(var) = hmac_secret_env {
                ensure!(
                    env.get_for_adapter(var)
                        .is_some_and(|v| !v.trim().is_empty()),
                    "missing required secret environment variable `{var}`"
                );
            }
            for var in headers_env.values() {
                require_header_secret(var, None)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Dispatches `event` to the adapter configured in `spec` using caller-supplied `http` client
/// (which should be built via `horon_network_sdk::net::http_client_builder_with` with
/// `reqwest::redirect::Policy::none()`).
pub async fn invoke_bot(
    spec: &BotSpec,
    event: &BotEvent,
    http: &reqwest::Client,
    env: &SecretEnv,
    timeout_override: Option<Duration>,
) -> Result<BotOutcome> {
    validate_invocation(spec, event, env)?;
    let limit = timeout_override.unwrap_or_else(|| Duration::from_secs(spec.timeout_secs));
    let outcome = tokio::time::timeout(limit, invoke_inner(spec, event, http, env, limit))
        .await
        .context("bot adapter timed out")??;
    match outcome {
        BotOutcome::Reply(reply) => {
            let trimmed = reply.trim();
            ensure!(!trimmed.is_empty(), "bot adapter returned an empty reply");
            ensure!(
                !trimmed.contains('\0'),
                "bot adapter reply contains a NUL byte"
            );
            ensure!(
                trimmed.len() <= MAX_RESPONSE_BYTES,
                "bot adapter reply exceeds {MAX_RESPONSE_BYTES} bytes"
            );
            Ok(BotOutcome::Reply(trimmed.to_owned()))
        }
        other => Ok(other),
    }
}

async fn invoke_inner(
    spec: &BotSpec,
    event: &BotEvent,
    http: &reqwest::Client,
    env: &SecretEnv,
    budget: Duration,
) -> Result<BotOutcome> {
    let reply_mode = spec.effective_reply_mode();
    match &spec.driver {
        BotDriver::Builtin {
            kind,
            env: env_names,
        } => {
            let agent = Agent::from_kind(kind).context("unknown built-in agent kind")?;
            let workdir = tempfile::tempdir().context("cannot create adapter working directory")?;
            let formatted = format_bounded_text_prompt(event, agent.passes_prompt_as_argv())?;
            let extra_env = build_builtin_extra_env(env_names, env);
            let text = agent
                .run_with_env(workdir.path(), &formatted, &extra_env)
                .await?;
            Ok(if reply_mode == ReplyMode::Notify {
                BotOutcome::Notified
            } else {
                BotOutcome::Reply(text)
            })
        }
        BotDriver::Ndjson {
            command,
            args,
            env: env_names,
        } => {
            let workdir = tempfile::tempdir().context("cannot create adapter working directory")?;
            let cmd = build_subprocess_command(command, args, env_names, workdir.path(), env);
            let mut request = serde_json::to_vec(&json!({
                "type": "prompt",
                "protocol": 1,
                "prompt": event.text,
                "room": event.room,
                "seq": event.seq,
                "thread": event.thread,
                "parent": event.parent,
                "actor": event.sender,
                "bot_actor": event.bot_actor,
                "system_prompt": event.system_prompt,
                "history": event.history,
            }))?;
            request.push(b'\n');
            let output = execute(cmd, &request).await?;
            let text = parse_ndjson_events(&output.text()?)?;
            Ok(if reply_mode == ReplyMode::Notify {
                BotOutcome::Notified
            } else {
                BotOutcome::Reply(text)
            })
        }
        BotDriver::Command {
            command,
            args,
            env: env_names,
            input_format,
        } => {
            let workdir = tempfile::tempdir().context("cannot create adapter working directory")?;
            let cmd = build_subprocess_command(command, args, env_names, workdir.path(), env);
            let payload = match input_format {
                CommandInputFormat::Text => format_bounded_text_prompt(event, false)?.into_bytes(),
                CommandInputFormat::Json => {
                    let mut bytes = serde_json::to_vec(event)?;
                    bytes.push(b'\n');
                    bytes
                }
            };
            let output = execute(cmd, &payload).await?;
            let stdout = output.text()?;
            if reply_mode == ReplyMode::Notify {
                Ok(BotOutcome::Notified)
            } else {
                Ok(BotOutcome::Reply(stdout))
            }
        }
        BotDriver::Openai {
            base_url,
            model,
            api_key_env,
            extra_headers_env,
            max_tokens,
            temperature,
        } => {
            let url = build_openai_chat_url(base_url)?;
            let mut messages = Vec::new();
            if let Some(sys) = &event.system_prompt {
                messages.push(json!({"role": "system", "content": sys}));
            }
            for item in &event.history {
                let role = if item.actor == event.bot_actor {
                    "assistant"
                } else {
                    "user"
                };
                messages.push(json!({
                    "role": role,
                    "content": format!("[{} #{}] {}", item.actor, item.seq, item.text),
                }));
            }
            messages.push(json!({
                "role": "user",
                "content": format!("[{} in {} #{}] {}", event.sender, event.room, event.seq, event.text),
            }));
            let mut body = json!({
                "model": model,
                "messages": messages,
            });
            if let Some(limit) = max_tokens {
                body["max_tokens"] = json!(limit);
            }
            if let Some(temp) = temperature {
                body["temperature"] = json!(temp);
            }

            let mut req = http.post(&url).header("Content-Type", "application/json");
            if let Some(var) = api_key_env {
                let token = env
                    .get_for_adapter(var)
                    .filter(|v| !v.trim().is_empty())
                    .with_context(|| format!("missing secret env `{var}`"))?;
                let bearer = Zeroizing::new(format!("Bearer {}", token.trim()));
                req = req.header("Authorization", sensitive_header_value(&bearer, var)?);
            }
            req = apply_env_headers(req, extra_headers_env, env)?;
            let resp = req
                .body(serde_json::to_vec(&body)?)
                .send()
                .await
                .map_err(|_| anyhow!("openai-compatible endpoint request failed"))?;
            let bytes = read_bounded_http_response(resp, "openai-compatible").await?;
            let parsed: Value = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow!("openai-compatible endpoint returned non-JSON body"))?;
            let text = extract_openai_text(&parsed)
                .context("openai-compatible response missing assistant content")?;
            Ok(if reply_mode == ReplyMode::Notify {
                BotOutcome::Notified
            } else {
                BotOutcome::Reply(text)
            })
        }
        BotDriver::Anthropic {
            base_url,
            model,
            api_key_env,
            max_tokens,
            anthropic_version,
        } => {
            let url = build_anthropic_messages_url(base_url)?;
            let api_key = env
                .get_for_adapter(api_key_env)
                .filter(|v| !v.trim().is_empty())
                .with_context(|| format!("missing secret env `{api_key_env}`"))?;

            let messages = build_anthropic_messages(event);
            let mut body = json!({
                "model": model,
                "max_tokens": max_tokens,
                "messages": messages,
            });
            if let Some(sys) = &event.system_prompt {
                body["system"] = json!(sys);
            }

            let resp = http
                .post(&url)
                .header("Content-Type", "application/json")
                .header(
                    "x-api-key",
                    sensitive_header_value(api_key.trim(), api_key_env)?,
                )
                .header("anthropic-version", anthropic_version)
                .body(serde_json::to_vec(&body)?)
                .send()
                .await
                .map_err(|_| anyhow!("anthropic endpoint request failed"))?;
            let bytes = read_bounded_http_response(resp, "anthropic").await?;
            let parsed: Value = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow!("anthropic endpoint returned non-JSON body"))?;
            let text = join_text_blocks(
                parsed["content"].as_array().into_iter().flatten(),
                |block| block["type"] == "text",
            );
            ensure!(!text.trim().is_empty(), "anthropic response had no text");
            Ok(if reply_mode == ReplyMode::Notify {
                BotOutcome::Notified
            } else {
                BotOutcome::Reply(text)
            })
        }
        BotDriver::Webhook {
            url,
            auth_bearer_env,
            hmac_secret_env,
            headers_env,
        } => {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let payload = serde_json::to_vec(&json!({
                "protocol": 1,
                "event": "message",
                "timestamp": timestamp,
                "bot_name": event.bot_name,
                "bot_actor": event.bot_actor,
                "reply_mode": reply_mode,
                "room": event.room,
                "seq": event.seq,
                "thread": event.thread,
                "parent": event.parent,
                "actor": event.sender,
                "text": event.text,
                "time": event.time,
                "e2ee": event.e2ee,
                "system_prompt": event.system_prompt,
                "history": event.history,
                "permit": event.permit,
            }))?;

            let delivery_id = format_delivery_id(event);
            let target_url =
                reqwest::Url::parse(url).map_err(|_| anyhow!("invalid webhook url"))?;
            let mut req = http
                .post(target_url)
                .header("Content-Type", "application/json")
                .header("X-Horon-Event", "message")
                .header("X-Horon-Delivery", delivery_id)
                .header("X-Horon-Timestamp", timestamp.to_string());
            if let Some(var) = auth_bearer_env {
                let token = env
                    .get_for_adapter(var)
                    .filter(|v| !v.trim().is_empty())
                    .with_context(|| format!("missing secret env `{var}`"))?;
                let bearer = Zeroizing::new(format!("Bearer {}", token.trim()));
                req = req.header("Authorization", sensitive_header_value(&bearer, var)?);
            }
            if let Some(var) = hmac_secret_env {
                let secret = env
                    .get_for_adapter(var)
                    .filter(|v| !v.trim().is_empty())
                    .with_context(|| format!("missing secret env `{var}`"))?;
                let sig = sign_webhook_payload(secret.as_bytes(), timestamp, &payload);
                req = req.header("X-Horon-Signature-256", format!("sha256={sig}"));
            }
            req = apply_env_headers(req, headers_env, env)?;
            let resp = req
                .body(payload)
                .send()
                .await
                .map_err(|_| anyhow!("webhook endpoint request failed"))?;
            let status = resp.status();
            let bytes = read_bounded_http_response(resp, "webhook").await?;
            if reply_mode == ReplyMode::Notify {
                return Ok(BotOutcome::Notified);
            }
            if status.as_u16() == 204 {
                return Ok(BotOutcome::Ignore);
            }
            fn non_empty_str(v: &Value) -> Option<&str> {
                v.as_str().filter(|s| !s.trim().is_empty())
            }
            if status.as_u16() == 202 {
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    return Ok(BotOutcome::Notified);
                }
                let parsed: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| anyhow!("webhook returned non-JSON body"))?;
                if parsed["ignore"] == true {
                    return Ok(BotOutcome::Ignore);
                }
                if let Some(text) =
                    non_empty_str(&parsed["reply"]).or_else(|| non_empty_str(&parsed["text"]))
                {
                    return Ok(BotOutcome::Reply(text.to_owned()));
                }
                if parsed["accepted"] == true {
                    return Ok(BotOutcome::Notified);
                }
                bail!("webhook 202 response missing `accepted: true`, `reply`, or `ignore: true`");
            }
            if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return Ok(BotOutcome::Ignore);
            }
            let parsed: Value = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow!("webhook returned non-JSON body"))?;
            if parsed["ignore"] == true {
                return Ok(BotOutcome::Ignore);
            }
            if let Some(text) =
                non_empty_str(&parsed["reply"]).or_else(|| non_empty_str(&parsed["text"]))
            {
                return Ok(BotOutcome::Reply(text.to_owned()));
            }
            bail!("webhook response missing `reply` string or `ignore: true`")
        }
        BotDriver::Inbox {
            path,
            wake_command,
            wake_args,
            wake_env,
        } => {
            struct CancelOnDrop(Arc<AtomicBool>);
            impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let cancel = Arc::new(AtomicBool::new(false));
            let _cancel_guard = CancelOnDrop(Arc::clone(&cancel));
            let deadline = Instant::now() + budget;
            let inbox_path = path.clone();
            let event_cloned = event.clone();
            let line = tokio::task::spawn_blocking(move || {
                append_inbox_event(&inbox_path, &event_cloned, &cancel, deadline)
            })
            .await
            .context("inbox append worker panicked")??;
            if let Some(cmd_path) = wake_command {
                let workdir =
                    tempfile::tempdir().context("cannot create wake working directory")?;
                let cmd =
                    build_subprocess_command(cmd_path, wake_args, wake_env, workdir.path(), env);
                let output = execute(cmd, line.as_bytes()).await?;
                ensure!(
                    output.status.success(),
                    "inbox wake command failed: {}",
                    output.status
                );
            }
            Ok(BotOutcome::Notified)
        }
    }
}

/// Computes RFC 2104 HMAC-SHA256 over `"{timestamp}.{body}"` as lowercase hex.
#[must_use]
pub fn sign_webhook_payload(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if secret.len() > 64 {
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(secret).into());
        key_block[..32].copy_from_slice(digest.as_slice());
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let ts_prefix = format!("{timestamp}.");
    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(ts_prefix.as_bytes());
    inner.update(body);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn ensure_private_non_symlink_inbox_parent(parent: &Path) -> Result<()> {
    let mut lowest_existing = parent;
    loop {
        match fs::symlink_metadata(lowest_existing) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.is_dir(),
                    "inbox parent must be a real directory, not a symlink"
                );
                #[cfg(unix)]
                if lowest_existing == parent {
                    use std::os::unix::fs::PermissionsExt;
                    ensure!(
                        meta.permissions().mode() & 0o077 == 0,
                        "inbox parent directory must be private (chmod 700): {}",
                        parent.display()
                    );
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(up) = lowest_existing.parent() else {
                    break;
                };
                if up.as_os_str().is_empty() {
                    break;
                }
                lowest_existing = up;
            }
            Err(err) => return Err(err.into()),
        }
    }
    if lowest_existing != parent {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .with_context(|| format!("cannot create inbox dir {}", parent.display()))?;
        let parent_meta = fs::symlink_metadata(parent)?;
        ensure!(
            !parent_meta.file_type().is_symlink() && parent_meta.is_dir(),
            "inbox parent must be a real directory, not a symlink"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                parent_meta.permissions().mode() & 0o077 == 0,
                "inbox parent directory must be private (chmod 700): {}",
                parent.display()
            );
        }
    }
    Ok(())
}

fn open_verified_private_file(path: &Path, append: bool, create_new: bool) -> Result<File> {
    let prior_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !create_new,
                "inbox file unexpectedly already exists: {}",
                path.display()
            );
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "inbox path must be a regular non-symlink file"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    meta.permissions().mode() & 0o077 == 0,
                    "inbox file must be private (chmod 600): {}",
                    path.display()
                );
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let mut options = OpenOptions::new();
    options.read(true);
    // On Windows `.append(true)` omits `FILE_WRITE_DATA`, causing `File::set_len()` rollback and
    // partial-line truncation to fail with `ERROR_ACCESS_DENIED`; callers already hold both
    // sidecar and file locks and explicitly seek to `SeekFrom::End(0)`.
    #[cfg(unix)]
    {
        if append {
            options.append(true);
        } else {
            options.write(true);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = append;
        options.write(true);
    }
    if create_new {
        options.create_new(true);
    } else {
        options.create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        options.mode(0o600).custom_flags(flags);
    }
    let file = options
        .open(path)
        .with_context(|| format!("cannot open inbox {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fmeta = file.metadata()?;
        ensure!(
            fmeta.is_file(),
            "inbox path must be a regular non-symlink file"
        );
        ensure!(
            fmeta.permissions().mode() & 0o077 == 0,
            "inbox file must be private (chmod 600): {}",
            path.display()
        );
        if let Some(ref meta) = prior_meta {
            ensure!(
                fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                "inbox file changed concurrently or resolved through symlink"
            );
        } else {
            let cur = fs::symlink_metadata(path)?;
            ensure!(
                !cur.file_type().is_symlink()
                    && cur.is_file()
                    && fmeta.ino() == cur.ino()
                    && fmeta.dev() == cur.dev(),
                "inbox file changed concurrently or resolved through symlink"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = prior_meta;
    Ok(file)
}

fn acquire_bounded_lock(
    file: &File,
    path: &Path,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::WouldBlock) => {
                ensure!(
                    !cancel.load(Ordering::SeqCst) && Instant::now() < deadline,
                    "timed out or cancelled waiting for inbox lock on {}",
                    path.display()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(err).with_context(|| format!("cannot lock inbox {}", path.display()));
            }
        }
    }
}

fn truncate_trailing_partial_line(file: &mut File, file_len: u64) -> Result<u64> {
    if file_len == 0 {
        return Ok(0);
    }
    file.seek(SeekFrom::Start(file_len - 1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(file_len);
    }
    // Recover from a previous crash/ENOSPC partial write by scanning backwards in bounded 64 KiB
    // chunks all the way to offset 0 so even partial records >512 KiB truncate cleanly to the
    // previous newline boundary (or 0 if no complete line exists).
    const CHUNK: u64 = 64 * 1024;
    let mut pos = file_len;
    let mut clean_len = 0u64;
    while pos > 0 {
        let chunk_start = pos.saturating_sub(CHUNK);
        let chunk_len = pos - chunk_start;
        file.seek(SeekFrom::Start(chunk_start))?;
        let mut buf = Vec::with_capacity(chunk_len as usize);
        std::io::Read::by_ref(file)
            .take(chunk_len)
            .read_to_end(&mut buf)?;
        if let Some(nl) = buf.iter().rposition(|&b| b == b'\n') {
            clean_len = chunk_start + (nl as u64) + 1;
            break;
        }
        pos = chunk_start;
    }
    file.set_len(clean_len)?;
    file.sync_data()?;
    Ok(clean_len)
}

fn tail_contains_delivery_id(
    file: &mut File,
    file_len: u64,
    window: u64,
    delivery_id: &str,
) -> Result<bool> {
    if file_len == 0 {
        return Ok(false);
    }
    let initial_start = file_len.saturating_sub(window.min(file_len));
    // If `initial_start` lands in the middle of a large JSONL record (e.g. up to 32 history
    // messages with JSON escaping exceeding 512 KiB), align backwards up to 2 MiB to the previous
    // newline boundary so the straddling record is parsed intact instead of being sliced in half.
    const ALIGN_CHUNK: u64 = 64 * 1024;
    const MAX_BACKWARD_LINE_ALIGN: u64 = 2 * 1024 * 1024;
    let mut aligned_start = initial_start;
    if initial_start > 0 {
        let floor = initial_start.saturating_sub(MAX_BACKWARD_LINE_ALIGN);
        let mut pos = initial_start;
        aligned_start = floor;
        while pos > floor {
            let chunk_start = pos.saturating_sub(ALIGN_CHUNK).max(floor);
            let chunk_len = pos - chunk_start;
            file.seek(SeekFrom::Start(chunk_start))?;
            let mut buf = Vec::with_capacity(chunk_len as usize);
            std::io::Read::by_ref(file)
                .take(chunk_len)
                .read_to_end(&mut buf)?;
            if let Some(nl) = buf.iter().rposition(|&b| b == b'\n') {
                aligned_start = chunk_start + (nl as u64) + 1;
                break;
            }
            pos = chunk_start;
        }
    }
    let read_len = file_len.saturating_sub(aligned_start);
    file.seek(SeekFrom::Start(aligned_start))?;
    let mut tail_bytes = Vec::new();
    std::io::Read::by_ref(file)
        .take(read_len)
        .read_to_end(&mut tail_bytes)?;
    let tail_str = String::from_utf8_lossy(&tail_bytes);
    Ok(tail_str.lines().any(|existing| {
        serde_json::from_str::<Value>(existing)
            .ok()
            .and_then(|v| v["delivery_id"].as_str().map(str::to_owned))
            .is_some_and(|id| id == delivery_id)
    }))
}

fn write_line_atomic_rollback(file: &mut File, base_len: u64, line: &str) -> Result<()> {
    file.seek(SeekFrom::End(0))?;
    if let Err(err) = file
        .write_all(line.as_bytes())
        .and_then(|()| file.sync_data())
    {
        let _ = file.set_len(base_len);
        return Err(err.into());
    }
    Ok(())
}

fn sync_parent_dir_if_unix(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = File::open(parent)
        && let Err(err) = dir.sync_all()
        && err.kind() != std::io::ErrorKind::InvalidInput
    {
        return Err(err.into());
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn append_inbox_event(
    path: &Path,
    event: &BotEvent,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_private_non_symlink_inbox_parent(parent)?;
    }

    // Serialize all opens, deduplication reads, and rotations through a dedicated sidecar lock
    // file so rotation never leaves a concurrent writer appending to an unlinked/renamed inode.
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let _sidecar_lock = open_verified_private_file(&lock_path, false, false)?;
    acquire_bounded_lock(&_sidecar_lock, &lock_path, cancel, deadline)?;

    let mut file = open_verified_private_file(path, true, false)?;
    // Also lock the inbox file itself so external readers/writers coordinating on `path` stay
    // synchronized with daemon appends.
    acquire_bounded_lock(&file, path, cancel, deadline)?;

    let delivery_id = format_delivery_id(event);
    let mut line = serde_json::to_string(&json!({
        "protocol": 1,
        "event": "message",
        "delivery_id": delivery_id,
        "bot_name": event.bot_name,
        "bot_actor": event.bot_actor,
        "room": event.room,
        "seq": event.seq,
        "thread": event.thread,
        "parent": event.parent,
        "actor": event.sender,
        "text": event.text,
        "time": event.time,
        "e2ee": event.e2ee,
        "system_prompt": event.system_prompt,
        "history": event.history,
    }))?;
    line.push('\n');

    let mut file_len = file.metadata()?.len();
    file_len = truncate_trailing_partial_line(&mut file, file_len)?;

    // Fixed minimum dedup window (>= 512 KiB) covers maximum context-bearing JSONL lines even
    // after a restart clears in-memory context_cache and shrinks the retried `line.len()`.
    let dedup_window = (line.len() as u64)
        .saturating_add(64 * 1024)
        .max(MIN_INBOX_DEDUP_WINDOW);
    if tail_contains_delivery_id(&mut file, file_len, dedup_window, &delivery_id)? {
        return Ok(line);
    }

    let mut rotated_os = path.as_os_str().to_os_string();
    rotated_os.push(".1");
    let rotated = PathBuf::from(rotated_os);

    // If a sibling bot rotated `path` -> `path.1` while our `wake_command` retry was backing off,
    // also scan the tail of `path.1` so we never duplicate an already-written event.
    if file_len < dedup_window
        && let Ok(rot_meta) = fs::symlink_metadata(&rotated)
        && !rot_meta.file_type().is_symlink()
        && rot_meta.is_file()
    {
        #[cfg(unix)]
        let rot_open = {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            if rot_meta.permissions().mode() & 0o077 == 0 {
                let flags =
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
                OpenOptions::new()
                    .read(true)
                    .custom_flags(flags)
                    .open(&rotated)
                    .ok()
                    .filter(|f| {
                        f.metadata().is_ok_and(|fm| {
                            fm.is_file()
                                && fm.ino() == rot_meta.ino()
                                && fm.dev() == rot_meta.dev()
                                && fm.permissions().mode() & 0o077 == 0
                        })
                    })
            } else {
                None
            }
        };
        #[cfg(not(unix))]
        let rot_open = File::open(&rotated).ok();
        if let Some(mut rot_file) = rot_open {
            let rot_len = rot_file.metadata().map(|m| m.len()).unwrap_or(0);
            if tail_contains_delivery_id(&mut rot_file, rot_len, dedup_window, &delivery_id)
                .unwrap_or(false)
            {
                return Ok(line);
            }
        }
    }

    // Rotate oversized inbox log before appending a new record (never rotate through a symlink).
    if file_len >= MAX_INBOX_FILE_BYTES {
        let rotated_ok = match fs::symlink_metadata(&rotated) {
            Ok(rm) => !rm.file_type().is_symlink() && rm.is_file(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        ensure!(
            rotated_ok,
            "refusing to rotate inbox into non-regular path {}",
            rotated.display()
        );
        // On Unix keep `file` locked across rename so external readers locking `path` stay
        // serialized; on Windows close `file` before rename while `_sidecar_lock` stays held.
        #[cfg(not(unix))]
        drop(file);
        fs::rename(path, &rotated).with_context(|| {
            format!(
                "cannot rotate oversized inbox {} to {}",
                path.display(),
                rotated.display()
            )
        })?;
        #[cfg(unix)]
        drop(file);

        let mut fresh = open_verified_private_file(path, true, false)?;
        acquire_bounded_lock(&fresh, path, cancel, deadline)?;
        let fresh_len = fresh.metadata()?.len();
        let fresh_len = truncate_trailing_partial_line(&mut fresh, fresh_len)?;
        write_line_atomic_rollback(&mut fresh, fresh_len, &line)?;
        sync_parent_dir_if_unix(path)?;
        return Ok(line);
    }

    write_line_atomic_rollback(&mut file, file_len, &line)?;
    Ok(line)
}

fn format_text_prompt_with_history(event: &BotEvent, history: &[ContextMessage]) -> String {
    let mut out = String::new();
    if let Some(sys) = &event.system_prompt {
        out.push_str("System instructions:\n");
        out.push_str(sys.trim());
        out.push_str("\n\n");
    }
    if !history.is_empty() {
        out.push_str("Recent room context:\n");
        for item in history {
            out.push_str(&format!(
                "- [{} #{}]: {}\n",
                item.actor, item.seq, item.text
            ));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "Room: {}\nSender: {}\nMessage #{}:\n{}",
        event.room, event.sender, event.seq, event.text
    ));
    out
}

fn format_bounded_text_prompt(event: &BotEvent, check_argv_limit: bool) -> Result<String> {
    for skip in 0..=event.history.len() {
        let candidate = format_text_prompt_with_history(event, &event.history[skip..]);
        if candidate.len() <= MAX_PROMPT_BYTES
            && (!check_argv_limit || Agent::prompt_fits_argv(&candidate))
        {
            return Ok(candidate);
        }
    }
    Err(PermanentInputError(
        "formatted prompt exceeds allowed size or OS command-line argument limit".to_owned(),
    )
    .into())
}

fn build_openai_chat_url(base_url: &str) -> Result<String> {
    let mut url = reqwest::Url::parse(base_url).map_err(|_| anyhow!("invalid openai base_url"))?;
    let trimmed = url.path().trim_end_matches('/').to_owned();
    if trimmed.ends_with("/chat/completions") {
        if trimmed != url.path() {
            url.set_path(&trimmed);
        }
    } else {
        let next = format!("{trimmed}/chat/completions");
        url.set_path(&next);
    }
    Ok(url.to_string())
}

fn build_anthropic_messages_url(base_url: &str) -> Result<String> {
    let mut url =
        reqwest::Url::parse(base_url).map_err(|_| anyhow!("invalid anthropic base_url"))?;
    let trimmed = url.path().trim_end_matches('/').to_owned();
    if trimmed.ends_with("/v1/messages") {
        if trimmed != url.path() {
            url.set_path(&trimmed);
        }
    } else if trimmed.ends_with("/v1") {
        let next = format!("{trimmed}/messages");
        url.set_path(&next);
    } else {
        let next = format!("{trimmed}/v1/messages");
        url.set_path(&next);
    }
    Ok(url.to_string())
}

fn build_anthropic_messages(event: &BotEvent) -> Vec<Value> {
    let mut leading_assistant = Vec::new();
    let mut merged: Vec<(&'static str, String)> = Vec::new();

    for item in &event.history {
        let role = if item.actor == event.bot_actor {
            "assistant"
        } else {
            "user"
        };
        let content = format!("[{} #{}] {}", item.actor, item.seq, item.text);
        if merged.is_empty() && role == "assistant" {
            leading_assistant.push(content);
            continue;
        }
        if let Some((last_role, last_content)) = merged.last_mut()
            && *last_role == role
        {
            last_content.push_str("\n\n");
            last_content.push_str(&content);
        } else {
            merged.push((role, content));
        }
    }

    let current = format!(
        "[{} in {} #{}] {}",
        event.sender, event.room, event.seq, event.text
    );
    if let Some((last_role, last_content)) = merged.last_mut()
        && *last_role == "user"
    {
        last_content.push_str("\n\n");
        last_content.push_str(&current);
    } else {
        merged.push(("user", current));
    }

    if !leading_assistant.is_empty()
        && let Some((_, first_user)) = merged.first_mut()
    {
        let prefix = format!(
            "[Earlier assistant context]\n{}\n\n",
            leading_assistant.join("\n")
        );
        first_user.insert_str(0, &prefix);
    }

    merged
        .into_iter()
        .map(|(role, content)| json!({"role": role, "content": content}))
        .collect()
}

fn parse_env_value(raw: &str, line_no: usize) -> Result<Zeroizing<String>> {
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(end) = rest.find('\'') else {
            bail!("unterminated single-quoted value in bot env at line {line_no}");
        };
        let trailing = rest[end + 1..].trim();
        ensure!(
            trailing.is_empty() || trailing.starts_with('#'),
            "unexpected trailing characters after single-quoted value at line {line_no}"
        );
        return Ok(Zeroizing::new(rest[..end].to_owned()));
    }
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = Zeroizing::new(String::with_capacity(rest.len()));
        let mut chars = rest.char_indices();
        let mut closed_at = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    let Some((_, esc)) = chars.next() else {
                        bail!("dangling escape in bot env at line {line_no}");
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        't' => out.push('\t'),
                        'n' | 'r' => {
                            bail!("escaped newline not allowed in bot env value at line {line_no}");
                        }
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                '"' => {
                    closed_at = Some(idx);
                    break;
                }
                other => out.push(other),
            }
        }
        let Some(end) = closed_at else {
            bail!("unterminated double-quoted value in bot env at line {line_no}");
        };
        let trailing = rest[end + 1..].trim();
        ensure!(
            trailing.is_empty() || trailing.starts_with('#'),
            "unexpected trailing characters after double-quoted value at line {line_no}"
        );
        return Ok(out);
    }
    Ok(Zeroizing::new(raw.to_owned()))
}

const CA_SUBPROCESS_ENV: &[&str] = &[
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
];

const PROXY_SUBPROCESS_ENV_PAIRS: &[(&str, &str)] = &[
    ("HTTP_PROXY", "http_proxy"),
    ("HTTPS_PROXY", "https_proxy"),
    ("ALL_PROXY", "all_proxy"),
    ("NO_PROXY", "no_proxy"),
];

fn format_delivery_id(event: &BotEvent) -> String {
    match event.retry_epoch.as_deref() {
        Some(epoch) if !epoch.is_empty() => format!(
            "{}:{}:{}:{}:req:{}",
            event.room, event.seq, event.bot_actor, event.bot_name, epoch
        ),
        _ => format!(
            "{}:{}:{}:{}",
            event.room, event.seq, event.bot_actor, event.bot_name
        ),
    }
}

fn process_env_non_empty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.to_string_lossy().trim().is_empty())
}

fn lookup_secret_file_var(env: &SecretEnv, name: &str) -> Option<Zeroizing<String>> {
    #[cfg(windows)]
    {
        env.vars
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }
    #[cfg(not(windows))]
    {
        env.vars.get(name).cloned()
    }
}

fn upsert_extra_env(
    out: &mut Vec<(String, Zeroizing<String>)>,
    name: String,
    val: Zeroizing<String>,
) {
    let matches = |k: &str| {
        #[cfg(windows)]
        {
            k.eq_ignore_ascii_case(&name)
        }
        #[cfg(not(windows))]
        {
            k == name
        }
    };
    if let Some(existing) = out.iter_mut().find(|(k, _)| matches(k)) {
        existing.1 = val;
    } else {
        out.push((name, val));
    }
}

/// Builds the bounded per-bot `extra_env` passed to `BotDriver::Builtin` subprocesses:
/// 1) CA/proxy network variables from `SecretEnv` (`bot.env`) only when unset/empty in the parent
///    process environment (treating proxy upper/lower case pairs jointly to preserve process-env
///    precedence), and
/// 2) explicitly allowlisted `env_names` resolved via `SecretEnv` (never `HORON_*`), preventing
///    cross-bot secret leakage when multiple bots share one daemon process.
pub(crate) fn build_builtin_extra_env(
    env_names: &[String],
    env: &SecretEnv,
) -> Vec<(String, Zeroizing<String>)> {
    let mut out: Vec<(String, Zeroizing<String>)> = Vec::new();
    for &ca_var in CA_SUBPROCESS_ENV {
        if !process_env_non_empty(ca_var)
            && let Some(val) = lookup_secret_file_var(env, ca_var)
            && !val.trim().is_empty()
        {
            upsert_extra_env(&mut out, ca_var.to_owned(), val);
        }
    }
    for &(upper, lower) in PROXY_SUBPROCESS_ENV_PAIRS {
        if process_env_non_empty(upper) || process_env_non_empty(lower) {
            continue;
        }
        if let Some(val) = lookup_secret_file_var(env, upper).filter(|v| !v.trim().is_empty()) {
            upsert_extra_env(&mut out, upper.to_owned(), val);
        } else if let Some(val) =
            lookup_secret_file_var(env, lower).filter(|v| !v.trim().is_empty())
        {
            upsert_extra_env(&mut out, lower.to_owned(), val);
        }
    }
    for name in env_names {
        if !is_blocked_env(name)
            && let Some(val) = env.get(name)
        {
            upsert_extra_env(&mut out, name.clone(), val);
        }
    }
    out
}

fn build_subprocess_command(
    program: &Path,
    args: &[String],
    env_names: &[String],
    workdir: &Path,
    env: &SecretEnv,
) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(workdir).env_clear();
    for base in BASE_SUBPROCESS_ENV {
        if let Some(val) = std::env::var_os(base) {
            cmd.env(base, val);
        }
    }
    for name in env_names {
        if !is_blocked_env(name)
            && let Some(val) = env.get(name)
        {
            cmd.env(name, &*val);
        }
    }
    cmd
}

fn sensitive_header_value(raw: &str, var_name: &str) -> Result<HeaderValue> {
    let mut hv = HeaderValue::from_str(raw).map_err(|_| {
        anyhow!("secret environment variable `{var_name}` contains invalid HTTP header characters")
    })?;
    hv.set_sensitive(true);
    Ok(hv)
}

fn apply_env_headers(
    mut req: reqwest::RequestBuilder,
    headers_env: &BTreeMap<String, String>,
    env: &SecretEnv,
) -> Result<reqwest::RequestBuilder> {
    for (header_name, env_name) in headers_env {
        let val = env
            .get_for_adapter(env_name)
            .filter(|v| !v.trim().is_empty())
            .with_context(|| format!("missing header secret env `{env_name}`"))?;
        req = req.header(
            header_name.as_str(),
            sensitive_header_value(val.trim(), env_name)?,
        );
    }
    Ok(req)
}

async fn read_bounded_http_response(mut resp: reqwest::Response, label: &str) -> Result<Vec<u8>> {
    let status = resp.status();
    if status.is_redirection() {
        bail!("{label} endpoint attempted an HTTP redirect ({status}), which is refused");
    }
    if !status.is_success() {
        bail!("{label} endpoint returned HTTP {}", status.as_u16());
    }
    if let Some(len) = resp.content_length() {
        ensure!(
            len <= MAX_RESPONSE_BYTES as u64,
            "{label} response exceeds {MAX_RESPONSE_BYTES} bytes"
        );
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| anyhow!("failed reading {label} response body"))?
    {
        ensure!(
            buf.len() + chunk.len() <= MAX_RESPONSE_BYTES,
            "{label} response exceeds {MAX_RESPONSE_BYTES} bytes"
        );
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn join_text_blocks<'a>(
    blocks: impl IntoIterator<Item = &'a Value>,
    is_text: impl Fn(&Value) -> bool,
) -> String {
    let mut out = String::new();
    let mut saw_non_text_since_last = false;
    for block in blocks {
        if is_text(block) {
            if let Some(text) = block["text"].as_str() {
                if !out.is_empty()
                    && !text.is_empty()
                    && saw_non_text_since_last
                    && !out.ends_with(char::is_whitespace)
                    && !text.starts_with(char::is_whitespace)
                {
                    out.push_str("\n\n");
                }
                out.push_str(text);
                saw_non_text_since_last = false;
            }
        } else if !out.is_empty() {
            saw_non_text_since_last = true;
        }
    }
    out
}

fn extract_openai_text(parsed: &Value) -> Option<String> {
    if let Some(content) = parsed["choices"][0]["message"]["content"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        return Some(content.to_owned());
    }
    if let Some(parts) = parsed["choices"][0]["message"]["content"].as_array() {
        let joined = join_text_blocks(parts, |p| {
            matches!(p["type"].as_str(), Some("text" | "output_text"))
        });
        if !joined.trim().is_empty() {
            return Some(joined);
        }
    }
    if let Some(output_text) = parsed["output_text"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        return Some(output_text.to_owned());
    }
    None
}

fn validate_identifier(id: &str, label: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && !id.starts_with('-')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid {label}"
    );
    Ok(())
}

pub fn validate_room_name(room: &str) -> Result<()> {
    ensure!(
        !room.is_empty()
            && room.len() <= 140
            && !room.starts_with('-')
            && room
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')),
        "invalid room name in bot config"
    );
    Ok(())
}

fn is_windows_reserved_device_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_inbox_path(path: &Path, bot_name: &str) -> Result<()> {
    let raw = path.to_string_lossy();
    ensure!(
        path.is_absolute()
            && path.file_name().is_some()
            && !raw.ends_with(['/', '\\'])
            && !raw.chars().any(char::is_control),
        "bot `{bot_name}` inbox path must be an absolute file path without control characters"
    );
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                bail!("bot `{bot_name}` inbox path must not contain `..` segments");
            }
            std::path::Component::Normal(part) => {
                let s = part.to_string_lossy();
                ensure!(
                    !s.contains(':'),
                    "bot `{bot_name}` inbox path component must not contain `:`"
                );
                ensure!(
                    !is_windows_reserved_device_name(&s),
                    "bot `{bot_name}` inbox path must not use a reserved device name"
                );
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn is_windows_batch_path(command: &Path) -> bool {
    let Some(name) = command.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let trimmed = name.trim_end_matches(['.', ' ']);
    trimmed
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

pub(crate) fn is_protected_horon_env(name: &str) -> bool {
    is_blocked_env(name)
}

fn validate_command_path(command: &Path, bot_name: &str) -> Result<()> {
    ensure!(
        command.is_absolute(),
        "bot `{bot_name}` command must be an absolute path"
    );
    ensure!(
        !command.to_string_lossy().chars().any(char::is_control),
        "bot `{bot_name}` command contains control characters"
    );
    ensure!(
        !is_windows_batch_path(command),
        "bot `{bot_name}` command must not be a batch file"
    );
    Ok(())
}

fn validate_env_name(name: &str) -> Result<()> {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    let rest_ok = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    ensure!(
        !name.is_empty() && name.len() <= 128 && first_ok && rest_ok,
        "environment variable entry must be an ASCII identifier ([A-Za-z_][A-Za-z0-9_]*)"
    );
    Ok(())
}

fn validate_subprocess_env_name(name: &str, bot_name: &str) -> Result<()> {
    validate_env_name(name)?;
    ensure!(
        !is_blocked_env(name),
        "bot `{bot_name}` cannot forward protected Horon environment variable `{name}`"
    );
    Ok(())
}

fn is_blocked_env(name: &str) -> bool {
    name.get(..6)
        .is_some_and(|head| head.eq_ignore_ascii_case("HORON_"))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum NdjsonEvent {
    Delta { text: String },
    Done { text: Option<String> },
    Error {},
}

fn parse_ndjson_events(stdout: &str) -> Result<String> {
    let mut reply = String::new();
    let mut lines = stdout.lines().filter(|line| !line.trim().is_empty());
    while let Some(line) = lines.next() {
        let event: NdjsonEvent = serde_json::from_str(line)
            .map_err(|_| anyhow!("plugin emitted an invalid NDJSON event"))?;
        match event {
            NdjsonEvent::Delta { text } => {
                ensure!(
                    reply.len() + text.len() <= MAX_RESPONSE_BYTES,
                    "reply exceeds {MAX_RESPONSE_BYTES} bytes"
                );
                reply.push_str(&text);
            }
            NdjsonEvent::Done { text } => {
                ensure!(lines.next().is_none(), "plugin wrote after `done`");
                return Ok(text.unwrap_or(reply));
            }
            NdjsonEvent::Error {} => bail!("plugin reported an error"),
        }
    }
    bail!("plugin output ended without `done`")
}

fn validate_header_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid HTTP header name"
    );
    let lower = name.to_ascii_lowercase();
    const RESERVED_HEADERS: [&str; 13] = [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "content-type",
        "authorization",
        "x-api-key",
        "anthropic-version",
    ];
    ensure!(
        !RESERVED_HEADERS.contains(&lower.as_str()) && !lower.starts_with("x-horon-"),
        "reserved HTTP header `{name}` cannot be overridden in bot config"
    );
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_http_endpoint(raw: &str, label: &str) -> Result<()> {
    ensure!(
        !raw.is_empty()
            && raw == raw.trim()
            && !raw.contains('\\')
            && !raw.chars().any(char::is_control),
        "{label} must be a single-line URL without leading/trailing spaces or backslashes"
    );
    let Some((_, rest)) = raw.split_once("://") else {
        bail!("{label} must include `://` scheme delimiter");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    ensure!(
        !authority.contains('@'),
        "{label} must not embed credentials or userinfo in the URL"
    );
    let parsed = reqwest::Url::parse(raw).map_err(|_| anyhow!("invalid {label}"))?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .with_context(|| format!("{label} missing host"))?;
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{label} must not embed credentials in the URL"
    );
    ensure!(
        parsed.fragment().is_none(),
        "{label} must not include a URL fragment"
    );
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(host) => Ok(()),
        "http" => bail!("{label} must use https:// for non-loopback hosts"),
        other => bail!("{label} uses unsupported scheme `{other}`"),
    }
}
