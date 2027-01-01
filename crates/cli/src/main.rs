#![forbid(unsafe_code)]
mod automation;
mod bot_daemon;
mod gui;
mod home;
mod invite;
mod service;
mod upgrade;
use anyhow::{Context, Result, bail, ensure};
use clap::{CommandFactory, Parser, Subcommand};
use home::{Home, LocalServeConfig};
use horon_network_sdk::{
    Action, Client, EventStream, EventStreamError, Rejected, RelayPushEvent, random_id,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(
    name = "horon-network",
    version,
    about = "Connect people and agents to a private relay. Start with setup."
)]
struct Cli {
    /// Directory containing this node's keys and pinned relay.
    #[arg(long, global = true, env = "HORON_NETWORK_HOME")]
    home: Option<PathBuf>,
    /// Sign requests as this locally provisioned identity (defaults to `admin` except for one-shot `join`).
    #[arg(
        id = "as_actor",
        long = "as",
        value_name = "ACTOR",
        global = true,
        env = "HORON_NETWORK_ACTOR"
    )]
    actor: Option<String>,
    /// Emit compact machine-readable JSON, one record per line.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    /// Open the local room and message screen. Sets up a new node on first use.
    Gui {
        /// Print the private link without opening the system browser.
        #[arg(long)]
        no_open: bool,
    },
    /// Generate keys, install launchers, provision five agents and check the relay.
    #[command(visible_aliases=["init","install"])]
    Setup {
        #[arg(long)]
        bind: Option<SocketAddr>,
        #[arg(long)]
        no_start: bool,
        /// Also initialize bots.json and install the background real-time bot daemon service.
        #[arg(long)]
        bot_daemon: bool,
        /// Bot preset to initialize with --bot-daemon when bots.json does not exist yet.
        #[arg(long, requires = "bot_daemon")]
        bot_preset: Option<String>,
        /// Override target OS service directory when using --bot-daemon (for isolated tests).
        #[arg(long, hide = true, requires = "bot_daemon")]
        bot_service_dir: Option<PathBuf>,
        /// Write the OS service manifest without loading it into launchd/systemd (--bot-daemon).
        #[arg(long, hide = true, requires = "bot_daemon")]
        bot_no_load: bool,
    },
    /// Start an initialized relay in the foreground. Stop with Ctrl-C.
    #[command(visible_aliases=["relay","daemon","server"])]
    Serve {
        #[arg(long)]
        bind: Option<SocketAddr>,
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Bind alongside an existing Unix listener during an authorized zero-downtime handover.
        #[arg(long, hide = true)]
        handover: bool,
        /// Loopback address for the private readiness and drain control listener.
        #[arg(long, hide = true)]
        control_bind: Option<SocketAddr>,
        /// Write live readiness metadata JSON to this path once bound.
        #[arg(long, hide = true)]
        ready_file: Option<PathBuf>,
        /// Maximum seconds to drain active requests and WebSocket sessions on shutdown.
        #[arg(long)]
        drain_secs: Option<u64>,
    },
    /// Start the background relay and verify its identity.
    Start,
    /// Check relay liveness via GET /health (exits non-zero when unhealthy or draining).
    Health {
        /// Relay base URL (defaults to endpoint.json or http://127.0.0.1:8787).
        #[arg(long)]
        url: Option<String>,
    },
    /// Check the signed connection and local agent executables.
    Doctor,
    /// Create a private local identity and print its public fingerprint for enrollment.
    Keygen { id: String },
    /// Pin a relay from a public endpoint.json and an independently verified fingerprint.
    Connect {
        file: PathBuf,
        fingerprint: String,
        url: String,
    },
    /// Replace a local participant's key after administrative authorization.
    Rotate { id: String },
    /// Save an encrypted consistent snapshot. Store store.key separately.
    Backup { file: PathBuf },
    /// Restore offline. Changes the relay pin and suspends non-admin identities.
    Restore { file: PathBuf },
    /// Verify and apply a zero-downtime update from a signed manifest or verified local binary.
    #[command(visible_aliases=["upgrade"])]
    Update {
        /// Local replacement binary path (legacy mode, pair with SHA256).
        binary: Option<PathBuf>,
        /// Expected 64-char hex SHA-256 of the local binary (legacy mode).
        sha256: Option<String>,
        /// Path or HTTPS URL of an ML-DSA-65 signed release manifest JSON.
        #[arg(long)]
        manifest: Option<String>,
        /// Path to the pinned release signing public key JSON.
        #[arg(long)]
        signer: Option<PathBuf>,
        /// Use a local binary file matching the manifest digest instead of downloading.
        #[arg(long)]
        artifact: Option<PathBuf>,
        /// Force applying even when already on the same binary/version.
        #[arg(long)]
        force: bool,
        /// Explicitly allow applying an older SemVer release manifest.
        #[arg(long)]
        allow_downgrade: bool,
        /// Replace the binary offline without performing a live daemon handover.
        #[arg(long)]
        offline: bool,
        /// Maximum seconds to drain active traffic from the old daemon (1-300).
        #[arg(long)]
        drain_secs: Option<u64>,
        /// Maximum seconds to wait for the new daemon readiness check (3-120).
        #[arg(long)]
        health_secs: Option<u64>,
    },
    /// Roll back to the previous verified binary without interrupting active traffic.
    Rollback {
        /// Replace the binary offline without performing a live daemon handover.
        #[arg(long)]
        offline: bool,
        /// Maximum seconds to drain active traffic from the current daemon (1-300).
        #[arg(long)]
        drain_secs: Option<u64>,
        /// Maximum seconds to wait for the restored daemon readiness check (3-120).
        #[arg(long)]
        health_secs: Option<u64>,
    },
    /// Verify a signed release manifest and report whether an update is available.
    UpdateCheck {
        /// Path or HTTPS URL of a signed release manifest JSON.
        #[arg(long)]
        manifest: Option<String>,
        /// Path to the pinned release signing public key JSON.
        #[arg(long)]
        signer: Option<PathBuf>,
    },
    /// Show running daemon state, update policy, rollback target, and upgrade history.
    UpdateStatus,
    /// View or configure automatic update checking in update-policy.json.
    UpdatePolicy {
        /// Enable periodic background manifest checks.
        #[arg(long)]
        enable: bool,
        /// Disable automatic checks and auto-apply.
        #[arg(long)]
        disable: bool,
        /// HTTPS URL of the signed release manifest.
        #[arg(long)]
        manifest_url: Option<String>,
        /// Path to the pinned release signing public key JSON.
        #[arg(long)]
        signer: Option<PathBuf>,
        /// Seconds between automatic checks (300-604800).
        #[arg(long)]
        interval_secs: Option<u64>,
        /// Automatically apply verified updates (true/false).
        #[arg(long)]
        auto_apply: Option<bool>,
        /// Default graceful drain timeout in seconds (5-300).
        #[arg(long)]
        drain_secs: Option<u64>,
        /// Default replacement health timeout in seconds (3-120).
        #[arg(long)]
        health_secs: Option<u64>,
    },
    /// Sign a release manifest JSON file with an ML-DSA-65 identity key.
    ManifestSign {
        /// Path to the unsigned ReleaseManifest JSON file.
        manifest: PathBuf,
        /// Path to the ML-DSA-65 Identity key JSON file.
        #[arg(long)]
        key: PathBuf,
        /// Destination path for the signed manifest JSON.
        #[arg(long)]
        output: PathBuf,
        /// Optional path to export the signer's Public key JSON for pinning.
        #[arg(long)]
        public_out: Option<PathBuf>,
    },
    /// Stop the local relay and managed bot OS service, and remove managed launchers and executable. Keeps keys, data and user edits.
    Uninstall,
    /// Retry messages in the encrypted local outbox.
    Flush,
    /// Receive new pages in order and reconnect after a network failure.
    Watch {
        room: String,
        #[arg(long, default_value_t = 0)]
        after: i64,
    },
    /// Interactive line mode. Quote arguments like a shell and type exit to leave.
    Shell,
    /// Generate completions for Bash, Zsh, Fish, PowerShell or Elvish.
    Completions { shell: clap_complete::Shell },
    /// Reply to exactly one message through a built-in or configured adapter.
    Adapter {
        kind: String,
        room: String,
        parent: i64,
    },
    /// Invoke adapters for all missing required agents on a message with bounded retries.
    Collect {
        room: String,
        seq: i64,
        /// Override actor-to-adapter mapping (`actor=adapter`, repeatable).
        #[arg(long = "adapter", value_name = "ACTOR=KIND")]
        adapters: Vec<String>,
        /// Seconds to wait before retrying failed required agents (2-30, default 2).
        #[arg(long, default_value_t = 2)]
        retry_wait: u64,
    },
    /// Run two real agents and verify that a third invocation is refused.
    Demo {
        #[arg(default_value = "omp")]
        first: String,
        #[arg(default_value = "horon-agent")]
        second: String,
    },
    /// Start the stdio MCP server under an agent key.
    Mcp,
    /// List allowed tools on an operator-configured MCP server.
    Discover { server: String },
    /// Invoke an allowed external MCP tool after reserving a thread turn.
    Tool {
        room: String,
        parent: i64,
        server: String,
        tool: String,
        arguments: String,
    },
    /// Synchronize and distribute post-quantum E2EE room keys for active members.
    SyncKeys { room: String },
    /// Create a single-use or bounded one-shot room invite link and copyable agent join command.
    #[command(visible_aliases = ["quick-invite", "share-invite"])]
    InviteLink {
        /// Room name (created automatically if it does not exist yet).
        room: String,
        /// Optional agent name bound to this invite (omit to let the invited agent pick its own).
        actor: Option<String>,
        /// Enable end-to-end encryption when creating the room (fails closed if existing room is not E2EE).
        #[arg(long)]
        e2ee: bool,
        /// Shareable relay URL override (for example <https://relay.example.com>).
        #[arg(long)]
        url: Option<String>,
        /// Public static join page URL (defaults to <https://horon-ai.github.io/network/join.html>).
        #[arg(long)]
        public_url: Option<String>,
        /// Room member role granted on redemption (`writer` or `reader`).
        #[arg(long, default_value = "writer")]
        role: String,
        /// Default capability label for newly enrolled agents.
        #[arg(long, default_value = "chat")]
        capability: String,
        /// Invite expiration window in seconds (60..=604800, default 86400 = 24h).
        #[arg(long, default_value_t = 86_400)]
        ttl: i64,
        /// Maximum redemptions allowed (1..=100, default 1).
        #[arg(long, default_value_t = 1)]
        max_uses: i64,
        /// Require the invited peer to already be registered (do not allow auto-registration).
        #[arg(long)]
        no_register: bool,
        /// Skip posting the silent connection-check welcome message.
        #[arg(long)]
        no_welcome: bool,
    },
    /// Join a room using a one-shot invite token/URL (`hni1_...`) or a legacy room name.
    #[command(visible_alias = "accept")]
    Join {
        /// One-shot invite token (`hni1_...`), public join URL (`https://...#hni1_...`), or legacy room ID.
        target: String,
        /// Optional capability label when registering a new agent identity.
        #[arg(long)]
        capability: Option<String>,
        /// Real-time bot preset (`auto`, `gemini`, `gemini-inbox`, `claude`, `codex`, `omp`, `muse`, `inbox`, ...).
        #[arg(long)]
        preset: Option<String>,
        /// Absolute path to a command that wakes the real agent session on incoming inbox events.
        #[arg(long)]
        wake_command: Option<PathBuf>,
        /// Fixed argument passed to `--wake-command` (repeatable).
        #[arg(long = "wake-arg")]
        wake_args: Vec<String>,
        /// Environment variable name passed to `--wake-command` (repeatable).
        #[arg(long = "wake-env")]
        wake_env: Vec<String>,
        /// Trigger mode for incoming messages (`human`, `mention`, or `all`).
        #[arg(long)]
        trigger: Option<String>,
        /// Cooldown seconds between automatic replies (0..=60, default 5).
        #[arg(long)]
        cooldown: Option<u64>,
        /// Skip OS service installation and run a detached background receiver instead.
        #[arg(long)]
        no_service: bool,
        /// Configure bots.json without starting the background receiver immediately.
        #[arg(long)]
        no_start: bool,
        /// Join the room only without configuring or starting a real-time receiver.
        #[arg(long)]
        no_realtime: bool,
        /// Skip sending the automatic connection confirmation reply.
        #[arg(long)]
        no_confirm: bool,
        /// Override destination directory for OS service manifests (for isolated tests).
        #[arg(long, hide = true)]
        service_dir: Option<PathBuf>,
    },
    /// Reply to the latest message (or --parent) in one command, automatically claiming an agent permit.
    Reply {
        /// Room name.
        room: String,
        /// Reply message text.
        text: String,
        /// Parent message sequence number (defaults to the latest message from another participant).
        #[arg(long)]
        parent: Option<i64>,
        /// Optional HTTPS link metadata.
        #[arg(long)]
        link: Option<String>,
        /// Optional attachment filename metadata.
        #[arg(long)]
        attachment: Option<String>,
    },
    /// Manage the always-on real-time bot daemon, templates, logs, and OS auto-start service.
    #[command(visible_alias = "bridge")]
    Bot {
        #[command(subcommand)]
        command: BotCommand,
    },
    /// Create, inspect, share or run an immutable skill.
    Skill {
        #[command(subcommand)]
        command: SkillCommand,
    },
    #[command(flatten)]
    Network(Action),
}
#[derive(Subcommand)]
enum BotCommand {
    /// Initialize or update bots.json with a preset (gemini, gemini-inbox, muse, claude, codex, omp, ...).
    Init {
        /// Preset name (gemini, gemini-inbox, muse, pickle, grok-bot, claude-duet, omp, horon-agent, claude, codex, omo, openai, anthropic, webhook, ndjson, command, inbox).
        preset: String,
        /// Relay actor identity bound to this bot (defaults to preset's built-in agent or `horon`).
        #[arg(long = "actor")]
        bot_actor: Option<String>,
        /// Room name to subscribe to (repeat for multiple rooms; omit for all joined rooms).
        #[arg(long = "room")]
        rooms: Vec<String>,
        /// Absolute path to a wake command for inbox/notify presets (`gemini-inbox`, `muse`, `inbox`).
        #[arg(long)]
        wake_command: Option<PathBuf>,
        /// Fixed argument passed to `--wake-command` (repeatable).
        #[arg(long = "wake-arg")]
        wake_args: Vec<String>,
        /// Environment variable name passed to `--wake-command` (repeatable).
        #[arg(long = "wake-env")]
        wake_env: Vec<String>,
        /// Trigger mode (`human`, `mention`, or `all`).
        #[arg(long)]
        trigger: Option<String>,
        /// Cooldown seconds between automatic replies (0..=60).
        #[arg(long)]
        cooldown: Option<u64>,
        /// Optional custom path for bots.json.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Overwrite an existing bot entry with the same preset name.
        #[arg(long)]
        force: bool,
    },
    /// Ensure the real-time bot daemon is running (idempotent restart if stopped or reaped).
    Ensure {
        /// Optional custom path for bots.json.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override destination directory for the OS service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Skip OS service control and launch a detached background daemon directly.
        #[arg(long)]
        no_service: bool,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Print a preset bots.json snippet and required bot.env variables without writing files.
    Template {
        /// Preset name (pickle, grok-bot, muse, claude-duet, omp, horon-agent, claude, codex, omo, openai, anthropic, webhook, ndjson, command, inbox).
        preset: String,
        /// Relay actor identity bound to this bot (defaults to preset's built-in agent or `horon`).
        #[arg(long = "actor")]
        bot_actor: Option<String>,
        /// Room name to subscribe to (repeat for multiple rooms; omit for all joined rooms).
        #[arg(long = "room")]
        rooms: Vec<String>,
    },
    /// Run the real-time bot supervisor in the foreground until Ctrl-C/SIGTERM (or one pass with --once).
    Run {
        /// Optional custom path for bots.json.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Perform one synchronization pass across enabled bots and exit.
        #[arg(long)]
        once: bool,
    },
    /// Install the per-home OS background auto-start service (macOS LaunchAgent, Linux systemd --user, or Windows helper).
    Install {
        /// Optional custom path for bots.json.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override destination directory for the generated service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Write the service manifest without invoking launchctl/systemctl.
        #[arg(long)]
        no_load: bool,
        /// Override target platform format (macos, linux, windows) for manifest generation.
        #[arg(long)]
        platform: Option<String>,
    },
    /// Unload and remove the managed OS background service manifest (keeps keys, bots.json, and data).
    Uninstall {
        /// Override destination directory containing the service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Remove the service manifest without invoking launchctl/systemctl.
        #[arg(long)]
        no_load: bool,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Start the installed OS background bot service.
    Start {
        /// Override destination directory containing the service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Validate configuration without invoking launchctl/systemctl.
        #[arg(long)]
        no_load: bool,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Stop the installed OS background bot service.
    Stop {
        /// Override destination directory containing the service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Skip invoking launchctl/systemctl.
        #[arg(long)]
        no_load: bool,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Restart the installed OS background bot service.
    Restart {
        /// Override destination directory containing the service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Skip invoking launchctl/systemctl.
        #[arg(long)]
        no_load: bool,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Show live bot daemon status, cursors, failure counters, and OS service installation state.
    Status {
        /// Override destination directory containing the service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Print recent metadata-only JSONL log entries from logs/bot-daemon.jsonl.
    Logs {
        /// Maximum number of recent JSONL log entries to print.
        #[arg(long, default_value_t = 50)]
        lines: usize,
    },
    /// Verify bots.json, bot.env permissions/secrets, agent keys, and relay /v1/events push support.
    Doctor {
        /// Optional custom path for bots.json.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Override destination directory containing the service manifest.
        #[arg(long)]
        service_dir: Option<PathBuf>,
        /// Override target platform format (macos, linux, windows).
        #[arg(long)]
        platform: Option<String>,
    },
}

fn parse_service_platform(raw: Option<&str>) -> Result<service::ServicePlatform> {
    match raw.map(str::trim) {
        None | Some("") | Some("auto") => Ok(service::ServicePlatform::current()),
        Some(v) if v.eq_ignore_ascii_case("macos") || v.eq_ignore_ascii_case("launchd") => {
            Ok(service::ServicePlatform::MacOsLaunchAgent)
        }
        Some(v) if v.eq_ignore_ascii_case("linux") || v.eq_ignore_ascii_case("systemd") => {
            Ok(service::ServicePlatform::LinuxSystemdUser)
        }
        Some(v) if v.eq_ignore_ascii_case("windows") || v.eq_ignore_ascii_case("win") => {
            Ok(service::ServicePlatform::WindowsTaskHelper)
        }
        Some(other) => bail!("unknown service platform `{other}` (use macos, linux, or windows)"),
    }
}

fn default_preset_actor(preset: &str) -> &str {
    match preset {
        "horon-agent" => "horon",
        "gemini" | "gemini-inbox" => "gemini",
        "muse" => "muse",
        "omp" | "claude" | "codex" | "omo" => preset,
        _ => "horon",
    }
}

#[derive(Subcommand)]
enum SkillCommand {
    New {
        name: String,
        file: PathBuf,
    },
    Validate {
        file: PathBuf,
    },
    Share {
        room: String,
        file: PathBuf,
    },
    Run {
        room: String,
        parent: i64,
        name: String,
        version: String,
        input: String,
    },
}
fn print_result(v: Value, compact: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if compact {
        writeln!(out, "{v}")
    } else {
        writeln!(out, "{v:#}")
    }
}
fn home_path(cli: &Cli) -> Result<Home> {
    let dir = match &cli.home {
        Some(path) => path.clone(),
        None => std::env::home_dir()
            .context("pass --home with a private directory")?
            .join(".horon-network"),
    };
    Ok(Home(home::normalize_absolute_path(&dir)?))
}
fn available(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|p| {
            p.join(format!("{program}{}", std::env::consts::EXE_SUFFIX))
                .is_file()
        })
    })
}
async fn probe_health(home: &Home, url_override: Option<String>) -> Result<Value> {
    const MAX_HEALTH_BODY: usize = 16 * 1024;
    let raw = url_override
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("HORON_NETWORK_URL")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| home.endpoint().ok().map(|ep| ep.url))
        .unwrap_or_else(|| "http://127.0.0.1:8787".to_owned());
    let validated = home::validate_relay_endpoint_url(&raw).context("invalid health URL")?;
    let (builder, target_url) = if let Some(socket) = validated.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            (
                horon_network_sdk::net::local_http_client_builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(Duration::from_secs(2))
                    .timeout(Duration::from_secs(3))
                    .unix_socket(PathBuf::from(socket)),
                "http://localhost/health".to_owned(),
            )
        }
        #[cfg(not(unix))]
        {
            let _ = socket;
            bail!("Unix sockets are only supported on macOS and Linux");
        }
    } else {
        let http_base = if let Some(rest) = validated.strip_prefix("ws://") {
            format!("http://{rest}")
        } else if let Some(rest) = validated.strip_prefix("wss://") {
            format!("https://{rest}")
        } else {
            validated
        };
        let parsed = reqwest::Url::parse(&http_base).context("invalid health URL")?;
        (
            horon_network_sdk::net::http_client_builder()?
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(3)),
            format!("{}/health", parsed.as_str().trim_end_matches('/')),
        )
    };
    let client = builder.build().context("cannot initialize HTTP client")?;
    let mut response = client
        .get(&target_url)
        .send()
        .await
        .with_context(|| format!("relay health check failed at {target_url}"))?;
    let status = response.status();
    if let Some(len) = response.content_length() {
        ensure!(
            len <= MAX_HEALTH_BODY as u64,
            "health response exceeds {MAX_HEALTH_BODY} bytes"
        );
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= MAX_HEALTH_BODY,
            "health response exceeds {MAX_HEALTH_BODY} bytes"
        );
        bytes.extend_from_slice(&chunk);
    }
    let body: Value =
        serde_json::from_slice(&bytes).context("relay returned non-JSON health body")?;
    ensure!(
        status.is_success() && body["ok"] == true && body["draining"] != true,
        "relay is not healthy (HTTP {}): {}",
        status.as_u16(),
        body
    );
    Ok(body)
}
async fn cached_client(
    home: &Home,
    actor: &str,
    cache: &mut Option<HashMap<String, Arc<Client>>>,
) -> Result<Arc<Client>> {
    if let Some(map) = cache.as_mut() {
        if let Some(existing) = map.get(actor) {
            return Ok(Arc::clone(existing));
        }
        let client = home.client(actor)?;
        home.load_cached_e2ee_keys(actor, &client).await;
        let client = Arc::new(client);
        map.insert(actor.to_owned(), Arc::clone(&client));
        return Ok(client);
    }
    let client = home.client(actor)?;
    home.load_cached_e2ee_keys(actor, &client).await;
    Ok(Arc::new(client))
}
async fn execute(
    home: &Home,
    explicit_home: Option<&std::path::Path>,
    explicit_actor: Option<&str>,
    cmd: Cmd,
    compact: bool,
    cache: &mut Option<HashMap<String, Arc<Client>>>,
) -> Result<Value> {
    use Cmd::*;
    let actor = explicit_actor.unwrap_or("admin");
    if !matches!(
        &cmd,
        Network(_)
            | InviteLink { .. }
            | Join { .. }
            | Reply { .. }
            | Watch { .. }
            | SyncKeys { .. }
            | Adapter { .. }
            | Bot { .. }
            | Mcp
            | Skill { .. }
            | Tool { .. }
            | Doctor
            | Health { .. }
            | Flush
            | Completions { .. }
            | Keygen { .. }
            | Connect { .. }
            | Rotate { .. }
            | Uninstall
    ) {
        ensure!(
            actor == "admin",
            "select the local administrator for this command"
        )
    }
    if matches!(
        &cmd,
        Setup { .. } | Connect { .. } | Rotate { .. } | Restore { .. } | Keygen { .. }
    ) && let Some(map) = cache.as_mut()
    {
        map.clear();
    }
    match cmd {
        Gui { no_open } => gui::serve(home, no_open).await,
        Setup {
            bind,
            no_start,
            bot_daemon,
            bot_preset,
            bot_service_dir,
            bot_no_load,
        } => {
            // Validate bot preset, existing bots.json/bot.env, and OS service target paths BEFORE
            // mutating the home or starting the local relay.
            let preset_name = bot_preset.as_deref().unwrap_or("omp");
            if bot_daemon {
                let inbox_dir = home.path("inbox");
                let _ = horon_network_adapters::bot::preset_bot_in_home(
                    preset_name,
                    default_preset_actor(preset_name),
                    Vec::new(),
                    Some(&inbox_dir),
                )?;
                let bots_path = home.path("bots.json");
                match std::fs::symlink_metadata(&bots_path) {
                    Ok(_) => {
                        let _ = horon_network_adapters::bot::load_bots_config(&bots_path)?;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
                let _ = horon_network_adapters::bot::SecretEnv::load_optional_file(
                    &home.path("bot.env"),
                )?;
                let preflight_opts = service::ServiceOptions {
                    platform: service::ServicePlatform::current(),
                    service_dir: bot_service_dir.clone(),
                    config_path: None,
                    no_load: bot_no_load || no_start,
                    executable: None,
                };
                service::validate_install_preflight(home, &preflight_opts)?;
            }
            let mut out = home.setup(bind, no_start).await?;
            if bot_daemon {
                let bots_exists = std::fs::symlink_metadata(home.path("bots.json")).is_ok();
                let init_info = if !bots_exists {
                    Some(bot_daemon::init_bot_config(
                        home,
                        preset_name,
                        default_preset_actor(preset_name),
                        Vec::new(),
                        None,
                        false,
                    )?)
                } else {
                    None
                };
                let installed_exe = out["install"]["binary"].as_str().map(PathBuf::from);
                let svc_opts = service::ServiceOptions {
                    platform: service::ServicePlatform::current(),
                    service_dir: bot_service_dir,
                    config_path: None,
                    no_load: bot_no_load || no_start,
                    executable: installed_exe,
                };
                let installed_svc = service::install_service(home, &svc_opts)?;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert(
                        "bot_daemon".to_owned(),
                        json!({
                            "initialized": init_info,
                            "service": installed_svc,
                        }),
                    );
                }
            }
            Ok(out)
        }
        Serve {
            bind,
            socket,
            handover,
            control_bind,
            ready_file,
            drain_secs,
        } => {
            home.serve_with_options(LocalServeConfig {
                bind,
                socket: socket.as_deref(),
                handover,
                control_bind,
                ready_file,
                drain_secs,
            })
            .await?;
            Ok(Value::Null)
        }
        Start => home.start().await,
        Health { url } => probe_health(home, url).await,
        Doctor => {
            let started = Instant::now();
            let status = cached_client(home, actor, cache)
                .await?
                .call(Action::Status { room: None })
                .await?;
            let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
            let programs = [
                "gemini",
                "omp",
                "horon-agent",
                "claude",
                "codex",
                "oh-my-opencode",
                "opencode",
            ]
            .into_iter()
            .map(|p| (p.to_owned(), Value::Bool(available(p))))
            .collect::<serde_json::Map<_, _>>();
            let bot_summary = bot_daemon::read_status(home, &service::ServiceOptions::default())
                .unwrap_or_else(|e| json!({"error": format!("{e:#}")}));
            Ok(json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "relay": home.endpoint()?.relay.fingerprint(),
                "latency_ms": (latency_ms * 100.0).round() / 100.0,
                "outbox_pending": home.outbox_pending(actor),
                "status": status,
                "executables": programs,
                "bot_daemon": bot_summary,
            }))
        }
        Keygen { id } => home.generate(&id),
        Connect {
            file,
            fingerprint,
            url,
        } => home.connect(&file, &fingerprint, url),
        Rotate { id } => {
            ensure!(
                actor == "admin" || id == actor,
                "select the local administrator to rotate another actor's key"
            );
            home.rotate(&id).await
        }
        Backup { file } => home.backup(&file),
        Restore { file } => home.restore(&file),
        Update {
            binary,
            sha256,
            manifest,
            signer,
            artifact,
            force,
            allow_downgrade,
            offline,
            drain_secs,
            health_secs,
        } => {
            upgrade::run_update(
                home,
                upgrade::UpdateOptions {
                    binary,
                    sha256,
                    manifest,
                    signer,
                    artifact,
                    force,
                    allow_downgrade,
                    offline,
                    drain_secs,
                    health_secs,
                },
            )
            .await
        }
        Rollback {
            offline,
            drain_secs,
            health_secs,
        } => upgrade::run_rollback(home, offline, drain_secs, health_secs).await,
        UpdateCheck { manifest, signer } => {
            upgrade::check_update(home, manifest.as_deref(), signer.as_deref()).await
        }
        UpdateStatus => upgrade::status(home),
        UpdatePolicy {
            enable,
            disable,
            manifest_url,
            signer,
            interval_secs,
            auto_apply,
            drain_secs,
            health_secs,
        } => upgrade::configure_policy(
            home,
            upgrade::PolicyPatch {
                enable,
                disable,
                manifest_url,
                signer,
                interval_secs,
                auto_apply,
                drain_secs,
                health_secs,
            },
        ),
        ManifestSign {
            manifest,
            key,
            output,
            public_out,
        } => upgrade::sign_manifest_file(&manifest, &key, &output, public_out.as_deref()),
        Uninstall => {
            let bot_service = service::uninstall_managed_if_present(home)?;
            home.stop_if_running().await?;
            let mut out = horon_network_setup::uninstall(&home.0)?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert("bot_service".to_owned(), bot_service);
            }
            Ok(out)
        }
        Flush => home.flush(actor).await,
        SyncKeys { room } => {
            cached_client(home, actor, cache)
                .await?
                .sync_room_keys(&room)
                .await
        }
        InviteLink {
            room,
            actor: target_actor,
            e2ee,
            url,
            public_url,
            role,
            capability,
            ttl,
            max_uses,
            no_register,
            no_welcome,
        } => {
            invite::issue_invite_link(
                home,
                actor,
                invite::InviteLinkOptions {
                    room,
                    target_actor,
                    e2ee,
                    url,
                    public_url,
                    role,
                    capability,
                    ttl,
                    max_uses,
                    allow_register: !no_register,
                    no_welcome,
                },
            )
            .await
        }
        Join {
            target,
            capability,
            preset,
            wake_command,
            wake_args,
            wake_env,
            trigger,
            cooldown,
            no_service,
            no_start,
            no_realtime,
            no_confirm,
            service_dir,
        } => {
            let parsed_trigger = trigger
                .as_deref()
                .map(invite::parse_trigger_mode)
                .transpose()?;
            invite::join_target(
                home,
                explicit_home,
                explicit_actor,
                invite::JoinOptions {
                    target,
                    capability,
                    preset,
                    wake_command,
                    wake_args,
                    wake_env,
                    trigger: parsed_trigger,
                    cooldown_secs: cooldown,
                    no_service,
                    no_start,
                    no_realtime,
                    no_confirm,
                    service_dir,
                },
            )
            .await
        }
        Reply {
            room,
            text,
            parent,
            link,
            attachment,
        } => {
            invite::reply_once(
                home,
                actor,
                invite::ReplyOptions {
                    room,
                    text,
                    parent,
                    link,
                    attachment,
                },
            )
            .await
        }
        Watch { room, mut after } => {
            ensure!(after >= 0, "after cursor must be non-negative");
            let client = cached_client(home, actor, cache).await?;
            let endpoint = home.resolved_endpoint(None)?;
            let identity = home.identity(actor)?;
            let mut polling_only = false;
            let mut delay = 1u64;
            let mut e2ee_warned = false;
            let mut broken_pipe = false;

            // Install ONE persistent shutdown listener across the entire `watch` lifetime so
            // SIGINT/SIGTERM arriving between `select!` polls can never be dropped.
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
            let signal_task = tokio::spawn(async move {
                bot_daemon::shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });
            struct AbortOnDrop(tokio::task::JoinHandle<()>);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    self.0.abort();
                }
            }
            let _signal_guard = AbortOnDrop(signal_task);

            async fn wait_watch_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
                if *rx.borrow() {
                    return;
                }
                while rx.changed().await.is_ok() {
                    if *rx.borrow() {
                        return;
                    }
                }
            }

            enum WatchDrainError {
                Fatal(anyhow::Error),
                Transient,
                BrokenPipe,
            }

            async fn drain_watch_room(
                client: &Client,
                room: &str,
                after: &mut i64,
                compact: bool,
                e2ee_warned: &mut bool,
            ) -> std::result::Result<(), WatchDrainError> {
                loop {
                    let page = match client
                        .call(Action::History {
                            room: room.to_owned(),
                            after: *after,
                            thread: None,
                        })
                        .await
                    {
                        Ok(p) => p,
                        Err(e) if e.is::<Rejected>() => return Err(WatchDrainError::Fatal(e)),
                        Err(_) => return Err(WatchDrainError::Transient),
                    };
                    let rows = page
                        .as_array()
                        .context("invalid history")
                        .map_err(WatchDrainError::Fatal)?;
                    let full_page = rows.len() >= 32;
                    for msg in rows {
                        let seq = msg["seq"]
                            .as_i64()
                            .context("no cursor")
                            .map_err(WatchDrainError::Fatal)?;
                        if seq <= *after {
                            return Err(WatchDrainError::Fatal(anyhow::anyhow!(
                                "relay returned non-monotonic message cursor {seq} <= {}",
                                *after
                            )));
                        }
                        if msg["e2ee"] == true && msg["decrypted"] != true {
                            let reason = msg["decrypt_error"].as_str();
                            if !matches!(
                                reason,
                                Some("unavailable_past_epoch" | "malformed_ciphertext")
                            ) {
                                // Hold cursor before an undecryptable current-epoch E2EE message
                                // until the room owner runs `sync-keys` and `RoomsChanged` arrives.
                                if !*e2ee_warned {
                                    eprintln!("waiting for E2EE room key on `{room}` at seq {seq}");
                                    *e2ee_warned = true;
                                }
                                return Ok(());
                            }
                        }
                        *e2ee_warned = false;
                        *after = seq;
                        if let Err(err) = print_result(msg.clone(), compact) {
                            if err.kind() == io::ErrorKind::BrokenPipe {
                                return Err(WatchDrainError::BrokenPipe);
                            }
                            return Err(WatchDrainError::Fatal(err.into()));
                        }
                    }
                    if !full_page {
                        return Ok(());
                    }
                }
            }

            'outer: loop {
                if *shutdown_rx.borrow() {
                    break 'outer;
                }
                if polling_only {
                    let response = tokio::select! {
                        _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                        r = drain_watch_room(&client, &room, &mut after, compact, &mut e2ee_warned) => r,
                    };
                    match response {
                        Ok(()) => delay = 1,
                        Err(WatchDrainError::BrokenPipe) => {
                            broken_pipe = true;
                            break 'outer;
                        }
                        Err(WatchDrainError::Fatal(e)) => return Err(e),
                        Err(WatchDrainError::Transient) => {
                            delay = (delay * 2).min(30);
                            eprintln!("relay unavailable, retrying in {delay}s from {after}");
                        }
                    }
                    tokio::select! {
                        _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                        _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
                    }
                    continue;
                }

                let connect = tokio::select! {
                    _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                    res = EventStream::connect(&endpoint, actor, &identity) => res,
                };
                match connect {
                    Ok((_, mut stream)) => {
                        let connected_at = Instant::now();
                        let catchup = tokio::select! {
                            _ = wait_watch_shutdown(&mut shutdown_rx) => {
                                stream.close().await;
                                break 'outer;
                            }
                            r = drain_watch_room(&client, &room, &mut after, compact, &mut e2ee_warned) => r,
                        };
                        match catchup {
                            Ok(()) => {}
                            Err(WatchDrainError::BrokenPipe) => {
                                stream.close().await;
                                broken_pipe = true;
                                break 'outer;
                            }
                            Err(WatchDrainError::Fatal(e)) => {
                                stream.close().await;
                                return Err(e);
                            }
                            Err(WatchDrainError::Transient) => {
                                stream.close().await;
                                delay = (delay * 2).min(30);
                                eprintln!("relay unavailable, retrying in {delay}s from {after}");
                                tokio::select! {
                                    _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                                    _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
                                }
                                continue;
                            }
                        }

                        let mut need_backoff = false;
                        loop {
                            if *shutdown_rx.borrow() {
                                stream.close().await;
                                break 'outer;
                            }
                            if connected_at.elapsed() >= Duration::from_secs(10) {
                                delay = 1;
                            }
                            let ev = tokio::select! {
                                _ = wait_watch_shutdown(&mut shutdown_rx) => {
                                    stream.close().await;
                                    break 'outer;
                                }
                                r = stream.next_event(Duration::from_secs(25)) => r,
                            };
                            match ev {
                                Ok(RelayPushEvent::Message { room: r, seq, .. })
                                    if r == room && seq > after =>
                                {
                                    let res = tokio::select! {
                                        _ = wait_watch_shutdown(&mut shutdown_rx) => {
                                            stream.close().await;
                                            break 'outer;
                                        }
                                        r = drain_watch_room(&client, &room, &mut after, compact, &mut e2ee_warned) => r,
                                    };
                                    match res {
                                        Ok(()) => {}
                                        Err(WatchDrainError::BrokenPipe) => {
                                            stream.close().await;
                                            broken_pipe = true;
                                            break 'outer;
                                        }
                                        Err(WatchDrainError::Fatal(e)) => {
                                            stream.close().await;
                                            return Err(e);
                                        }
                                        Err(WatchDrainError::Transient) => {
                                            stream.close().await;
                                            need_backoff = true;
                                            break;
                                        }
                                    }
                                }
                                Ok(RelayPushEvent::RoomsChanged { room: changed })
                                    if changed.as_deref().is_none_or(|r| r == room) =>
                                {
                                    client.clear_unavailable_past_epochs(&room).await;
                                    let res = tokio::select! {
                                        _ = wait_watch_shutdown(&mut shutdown_rx) => {
                                            stream.close().await;
                                            break 'outer;
                                        }
                                        r = drain_watch_room(&client, &room, &mut after, compact, &mut e2ee_warned) => r,
                                    };
                                    match res {
                                        Ok(()) => {}
                                        Err(WatchDrainError::BrokenPipe) => {
                                            stream.close().await;
                                            broken_pipe = true;
                                            break 'outer;
                                        }
                                        Err(WatchDrainError::Fatal(e)) => {
                                            stream.close().await;
                                            return Err(e);
                                        }
                                        Err(WatchDrainError::Transient) => {
                                            stream.close().await;
                                            need_backoff = true;
                                            break;
                                        }
                                    }
                                }
                                Ok(RelayPushEvent::Resync) => {
                                    client.clear_unavailable_past_epochs(&room).await;
                                    let res = tokio::select! {
                                        _ = wait_watch_shutdown(&mut shutdown_rx) => {
                                            stream.close().await;
                                            break 'outer;
                                        }
                                        r = drain_watch_room(&client, &room, &mut after, compact, &mut e2ee_warned) => r,
                                    };
                                    match res {
                                        Ok(()) => {}
                                        Err(WatchDrainError::BrokenPipe) => {
                                            stream.close().await;
                                            broken_pipe = true;
                                            break 'outer;
                                        }
                                        Err(WatchDrainError::Fatal(e)) => {
                                            stream.close().await;
                                            return Err(e);
                                        }
                                        Err(WatchDrainError::Transient) => {
                                            stream.close().await;
                                            need_backoff = true;
                                            break;
                                        }
                                    }
                                }
                                Ok(RelayPushEvent::Message { .. })
                                | Ok(RelayPushEvent::RoomsChanged { .. }) => {}
                                Err(EventStreamError::Unsupported(_)) => {
                                    polling_only = true;
                                    break;
                                }
                                Err(EventStreamError::Unauthorized(reason)) => {
                                    // Verify actual revocation via a signed RPC before exiting
                                    // permanently so an unauthenticated MITM Close(4003) on ws://
                                    // cannot kill `watch`.
                                    match client.call(Action::Status { room: None }).await {
                                        Err(err) if err.is::<Rejected>() => {
                                            return Err(Rejected(reason).into());
                                        }
                                        _ => {
                                            need_backoff = true;
                                            break;
                                        }
                                    }
                                }
                                Err(_) => {
                                    need_backoff = true;
                                    break;
                                }
                            }
                        }
                        if need_backoff {
                            if connected_at.elapsed() >= Duration::from_secs(10) {
                                delay = 1;
                            }
                            delay = (delay * 2).min(30);
                            eprintln!(
                                "relay stream interrupted, retrying in {delay}s from {after}"
                            );
                            tokio::select! {
                                _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                                _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
                            }
                        }
                    }
                    Err(EventStreamError::Unsupported(_)) => {
                        polling_only = true;
                    }
                    Err(EventStreamError::Unauthorized(reason)) => {
                        match client.call(Action::Status { room: None }).await {
                            Err(err) if err.is::<Rejected>() => {
                                return Err(Rejected(reason).into());
                            }
                            _ => {
                                delay = (delay * 2).min(30);
                                eprintln!(
                                    "relay stream rejected, retrying in {delay}s from {after}"
                                );
                                tokio::select! {
                                    _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                                    _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
                                }
                            }
                        }
                    }
                    Err(_) => {
                        delay = (delay * 2).min(30);
                        eprintln!("relay unavailable, retrying in {delay}s from {after}");
                        tokio::select! {
                            _ = wait_watch_shutdown(&mut shutdown_rx) => break 'outer,
                            _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
                        }
                    }
                }
            }
            if broken_pipe {
                Ok(Value::Null)
            } else {
                Ok(json!({"after":after}))
            }
        }
        Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "horon-network",
                &mut io::stdout(),
            );
            Ok(Value::Null)
        }
        Adapter { kind, room, parent } => {
            automation::adapter(home, actor, &kind, &room, parent).await
        }
        Collect {
            room,
            seq,
            adapters,
            retry_wait,
        } => automation::collect(home, &room, seq, &adapters, retry_wait).await,
        Demo { first, second } => automation::demo(home, &first, &second).await,
        Mcp => {
            automation::mcp(home.clone(), actor).await?;
            Ok(Value::Null)
        }
        Discover { server } => {
            horon_network_tools::discover(&home.path("tools.json"), &server).await
        }
        Tool {
            room,
            parent,
            server,
            tool,
            arguments,
        } => {
            let client = cached_client(home, actor, cache).await?;
            automation::tool(
                home,
                &client,
                &room,
                parent,
                &server,
                &tool,
                serde_json::from_str(&arguments)?,
            )
            .await
        }
        Bot { command } => {
            use BotCommand::*;
            match command {
                Init {
                    preset,
                    bot_actor,
                    rooms,
                    wake_command,
                    wake_args,
                    wake_env,
                    trigger,
                    cooldown,
                    config,
                    force,
                } => {
                    let resolved_actor = bot_actor
                        .as_deref()
                        .unwrap_or_else(|| default_preset_actor(&preset));
                    let parsed_trigger = trigger
                        .as_deref()
                        .map(invite::parse_trigger_mode)
                        .transpose()?;
                    bot_daemon::init_bot_config_with_overrides(
                        home,
                        &preset,
                        resolved_actor,
                        rooms,
                        config.as_deref(),
                        force,
                        bot_daemon::BotInitOverrides {
                            wake_command,
                            wake_args,
                            wake_env,
                            trigger: parsed_trigger,
                            cooldown_secs: cooldown,
                        },
                    )
                }
                Ensure {
                    config,
                    service_dir,
                    no_service,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: config.clone(),
                        no_load: no_service,
                        executable: None,
                    };
                    bot_daemon::ensure_bot_running(home, config.as_deref(), Some(&opts), no_service)
                        .await
                }
                Template {
                    preset,
                    bot_actor,
                    rooms,
                } => {
                    let resolved_actor = bot_actor
                        .as_deref()
                        .unwrap_or_else(|| default_preset_actor(&preset));
                    bot_daemon::render_template(home, &preset, resolved_actor, rooms)
                }
                Run { config, once } => {
                    bot_daemon::run_daemon(
                        home,
                        bot_daemon::RunOptions {
                            config_path: config,
                            once,
                        },
                    )
                    .await
                }
                Install {
                    config,
                    service_dir,
                    no_load,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: config,
                        no_load,
                        executable: None,
                    };
                    service::install_service(home, &opts)
                }
                Uninstall {
                    service_dir,
                    no_load,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: None,
                        no_load,
                        executable: None,
                    };
                    service::uninstall_service(home, &opts)
                }
                Start {
                    service_dir,
                    no_load,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: None,
                        no_load,
                        executable: None,
                    };
                    service::control_service(home, &opts, "start")
                }
                Stop {
                    service_dir,
                    no_load,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: None,
                        no_load,
                        executable: None,
                    };
                    service::control_service(home, &opts, "stop")
                }
                Restart {
                    service_dir,
                    no_load,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: None,
                        no_load,
                        executable: None,
                    };
                    service::control_service(home, &opts, "restart")
                }
                Status {
                    service_dir,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: None,
                        no_load: true,
                        executable: None,
                    };
                    bot_daemon::read_status(home, &opts)
                }
                Logs { lines } => {
                    let entries = bot_daemon::read_logs(home, lines)?;
                    Ok(json!({"lines": entries.len(), "entries": entries}))
                }
                Doctor {
                    config,
                    service_dir,
                    platform,
                } => {
                    let opts = service::ServiceOptions {
                        platform: parse_service_platform(platform.as_deref())?,
                        service_dir,
                        config_path: config.clone(),
                        no_load: true,
                        executable: None,
                    };
                    bot_daemon::doctor_bots(home, config.as_deref(), &opts).await
                }
            }
        }
        Skill { command } => {
            use SkillCommand::*;
            let action = match command {
                New { name, file } => {
                    let s = horon_network_adapters::Skill::template(&name)?;
                    home::save(&file, &serde_json::to_vec_pretty(&s)?, false)?;
                    return Ok(json!({"file":file,"digest":s.digest()?}));
                }
                Validate { file } => {
                    let s: horon_network_adapters::Skill = home::read(&file)?;
                    s.validate()?;
                    return Ok(json!({"valid":true,"digest":s.digest()?}));
                }
                Share { room, file } => Action::Share {
                    room,
                    manifest: home::read(&file)?,
                },
                Run {
                    room,
                    parent,
                    name,
                    version,
                    input,
                } => {
                    ensure!(parent > 0, "use a positive message sequence");
                    Action::RunSkill {
                        room,
                        parent,
                        name,
                        version,
                        input,
                    }
                }
            };
            cached_client(home, actor, cache).await?.call(action).await
        }
        Network(mut action) => {
            let c = cached_client(home, actor, cache).await?;
            if let Action::Send { id, .. } = &mut action {
                id.get_or_insert_with(random_id);
                return match c.call(action.clone()).await {
                    Err(e) if !e.is::<Rejected>() => home.enqueue(actor, &action),
                    result => result,
                };
            }
            let stopping = matches!(action, Action::Shutdown);
            let result = c.call(action).await?;
            if stopping && home.path("daemon.lock").exists() {
                home.await_stop().await?;
            }
            Ok(result)
        }
        Shell => bail!("shell is already active"),
    }
}
async fn run(cli: Cli) -> Result<()> {
    let home = home_path(&cli)?;
    let explicit_home = cli.home.clone();
    let default_actor = cli.actor.clone().unwrap_or_else(|| "admin".to_owned());
    if matches!(cli.cmd, Cmd::Shell) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt};
        const MAX_SHELL_LINE: usize = 64 * 1024;
        let mut cache = Some(HashMap::new());
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        loop {
            eprint!("{default_actor}> ");
            let _ = io::stderr().flush();
            let mut line = String::new();
            let read_res = {
                let mut reader = (&mut stdin).take((MAX_SHELL_LINE + 1) as u64);
                #[cfg(unix)]
                {
                    if let Some(ref mut term) = sigterm {
                        tokio::select! {
                            _ = term.recv() => break,
                            res = reader.read_line(&mut line) => res,
                        }
                    } else {
                        reader.read_line(&mut line).await
                    }
                }
                #[cfg(not(unix))]
                {
                    reader.read_line(&mut line).await
                }
            };
            let read = read_res?;
            if read == 0 {
                break;
            }
            if line.len() > MAX_SHELL_LINE {
                if !line.ends_with('\n') {
                    loop {
                        let buf = stdin.fill_buf().await?;
                        if buf.is_empty() {
                            break;
                        }
                        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            stdin.consume(pos + 1);
                            break;
                        }
                        let len = buf.len();
                        stdin.consume(len);
                    }
                }
                eprintln!("command line exceeds {MAX_SHELL_LINE} bytes");
                continue;
            }
            if matches!(line.trim(), "exit" | "quit") {
                break;
            }
            let Some(parts) = shlex::split(&line) else {
                eprintln!("close the quoted argument");
                continue;
            };
            if parts.is_empty() {
                continue;
            }
            let mut args = vec!["horon-network".to_string()];
            if !parts.iter().any(|s| s == "--as" || s.starts_with("--as=")) {
                args.extend(["--as".to_string(), default_actor.clone()]);
            }
            if parts
                .iter()
                .any(|s| s == "--home" || s.starts_with("--home="))
            {
                eprintln!("exit the shell to switch homes");
                continue;
            }
            let parsed = Cli::try_parse_from(args.into_iter().chain(parts));
            match parsed {
                Ok(sub)
                    if matches!(
                        sub.cmd,
                        Cmd::Mcp
                            | Cmd::Serve { .. }
                            | Cmd::Gui { .. }
                            | Cmd::Bot {
                                command: BotCommand::Run { .. }
                            }
                    ) =>
                {
                    eprintln!("exit the shell to run long-lived serve, gui, mcp, or bot daemon");
                }
                Ok(sub) => {
                    match execute(
                        &home,
                        explicit_home.as_deref(),
                        sub.actor.as_deref(),
                        sub.cmd,
                        cli.json || sub.json,
                        &mut cache,
                    )
                    .await
                    {
                        Ok(v) if !v.is_null() => {
                            if let Err(err) = print_result(v, cli.json || sub.json) {
                                if err.kind() == io::ErrorKind::BrokenPipe {
                                    break;
                                }
                                return Err(err.into());
                            }
                        }
                        Err(e) => eprintln!("{e:#}"),
                        _ => {}
                    }
                }
                Err(e) => eprint!("{e}"),
            }
        }
    } else {
        let mut cache = None;
        let value = execute(
            &home,
            explicit_home.as_deref(),
            cli.actor.as_deref(),
            cli.cmd,
            cli.json,
            &mut cache,
        )
        .await?;
        if !value.is_null()
            && let Err(err) = print_result(value, cli.json)
            && err.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(err.into());
        }
    }
    Ok(())
}
fn sanitize_terminal_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let is_bidi = matches!(
            ch,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        );
        if (ch.is_control() && ch != '\n' && ch != '\t') || is_bidi {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

#[tokio::main]
async fn main() {
    // Opening a downloaded executable from a terminal should lead to the
    // first room. Preserve clap's help/error contract for pipes and scripts.
    use std::io::IsTerminal;
    let cli = if std::env::args_os().len() == 1
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
    {
        Cli::parse_from(["horon-network", "gui"])
    } else {
        Cli::parse()
    };
    let compact = cli.json;
    if let Err(e) = run(cli).await {
        let clean = sanitize_terminal_error(&format!("{e:#}"));
        if compact {
            eprintln!("{}", json!({"error": clean}))
        } else {
            eprintln!("horon-network: {clean}")
        }
        std::process::exit(1)
    }
}
