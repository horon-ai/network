#![forbid(unsafe_code)]
mod automation;
mod gui;
mod home;
mod upgrade;
use anyhow::{Context, Result, bail, ensure};
use clap::{CommandFactory, Parser, Subcommand};
use home::{Home, LocalServeConfig};
use horon_network_sdk::{Action, Client, Rejected, random_id};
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
    /// Sign requests as this locally provisioned identity.
    #[arg(
        id = "as_actor",
        long = "as",
        value_name = "ACTOR",
        global = true,
        env = "HORON_NETWORK_ACTOR",
        default_value = "admin"
    )]
    actor: String,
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
    /// Remove managed launchers and executable. Keeps keys, data and user edits.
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
    /// Create, inspect, share or run an immutable skill.
    Skill {
        #[command(subcommand)]
        command: SkillCommand,
    },
    #[command(flatten)]
    Network(Action),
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
fn print_result(v: Value, compact: bool) {
    if compact {
        println!("{v}")
    } else {
        println!("{v:#}")
    }
}
fn home_path(cli: &Cli) -> Result<Home> {
    let dir = match &cli.home {
        Some(path) => path.clone(),
        None => std::env::home_dir()
            .context("pass --home with a private directory")?
            .join(".horon-network"),
    };
    Ok(Home(std::path::absolute(dir)?))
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
        .or_else(|| std::env::var("HORON_NETWORK_URL").ok())
        .or_else(|| home.endpoint().ok().map(|ep| ep.url))
        .unwrap_or_else(|| "http://127.0.0.1:8787".to_owned());
    let trimmed = raw.trim_end_matches('/');
    let (builder, target_url) = if let Some(socket) = trimmed.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            ensure!(
                socket.starts_with('/') && !socket.chars().any(char::is_control),
                "use an absolute Unix socket path"
            );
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
        let normalized = if let Some(rest) = trimmed.strip_prefix("ws://") {
            format!("http://{rest}")
        } else if let Some(rest) = trimmed.strip_prefix("wss://") {
            format!("https://{rest}")
        } else {
            trimmed.to_owned()
        };
        let parsed = reqwest::Url::parse(&normalized).context("invalid health URL")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|h| !h.is_empty())
                && !normalized.contains('\\')
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none(),
            "health URL must use http/https with a host and without credentials, backslashes, query, or fragment"
        );
        (
            horon_network_sdk::net::http_client_builder()?
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(3)),
            format!("{}/health", normalized.trim_end_matches('/')),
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
fn cached_client(
    home: &Home,
    actor: &str,
    cache: &mut Option<HashMap<String, Arc<Client>>>,
) -> Result<Arc<Client>> {
    if let Some(map) = cache.as_mut() {
        if let Some(existing) = map.get(actor) {
            return Ok(Arc::clone(existing));
        }
        let client = Arc::new(home.client(actor)?);
        map.insert(actor.to_owned(), Arc::clone(&client));
        return Ok(client);
    }
    Ok(Arc::new(home.client(actor)?))
}
async fn execute(
    home: &Home,
    actor: &str,
    cmd: Cmd,
    compact: bool,
    cache: &mut Option<HashMap<String, Arc<Client>>>,
) -> Result<Value> {
    use Cmd::*;
    if !matches!(
        &cmd,
        Network(_)
            | Watch { .. }
            | SyncKeys { .. }
            | Adapter { .. }
            | Mcp
            | Skill { .. }
            | Tool { .. }
            | Doctor
            | Health { .. }
            | Flush
            | Completions { .. }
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
        Setup { bind, no_start } => home.setup(bind, no_start).await,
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
            let status = cached_client(home, actor, cache)?
                .call(Action::Status { room: None })
                .await?;
            let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
            let programs = [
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
            Ok(json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "relay": home.endpoint()?.relay.fingerprint(),
                "latency_ms": (latency_ms * 100.0).round() / 100.0,
                "outbox_pending": home.outbox_pending(actor),
                "status": status,
                "executables": programs,
            }))
        }
        Keygen { id } => home.generate(&id),
        Connect {
            file,
            fingerprint,
            url,
        } => home.connect(&file, &fingerprint, url),
        Rotate { id } => home.rotate(&id).await,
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
            home.stop_if_running().await?;
            horon_network_setup::uninstall(&home.0)
        }
        Flush => home.flush(actor).await,
        SyncKeys { room } => {
            cached_client(home, actor, cache)?
                .sync_room_keys(&room)
                .await
        }
        Watch { room, mut after } => {
            ensure!(after >= 0, "after cursor must be non-negative");
            let client = cached_client(home, actor, cache)?;
            let mut delay = 1;
            loop {
                let response = tokio::select! {_=tokio::signal::ctrl_c()=>break, r=client.call(Action::History{room:room.clone(),after,thread:None})=>r};
                let mut full_page = false;
                match response {
                    Ok(page) => {
                        delay = 1;
                        let rows = page.as_array().context("invalid history")?;
                        full_page = rows.len() >= 32;
                        for msg in rows {
                            let seq = msg["seq"].as_i64().context("no cursor")?;
                            ensure!(
                                seq > after,
                                "relay returned non-monotonic message cursor {seq} <= {after}"
                            );
                            after = seq;
                            print_result(msg.clone(), compact);
                        }
                    }
                    Err(e) if e.is::<Rejected>() => return Err(e),
                    Err(_) => {
                        delay = (delay * 2).min(30);
                        eprintln!("relay unavailable, retrying in {delay}s from {after}");
                    }
                }
                if full_page {
                    continue;
                }
                tokio::select! {_=tokio::signal::ctrl_c()=>break,_=tokio::time::sleep(Duration::from_secs(delay))=>{}}
            }
            Ok(json!({"after":after}))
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
            let client = cached_client(home, actor, cache)?;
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
            cached_client(home, actor, cache)?.call(action).await
        }
        Network(mut action) => {
            let c = cached_client(home, actor, cache)?;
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
    if matches!(cli.cmd, Cmd::Shell) {
        use std::io::{BufRead, Read};
        const MAX_SHELL_LINE: usize = 64 * 1024;
        let mut cache = Some(HashMap::new());
        let mut stdin = io::BufReader::new(io::stdin());
        loop {
            eprint!("{}> ", cli.actor);
            io::stderr().flush()?;
            let mut line = String::new();
            let read = stdin
                .by_ref()
                .take((MAX_SHELL_LINE + 1) as u64)
                .read_line(&mut line)?;
            if read == 0 {
                break;
            }
            if line.len() > MAX_SHELL_LINE {
                if !line.ends_with('\n') {
                    loop {
                        let buf = stdin.fill_buf()?;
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
                args.extend(["--as".to_string(), cli.actor.clone()]);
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
                Ok(sub) if matches!(sub.cmd, Cmd::Mcp) => {
                    eprintln!("exit the shell to run mcp");
                }
                Ok(sub) => {
                    match execute(&home, &sub.actor, sub.cmd, cli.json || sub.json, &mut cache)
                        .await
                    {
                        Ok(v) if !v.is_null() => print_result(v, cli.json || sub.json),
                        Err(e) => eprintln!("{e:#}"),
                        _ => {}
                    }
                }
                Err(e) => eprint!("{e}"),
            }
        }
    } else {
        let mut cache = None;
        let value = execute(&home, &cli.actor, cli.cmd, cli.json, &mut cache).await?;
        if !value.is_null() {
            print_result(value, cli.json)
        }
    }
    Ok(())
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
        if compact {
            eprintln!("{}", json!({"error":format!("{e:#}")}))
        } else {
            eprintln!("horon-network: {e:#}")
        }
        std::process::exit(1)
    }
}
