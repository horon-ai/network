use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

use crate::{
    MODERN_VERSION, VERSION_KEY, clean,
    frame::{Frame, Frames},
};

const LEGACY_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_CONFIG: u64 = 64 * 1024;
const MAX_REQUEST: usize = 512 * 1024;
const MAX_MESSAGE: usize = 1024 * 1024;
const MAX_SESSION: usize = 4 * 1024 * 1024;
const MAX_PAGES: usize = 16;
const MAX_UNSOLICITED_PER_REQUEST: usize = 256;
const MAX_TIMEOUT: u64 = 300;
/// Longest wait for `server/discover` before assuming a legacy server.
const PROBE: Duration = Duration::from_secs(10);
const EXIT_GRACE: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    servers: BTreeMap<String, Server>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    command: PathBuf,
    #[serde(default)]
    args: Vec<String>,
    tools: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
}

fn default_timeout() -> u64 {
    30
}

async fn load(path: &Path) -> Result<Config> {
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .context("cannot inspect the MCP configuration")?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "the MCP configuration must be a regular non-symlink file"
    );
    let file = tokio::fs::File::open(path)
        .await
        .context("cannot open the MCP configuration")?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG + 1)
        .read_to_end(&mut bytes)
        .await
        .context("cannot read the MCP configuration")?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG,
        "the MCP configuration exceeds 64 KiB"
    );
    serde_json::from_slice(&bytes).context("invalid MCP configuration")
}

impl Config {
    fn server(mut self, name: &str) -> Result<Server> {
        let server = self
            .servers
            .remove(name)
            .with_context(|| format!("MCP server `{}` is not configured", clean(name)))?;
        ensure!(
            server.command.is_absolute(),
            "MCP server `{name}`: command must be an absolute path"
        );
        // Windows runs batch files through `cmd.exe`, which is a shell.
        ensure!(
            !server.command.extension().is_some_and(|extension| {
                extension.eq_ignore_ascii_case("bat") || extension.eq_ignore_ascii_case("cmd")
            }),
            "MCP server `{name}`: batch files are not allowed"
        );
        ensure!(
            (1..=MAX_TIMEOUT).contains(&server.timeout_secs),
            "MCP server `{name}`: timeout_secs must be between 1 and {MAX_TIMEOUT}"
        );
        ensure!(
            server.env.iter().all(|(key, value)| {
                !key.is_empty() && !key.contains(['=', '\0']) && !value.contains('\0')
            }),
            "MCP server `{name}`: env keys and values must be valid environment entries"
        );
        Ok(server)
    }
}

/// Lists the configured servers and their allowed tools without starting any.
///
/// Returns `{"servers": [{"name", "tools"}]}`; commands, arguments and
/// environment values are never included.
///
/// # Errors
///
/// Fails when the configuration cannot be read or parsed.
pub async fn configured(config: &Path) -> Result<Value> {
    let servers: Vec<Value> = load(config)
        .await?
        .servers
        .into_iter()
        .map(|(name, server)| json!({"name": name, "tools": server.tools}))
        .collect();
    Ok(json!({"servers": servers}))
}

/// Asks a configured server to describe its allowed tools (`tools/list`).
///
/// Returns `{"untrusted": true, "server", "tools"}`. Tools outside the allow
/// list are removed. Descriptions and schemas are untrusted server text.
///
/// # Errors
///
/// Fails for an unconfigured server, a start or protocol failure, or a timeout.
pub async fn discover(config: &Path, server: &str) -> Result<Value> {
    let settings = load(config).await?.server(server)?;
    let tools = run(server, &settings, async |session| {
        let mut allowed = Vec::new();
        let mut params = json!({});
        for _ in 0..MAX_PAGES {
            let mut result = session.complete("tools/list", params).await?;
            let Value::Array(page) = result["tools"].take() else {
                bail!("the MCP server returned no tool list");
            };
            allowed.extend(page.into_iter().filter(|tool| {
                tool["name"]
                    .as_str()
                    .is_some_and(|name| settings.tools.iter().any(|tool| tool == name))
            }));
            match result["nextCursor"].take() {
                Value::Null => return Ok(allowed),
                cursor => params = json!({"cursor": cursor}),
            }
        }
        bail!("the MCP server returned too many tool pages")
    })
    .await?;
    Ok(json!({"untrusted": true, "server": server, "tools": tools}))
}

/// Validates that `server` and `tool` are configured and allow-listed in `config`
/// without starting any subprocess.
///
/// # Errors
///
/// Fails when `config` cannot be read or validated, when `server` is not configured,
/// or when `tool` is not in `server`'s allow list.
pub async fn check_allowed(config: &Path, server: &str, tool: &str) -> Result<()> {
    let settings = load(config).await?.server(server)?;
    ensure!(
        settings.tools.iter().any(|allowed| allowed == tool),
        "tool `{}` is not allowed on MCP server `{server}`",
        clean(tool)
    );
    Ok(())
}

/// Calls an allowed tool on a configured MCP server.
///
/// `server` and `tool` only select entries of the operator's configuration; no
/// command or argument of the process comes from the caller. Returns
/// `{"untrusted": true, "server", "tool", "isError", "content"}` plus
/// `structuredContent` when the server provides it. A failure reported by the
/// tool itself is `Ok` with `isError: true`.
///
/// # Errors
///
/// Fails for an unconfigured server or tool, non-object arguments, a start or
/// protocol failure, an oversized message, or a timeout.
pub async fn invoke(config: &Path, server: &str, tool: &str, arguments: Value) -> Result<Value> {
    let settings = load(config).await?.server(server)?;
    ensure!(
        settings.tools.iter().any(|allowed| allowed == tool),
        "tool `{}` is not allowed on MCP server `{server}`",
        clean(tool)
    );
    ensure!(arguments.is_object(), "tool arguments must be an object");
    let params = json!({"name": tool, "arguments": arguments});
    let mut result = run(server, &settings, async |session| {
        session.complete("tools/call", params).await
    })
    .await?;

    let mut output = json!({
        "untrusted": true,
        "server": server,
        "tool": tool,
        "isError": result["isError"] == true,
        "content": [],
    });
    if let content @ Value::Array(_) = result["content"].take() {
        output["content"] = content;
    }
    if let Some(structured) = result.get_mut("structuredContent") {
        output["structuredContent"] = structured.take();
    }
    Ok(output)
}

/// Kills the server's process group when dropped, including on cancellation.
struct Process {
    child: Child,
    #[cfg(unix)]
    group: Option<rustix::process::Pid>,
}

impl Process {
    fn spawn(server: &Server) -> Result<(Self, ChildStdin, ChildStdout)> {
        let mut command = Command::new(&server.command);
        command
            .args(&server.args)
            .env_clear()
            .envs(&server.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Some(directory) = server.command.parent() {
            command.current_dir(directory);
        }
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        let mut child = command.spawn()?;
        let stdin = child.stdin.take().context("no stdin pipe")?;
        let stdout = child.stdout.take().context("no stdout pipe")?;
        let process = Self {
            #[cfg(unix)]
            group: child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .and_then(rustix::process::Pid::from_raw),
            child,
        };
        Ok((process, stdin, stdout))
    }

    fn kill_group(&mut self) {
        #[cfg(unix)]
        if let Some(group) = self.group.take() {
            // Fails only when every member has already exited.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill_group();
    }
}

/// Starts the server, performs `work` within the deadline and reaps the process.
async fn run<T>(
    name: &str,
    server: &Server,
    work: impl AsyncFnOnce(&mut Session) -> Result<T>,
) -> Result<T> {
    let (mut process, stdin, stdout) =
        Process::spawn(server).with_context(|| format!("cannot start MCP server `{name}`"))?;
    let deadline = Duration::from_secs(server.timeout_secs);
    let exchange = async {
        let mut session = Session {
            stdin,
            stdout: Frames::new(stdout, MAX_MESSAGE),
            received: 0,
            id: 0,
            modern: true,
        };
        session.open(PROBE.min(deadline / 3)).await?;
        work(&mut session).await
        // Dropping the session closes stdin, which asks the server to exit.
    };
    let outcome = timeout(deadline, exchange).await;
    if matches!(outcome, Ok(Ok(_))) {
        // A server that ignores the closed stdin is killed below.
        let _ = timeout(EXIT_GRACE, process.child.wait()).await;
    }
    process.kill_group();
    // Fails only when the child has already been reaped.
    let _ = process.child.kill().await;
    outcome.with_context(|| {
        format!(
            "MCP server `{name}` did not answer within {} s",
            server.timeout_secs
        )
    })?
}

struct Session {
    stdin: ChildStdin,
    stdout: Frames<ChildStdout>,
    received: usize,
    id: u64,
    modern: bool,
}

impl Session {
    /// Detects the server's protocol era and completes a legacy handshake.
    async fn open(&mut self, probe: Duration) -> Result<()> {
        match timeout(probe, self.request("server/discover", json!({}))).await {
            Ok(reply) => match reply? {
                Ok(result) if result["supportedVersions"].is_array() => {
                    ensure!(
                        result["supportedVersions"]
                            .as_array()
                            .is_some_and(|versions| versions.iter().any(|v| v == MODERN_VERSION)),
                        "the MCP server supports no common protocol version"
                    );
                    return Ok(());
                }
                // Errors defined by the modern revision: the server is not legacy.
                Err(failure) if matches!(failure["code"].as_i64(), Some(-32022..=-32020)) => {
                    bail!("the MCP server supports no common protocol version");
                }
                _ => {}
            },
            Err(_elapsed) => {}
        }
        self.modern = false;
        let result = self
            .complete(
                "initialize",
                json!({
                    "protocolVersion": LEGACY_VERSIONS[0],
                    "capabilities": {},
                    "clientInfo": client_info(),
                }),
            )
            .await?;
        ensure!(
            result["protocolVersion"]
                .as_str()
                .is_some_and(|version| LEGACY_VERSIONS.contains(&version)),
            "the MCP server supports no common protocol version"
        );
        self.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await
    }

    async fn send(&mut self, message: &Value) -> Result<()> {
        let mut line = serde_json::to_vec(message)?;
        ensure!(line.len() <= MAX_REQUEST, "MCP request exceeds 512 KiB");
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .await
            .context("the MCP server closed its input")?;
        self.stdin.flush().await?;
        Ok(())
    }

    /// Sends a request and requires a final result.
    async fn complete(&mut self, method: &str, params: Value) -> Result<Value> {
        let result = match self.request(method, params).await? {
            Ok(result) => result,
            Err(failure) => bail!(
                "MCP error {} (untrusted server message): {}",
                failure["code"].as_i64().unwrap_or_default(),
                clean(failure["message"].as_str().unwrap_or_default())
            ),
        };
        // Absent means complete; we declare no capability to satisfy anything else.
        ensure!(
            result.get("resultType").is_none() || result["resultType"] == "complete",
            "the MCP server requires client input, which is not supported"
        );
        Ok(result)
    }

    /// Returns the `result` object, or the `error` object as the inner error.
    async fn request(
        &mut self,
        method: &str,
        mut params: Value,
    ) -> Result<std::result::Result<Value, Value>> {
        self.id += 1;
        if self.modern {
            params["_meta"] = json!({
                VERSION_KEY: MODERN_VERSION,
                "io.modelcontextprotocol/clientInfo": client_info(),
                "io.modelcontextprotocol/clientCapabilities": {},
            });
        }
        self.send(&json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}))
            .await?;
        let mut unsolicited = 0usize;
        loop {
            let line = match self.stdout.next().await? {
                Some(Frame::Line(line)) => line,
                Some(Frame::TooLong) => bail!("MCP server message exceeds 1 MiB"),
                None => bail!("the MCP server exited without answering"),
            };
            self.received = self.received.saturating_add(line.len().saturating_add(1));
            ensure!(
                self.received <= MAX_SESSION,
                "MCP server output exceeds 4 MiB"
            );
            let mut message: Value =
                serde_json::from_slice(&line).context("the MCP server sent invalid JSON")?;
            if let Some(theirs) = message.get("method") {
                unsolicited += 1;
                ensure!(
                    unsolicited <= MAX_UNSOLICITED_PER_REQUEST,
                    "MCP server sent too many unsolicited messages"
                );
                // Legacy servers may send requests; only `ping` is supported.
                if let Some(id) = message
                    .get("id")
                    .filter(|id| id.is_string() || id.is_i64() || id.is_u64())
                {
                    let reply = if theirs == "ping" {
                        json!({"jsonrpc": "2.0", "id": id, "result": {}})
                    } else {
                        json!({"jsonrpc": "2.0", "id": id,
                               "error": {"code": -32601, "message": "method not found"}})
                    };
                    self.send(&reply).await?;
                }
                continue;
            }
            if message["id"] != self.id {
                unsolicited += 1;
                ensure!(
                    unsolicited <= MAX_UNSOLICITED_PER_REQUEST,
                    "MCP server sent too many unsolicited messages"
                );
                continue;
            }
            if let Some(failure) = message.get_mut("error") {
                return Ok(Err(failure.take()));
            }
            return match message.get_mut("result") {
                Some(result) if result.is_object() => Ok(Ok(result.take())),
                _ => bail!("the MCP server sent a response without a result"),
            };
        }
    }
}

fn client_info() -> Value {
    json!({"name": "horon-network", "version": env!("CARGO_PKG_VERSION")})
}
