//! Configured NDJSON plugins.

use crate::process::execute;
use crate::{DEFAULT_TIMEOUT, MAX_RESPONSE_BYTES};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_TIMEOUT_SECS: u64 = 3600;
#[cfg(windows)]
const BASE_ENV: &[&str] = &[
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
const BASE_ENV: &[&str] = &["PATH", "HOME", "TMPDIR"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    plugins: BTreeMap<String, Plugin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plugin {
    command: PathBuf,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Event {
    Delta { text: String },
    Done { text: Option<String> },
    Error {},
}

async fn load(path: &Path, kind: &str) -> Result<Plugin> {
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .context("cannot inspect the plugin config")?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "plugin config must be a regular non-symlink file"
    );
    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        opts.custom_flags(flags);
    }
    let file = opts
        .open(path)
        .await
        .context("cannot open the plugin config")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fmeta = file
            .metadata()
            .await
            .context("cannot inspect opened plugin config")?;
        ensure!(
            fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
            "plugin config changed concurrently or resolved through symlink"
        );
    }
    let mut json = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut json)
        .await
        .context("cannot read the plugin config")?;
    ensure!(
        json.len() as u64 <= MAX_CONFIG_BYTES,
        "plugin config exceeds {MAX_CONFIG_BYTES} bytes"
    );
    // Only the position is reported: serde messages can quote file contents.
    let mut config: Config = serde_json::from_slice(&json).map_err(|error| {
        anyhow!(
            "invalid plugin config at line {} column {}",
            error.line(),
            error.column()
        )
    })?;
    ensure!(
        config
            .plugins
            .keys()
            .all(|name| crate::agents::Agent::from_kind(name).is_none()),
        "plugin config redefines a built-in kind"
    );
    let plugin = config.plugins.remove(kind).with_context(|| {
        let safe_kind: String = kind.chars().filter(|c| !c.is_control()).take(64).collect();
        format!("unknown adapter kind `{safe_kind}`")
    })?;
    ensure!(
        plugin.command.is_absolute(),
        "plugin command must be an absolute path"
    );
    // Windows runs batch files through `cmd.exe`, which is a shell.
    ensure!(
        !crate::bot::is_windows_batch_path(&plugin.command),
        "plugin command must not be a batch file"
    );
    ensure!(
        plugin
            .env
            .iter()
            .all(|name| !name.is_empty() && !name.contains(['=', '\0'])),
        "plugin env must list variable names"
    );
    ensure!(
        plugin
            .env
            .iter()
            .all(|name| !crate::bot::is_protected_horon_env(name)),
        "plugin env cannot forward protected HORON_* environment variables"
    );
    ensure!(
        plugin
            .timeout_secs
            .is_none_or(|secs| (1..=MAX_TIMEOUT_SECS).contains(&secs)),
        "plugin timeout_secs must be between 1 and {MAX_TIMEOUT_SECS}"
    );
    Ok(plugin)
}

pub(crate) async fn validate(config: &Path, kind: &str) -> Result<()> {
    load(config, kind).await.map(|_| ())
}

pub(crate) async fn run(config: &Path, kind: &str, workdir: &Path, prompt: &str) -> Result<String> {
    let plugin = load(config, kind).await?;
    let mut command = Command::new(&plugin.command);
    command.args(&plugin.args).current_dir(workdir).env_clear();
    for name in BASE_ENV
        .iter()
        .copied()
        .chain(plugin.env.iter().map(String::as_str))
    {
        if !crate::bot::is_protected_horon_env(name)
            && let Some(value) = std::env::var_os(name)
        {
            command.env(name, value);
        }
    }

    let mut request = serde_json::to_vec(
        &serde_json::json!({"type": "prompt", "protocol": 1, "prompt": prompt}),
    )?;
    request.push(b'\n');

    let limit = plugin
        .timeout_secs
        .map_or(DEFAULT_TIMEOUT, Duration::from_secs);
    let output = tokio::time::timeout(limit, execute(command, &request))
        .await
        .context("plugin timed out")??;
    parse_events(&output.text()?)
}

fn parse_events(stdout: &str) -> Result<String> {
    let mut reply = String::new();
    let mut lines = stdout.lines().filter(|line| !line.trim().is_empty());
    while let Some(line) = lines.next() {
        let event = serde_json::from_str(line)
            .map_err(|_| anyhow!("plugin emitted an invalid NDJSON event"))?;
        match event {
            Event::Delta { text } => {
                ensure!(
                    reply.len() + text.len() <= MAX_RESPONSE_BYTES,
                    "reply exceeds {MAX_RESPONSE_BYTES} bytes"
                );
                reply.push_str(&text);
            }
            Event::Done { text } => {
                ensure!(lines.next().is_none(), "plugin wrote after `done`");
                return Ok(text.unwrap_or(reply));
            }
            Event::Error {} => bail!("plugin reported an error"),
        }
    }
    bail!("plugin output ended without `done`")
}
