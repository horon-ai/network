//! Run one prompt through an external agent and return its reply.
//!
//! [`run`] starts a fresh subprocess for every call, in an empty temporary working
//! directory, without a shell, with stderr discarded and with bounded output.
//! Nothing is kept between calls by this crate. Quota must be reserved by the
//! caller before calling [`run`].
//!
//! # Built-in kinds
//!
//! | kind          | program           | prompt channel |
//! |---------------|-------------------|----------------|
//! | `horon-agent` | `horon-agent run` | argument after `--` |
//! | `omp`         | `omp -p`          | stdin |
//! | `claude`      | `claude -p`       | stdin |
//! | `codex`       | `codex exec -`    | stdin |
//! | `omo`         | `oh-my-opencode run`, then `opencode export` | argument after `--` |
//!
//! Each is started with tools, context files, skills, rules and session
//! persistence turned off as far as its command line allows. They inherit the
//! caller's environment so their own authentication works, except variables
//! named `HORON_NETWORK_*`, `HORON_RELAY_*`, `HORON_RELEASE_*`, `HORON_STORE_*`,
//! `HORON_ADMIN_*`, and `HORON_BACKUP_*`. They are limited to [`DEFAULT_TIMEOUT`].
//!
//! Known gaps: `codex` can only be confined to a read-only sandbox with its tool
//! features disabled. `omo` has no tool switch; it is given
//! `OPENCODE_PERMISSION={"*":"deny"}`, which agent-level permissions of the
//! plugin may override, so treat it as tool-capable. `omo` also stores a
//! session, which is deleted on a best-effort basis after the run. Prompts sent
//! as arguments are visible to other local processes of the same user.
//!
//! # Plugins
//!
//! Every other kind (for example `dots`, `grok-bot`, `pickle` or `muse`) must be
//! declared in the JSON file passed as `config`, which is read only for these
//! kinds. No plugin programs ship with this crate; see
//! `examples/plugins.example.json` for the format.
//!
//! * `command`: absolute path of the program. No shell or `PATH` lookup is used.
//! * `args`: fixed arguments (optional).
//! * `env`: names of environment variables to pass through (optional; protected
//!   `HORON_*` prefixes are blocked). Otherwise the plugin sees only a minimal
//!   OS baseline (`PATH`, `HOME`, `TMPDIR` on Unix; `PATH`, `HOME`, `USERPROFILE`,
//!   `TEMP`, `TMP`, `APPDATA`, `LOCALAPPDATA`, `SystemRoot`, `SystemDrive`,
//!   `PATHEXT`, `WINDIR` on Windows). The file holds names, never secret values.
//! * `timeout_secs`: 1 to 3600, default 300.
//!
//! The plugin receives one line on stdin, then end of file:
//!
//! ```json
//! {"type":"prompt","protocol":1,"prompt":"..."}
//! ```
//!
//! It answers with newline-delimited JSON events on stdout and exits with status 0:
//!
//! ```json
//! {"type":"delta","text":"partial "}
//! {"type":"delta","text":"reply"}
//! {"type":"done"}
//! ```
//!
//! `done` is mandatory and last; its optional `text` replaces the accumulated
//! deltas. `{"type":"error"}` fails the call. Any other line fails the call.
//!
//! A plugin runs with the full rights of the current user. Declaring one is a
//! decision to trust that program.

#![forbid(unsafe_code)]

mod agents;
pub mod bot;
mod plugin;
mod process;
mod skill;

use anyhow::{Context, Result, ensure};
use std::path::Path;
use std::time::Duration;

pub use skill::{Condition, Constraints, MAX_SKILL_TEXT_BYTES, Metadata, Permission, Skill, Step};

/// Largest accepted prompt, in bytes.
pub const MAX_PROMPT_BYTES: usize = 96 * 1024;
/// Largest reply returned by [`run`], in bytes. Longer replies are an error.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Time limit for built-in agents, and the default for plugins.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// Validates prompt bounds and verifies that `kind` is a built-in agent or a valid
/// configured plugin in `config`, without spawning any subprocess.
///
/// # Errors
///
/// Fails when the prompt is empty, contains NUL, or exceeds [`MAX_PROMPT_BYTES`], or
/// when `kind` is neither a built-in agent nor a valid plugin declaration in `config`.
pub async fn validate_target(config: &Path, kind: &str, prompt: &str) -> Result<()> {
    ensure!(!prompt.trim().is_empty(), "prompt is empty");
    ensure!(!prompt.contains('\0'), "prompt contains a NUL byte");
    ensure!(
        prompt.len() <= MAX_PROMPT_BYTES,
        "prompt exceeds {MAX_PROMPT_BYTES} bytes"
    );
    if agents::Agent::from_kind(kind).is_none() {
        plugin::validate(config, kind).await?;
    }
    Ok(())
}

/// Sends `prompt` to the agent named `kind` and returns its trimmed reply.
///
/// `config` is the plugin declaration file; built-in kinds never read it.
///
/// # Errors
///
/// Fails when the prompt is empty, contains NUL or exceeds [`MAX_PROMPT_BYTES`];
/// when the kind is unknown or its configuration is invalid; and when the
/// process cannot start, times out, exits unsuccessfully, replies with nothing,
/// or replies with too much. Errors never quote the prompt or process output.
///
/// Dropping the returned future kills the process (on Unix, its process group).
pub async fn run(config: &Path, kind: &str, prompt: &str) -> Result<String> {
    ensure!(!prompt.trim().is_empty(), "prompt is empty");
    ensure!(!prompt.contains('\0'), "prompt contains a NUL byte");
    ensure!(
        prompt.len() <= MAX_PROMPT_BYTES,
        "prompt exceeds {MAX_PROMPT_BYTES} bytes"
    );

    let workdir = tempfile::tempdir().context("cannot create a working directory")?;
    let reply = match agents::Agent::from_kind(kind) {
        Some(agent) => tokio::time::timeout(DEFAULT_TIMEOUT, agent.run(workdir.path(), prompt))
            .await
            .context("agent timed out")??,
        None => plugin::run(config, kind, workdir.path(), prompt).await?,
    };

    let reply = reply.trim();
    ensure!(!reply.is_empty(), "agent returned an empty reply");
    ensure!(
        reply.len() <= MAX_RESPONSE_BYTES,
        "reply exceeds {MAX_RESPONSE_BYTES} bytes"
    );
    Ok(reply.to_owned())
}
