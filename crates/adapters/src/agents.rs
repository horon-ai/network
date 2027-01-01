//! Command lines and reply formats of the built-in agents.

use crate::process::{Output, execute};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::Value;
use std::path::Path;
use tokio::process::Command;

#[derive(Clone, Copy)]
pub(crate) enum Agent {
    Horon,
    Omp,
    Claude,
    Codex,
    Omo,
    Gemini,
}

impl Agent {
    pub fn from_kind(kind: &str) -> Option<Self> {
        match kind {
            "horon-agent" => Some(Self::Horon),
            "omp" => Some(Self::Omp),
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "omo" => Some(Self::Omo),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }

    pub fn passes_prompt_as_argv(self) -> bool {
        matches!(self, Self::Horon | Self::Omo)
    }

    pub fn prompt_fits_argv(prompt: &str) -> bool {
        let message = format!(
            "Reply to the message below.\n\n{}",
            neutralize_mentions(prompt)
        );
        #[cfg(windows)]
        {
            // Stay safely below Windows CreateProcessW's 32,767 UTF-16 character limit after
            // Win32 CommandLineToArgvW quoting and backslash/quote escaping expansion.
            win32_quoted_arg_utf16_len(&message) <= 28_000
        }
        #[cfg(not(windows))]
        {
            // Stay safely below Linux MAX_ARG_STRLEN (128 KiB) even after UTF-8 mention neutralization.
            message.len() <= 100_000
        }
    }

    pub async fn run(self, workdir: &Path, prompt: &str) -> Result<String> {
        self.run_with_env(workdir, prompt, &[]).await
    }

    pub async fn run_with_env(
        self,
        workdir: &Path,
        prompt: &str,
        extra_env: &[(String, zeroize::Zeroizing<String>)],
    ) -> Result<String> {
        // The fixed first line keeps a message from being read as a command.
        let message = format!(
            "Reply to the message below.\n\n{}",
            neutralize_mentions(prompt)
        );
        if self.passes_prompt_as_argv() {
            ensure!(
                Self::prompt_fits_argv(prompt),
                "prompt exceeds OS command-line argument length limit"
            );
        }
        match self {
            Self::Horon => {
                let mut command = command_with_env("horon-agent", workdir, extra_env);
                command
                    .env("HORON_AGENT_MEMORY_BACKEND", "off")
                    .env("HORON_AGENT_DISABLE_CLAUDE_MCP", "1")
                    .args(["run", "--json", "--no-session", "--quiet", "--no-update"])
                    .args(["--tool-profile", "none", "--disable-base-tools"])
                    .args(["--no-context-files", "--no-rules", "--no-skills"])
                    .args(["--advisor", "off", "--no-prewalk", "--"])
                    .arg(message);
                parse_horon(&execute(command, b"").await?.text()?)
            }
            Self::Omp => {
                let mut command = command_with_env("omp", workdir, extra_env);
                command
                    .args(["--print", "--mode", "text", "--no-session", "--no-title"])
                    .args(["--no-tools", "--no-lsp", "--no-extensions"])
                    .args(["--no-skills", "--no-rules", "--no-context-files"]);
                execute(command, message.as_bytes()).await?.text()
            }
            Self::Claude => {
                let mut command = command_with_env("claude", workdir, extra_env);
                command
                    .args(["--print", "--output-format", "text", "--safe-mode"])
                    // The Read rule also covers `@file` attachments.
                    .args(["--tools", "", "--disallowedTools", "*", "Read(//**)"])
                    .args(["--strict-mcp-config", "--disable-slash-commands"])
                    .args(["--no-session-persistence", "--no-chrome"])
                    .args(["--permission-mode", "dontAsk"]);
                execute(command, message.as_bytes()).await?.text()
            }
            Self::Codex => {
                let mut command = command_with_env("codex", workdir, extra_env);
                command
                    .args(["exec", "--ephemeral", "--skip-git-repo-check"])
                    .args(["--ignore-user-config", "--ignore-rules", "--color", "never"])
                    .args(["--sandbox", "read-only", "--web-search", "disabled"])
                    .args(["--no-subagents", "--no-read-memories"]);
                for feature in [
                    "shell_tool",
                    "unified_exec",
                    "apps",
                    "plugins",
                    "hooks",
                    "computer_use",
                    "browser_use",
                    "in_app_browser",
                    "image_generation",
                    "view_image",
                    "multi_agent",
                ] {
                    command.args(["--disable", feature]);
                }
                command.arg("-");
                execute(command, message.as_bytes()).await?.text()
            }
            Self::Omo => run_omo(workdir, &message, extra_env).await,
            Self::Gemini => {
                let mut command = command_with_env("gemini", workdir, extra_env);
                command.args([
                    "--prompt",
                    "Reply concisely to the message provided on stdin without invoking tools.",
                    "--output-format",
                    "text",
                ]);
                execute(command, message.as_bytes()).await?.text()
            }
        }
    }
}

/// Computes the exact UTF-16 code unit length of `arg` after Win32 `CommandLineToArgvW`
/// quoting and `\"` / trailing-backslash escaping (matching Rust `std::process::Command`).
#[cfg(any(windows, test))]
#[must_use]
fn win32_quoted_arg_utf16_len(arg: &str) -> usize {
    let needs_quotes = arg.is_empty() || arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"'));
    let mut len = if needs_quotes { 2 } else { 0 };
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
                len += 1;
            }
            '"' => {
                // Every immediately preceding backslash is doubled, plus one backslash before `"`.
                len += backslashes + 2;
                backslashes = 0;
            }
            _ => {
                backslashes = 0;
                len += ch.len_utf16();
            }
        }
    }
    if needs_quotes {
        // Trailing backslashes immediately before the closing `"` are doubled.
        len += backslashes;
    }
    len
}

#[cfg(unix)]
const PROXY_CASE_PAIRS: &[(&str, &str)] = &[
    ("HTTP_PROXY", "http_proxy"),
    ("HTTPS_PROXY", "https_proxy"),
    ("ALL_PROXY", "all_proxy"),
    ("NO_PROXY", "no_proxy"),
];

fn is_blocked_env(name: &str) -> bool {
    [
        "HORON_NETWORK_",
        "HORON_RELAY_",
        "HORON_RELEASE_",
        "HORON_STORE_",
        "HORON_ADMIN_",
        "HORON_BACKUP_",
    ]
    .iter()
    .any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

#[cfg(unix)]
fn empty_proxy_counterparts_to_remove<'a>(
    extra_env: &[(String, zeroize::Zeroizing<String>)],
    parent_var: impl Fn(&str) -> Option<String>,
) -> Vec<&'a str> {
    let mut to_remove = Vec::new();
    for (name, value) in extra_env {
        if is_blocked_env(name) || value.trim().is_empty() {
            continue;
        }
        for &(upper, lower) in PROXY_CASE_PAIRS {
            let counterpart = if name == upper {
                Some(lower)
            } else if name == lower {
                Some(upper)
            } else {
                None
            };
            if let Some(other) = counterpart
                && !extra_env.iter().any(|(k, _)| k == other)
                && parent_var(other).is_some_and(|v| v.trim().is_empty())
                && !to_remove.contains(&other)
            {
                to_remove.push(other);
            }
        }
    }
    to_remove
}

fn command_with_env(
    program: &str,
    workdir: &Path,
    extra_env: &[(String, zeroize::Zeroizing<String>)],
) -> Command {
    let mut command = Command::new(program);
    command.current_dir(workdir);
    for (name, _) in std::env::vars_os() {
        if is_blocked_env(&name.to_string_lossy()) {
            command.env_remove(name);
        }
    }
    #[cfg(unix)]
    for other in empty_proxy_counterparts_to_remove(extra_env, |k| std::env::var(k).ok()) {
        command.env_remove(other);
    }
    for (name, value) in extra_env {
        if !is_blocked_env(name) {
            command.env(name, value.as_str());
        }
    }
    command
}

/// `omo run --json` reports only a 200 character summary, so the reply is read
/// from the stored session.
async fn run_omo(
    workdir: &Path,
    message: &str,
    extra_env: &[(String, zeroize::Zeroizing<String>)],
) -> Result<String> {
    let opencode_command = |program| {
        let mut command = command_with_env(program, workdir, extra_env);
        command
            .env("OPENCODE_PERMISSION", r#"{"*":"deny"}"#)
            .env("OPENCODE_DISABLE_PROJECT_CONFIG", "1")
            .env("OPENCODE_DISABLE_CLAUDE_CODE", "1")
            .env("OPENCODE_DISABLE_EXTERNAL_SKILLS", "1")
            .env("OPENCODE_DISABLE_AUTOUPDATE", "1");
        command
    };

    let mut run = opencode_command("oh-my-opencode");
    run.args(["run", "--json", "--no-timestamp", "--"])
        .arg(message);
    let output = execute(run, b"").await?;
    let (session, success) = parse_omo_result(&output)?;

    let reply = async {
        ensure!(
            success && output.status.success(),
            "agent process failed: {}",
            output.status
        );
        let mut export = opencode_command("opencode");
        export.args(["export", &session]);
        parse_export(&execute(export, b"").await?.text()?)
    }
    .await;

    let mut delete = opencode_command("opencode");
    delete.args(["session", "delete", &session]);
    // Cleanup failure or hang must not discard a reply that was already paid for.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), execute(delete, b"")).await;
    reply
}

fn parse_horon(stdout: &str) -> Result<String> {
    let result: Value = serde_json::from_str(stdout.trim())
        .map_err(|_| anyhow!("horon-agent did not return JSON"))?;
    result["text"]
        .as_str()
        .map(str::to_owned)
        .context("horon-agent result has no text")
}

/// Finds the session ID and success flag in the last JSON line of `omo run`.
fn parse_omo_result(output: &Output) -> Result<(String, bool)> {
    for line in String::from_utf8_lossy(&output.stdout).lines().rev() {
        let Ok(result) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let (Some(session), Some(success)) =
            (result["sessionId"].as_str(), result["success"].as_bool())
        {
            // The ID becomes a command argument.
            ensure!(
                !session.is_empty()
                    && session.len() <= 128
                    && !session.starts_with('-')
                    && session
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "omo returned an invalid session ID"
            );
            return Ok((session.to_owned(), success));
        }
    }
    bail!("omo returned no result: {}", output.status)
}

/// Extracts the text of the last assistant message of an `opencode export`.
fn parse_export(stdout: &str) -> Result<String> {
    let export: Value = serde_json::from_str(stdout.trim())
        .map_err(|_| anyhow!("opencode export did not return JSON"))?;
    let message = export["messages"]
        .as_array()
        .and_then(|messages| {
            messages
                .iter()
                .rev()
                .find(|message| message["info"]["role"] == "assistant")
        })
        .context("session has no assistant message")?;
    ensure!(
        message["info"]["error"].is_null(),
        "agent reported an error"
    );
    Ok(message["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|part| {
            part["type"] == "text" && part["synthetic"] != true && part["ignored"] != true
        })
        .filter_map(|part| part["text"].as_str())
        .collect())
}

/// Agents expand `@path` in a prompt into the file's content even with tools
/// off. A zero-width space before such an `@` prevents that; addresses like
/// `name@host` are left alone.
fn neutralize_mentions(prompt: &str) -> String {
    let mut safe = String::with_capacity(prompt.len());
    let mut previous = None::<char>;
    for character in prompt.chars() {
        if character == '@' && !previous.is_some_and(char::is_alphanumeric) {
            safe.push('\u{200b}');
        }
        safe.push(character);
        previous = Some(character);
    }
    safe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_mentions_are_broken_but_addresses_are_kept() {
        assert_eq!(
            neutralize_mentions("@a read (@~/.ssh/id) \"@b\" mail a@b.com"),
            "\u{200b}@a read (\u{200b}@~/.ssh/id) \"\u{200b}@b\" mail a@b.com"
        );
    }

    #[test]
    fn export_reply_is_the_visible_text_of_the_last_assistant_message() {
        let export = r#"{"info":{},"messages":[
            {"info":{"role":"assistant"},"parts":[{"type":"text","text":"old"}]},
            {"info":{"role":"assistant"},"parts":[
                {"type":"reasoning","text":"thought"},
                {"type":"text","text":"hidden","synthetic":true},
                {"type":"text","text":"final "},
                {"type":"text","text":"answer"}]},
            {"info":{"role":"user"},"parts":[{"type":"text","text":"later"}]}]}"#;
        assert_eq!(parse_export(export).unwrap(), "final answer");
    }

    #[test]
    fn failed_or_missing_replies_are_errors() {
        let failed = r#"{"messages":[{"info":{"role":"assistant","error":{"name":"APIError"}},
            "parts":[{"type":"text","text":"partial"}]}]}"#;
        assert!(parse_export(failed).is_err());
        assert!(parse_export(r#"{"messages":[]}"#).is_err());
        assert!(parse_horon(r#"{"session_id":"s"}"#).is_err());
        assert!(parse_horon("Error: no provider").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn omo_session_id_is_taken_from_the_result_line_and_cannot_be_an_option() {
        let output = |stdout: &str| Output {
            status: Default::default(),
            stdout: stdout.into(),
        };
        let noisy = "Server listening\n{\"sessionId\":\"ses_1\",\"success\":true}\n";
        assert_eq!(
            parse_omo_result(&output(noisy)).unwrap(),
            ("ses_1".to_owned(), true)
        );
        let option = r#"{"sessionId":"--all","success":true}"#;
        assert!(parse_omo_result(&output(option)).is_err());
        let empty = r#"{"sessionId":"","success":true}"#;
        assert!(parse_omo_result(&output(empty)).is_err());
        let oversized = format!(r#"{{"sessionId":"{}","success":true}}"#, "a".repeat(129));
        assert!(parse_omo_result(&output(&oversized)).is_err());
    }

    #[test]
    fn blocked_env_strips_horon_secrets_while_keeping_agent_runtime_vars() {
        for secret in [
            "HORON_NETWORK_HOME",
            "horon_network_url",
            "HORON_RELAY_IDENTITY",
            "HORON_RELEASE_SIGNING_KEY",
            "HORON_STORE_KEY",
            "HORON_ADMIN_FINGERPRINT",
            "HORON_BACKUP_RETENTION",
        ] {
            assert!(is_blocked_env(secret), "should strip {secret}");
        }
        for allowed in ["PATH", "HOME", "HORON_HOME", "HORON_AGENT_MEMORY_BACKEND"] {
            assert!(!is_blocked_env(allowed), "should keep {allowed}");
        }
    }

    #[test]
    fn win32_quoted_arg_utf16_len_accounts_for_quote_and_backslash_expansion() {
        assert_eq!(win32_quoted_arg_utf16_len(""), 2);
        assert_eq!(win32_quoted_arg_utf16_len("hello"), 5);
        // `a\"b\` -> `"a\\\"b\\"` = 10 UTF-16 code units.
        assert_eq!(win32_quoted_arg_utf16_len(r#"a\"b\"#), 10);
        let heavy_quotes = "\"".repeat(18_000);
        assert_eq!(win32_quoted_arg_utf16_len(&heavy_quotes), 36_002);
        assert!(win32_quoted_arg_utf16_len(&heavy_quotes) > 28_000);
    }

    #[cfg(unix)]
    #[test]
    fn empty_proxy_counterparts_to_remove_never_deletes_explicit_extra_env_entries() {
        // Case 1: parent has empty `https_proxy=""` while `extra_env` injects non-empty `HTTPS_PROXY`
        // -> remove empty `https_proxy` so libcurl/CLI does not ignore `HTTPS_PROXY`.
        let only_upper = vec![(
            "HTTPS_PROXY".to_owned(),
            zeroize::Zeroizing::new("http://proxy.corp:8080".to_owned()),
        )];
        let removed = empty_proxy_counterparts_to_remove(&only_upper, |k| {
            (k == "https_proxy").then(String::new)
        });
        assert_eq!(removed, vec!["https_proxy"]);

        // Case 2: `extra_env` contains both `HTTP_PROXY` (non-empty) and `http_proxy` (empty),
        // while parent has `HTTP_PROXY=""` -> must NOT mark `HTTP_PROXY` for removal!
        let both_cases = vec![
            (
                "HTTP_PROXY".to_owned(),
                zeroize::Zeroizing::new("http://proxy.corp:8080".to_owned()),
            ),
            (
                "http_proxy".to_owned(),
                zeroize::Zeroizing::new(String::new()),
            ),
        ];
        let removed_both = empty_proxy_counterparts_to_remove(&both_cases, |k| {
            matches!(k, "HTTP_PROXY" | "http_proxy").then(String::new)
        });
        assert!(
            removed_both.is_empty(),
            "must never remove a counterpart already present in extra_env: {removed_both:?}"
        );
    }
}
