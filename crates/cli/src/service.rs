//! Cross-platform OS background service manager for `horon-network bot`.
//!
//! Supports:
//! - macOS LaunchAgent (`~/Library/LaunchAgents/ai.horon.network.bot.<hash>.plist`, mode `0600`)
//! - Linux `systemd --user` (`~/.config/systemd/user/horon-network-bot-<hash>.service`, mode `0600`)
//! - Windows Task Scheduler PowerShell helper script generation (honest scope: does not invoke
//!   privileged Windows SCM registration automatically).
//!
//! Security invariants:
//! - Never writes API keys, bot tokens, `bot.env` contents, or proxy URLs containing `@`/userinfo
//!   credentials into OS service manifests.
//! - Rejects control characters and symlinks on all paths and creates private `0700` log
//!   directories before installing.

use crate::home::{self, Home};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const SAFE_CA_AND_RUNTIME_ENV: [&str; 7] = [
    "PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NO_PROXY",
    "no_proxy",
];

const PROXY_ENV_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServicePlatform {
    MacOsLaunchAgent,
    LinuxSystemdUser,
    WindowsTaskHelper,
}

impl ServicePlatform {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOsLaunchAgent
        } else if cfg!(target_os = "linux") {
            Self::LinuxSystemdUser
        } else {
            Self::WindowsTaskHelper
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MacOsLaunchAgent => "macos-launchagent",
            Self::LinuxSystemdUser => "linux-systemd-user",
            Self::WindowsTaskHelper => "windows-task-scheduler-helper",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServiceOptions {
    pub platform: ServicePlatform,
    pub service_dir: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub no_load: bool,
    pub executable: Option<PathBuf>,
}

impl Default for ServiceOptions {
    fn default() -> Self {
        Self {
            platform: ServicePlatform::current(),
            service_dir: None,
            config_path: None,
            no_load: false,
            executable: None,
        }
    }
}

/// Normalizes `.`, `..`, trailing separators, and Windows ASCII casing before hashing a home path.
fn normalize_path_for_hash(path: &Path) -> String {
    use std::path::Component;
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut text = normalized.to_string_lossy().into_owned();
    while text.len() > 1 && (text.ends_with('/') || text.ends_with('\\')) {
        if cfg!(windows) && text.len() == 3 && text.as_bytes()[1] == b':' {
            break;
        }
        text.pop();
    }
    if cfg!(windows) {
        text.make_ascii_lowercase();
    }
    text
}

/// Deterministic 12-hex-char identifier bound to a specific Horon Network home directory.
#[must_use]
pub fn home_hash(home: &Path) -> String {
    let normalized = normalize_path_for_hash(home);
    let digest = Sha256::digest(normalized.as_bytes());
    hex::encode(digest)[..12].to_owned()
}

/// Deterministic macOS LaunchAgent label (`ai.horon.network.bot.<hash12>`).
#[must_use]
pub fn launchd_label(home: &Path) -> String {
    format!("ai.horon.network.bot.{}", home_hash(home))
}

/// Deterministic Linux `systemd --user` unit name (`horon-network-bot-<hash12>.service`).
#[must_use]
pub fn systemd_unit_name(home: &Path) -> String {
    format!("horon-network-bot-{}.service", home_hash(home))
}

/// Deterministic Windows Scheduled Task name (`HoronNetworkBot-<hash12>`).
#[must_use]
pub fn windows_task_name(home: &Path) -> String {
    format!("HoronNetworkBot-{}", home_hash(home))
}

fn validate_clean_path(path: &Path, label: &str) -> Result<PathBuf> {
    let text = path.to_string_lossy();
    ensure!(
        !text.is_empty() && !text.chars().any(char::is_control),
        "{label} path contains control characters"
    );
    home::normalize_absolute_path(path)
        .with_context(|| format!("invalid {label} path: {}", path.display()))
}

pub(crate) fn validate_install_preflight(home: &Home, opts: &ServiceOptions) -> Result<()> {
    let home_abs = validate_clean_path(&home.0, "home")?;
    if let Some(cfg) = &opts.config_path {
        let _ = validate_clean_path(cfg, "bots config")?;
    }
    let logs_dir = home_abs.join("logs");
    if let Ok(meta) = fs::symlink_metadata(&logs_dir) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            "logs directory must be a real directory, not a symlink: {}",
            logs_dir.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "logs directory must be private (chmod 700): {}",
                logs_dir.display()
            );
        }
    }
    ensure_non_symlink_target(&logs_dir.join("bot-service.stdout.log"))?;
    ensure_non_symlink_target(&logs_dir.join("bot-service.stderr.log"))?;
    let target = manifest_path(home, opts)?;
    if let Some(parent) = target.parent() {
        verify_non_symlink_parent_readonly(parent)?;
    }
    ensure_non_symlink_target(&target)?;
    Ok(())
}

fn ensure_non_symlink_parent(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "service directory must be a real directory, not a symlink: {}",
                dir.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Home::private_dir(dir)?;
            let meta = fs::symlink_metadata(dir)
                .with_context(|| format!("cannot inspect service directory {}", dir.display()))?;
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "service directory must be a real directory, not a symlink: {}",
                dir.display()
            );
            Ok(())
        }
        Err(err) => {
            Err(err).with_context(|| format!("cannot inspect service directory {}", dir.display()))
        }
    }
}

fn verify_non_symlink_parent_readonly(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "service directory must be a real directory, not a symlink: {}",
                dir.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("cannot inspect service directory {}", dir.display()))
        }
    }
}

fn ensure_non_symlink_target(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "service manifest path must be a regular non-symlink file: {}",
                path.display()
            );
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Collects only non-credential runtime environment variables (PATH, custom CA overrides,
/// and credential-free proxy URLs) from `env_pairs` for embedding into OS service manifests.
pub fn filter_safe_service_env<'a, I>(env_pairs: I) -> (BTreeMap<String, String>, Vec<String>)
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut allowed = BTreeMap::new();
    let mut warnings = Vec::new();
    for (key, raw_val) in env_pairs {
        let val = raw_val.trim();
        if val.is_empty() || val.chars().any(char::is_control) {
            continue;
        }
        if SAFE_CA_AND_RUNTIME_ENV.contains(&key) {
            allowed.insert(key.to_owned(), val.to_owned());
            continue;
        }
        if PROXY_ENV_VARS.contains(&key) {
            let probe_target = reqwest::Url::parse("https://proxy-check.invalid")
                .expect("static probe URL must parse");
            let probe_env = horon_network_sdk::net::ProxyEnv {
                http_proxy: None,
                https_proxy: Some(val.to_owned()),
                all_proxy: None,
                no_proxy: None,
            };
            let safe_proxy = val
                .split_once("://")
                .is_some_and(|(_, rest)| !rest.contains('@'))
                && horon_network_sdk::net::resolve_proxy(&probe_target, &probe_env)
                    .ok()
                    .flatten()
                    .is_some_and(|u| u.username().is_empty() && u.password().is_none());
            if !safe_proxy {
                warnings.push(format!(
                    "omitted `{key}` from OS service manifest because it uses an unsupported scheme, path/query/fragment, backslash, port 0, or credentials; keep proxy credentials in private 0600 bot.env instead"
                ));
            } else {
                allowed.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    (allowed, warnings)
}

fn collect_process_service_env() -> (BTreeMap<String, String>, Vec<String>) {
    let owned: Vec<(String, String)> = SAFE_CA_AND_RUNTIME_ENV
        .iter()
        .chain(PROXY_ENV_VARS.iter())
        .filter_map(|&k| std::env::var(k).ok().map(|v| (k.to_owned(), v)))
        .collect();
    let refs: Vec<(&str, &str)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    filter_safe_service_env(refs)
}

fn default_service_dir(home: &Home, platform: ServicePlatform) -> Result<PathBuf> {
    let dir = match platform {
        ServicePlatform::MacOsLaunchAgent => std::env::home_dir()
            .context("cannot resolve user home directory for LaunchAgents")?
            .join("Library")
            .join("LaunchAgents"),
        ServicePlatform::LinuxSystemdUser => {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
                let trimmed = xdg.trim();
                let candidate = Path::new(trimmed);
                if !trimmed.is_empty() && candidate.is_absolute() {
                    return validate_clean_path(
                        &candidate.join("systemd").join("user"),
                        "service directory",
                    );
                }
            }
            std::env::home_dir()
                .context("cannot resolve user home directory for systemd")?
                .join(".config")
                .join("systemd")
                .join("user")
        }
        ServicePlatform::WindowsTaskHelper => home.0.clone(),
    };
    validate_clean_path(&dir, "service directory")
}

pub fn manifest_path(home: &Home, opts: &ServiceOptions) -> Result<PathBuf> {
    let home_abs = validate_clean_path(&home.0, "home")?;
    let dir = match &opts.service_dir {
        Some(d) => validate_clean_path(d, "service directory")?,
        None => default_service_dir(home, opts.platform)?,
    };
    Ok(match opts.platform {
        ServicePlatform::MacOsLaunchAgent => {
            dir.join(format!("{}.plist", launchd_label(&home_abs)))
        }
        ServicePlatform::LinuxSystemdUser => dir.join(systemd_unit_name(&home_abs)),
        ServicePlatform::WindowsTaskHelper => {
            if opts.service_dir.is_some() {
                dir.join(format!("install-bot-task-{}.ps1", home_hash(&home_abs)))
            } else {
                dir.join("install-bot-task.ps1")
            }
        }
    })
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn systemd_exec_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn systemd_env_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn systemd_path_escape(input: &str) -> String {
    input.replace('%', "%%")
}

/// Escapes all five PowerShell single-quote delimiters (`'`, U+2018, U+2019, U+201A, U+201B).
fn powershell_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        match ch {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

/// Quotes one argument for Win32 `CommandLineToArgvW` (used by Windows Task Scheduler `-Argument`).
fn win32_quote_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Renders a macOS LaunchAgent property list for `horon-network bot run`.
pub fn render_launchd_plist(
    home: &Path,
    exe: &Path,
    config_path: Option<&Path>,
    logs_dir: &Path,
    env: &BTreeMap<String, String>,
) -> String {
    let label = launchd_label(home);
    let mut args = vec![
        exe.to_string_lossy().into_owned(),
        "--home".to_owned(),
        home.to_string_lossy().into_owned(),
        "bot".to_owned(),
        "run".to_owned(),
    ];
    if let Some(cfg) = config_path {
        args.push("--config".to_owned());
        args.push(cfg.to_string_lossy().into_owned());
    }
    let args_xml: String = args
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
        .collect();
    let stdout_log = logs_dir.join("bot-service.stdout.log");
    let stderr_log = logs_dir.join("bot-service.stderr.log");

    let env_section = if env.is_empty() {
        String::new()
    } else {
        let entries: String = env
            .iter()
            .map(|(k, v)| {
                format!(
                    "        <key>{}</key>\n        <string>{}</string>\n",
                    xml_escape(k),
                    xml_escape(v)
                )
            })
            .collect();
        format!("    <key>EnvironmentVariables</key>\n    <dict>\n{entries}    </dict>\n")
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>Umask</key>
    <integer>63</integer>
    <key>StandardOutPath</key>
    <string>{stdout}</string>
    <key>StandardErrorPath</key>
    <string>{stderr}</string>
{env_section}</dict>
</plist>
"#,
        label = xml_escape(&label),
        stdout = xml_escape(&stdout_log.to_string_lossy()),
        stderr = xml_escape(&stderr_log.to_string_lossy()),
    )
}

/// Renders a Linux `systemd --user` service unit for `horon-network bot run`.
pub fn render_systemd_unit(
    home: &Path,
    exe: &Path,
    config_path: Option<&Path>,
    logs_dir: &Path,
    env: &BTreeMap<String, String>,
) -> String {
    let mut exec_parts = vec![
        systemd_exec_escape(&exe.to_string_lossy()),
        "--home".to_owned(),
        systemd_exec_escape(&home.to_string_lossy()),
        "bot".to_owned(),
        "run".to_owned(),
    ];
    if let Some(cfg) = config_path {
        exec_parts.push("--config".to_owned());
        exec_parts.push(systemd_exec_escape(&cfg.to_string_lossy()));
    }
    let exec_start = exec_parts.join(" ");
    let stdout_log = logs_dir.join("bot-service.stdout.log");
    let stderr_log = logs_dir.join("bot-service.stderr.log");
    let env_lines: String = env
        .iter()
        .map(|(k, v)| format!("Environment={}\n", systemd_env_escape(&format!("{k}={v}"))))
        .collect();

    format!(
        r#"[Unit]
Description=Horon Network Real-Time Bot Daemon ({hash})
After=default.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
UMask=0077
StandardOutput=append:{stdout}
StandardError=append:{stderr}
{env_lines}
[Install]
WantedBy=default.target
"#,
        hash = home_hash(home),
        stdout = systemd_path_escape(&stdout_log.to_string_lossy()),
        stderr = systemd_path_escape(&stderr_log.to_string_lossy()),
    )
}

/// Renders a Windows PowerShell Task Scheduler helper script (honest manual/user-level scope).
/// Uses UTF-8 BOM + CRLF for Windows PowerShell 5.1 non-ASCII path compatibility, Win32
/// `CommandLineToArgvW` argument quoting, and `ExecutionTimeLimit = 'PT0S'` (no 72h auto-kill).
pub fn render_windows_task_script(home: &Path, exe: &Path, config_path: Option<&Path>) -> String {
    let task_name = windows_task_name(home);
    let mut args = vec![
        "--home".to_owned(),
        win32_quote_arg(&home.to_string_lossy()),
        "bot".to_owned(),
        "run".to_owned(),
    ];
    if let Some(cfg) = config_path {
        args.push("--config".to_owned());
        args.push(win32_quote_arg(&cfg.to_string_lossy()));
    }
    let arg_list = args.join(" ");
    let exe_str = exe.to_string_lossy().into_owned();
    let exe_exec = if exe_str.contains(' ') {
        format!("\"{exe_str}\"")
    } else {
        exe_str
    };
    let body = format!(
        "#Requires -RunAsAdministrator\r\n\
# Horon Network Bot Daemon - Windows Task Scheduler registration helper\r\n\
# Creating an AtLogOn scheduled task requires an elevated Administrator PowerShell.\r\n\
# Pass -TargetUser 'DOMAIN\\user' when elevating under a separate admin account.\r\n\
# Non-admin users can run `horon-network bot run` directly or add a user Startup shortcut.\r\n\
# Secrets stay in private bot.env, never in this script.\r\n\
param(\r\n\
    [string]$TargetUser = $(if ($env:USERDOMAIN) {{ \"$env:USERDOMAIN\\$env:USERNAME\" }} else {{ $env:USERNAME }})\r\n\
)\r\n\
$ErrorActionPreference = 'Stop'\r\n\
$TaskName = {task}\r\n\
$Action = New-ScheduledTaskAction -Execute {exe} -Argument {args}\r\n\
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $TargetUser\r\n\
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)\r\n\
$Settings.ExecutionTimeLimit = 'PT0S'\r\n\
$Principal = New-ScheduledTaskPrincipal -UserId $TargetUser -LogonType Interactive -RunLevel Limited\r\n\
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null\r\n\
Start-ScheduledTask -TaskName $TaskName\r\n\
Write-Host \"Registered and started scheduled task: $TaskName for $TargetUser\"\r\n",
        task = powershell_single_quote(&task_name),
        exe = powershell_single_quote(&exe_exec),
        args = powershell_single_quote(&arg_list),
    );
    format!("\u{feff}{body}")
}

#[cfg(target_os = "macos")]
fn macos_gui_domain() -> Result<String> {
    let output = Command::new("id")
        .arg("-u")
        .output()
        .context("cannot query current uid via `id -u`")?;
    ensure!(output.status.success(), "`id -u` failed");
    let uid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    ensure!(
        !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()),
        "unexpected uid output from `id -u`"
    );
    Ok(format!("gui/{uid}"))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_service_cmd(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot execute `{program}`"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !output.status.success() {
        let detail = if stderr.is_empty() { stdout } else { stderr };
        bail!(
            "`{program} {}` exited with {}: {detail}",
            args.join(" "),
            output.status
        );
    }
    Ok(stdout)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_service_cmd_status(program: &str, args: &[&str]) -> Result<(Option<i32>, String, String)> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot execute `{program}`"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Ok((output.status.code(), stdout, stderr))
}

#[cfg(target_os = "macos")]
fn launchctl_bootout_and_wait(service_ref: &str) -> Result<bool> {
    let (code, stdout, stderr) = run_service_cmd_status("launchctl", &["bootout", service_ref])?;
    match code {
        Some(0) => {
            // `launchctl bootout` returns asynchronously before the running daemon finishes
            // SIGTERM cleanup; wait up to 15s until launchd drops the job and fail closed on
            // timeout so callers never delete the manifest under a still-loaded LaunchAgent.
            for _ in 0..150 {
                if run_service_cmd("launchctl", &["print", service_ref]).is_err() {
                    return Ok(true);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            bail!("timed out waiting for launchd service `{service_ref}` to unload")
        }
        // 3 (ESRCH / no such process) and 113 (Could not find specified service) mean already unloaded.
        Some(3 | 113) => Ok(false),
        other => {
            let detail = if stderr.is_empty() { stdout } else { stderr };
            bail!("`launchctl bootout {service_ref}` failed (exit {other:?}): {detail}")
        }
    }
}

/// Installs the OS background service manifest for `home` and optionally loads/starts it.
pub fn install_service(home: &Home, opts: &ServiceOptions) -> Result<Value> {
    home.prepare()?;
    let home_abs = validate_clean_path(&home.0, "home")?;
    let bin_dir = home_abs.join("bin");
    let bin_dir_safe =
        fs::symlink_metadata(&bin_dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
    let installed_bin = bin_dir.join(format!("horon-network{}", std::env::consts::EXE_SUFFIX));
    let exe_raw = match &opts.executable {
        Some(path) => path.clone(),
        None if bin_dir_safe
            && fs::symlink_metadata(&installed_bin)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) =>
        {
            installed_bin
        }
        None => std::env::current_exe().context("cannot determine horon-network executable")?,
    };
    let exe_abs = validate_clean_path(&exe_raw, "executable")?;
    let config_abs = match &opts.config_path {
        Some(cfg) => Some(validate_clean_path(cfg, "bots config")?),
        None => None,
    };
    let logs_dir = home_abs.join("logs");
    Home::private_dir(&logs_dir)?;
    ensure_non_symlink_target(&logs_dir.join("bot-service.stdout.log"))?;
    ensure_non_symlink_target(&logs_dir.join("bot-service.stderr.log"))?;

    let target = manifest_path(home, opts)?;
    if let Some(parent) = target.parent() {
        ensure_non_symlink_parent(parent)?;
    }
    ensure_non_symlink_target(&target)?;

    let (env, warnings) = collect_process_service_env();
    let content = match opts.platform {
        ServicePlatform::MacOsLaunchAgent => {
            render_launchd_plist(&home_abs, &exe_abs, config_abs.as_deref(), &logs_dir, &env)
        }
        ServicePlatform::LinuxSystemdUser => {
            render_systemd_unit(&home_abs, &exe_abs, config_abs.as_deref(), &logs_dir, &env)
        }
        ServicePlatform::WindowsTaskHelper => {
            render_windows_task_script(&home_abs, &exe_abs, config_abs.as_deref())
        }
    };
    home::save(&target, content.as_bytes(), true)?;

    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_mut))]
    let mut loaded = false;
    let mut notes = Vec::new();
    match opts.platform {
        ServicePlatform::MacOsLaunchAgent => {
            let label = launchd_label(&home_abs);
            if !opts.no_load {
                #[cfg(target_os = "macos")]
                {
                    let domain = macos_gui_domain()?;
                    let target_str = target.to_string_lossy().into_owned();
                    let service_ref = format!("{domain}/{label}");
                    let _ = launchctl_bootout_and_wait(&service_ref);
                    if let Err(err) =
                        run_service_cmd("launchctl", &["bootstrap", &domain, &target_str])
                    {
                        notes.push(format!(
                            "plist written, but launchctl bootstrap failed ({err}); in a logged-in macOS GUI session run: launchctl bootstrap {domain} {target_str}"
                        ));
                    } else {
                        loaded = true;
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    notes.push(
                        "macOS LaunchAgent plist generated on non-macOS host; skipped launchctl"
                            .to_owned(),
                    );
                }
            }
            Ok(json!({
                "installed": true,
                "platform": opts.platform.as_str(),
                "label": label,
                "manifest": target,
                "logs_dir": logs_dir,
                "loaded": loaded,
                "warnings": warnings,
                "notes": notes,
            }))
        }
        ServicePlatform::LinuxSystemdUser => {
            let unit = systemd_unit_name(&home_abs);
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            let mut linger_enabled = false;
            notes.push(
                "For headless or reboot persistence without active login, run: loginctl enable-linger $USER"
                    .to_owned(),
            );
            if !opts.no_load {
                #[cfg(target_os = "linux")]
                {
                    let res = run_service_cmd("systemctl", &["--user", "daemon-reload"])
                        .and_then(|_| run_service_cmd("systemctl", &["--user", "enable", &unit]))
                        .and_then(|_| run_service_cmd("systemctl", &["--user", "restart", &unit]));
                    match res {
                        Ok(_) => {
                            loaded = true;
                            let user = std::env::var("USER").ok().filter(|u| !u.trim().is_empty());
                            let linger_res = match user.as_deref() {
                                Some(u) => run_service_cmd("loginctl", &["enable-linger", u]),
                                None => run_service_cmd("loginctl", &["enable-linger"]),
                            };
                            if linger_res.is_ok() {
                                linger_enabled = true;
                            }
                        }
                        Err(err) => {
                            notes.push(format!(
                                "unit written, but systemctl --user failed ({err}); in a user systemd session run: systemctl --user daemon-reload && systemctl --user enable --now {unit}"
                            ));
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    notes.push(
                        "Linux systemd unit generated on non-Linux host; skipped systemctl"
                            .to_owned(),
                    );
                }
            }
            Ok(json!({
                "installed": true,
                "platform": opts.platform.as_str(),
                "unit": unit,
                "manifest": target,
                "logs_dir": logs_dir,
                "loaded": loaded,
                "linger_enabled": linger_enabled,
                "warnings": warnings,
                "notes": notes,
            }))
        }
        ServicePlatform::WindowsTaskHelper => {
            let task = windows_task_name(&home_abs);
            notes.push(
                "Windows native SCM service registration is not automated; run the generated PowerShell helper from an elevated Administrator PowerShell (pass -TargetUser 'DOMAIN\\user' when elevating under a separate admin account) to register a Limited Interactive AtLogOn task with no execution time limit (PT0S), or run `horon-network bot run` directly / via a user Startup shortcut or NSSM/WinSW."
                    .to_owned(),
            );
            Ok(json!({
                "installed": true,
                "automatic_service_registration": false,
                "platform": opts.platform.as_str(),
                "task_name": task,
                "manifest": target,
                "logs_dir": logs_dir,
                "loaded": false,
                "warnings": warnings,
                "notes": notes,
            }))
        }
    }
}

/// Removes an un-loaded OS service manifest left behind when service activation failed
/// (for example in headless VMs or non-GUI containers before falling back to detached `bot run`).
pub fn remove_unloaded_manifest(home: &Home, opts: &ServiceOptions) {
    if let Ok(target) = manifest_path(home, opts)
        && let Ok(meta) = fs::symlink_metadata(&target)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let _ = fs::remove_file(&target);
    }
}

/// Unloads and removes the managed OS service manifest for `home`. Never deletes keys or data.
pub fn uninstall_service(home: &Home, opts: &ServiceOptions) -> Result<Value> {
    let target = manifest_path(home, opts)?;
    if let Some(parent) = target.parent() {
        verify_non_symlink_parent_readonly(parent)?;
    }
    ensure_non_symlink_target(&target)?;
    let existed = fs::symlink_metadata(&target).is_ok();
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_mut))]
    let mut unloaded = false;
    let mut notes = Vec::new();
    if !opts.no_load {
        match opts.platform {
            ServicePlatform::MacOsLaunchAgent => {
                #[cfg(target_os = "macos")]
                {
                    let domain = macos_gui_domain()?;
                    let service_ref = format!("{domain}/{}", launchd_label(&home.0));
                    match launchctl_bootout_and_wait(&service_ref) {
                        Ok(was_loaded) => {
                            unloaded = was_loaded;
                        }
                        Err(err) => {
                            // Headless/SSH macOS sessions without an Aqua GUI domain return
                            // `launchctl bootout` exit 5/125 even when nothing is loaded; allow
                            // removing the plist only when `launchctl print` also fails AND
                            // `bot-daemon.lock` is confirmed not held.
                            if run_service_cmd("launchctl", &["print", &service_ref]).is_err()
                                && matches!(home.lock_state("bot-daemon.lock"), Ok(false))
                            {
                                notes.push(format!(
                                    "launchctl unload skipped in non-GUI/unloaded session ({err}); bot-daemon.lock is confirmed unlocked"
                                ));
                            } else {
                                return Err(err);
                            }
                        }
                    }
                }
            }
            ServicePlatform::LinuxSystemdUser => {
                #[cfg(target_os = "linux")]
                {
                    let unit = systemd_unit_name(&home.0);
                    match run_service_cmd_status(
                        "systemctl",
                        &["--user", "disable", "--now", &unit],
                    ) {
                        Ok((Some(0), _, _)) => {
                            unloaded = true;
                        }
                        Ok((_, stdout, stderr)) => {
                            let detail = if stderr.is_empty() { stdout } else { stderr };
                            let lower = detail.to_ascii_lowercase();
                            let not_loaded = lower.contains("does not exist")
                                || lower.contains("not found")
                                || lower.contains("not loaded");
                            if !not_loaded {
                                // Try explicit stop before failing closed so we never delete the
                                // unit file while systemd still has an active/activating instance
                                // or when D-Bus is unavailable while bot-daemon.lock is held.
                                let _ =
                                    run_service_cmd_status("systemctl", &["--user", "stop", &unit]);
                                let active_out = match run_service_cmd_status(
                                    "systemctl",
                                    &["--user", "is-active", &unit],
                                ) {
                                    Ok((_, out, _)) => out,
                                    Err(_) => String::new(),
                                };
                                let confirmed_stopped =
                                    matches!(active_out.as_str(), "inactive" | "failed")
                                        || (active_out.is_empty()
                                            && matches!(
                                                home.lock_state("bot-daemon.lock"),
                                                Ok(false)
                                            ));
                                ensure!(
                                    confirmed_stopped,
                                    "cannot confirm systemd unit `{unit}` is stopped (state=`{active_out}`, detail=`{detail}`); keeping manifest at {}",
                                    target.display()
                                );
                            }
                        }
                        Err(err) => {
                            // Minimal containers/VMs without `systemctl` installed can still
                            // uninstall cleanly when `bot-daemon.lock` is confirmed unlocked.
                            ensure!(
                                matches!(home.lock_state("bot-daemon.lock"), Ok(false)),
                                "cannot stop systemd unit `{unit}` ({err}) while bot-daemon.lock is held or unreadable; keeping manifest at {}",
                                target.display()
                            );
                            notes.push(format!(
                                "systemctl unavailable ({err}); bot-daemon.lock is confirmed unlocked, removing unit file"
                            ));
                        }
                    }
                }
            }
            ServicePlatform::WindowsTaskHelper => {
                let task = windows_task_name(&home.0);
                notes.push(format!(
                    "Windows Scheduled Task `{task}` is not unregistered automatically; run in elevated PowerShell: Stop-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false"
                ));
                match home.lock_state("bot-daemon.lock") {
                    Ok(true) => {
                        notes.push(
                            "bot-daemon.lock is currently held; stop the running bot daemon before removing binaries"
                                .to_owned(),
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        notes.push(format!(
                            "cannot inspect bot-daemon.lock ({err:#}); verify the bot daemon is stopped before removing binaries"
                        ));
                    }
                }
            }
        }
    }
    let removed = if existed {
        ensure_non_symlink_target(&target)?;
        fs::remove_file(&target)?;
        true
    } else {
        false
    };
    #[cfg(target_os = "linux")]
    if !opts.no_load && opts.platform == ServicePlatform::LinuxSystemdUser {
        let unit = systemd_unit_name(&home.0);
        let _ = run_service_cmd("systemctl", &["--user", "daemon-reload"]);
        let _ = run_service_cmd("systemctl", &["--user", "reset-failed", &unit]);
    }
    Ok(json!({
        "uninstalled": true,
        "platform": opts.platform.as_str(),
        "manifest": target,
        "removed": removed,
        "unloaded": unloaded,
        "notes": notes,
    }))
}

/// Best-effort cleanup hook invoked by `horon-network uninstall`.
pub fn uninstall_managed_if_present(home: &Home) -> Result<Value> {
    let opts = ServiceOptions::default();
    let target_res = manifest_path(home, &opts);
    let manifest_exists = target_res
        .as_ref()
        .is_ok_and(|p| fs::symlink_metadata(p).is_ok());
    if manifest_exists {
        return uninstall_service(home, &opts);
    }
    // Even if the manifest file was manually deleted, warn or unload if a bot daemon is active;
    // fail closed if `bot-daemon.lock` is a symlink or unreadable.
    let running = home
        .lock_state("bot-daemon.lock")
        .context("cannot inspect bot-daemon.lock during uninstall")?;
    #[cfg(target_os = "macos")]
    if running && let Ok(domain) = macos_gui_domain() {
        let service_ref = format!("{domain}/{}", launchd_label(&home.0));
        if launchctl_bootout_and_wait(&service_ref).unwrap_or(false) {
            return Ok(json!({
                "present": false,
                "removed": false,
                "unloaded": true,
                "running_without_manifest": true,
            }));
        }
    }
    #[cfg(target_os = "linux")]
    if running {
        let unit = systemd_unit_name(&home.0);
        if run_service_cmd("systemctl", &["--user", "stop", &unit]).is_ok() {
            let _ = run_service_cmd("systemctl", &["--user", "daemon-reload"]);
            let _ = run_service_cmd("systemctl", &["--user", "reset-failed", &unit]);
            return Ok(json!({
                "present": false,
                "removed": false,
                "unloaded": true,
                "running_without_manifest": true,
            }));
        }
    }
    Ok(json!({
        "present": false,
        "removed": false,
        "running_without_manifest": running,
    }))
}

/// Checks whether the OS service manager currently has this home's service loaded/active.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn is_service_active(home: &Home, opts: &ServiceOptions) -> bool {
    match opts.platform {
        ServicePlatform::MacOsLaunchAgent => {
            #[cfg(target_os = "macos")]
            {
                macos_gui_domain().is_ok_and(|domain| {
                    let service_ref = format!("{domain}/{}", launchd_label(&home.0));
                    run_service_cmd("launchctl", &["print", &service_ref]).is_ok()
                })
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = home;
                false
            }
        }
        ServicePlatform::LinuxSystemdUser => {
            #[cfg(target_os = "linux")]
            {
                let unit = systemd_unit_name(&home.0);
                run_service_cmd_status("systemctl", &["--user", "is-active", "--quiet", &unit])
                    .is_ok_and(|(code, _, _)| code == Some(0))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = home;
                false
            }
        }
        ServicePlatform::WindowsTaskHelper => false,
    }
}

/// Controls an installed OS service (`start`, `stop`, or `restart`).
pub fn control_service(home: &Home, opts: &ServiceOptions, action: &str) -> Result<Value> {
    let target = manifest_path(home, opts)?;
    if let Some(parent) = target.parent() {
        verify_non_symlink_parent_readonly(parent)?;
    }
    let meta = fs::symlink_metadata(&target).with_context(|| {
        format!(
            "bot service is not installed at {}; run `horon-network bot install` first",
            target.display()
        )
    })?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "service manifest path must be a regular non-symlink file: {}",
        target.display()
    );
    if opts.no_load {
        return Ok(json!({
            "action": action,
            "platform": opts.platform.as_str(),
            "manifest": target,
            "executed": false,
            "reason": "--no-load specified",
        }));
    }
    match opts.platform {
        ServicePlatform::MacOsLaunchAgent => {
            #[cfg(target_os = "macos")]
            {
                let domain = macos_gui_domain()?;
                let label = launchd_label(&home.0);
                let service_ref = format!("{domain}/{label}");
                let target_str = target.to_string_lossy().into_owned();
                match action {
                    "start" => {
                        if run_service_cmd("launchctl", &["kickstart", &service_ref]).is_err() {
                            run_service_cmd("launchctl", &["bootstrap", &domain, &target_str])?;
                        }
                    }
                    "stop" => {
                        launchctl_bootout_and_wait(&service_ref)?;
                    }
                    "restart" => {
                        // Always bootout + bootstrap so edits to the plist on disk are reloaded.
                        launchctl_bootout_and_wait(&service_ref)?;
                        run_service_cmd("launchctl", &["bootstrap", &domain, &target_str])?;
                    }
                    other => bail!("unsupported service action `{other}`"),
                }
                Ok(json!({
                    "action": action,
                    "platform": opts.platform.as_str(),
                    "label": label,
                    "executed": true,
                }))
            }
            #[cfg(not(target_os = "macos"))]
            bail!("launchctl control is only available on macOS")
        }
        ServicePlatform::LinuxSystemdUser => {
            #[cfg(target_os = "linux")]
            {
                let unit = systemd_unit_name(&home.0);
                ensure!(
                    matches!(action, "start" | "stop" | "restart"),
                    "unsupported service action `{action}`"
                );
                if matches!(action, "start" | "restart") {
                    // Reload unit files first so units written with `--no-load` / `--no-start`
                    // or updated configs are visible to `systemd --user`.
                    run_service_cmd("systemctl", &["--user", "daemon-reload"])?;
                }
                run_service_cmd("systemctl", &["--user", action, &unit])?;
                Ok(json!({
                    "action": action,
                    "platform": opts.platform.as_str(),
                    "unit": unit,
                    "executed": true,
                }))
            }
            #[cfg(not(target_os = "linux"))]
            bail!("systemctl --user control is only available on Linux")
        }
        ServicePlatform::WindowsTaskHelper => {
            bail!(
                "automatic service control is not supported on Windows; manage Scheduled Task `{}` via Task Scheduler or run `horon-network bot run` directly",
                windows_task_name(&home.0)
            )
        }
    }
}

/// Reports whether a managed service manifest exists for `home`.
pub fn service_info(home: &Home, opts: &ServiceOptions) -> Value {
    let manifest = manifest_path(home, opts).ok();
    let installed = manifest
        .as_ref()
        .is_some_and(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()));
    json!({
        "platform": opts.platform.as_str(),
        "label": launchd_label(&home.0),
        "unit": systemd_unit_name(&home.0),
        "task_name": windows_task_name(&home.0),
        "manifest": manifest,
        "installed": installed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_private_macos_plist_linux_unit_and_windows_helper_without_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("client-home");
        let service_dir = tmp.path().join("services");
        let home = Home(home_dir.clone());
        let exe = tmp.path().join("horon-network");
        fs::write(&exe, b"bin").unwrap();

        // Proxy env filter keeps credential-free proxies & custom CA, strips userinfo `@` creds,
        // path tokens, backslashes, triple slashes, and port 0 (matching sdk `parse_proxy_url`).
        let (safe_env, warnings) = filter_safe_service_env([
            ("PATH", "/usr/local/bin:/usr/bin"),
            ("SSL_CERT_FILE", "/etc/ssl/custom-ca.pem"),
            ("HTTPS_PROXY", "http://user:s3cr3t@proxy.corp:8080"),
            ("HTTP_PROXY", "http://127.0.0.1:8888"),
            ("ALL_PROXY", "http://proxy.corp:8080/secret-token"),
            ("all_proxy", r"http://proxy.corp:8080\secret-token"),
            ("https_proxy", "http://proxy.corp:0"),
            ("http_proxy", "http:///proxy.corp:8080"),
            ("XAI_API_KEY", "xai-never-in-plist"),
            ("ANTHROPIC_API_KEY", "ant-never-in-plist"),
        ]);
        assert_eq!(
            safe_env.get("SSL_CERT_FILE").map(String::as_str),
            Some("/etc/ssl/custom-ca.pem")
        );
        assert_eq!(
            safe_env.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:8888")
        );
        assert!(!safe_env.contains_key("HTTPS_PROXY"));
        assert!(!safe_env.contains_key("ALL_PROXY"));
        assert!(!safe_env.contains_key("all_proxy"));
        assert!(!safe_env.contains_key("https_proxy"));
        assert!(!safe_env.contains_key("http_proxy"));
        assert!(!safe_env.contains_key("XAI_API_KEY"));
        assert!(!safe_env.contains_key("ANTHROPIC_API_KEY"));
        assert_eq!(warnings.len(), 5);
        assert!(warnings[0].contains("HTTPS_PROXY"));

        // macOS LaunchAgent plist generation in isolated service_dir.
        let mac_opts = ServiceOptions {
            platform: ServicePlatform::MacOsLaunchAgent,
            service_dir: Some(service_dir.clone()),
            config_path: None,
            no_load: true,
            executable: Some(exe.clone()),
        };
        let installed = install_service(&home, &mac_opts).unwrap();
        assert_eq!(installed["installed"], true);
        let plist_path = PathBuf::from(installed["manifest"].as_str().unwrap());
        let plist = fs::read_to_string(&plist_path).unwrap();
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<key>ThrottleInterval</key>"));
        assert!(plist.contains("bot-service.stdout.log"));
        assert!(plist.contains(&launchd_label(&home_dir)));
        assert!(home_dir.join("logs").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&plist_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Linux systemd --user unit generation in isolated service_dir.
        let linux_opts = ServiceOptions {
            platform: ServicePlatform::LinuxSystemdUser,
            service_dir: Some(service_dir.clone()),
            config_path: None,
            no_load: true,
            executable: Some(exe.clone()),
        };
        let linux_installed = install_service(&home, &linux_opts).unwrap();
        let unit_path = PathBuf::from(linux_installed["manifest"].as_str().unwrap());
        let unit = fs::read_to_string(&unit_path).unwrap();
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("UMask=0077"));
        assert!(
            linux_installed["notes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n.as_str().unwrap_or("").contains("enable-linger"))
        );

        // Windows helper script generation.
        let win_opts = ServiceOptions {
            platform: ServicePlatform::WindowsTaskHelper,
            service_dir: Some(service_dir.clone()),
            config_path: None,
            no_load: true,
            executable: Some(exe),
        };
        let win_installed = install_service(&home, &win_opts).unwrap();
        assert_eq!(win_installed["automatic_service_registration"], false);
        let ps1 = fs::read_to_string(win_installed["manifest"].as_str().unwrap()).unwrap();
        assert!(ps1.contains("Register-ScheduledTask"));

        // Uninstall removes manifest cleanly without touching home data.
        let removed = uninstall_service(&home, &mac_opts).unwrap();
        assert_eq!(removed["removed"], true);
        assert!(!plist_path.exists());
    }

    #[test]
    fn rejects_control_characters_and_symlink_service_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let home = Home(tmp.path().join("home"));
        let bad_opts = ServiceOptions {
            platform: ServicePlatform::LinuxSystemdUser,
            service_dir: Some(PathBuf::from("/tmp/bad\npath")),
            config_path: None,
            no_load: true,
            executable: Some(tmp.path().join("bin")),
        };
        assert!(
            install_service(&home, &bad_opts)
                .unwrap_err()
                .to_string()
                .contains("control characters")
        );

        #[cfg(unix)]
        {
            let svc_dir = tmp.path().join("svc");
            fs::create_dir_all(&svc_dir).unwrap();
            let decoy = tmp.path().join("decoy.txt");
            fs::write(&decoy, b"keep").unwrap();
            let link_path = svc_dir.join(systemd_unit_name(&home.0));
            std::os::unix::fs::symlink(&decoy, &link_path).unwrap();
            let symlink_opts = ServiceOptions {
                platform: ServicePlatform::LinuxSystemdUser,
                service_dir: Some(svc_dir),
                config_path: None,
                no_load: true,
                executable: Some(tmp.path().join("bin")),
            };
            assert!(
                install_service(&home, &symlink_opts)
                    .unwrap_err()
                    .to_string()
                    .contains("non-symlink")
            );
            assert!(
                uninstall_service(&home, &symlink_opts)
                    .unwrap_err()
                    .to_string()
                    .contains("non-symlink")
            );
            assert!(
                control_service(&home, &symlink_opts, "start")
                    .unwrap_err()
                    .to_string()
                    .contains("non-symlink")
            );
            assert!(decoy.exists());

            // Symlink service directory itself must also be rejected on uninstall.
            let real_dir = tmp.path().join("real-svc");
            fs::create_dir_all(&real_dir).unwrap();
            let dir_link = tmp.path().join("link-svc");
            std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
            let link_dir_opts = ServiceOptions {
                platform: ServicePlatform::LinuxSystemdUser,
                service_dir: Some(dir_link),
                config_path: None,
                no_load: true,
                executable: Some(tmp.path().join("bin")),
            };
            assert!(
                uninstall_service(&home, &link_dir_opts)
                    .unwrap_err()
                    .to_string()
                    .contains("not a symlink")
            );
        }

        // Systemd StandardOutput/StandardError paths escape `%` specifiers as `%%`.
        let pct_home = tmp.path().join("home%100");
        let unit = render_systemd_unit(
            &pct_home,
            &tmp.path().join("horon-network"),
            None,
            &pct_home.join("logs"),
            &BTreeMap::new(),
        );
        assert!(unit.contains("StandardOutput=append:") && unit.contains("home%%100"));
        assert!(unit.contains("StandardError=append:") && unit.contains("home%%100"));
    }

    #[test]
    fn round2_service_escaping_normalization_readonly_control_and_windows_hardening() {
        let tmp = tempfile::tempdir().unwrap();

        // R2B-3: systemd ExecStart escapes `$` as `$$` while Environment keeps `$` literal.
        let dollar_home = tmp.path().join("dir$prod");
        let mut env = BTreeMap::new();
        env.insert("HTTP_PROXY".into(), "http://127.0.0.1:8080/$x".into());
        let unit = render_systemd_unit(
            &dollar_home,
            &tmp.path().join("horon-network"),
            None,
            &dollar_home.join("logs"),
            &env,
        );
        assert!(
            unit.contains("dir$$prod"),
            "ExecStart must escape $: {unit}"
        );
        assert!(
            unit.contains("Environment=\"HTTP_PROXY=http://127.0.0.1:8080/$x\""),
            "Environment must not double $: {unit}"
        );

        // R2B-1 & R2B-6: Windows helper uses UTF-8 BOM + CRLF, escapes Unicode smart quotes,
        // quotes trailing backslashes per Win32 CommandLineToArgvW, and sets PT0S unlimited runtime.
        let ps1 = render_windows_task_script(
            Path::new(r"C:\Users\O’Brien\horon\"),
            Path::new(r"C:\Program Files\horon-network\horon-network.exe"),
            Some(Path::new(r"C:\Users\한글\bots.json")),
        );
        assert!(ps1.starts_with('\u{feff}'));
        assert!(ps1.contains("\r\n"));
        assert!(
            ps1.contains("O’’Brien"),
            "Unicode right single quote must be doubled: {ps1}"
        );
        assert!(
            ps1.contains(r#"--home "C:\Users\O’’Brien\horon\\""#),
            "trailing backslash must be doubled before closing quote: {ps1}"
        );
        assert!(ps1.contains("$Settings.ExecutionTimeLimit = 'PT0S'"));

        // R2B-10: home_hash normalizes `..` and trailing slashes, control_service does not create
        // missing service dirs, and shared --service-dir scopes Windows helper filename by hash.
        let a = tmp.path().join("norm");
        let b = tmp.path().join("sub").join("..").join("norm");
        assert_eq!(home_hash(&a), home_hash(&b));

        let nonexistent_svc = tmp.path().join("never-created-svc");
        let ctrl_opts = ServiceOptions {
            platform: ServicePlatform::LinuxSystemdUser,
            service_dir: Some(nonexistent_svc.clone()),
            config_path: None,
            no_load: true,
            executable: None,
        };
        assert!(control_service(&Home(a.clone()), &ctrl_opts, "start").is_err());
        assert!(
            !nonexistent_svc.exists(),
            "control_service must not create missing service_dir on failure"
        );

        let win_shared = ServiceOptions {
            platform: ServicePlatform::WindowsTaskHelper,
            service_dir: Some(tmp.path().join("shared")),
            config_path: None,
            no_load: true,
            executable: None,
        };
        let win_path = manifest_path(&Home(a.clone()), &win_shared).unwrap();
        assert!(
            win_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .contains(&home_hash(&a))
        );

        // R2B-2: install_service prefers `<home>/bin/horon-network` when executable is None.
        let home_with_bin = Home(tmp.path().join("with-bin"));
        home_with_bin.prepare().unwrap();
        let bin_dir = home_with_bin.0.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let installed_bin = bin_dir.join(format!("horon-network{}", std::env::consts::EXE_SUFFIX));
        fs::write(&installed_bin, b"fake").unwrap();
        let auto_opts = ServiceOptions {
            platform: ServicePlatform::LinuxSystemdUser,
            service_dir: Some(tmp.path().join("auto-svc")),
            config_path: None,
            no_load: true,
            executable: None,
        };
        let out = install_service(&home_with_bin, &auto_opts).unwrap();
        let rendered = fs::read_to_string(out["manifest"].as_str().unwrap()).unwrap();
        let expected_bin = installed_bin.to_string_lossy().replace('\\', "\\\\");
        assert!(
            rendered.contains(&expected_bin),
            "service manifest should prefer <home>/bin/horon-network: {rendered}"
        );

        // R6A-4, R6A-5, R6A-6, R6A-9: macOS Umask 0077, systemd user After=default.target (no
        // system-only network-online.target), Windows elevation/TargetUser/quoted Execute,
        // `..` path normalization, and refusal of symlinked service stdout log.
        let plist = render_launchd_plist(
            &home_with_bin.0,
            &installed_bin,
            None,
            &home_with_bin.0.join("logs"),
            &BTreeMap::new(),
        );
        assert!(plist.contains("<key>Umask</key>\n    <integer>63</integer>"));
        assert!(unit.contains("After=default.target"));
        assert!(!unit.contains("network-online.target"));
        assert!(ps1.contains("#Requires -RunAsAdministrator"));
        assert!(ps1.contains("$TargetUser"));
        assert!(ps1.contains(
            "$Principal = New-ScheduledTaskPrincipal -UserId $TargetUser -LogonType Interactive -RunLevel Limited"
        ));
        assert!(ps1.contains("-Principal $Principal"));
        assert!(ps1.contains(r#"-Execute '"C:\Program Files\horon-network\horon-network.exe"'"#));

        let dotdot_home = Home(tmp.path().join("sub").join("..").join("with-bin"));
        let dotdot_out = install_service(&dotdot_home, &auto_opts).unwrap();
        let dotdot_unit = fs::read_to_string(dotdot_out["manifest"].as_str().unwrap()).unwrap();
        assert!(
            !dotdot_unit.contains(".."),
            "systemd unit must normalize `..` segments: {dotdot_unit}"
        );

        #[cfg(unix)]
        {
            let target_file = tmp.path().join("evil-target.log");
            fs::write(&target_file, b"").unwrap();
            let logs_dir = home_with_bin.0.join("logs");
            fs::create_dir_all(&logs_dir).unwrap();
            std::os::unix::fs::symlink(&target_file, logs_dir.join("bot-service.stdout.log"))
                .unwrap();
            assert!(
                install_service(&home_with_bin, &auto_opts).is_err(),
                "install_service must reject symlinked bot-service.stdout.log"
            );
        }
    }
}
