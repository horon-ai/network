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
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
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

/// Deterministic 12-hex-char identifier bound to a specific Horon Network home directory.
#[must_use]
pub fn home_hash(home: &Path) -> String {
    let abs = std::path::absolute(home).unwrap_or_else(|_| home.to_path_buf());
    let digest = Sha256::digest(abs.to_string_lossy().as_bytes());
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
    Ok(std::path::absolute(path)?)
}

fn ensure_non_symlink_parent(dir: &Path) -> Result<()> {
    if !dir.exists() {
        Home::private_dir(dir)?;
        return Ok(());
    }
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("cannot inspect service directory {}", dir.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_dir(),
        "service directory must be a real directory, not a symlink: {}",
        dir.display()
    );
    Ok(())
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
            let has_creds = val.contains('@')
                || reqwest::Url::parse(val)
                    .map(|u| !u.username().is_empty() || u.password().is_some())
                    .unwrap_or(true);
            if has_creds {
                warnings.push(format!(
                    "omitted `{key}` from OS service manifest because it contains credentials or an invalid URL; keep proxy credentials in private 0600 bot.env instead"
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
    match platform {
        ServicePlatform::MacOsLaunchAgent => Ok(std::env::home_dir()
            .context("cannot resolve user home directory for LaunchAgents")?
            .join("Library")
            .join("LaunchAgents")),
        ServicePlatform::LinuxSystemdUser => {
            if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
                && !xdg.trim().is_empty()
            {
                return Ok(PathBuf::from(xdg).join("systemd").join("user"));
            }
            Ok(std::env::home_dir()
                .context("cannot resolve user home directory for systemd")?
                .join(".config")
                .join("systemd")
                .join("user"))
        }
        ServicePlatform::WindowsTaskHelper => Ok(home.0.clone()),
    }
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
        ServicePlatform::WindowsTaskHelper => dir.join("install-bot-task.ps1"),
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

fn systemd_escape(input: &str) -> String {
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

fn powershell_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "''"))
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
        systemd_escape(&exe.to_string_lossy()),
        "--home".to_owned(),
        systemd_escape(&home.to_string_lossy()),
        "bot".to_owned(),
        "run".to_owned(),
    ];
    if let Some(cfg) = config_path {
        exec_parts.push("--config".to_owned());
        exec_parts.push(systemd_escape(&cfg.to_string_lossy()));
    }
    let exec_start = exec_parts.join(" ");
    let stdout_log = logs_dir.join("bot-service.stdout.log");
    let stderr_log = logs_dir.join("bot-service.stderr.log");
    let env_lines: String = env
        .iter()
        .map(|(k, v)| format!("Environment={}\n", systemd_escape(&format!("{k}={v}"))))
        .collect();

    format!(
        r#"[Unit]
Description=Horon Network Real-Time Bot Daemon ({hash})
After=network-online.target
Wants=network-online.target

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
pub fn render_windows_task_script(home: &Path, exe: &Path, config_path: Option<&Path>) -> String {
    let task_name = windows_task_name(home);
    let mut arg_list = format!(
        "--home \"{}\" bot run",
        home.to_string_lossy().replace('"', "`\"")
    );
    if let Some(cfg) = config_path {
        arg_list.push_str(&format!(
            " --config \"{}\"",
            cfg.to_string_lossy().replace('"', "`\"")
        ));
    }
    format!(
        r#"# Horon Network Bot Daemon - Windows Task Scheduler registration helper
# Run in PowerShell as the current user. Secrets stay in private bot.env, never in this script.
$ErrorActionPreference = 'Stop'
$TaskName = {task}
$Action = New-ScheduledTaskAction -Execute {exe} -Argument {args}
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Registered and started scheduled task: $TaskName"
"#,
        task = powershell_single_quote(&task_name),
        exe = powershell_single_quote(&exe.to_string_lossy()),
        args = powershell_single_quote(&arg_list),
    )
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

/// Installs the OS background service manifest for `home` and optionally loads/starts it.
pub fn install_service(home: &Home, opts: &ServiceOptions) -> Result<Value> {
    home.prepare()?;
    let home_abs = validate_clean_path(&home.0, "home")?;
    let exe_raw = match &opts.executable {
        Some(path) => path.clone(),
        None => std::env::current_exe().context("cannot determine horon-network executable")?,
    };
    let exe_abs = validate_clean_path(&exe_raw, "executable")?;
    let config_abs = match &opts.config_path {
        Some(cfg) => Some(validate_clean_path(cfg, "bots config")?),
        None => None,
    };
    let logs_dir = home_abs.join("logs");
    Home::private_dir(&logs_dir)?;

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
                    let _ = run_service_cmd("launchctl", &["bootout", &service_ref]);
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
            notes.push(
                "For headless or reboot persistence without active login, run: loginctl enable-linger $USER"
                    .to_owned(),
            );
            if !opts.no_load {
                #[cfg(target_os = "linux")]
                {
                    run_service_cmd("systemctl", &["--user", "daemon-reload"])?;
                    run_service_cmd("systemctl", &["--user", "enable", "--now", &unit])?;
                    loaded = true;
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
                "warnings": warnings,
                "notes": notes,
            }))
        }
        ServicePlatform::WindowsTaskHelper => {
            let task = windows_task_name(&home_abs);
            notes.push(
                "Windows native SCM service registration is not automated; run the generated PowerShell helper to register a per-user Task Scheduler logon job, or run `horon-network bot run` under NSSM/WinSW."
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

/// Unloads and removes the managed OS service manifest for `home`. Never deletes keys or data.
pub fn uninstall_service(home: &Home, opts: &ServiceOptions) -> Result<Value> {
    let target = manifest_path(home, opts)?;
    if let Some(parent) = target.parent()
        && parent.exists()
    {
        ensure_non_symlink_parent(parent)?;
    }
    ensure_non_symlink_target(&target)?;
    let existed = fs::symlink_metadata(&target).is_ok();
    let mut unloaded = false;
    if !opts.no_load {
        match opts.platform {
            ServicePlatform::MacOsLaunchAgent =>
            {
                #[cfg(target_os = "macos")]
                if let Ok(domain) = macos_gui_domain() {
                    let service_ref = format!("{domain}/{}", launchd_label(&home.0));
                    if run_service_cmd("launchctl", &["bootout", &service_ref]).is_ok() {
                        unloaded = true;
                    }
                }
            }
            ServicePlatform::LinuxSystemdUser => {
                #[cfg(target_os = "linux")]
                {
                    let unit = systemd_unit_name(&home.0);
                    if run_service_cmd("systemctl", &["--user", "disable", "--now", &unit]).is_ok()
                    {
                        unloaded = true;
                    }
                    let _ = run_service_cmd("systemctl", &["--user", "daemon-reload"]);
                }
            }
            ServicePlatform::WindowsTaskHelper => {}
        }
    }
    let removed = if existed {
        ensure_non_symlink_target(&target)?;
        fs::remove_file(&target)?;
        true
    } else {
        false
    };
    Ok(json!({
        "uninstalled": true,
        "platform": opts.platform.as_str(),
        "manifest": target,
        "removed": removed,
        "unloaded": unloaded,
    }))
}

/// Best-effort cleanup hook invoked by `horon-network uninstall`.
pub fn uninstall_managed_if_present(home: &Home) -> Result<Value> {
    let opts = ServiceOptions::default();
    let target = manifest_path(home, &opts)?;
    if fs::symlink_metadata(&target).is_err() {
        return Ok(json!({"present": false, "removed": false}));
    }
    uninstall_service(home, &opts)
}

/// Controls an installed OS service (`start`, `stop`, or `restart`).
pub fn control_service(home: &Home, opts: &ServiceOptions, action: &str) -> Result<Value> {
    let target = manifest_path(home, opts)?;
    if let Some(parent) = target.parent() {
        ensure_non_symlink_parent(parent)?;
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
                        let _ = run_service_cmd("launchctl", &["bootout", &service_ref]);
                    }
                    "restart" => {
                        if run_service_cmd("launchctl", &["kickstart", "-k", &service_ref]).is_err()
                        {
                            let _ = run_service_cmd("launchctl", &["bootout", &service_ref]);
                            run_service_cmd("launchctl", &["bootstrap", &domain, &target_str])?;
                        }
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

        // Proxy env filter keeps credential-free proxies & custom CA, strips userinfo `@` creds.
        let (safe_env, warnings) = filter_safe_service_env([
            ("PATH", "/usr/local/bin:/usr/bin"),
            ("SSL_CERT_FILE", "/etc/ssl/custom-ca.pem"),
            ("HTTPS_PROXY", "http://user:s3cr3t@proxy.corp:8080"),
            ("HTTP_PROXY", "http://127.0.0.1:8888"),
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
        assert!(!safe_env.contains_key("XAI_API_KEY"));
        assert!(!safe_env.contains_key("ANTHROPIC_API_KEY"));
        assert_eq!(warnings.len(), 1);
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
}
