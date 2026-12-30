//! Offline setup for Horon Network: install the binary, wire MCP clients, update, and roll back.
//!
//! Everything is written below the supplied `home`. No user-level client configuration is read or
//! changed, `PATH` is not edited, nothing is downloaded, and no supplied file is executed. The
//! caller owns the network configuration, keys, agent accounts, and the daemon lifecycle.
//!
//! # Opt-in client wiring
//!
//! Each client has a launcher, `home/bin/horon-network-<id>` (`.cmd` on Windows), which starts the
//! client with the MCP server `horon-network` added and forwards its own arguments. Starting the
//! client directly is unaffected. Every server entry runs
//! `home/bin/horon-network --home <home> --as <id> mcp`.
//!
//! | id | client | how the launcher wires it | managed config |
//! |----|--------|---------------------------|----------------|
//! | `omp` | `omp` | `--plugin-dir home/hosts/omp` | `hosts/omp/.mcp.json`, `hosts/omp/.claude-plugin/plugin.json` |
//! | `horon` | `horon-agent` | `HORON_HOME=home/hosts/horon` | `hosts/horon/mcp.json` |
//! | `claude` | `claude` | `--mcp-config=home/hosts/claude/mcp.json` | `hosts/claude/mcp.json` |
//! | `codex` | `codex` | `-c mcp_servers.horon-network.*` overrides | none (launcher only) |
//! | `omo` | `oh-my-opencode` | `OPENCODE_CONFIG` | `hosts/omo/opencode.json` |
//!
//! The `horon` launcher uses an isolated client directory with separate sign-in, settings and
//! sessions. Other launchers keep the user's own client state. The
//! client programs are resolved from `PATH` when a launcher runs.
//!
//! # Ownership and rollback
//!
//! `home/setup/manifest.json` records what setup wrote. A file, or an MCP entry inside a client
//! config, is replaced or removed only while it still matches that record; anything edited by
//! someone else is left in place and listed under `preserved`. Other servers added to a managed
//! config are kept. Files are replaced atomically (Windows moves a running executable aside first).
//! Concurrent calls are serialized through `home/setup.lock`, which stays after [`uninstall`].

#![forbid(unsafe_code)]

pub mod manifest;

pub use manifest::{
    ArtifactEntry, CURRENT_PROTOCOL_MAX, CURRENT_PROTOCOL_MIN, CURRENT_SCHEMA_VERSION,
    ProtocolRange, ReleaseManifest, SignedReleaseManifest, UpdatePolicy, UpgradeAuditEvent,
    UpgradeEligibility, UpgradeRecord, UpgradeState, append_upgrade_audit, current_target,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process,
};
use tempfile::NamedTempFile;

const SERVER: &str = "horon-network";
const MANIFEST: &str = "setup/manifest.json";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
struct Manifest {
    endpoint: String,
    /// Keyed by `/`-separated path relative to the home.
    files: BTreeMap<String, Record>,
}

/// What setup owns at one path. `prior` covers a run interrupted between saving the manifest and
/// replacing the file.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Record {
    File {
        sha256: String,
        prior: Option<String>,
    },
    Entry {
        value: Value,
        prior: Option<Value>,
        created: bool,
    },
}

impl Manifest {
    fn owns_file(&self, relative: &str, digest: &str) -> bool {
        matches!(self.files.get(relative), Some(Record::File { sha256, prior })
            if sha256 == digest || prior.as_deref() == Some(digest))
    }

    fn record_file(&mut self, relative: &str, sha256: &str, current: Option<String>) {
        let record = Record::File {
            sha256: sha256.to_owned(),
            prior: current.filter(|current| current != sha256),
        };
        self.files.insert(relative.to_owned(), record);
    }
}

struct Host {
    id: &'static str,
    program: &'static str,
    args: Vec<String>,
    env: Option<(&'static str, String)>,
    /// JSON MCP config, relative to the home.
    config: Option<&'static str>,
    /// Additional file the client needs, as (relative path, content).
    extra: Option<(&'static str, String)>,
}

struct Pending {
    path: PathBuf,
    bytes: Vec<u8>,
    mode: Option<u32>,
}

/// Installs `executable` as `home/bin/horon-network[.exe]` and writes the client wiring described
/// in the [crate documentation](crate). Safe to repeat.
///
/// `endpoint` is recorded for diagnostics only and must not carry credentials, a query, or a
/// fragment. The returned JSON lists each client's launcher, invocation, and status (`ready` or
/// `preserved`), the preserved paths, and a `path_hint` for adding the launchers to `PATH`.
///
/// # Errors
///
/// Fails without replacing anything if `home/bin` already holds a different binary that setup did
/// not install, a managed directory is a symlink, or an input is invalid.
pub fn install(home: &Path, executable: &Path, endpoint: &str) -> Result<Value> {
    check_endpoint(endpoint)?;
    let (home, home_text) = absolute_home(home)?;
    create_private_dir(&home)?;
    let _lock = lock(&home)?;
    let mut manifest = load_manifest(&home)?.unwrap_or_default();

    let binary = binary_name("bin/horon-network");
    let binary_path = managed(&home, &binary)?;
    let (staged, sha256) = stage(&binary_path, executable)?;
    let current = digest(&binary_path)?;
    if let Some(current) = &current {
        ensure!(
            *current == sha256 || manifest.owns_file(&binary, current),
            "{} exists and was not installed by setup; move it aside and retry",
            binary_path.display()
        );
    }
    let replace_binary = current.as_deref() != Some(sha256.as_str());
    manifest.record_file(&binary, &sha256, current);

    let binary_text = text(&binary_path);
    let mut pending = Vec::new();
    let mut preserved = Vec::new();
    let mut report = Map::new();
    for host in hosts(&home, &home_text, &binary_text)? {
        let mut ready = true;
        let server = json!({
            "command": binary_text,
            "args": ["--home", home_text, "--as", host.id, "mcp"],
        });

        let launcher = if cfg!(windows) {
            format!("bin/horon-network-{}.cmd", host.id)
        } else {
            format!("bin/horon-network-{}", host.id)
        };
        let launcher_path = managed(&home, &launcher)?;
        let mut files = vec![(launcher, script(&host), Some(0o755))];
        if let Some((relative, content)) = &host.extra {
            files.push(((*relative).to_owned(), content.clone(), None));
        }
        for (relative, content, mode) in files {
            let path = managed(&home, &relative)?;
            let wanted = hex(&Sha256::digest(content.as_bytes()));
            let current = digest(&path)?;
            if let Some(current) = &current
                && *current != wanted
                && !manifest.owns_file(&relative, current)
            {
                preserved.push(text(&path));
                ready = false;
                continue;
            }
            if current.as_deref() != Some(wanted.as_str()) {
                pending.push(Pending {
                    path,
                    bytes: content.into_bytes(),
                    mode,
                });
            }
            manifest.record_file(&relative, &wanted, current);
        }

        let mut config = Value::Null;
        if let Some(relative) = host.config {
            let path = managed(&home, relative)?;
            let path_text = text(&path);
            config = Value::String(path_text.clone());
            if !plan_entry(&mut manifest, relative, path, &server, &mut pending)? {
                preserved.push(path_text);
                ready = false;
            }
        }

        let env: Map<String, Value> = host
            .env
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Value::String(value.clone())))
            .collect();
        report.insert(
            host.id.to_owned(),
            json!({
                "status": if ready { "ready" } else { "preserved" },
                "launcher": text(&launcher_path),
                "program": host.program,
                "args": host.args,
                "env": env,
                "config": config,
                "mcp": server,
            }),
        );
    }

    endpoint.clone_into(&mut manifest.endpoint);
    save_manifest(&home, &manifest)?;
    if replace_binary {
        commit(staged, &binary_path)?;
    } else {
        set_mode(&binary_path, 0o755)?;
    }
    for file in pending {
        write_atomic(&file.path, &file.bytes, file.mode)?;
    }

    let bin = text(&home.join("bin"));
    let path_hint = if cfg!(windows) {
        format!("$env:Path = '{};' + $env:Path", bin.replace('\'', "''"))
    } else {
        format!("export PATH={}:\"$PATH\"", sh_quote(&bin))
    };
    Ok(json!({
        "home": home_text,
        "binary": binary_text,
        "sha256": sha256,
        "endpoint": endpoint,
        "hosts": report,
        "preserved": preserved,
        "path_entry": bin,
        "path_hint": path_hint,
    }))
}

/// Removes what setup still owns and keeps everything else, including the caller's configuration,
/// keys, client state, and edited files. Does nothing when there is no setup.
///
/// The returned JSON has `removed` and `preserved` paths, plus `pending_removal` for Windows
/// executables that were in use and could only be renamed.
///
/// # Errors
///
/// Fails on an unreadable manifest or a file system error; repeating the call resumes removal.
pub fn uninstall(home: &Path) -> Result<Value> {
    let (home, home_text) = absolute_home(home)?;
    let mut removed = Vec::new();
    let mut preserved = Vec::new();
    let mut pending_removal = Vec::new();
    let manifest_path = managed(&home, MANIFEST)?;
    if manifest_path.is_file() {
        let _lock = lock(&home)?;
        let manifest = load_manifest(&home)?.unwrap_or_default();
        let mut directories = BTreeSet::from([home.join("setup")]);
        for (relative, record) in &manifest.files {
            let Ok(path) = managed(&home, relative) else {
                preserved.push(relative.clone());
                continue;
            };
            directories.extend(
                path.ancestors()
                    .skip(1)
                    .take_while(|directory| *directory != home)
                    .map(Path::to_path_buf),
            );
            match record {
                Record::File { .. } => match digest(&path)? {
                    None => {}
                    Some(current) if manifest.owns_file(relative, &current) => {
                        match remove(&path)? {
                            None => removed.push(text(&path)),
                            Some(aside) => pending_removal.push(text(&aside)),
                        }
                    }
                    Some(_) => preserved.push(text(&path)),
                },
                Record::Entry {
                    value,
                    prior,
                    created,
                } => {
                    let Some((mut document, exists)) = load_config(&path)? else {
                        preserved.push(text(&path));
                        continue;
                    };
                    let Some(servers) = document
                        .get_mut("mcpServers")
                        .and_then(Value::as_object_mut)
                    else {
                        continue;
                    };
                    match servers.get(SERVER) {
                        None => {}
                        Some(current) if current == value || Some(current) == prior.as_ref() => {
                            servers.remove(SERVER);
                            let empty = servers.is_empty() && document.len() == 1;
                            if exists && *created && empty {
                                fs::remove_file(&path)?;
                            } else {
                                write_atomic(&path, &pretty(&document)?, None)?;
                            }
                            removed.push(text(&path));
                        }
                        Some(_) => preserved.push(text(&path)),
                    }
                }
            }
        }
        fs::remove_file(&manifest_path)?;
        // Reverse order visits children before parents; non-empty directories stay.
        for directory in directories.iter().rev() {
            let _ = fs::remove_dir(directory);
        }
    }
    Ok(json!({
        "home": home_text,
        "removed": removed,
        "preserved": preserved,
        "pending_removal": pending_removal,
    }))
}

/// Replaces the installed binary with the local file `source` if its SHA-256 equals
/// `expected_sha256` (hex, either case). The staged copy is what gets hashed and installed.
///
/// The replaced binary is kept at `home/setup/previous[.exe]`; pass it back with its checksum to
/// roll back. The returned JSON has `updated` (`false` when already current), `binary`, `sha256`,
/// and `previous` (`{path, sha256}` or null). Stop and restart the daemon around this call.
///
/// # Errors
///
/// Fails without changing the binary if setup is not installed, the checksum differs, or the
/// installed binary was modified by someone else.
pub fn update(home: &Path, source: &Path, expected_sha256: &str) -> Result<Value> {
    update_with_options(home, source, expected_sha256, false)
}

/// Like [`update`], but when `force` is `true` still records `setup/previous` and reports
/// `updated: true` even when the staged binary matches the currently installed digest.
pub fn update_with_options(
    home: &Path,
    source: &Path,
    expected_sha256: &str,
    force: bool,
) -> Result<Value> {
    ensure!(
        expected_sha256.len() == 64 && expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected_sha256 must be 64 hexadecimal characters"
    );
    let (home, _) = absolute_home(home)?;
    let not_installed = "no setup found in this home; run install first";
    ensure!(managed(&home, MANIFEST)?.is_file(), not_installed);
    let _lock = lock(&home)?;
    let mut manifest = load_manifest(&home)?.context(not_installed)?;

    let binary = binary_name("bin/horon-network");
    let binary_path = managed(&home, &binary)?;
    let current = digest(&binary_path)?;
    if let Some(current) = &current {
        ensure!(
            manifest.owns_file(&binary, current),
            "{} was modified after setup; refusing to replace it",
            binary_path.display()
        );
    }
    let (staged, sha256) = stage(&binary_path, source)?;
    ensure!(
        sha256.eq_ignore_ascii_case(expected_sha256),
        "checksum mismatch: {} has SHA-256 {sha256}",
        source.display()
    );
    let binary_text = text(&binary_path);
    if !force && current.as_deref() == Some(sha256.as_str()) {
        return Ok(json!({
            "updated": false,
            "binary": binary_text,
            "sha256": sha256,
            "previous": null,
        }));
    }

    let mut backup = None;
    if let Some(current) = &current {
        let relative = binary_name("setup/previous");
        let path = managed(&home, &relative)?;
        let existing = digest(&path)?;
        if existing
            .as_ref()
            .is_none_or(|existing| manifest.owns_file(&relative, existing))
        {
            let (copy, _) = stage(&path, &binary_path)?;
            manifest.record_file(&relative, current, existing);
            backup = Some((copy, path));
        }
    }
    let previous = match (&backup, &current) {
        (Some((_, path)), Some(current)) => json!({"path": text(path), "sha256": current}),
        _ => Value::Null,
    };
    manifest.record_file(&binary, &sha256, current);
    save_manifest(&home, &manifest)?;
    if let Some((copy, path)) = backup {
        commit(copy, &path)?;
    }
    commit(staged, &binary_path)?;
    Ok(json!({
        "updated": true,
        "binary": binary_text,
        "sha256": sha256,
        "previous": previous,
    }))
}

/// Returns the setup-managed rollback binary path and its verified SHA-256 digest, if present.
pub fn previous_binary(home: &Path) -> Result<Option<(PathBuf, String)>> {
    let (home, _) = absolute_home(home)?;
    let Some(manifest) = load_manifest(&home)? else {
        return Ok(None);
    };
    let relative = binary_name("setup/previous");
    let path = managed(&home, &relative)?;
    let Some(sha256) = digest(&path)? else {
        return Ok(None);
    };
    ensure!(
        manifest.owns_file(&relative, &sha256),
        "{} was modified outside setup; refusing automatic rollback",
        path.display()
    );
    Ok(Some((path, sha256)))
}

/// Atomically restores `home/bin/horon-network[.exe]` from `restored_bin_path` after verifying it
/// is a regular non-symlink file matching `expected_restored_sha256`, without moving the rejected
/// candidate into `home/setup/previous[.exe]`.
///
/// When `prior_previous` is `Some((prior_path, prior_sha))`, verifies and atomically restores that
/// prior rollback target to `home/setup/previous[.exe]`. When `None`, removes
/// `home/setup/previous[.exe]` if present. Updates `home/setup/manifest.json` so neither record
/// retains any trace of the rejected candidate.
///
/// # Errors
///
/// Fails without modifying managed files if setup is not installed, `home_dir` or any source path
/// is a symlink or non-regular file, any digest mismatches, or a managed path was modified outside
/// setup.
pub fn restore_staged_binary(
    home_dir: &Path,
    restored_bin_path: &Path,
    expected_restored_sha256: &str,
    prior_previous: Option<(&Path, &str)>,
) -> Result<()> {
    ensure!(
        expected_restored_sha256.len() == 64
            && expected_restored_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit()),
        "expected_restored_sha256 must be 64 hexadecimal characters"
    );
    if let Some((_, prior_sha)) = prior_previous {
        ensure!(
            prior_sha.len() == 64 && prior_sha.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected prior_previous sha256 must be 64 hexadecimal characters"
        );
    }
    let (home, _) = absolute_home(home_dir)?;
    let home_meta = fs::symlink_metadata(&home)
        .with_context(|| format!("cannot inspect {}", home.display()))?;
    ensure!(
        !home_meta.file_type().is_symlink() && home_meta.is_dir(),
        "{} must be a real directory, not a symlink",
        home.display()
    );
    let not_installed = "no setup found in this home; run install first";
    ensure!(managed(&home, MANIFEST)?.is_file(), not_installed);
    let _lock = lock(&home)?;
    let mut manifest = load_manifest(&home)?.context(not_installed)?;

    let binary = binary_name("bin/horon-network");
    let binary_path = managed(&home, &binary)?;
    let current = digest(&binary_path)?;
    if let Some(current) = &current {
        ensure!(
            manifest.owns_file(&binary, current),
            "{} was modified after setup; refusing to replace it",
            binary_path.display()
        );
    }

    let prev_relative = binary_name("setup/previous");
    let prev_path = managed(&home, &prev_relative)?;
    let current_prev = digest(&prev_path)?;
    if let Some(current_prev) = &current_prev {
        ensure!(
            manifest.owns_file(&prev_relative, current_prev),
            "{} was modified outside setup; refusing to replace it",
            prev_path.display()
        );
    }

    let (staged_bin, restored_sha) = stage_regular_non_symlink(&binary_path, restored_bin_path)?;
    ensure!(
        restored_sha.eq_ignore_ascii_case(expected_restored_sha256),
        "checksum mismatch: {} has SHA-256 {restored_sha}",
        restored_bin_path.display()
    );

    let staged_prev = if let Some((prior_path, prior_sha)) = prior_previous {
        let (staged, actual_sha) = stage_regular_non_symlink(&prev_path, prior_path)?;
        ensure!(
            actual_sha.eq_ignore_ascii_case(prior_sha),
            "checksum mismatch: {} has SHA-256 {actual_sha}",
            prior_path.display()
        );
        Some((staged, actual_sha))
    } else {
        None
    };

    // Persist transitional ownership first so an interruption mid-swap leaves setup in control.
    manifest.record_file(&binary, &restored_sha, current);
    if let Some((_, actual_prior_sha)) = &staged_prev {
        manifest.record_file(&prev_relative, actual_prior_sha, current_prev.clone());
    }
    save_manifest(&home, &manifest)?;

    commit(staged_bin, &binary_path)?;
    let final_prev_sha = if let Some((staged_p, actual_prior_sha)) = staged_prev {
        commit(staged_p, &prev_path)?;
        Some(actual_prior_sha)
    } else {
        if current_prev.is_some() {
            let _ = remove(&prev_path)?;
        }
        None
    };

    // Finalize manifest with zero trace of the rejected candidate.
    manifest.files.insert(
        binary,
        Record::File {
            sha256: restored_sha,
            prior: None,
        },
    );
    if let Some(prev_sha) = final_prev_sha {
        manifest.files.insert(
            prev_relative,
            Record::File {
                sha256: prev_sha,
                prior: None,
            },
        );
    } else {
        manifest.files.remove(&prev_relative);
    }
    save_manifest(&home, &manifest)?;
    Ok(())
}

/// Acquires a non-blocking exclusive upgrade lock (`home/upgrade.lock`) to prevent concurrent
/// upgrades or rollbacks.
pub fn acquire_upgrade_lock(home: &Path) -> Result<File> {
    let (home, _) = absolute_home(home)?;
    create_private_dir(&home)?;
    let path = home.join("upgrade.lock");
    let file = open_private_lock(&path)?;
    file.try_lock()
        .context("another upgrade or rollback is already in progress")?;
    Ok(file)
}

/// Computes the lowercase hex SHA-256 digest of a regular file on disk.
pub fn file_sha256(path: &Path) -> Result<String> {
    digest(path)?
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{} is not a regular file", path.display()))
}

fn hosts(home: &Path, home_text: &str, binary: &str) -> Result<[Host; 5]> {
    let omp = text(&managed(home, "hosts/omp")?);
    let claude = text(&managed(home, "hosts/claude/mcp.json")?);
    let horon = text(&managed(home, "hosts/horon")?);
    let omo = text(&managed(home, "hosts/omo/opencode.json")?);
    let opencode = json!({"mcp":{"horon-network":{"type":"local","command":[binary,"--home",home_text,"--as","omo","mcp"],"enabled":true}}});
    let plugin = json!({
        "name": SERVER,
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Horon Network MCP server",
    });
    // TOML multi-line literal strings need no escaping and survive both shells' quoting.
    let codex_command = format!("mcp_servers.{SERVER}.command='''{binary}'''");
    let codex_args = format!(
        "mcp_servers.{SERVER}.args=['''--home''', '''{home_text}''', '''--as''', '''codex''', '''mcp''']"
    );
    Ok([
        Host {
            id: "omp",
            program: "omp",
            args: vec!["--plugin-dir".into(), omp],
            env: None,
            config: Some("hosts/omp/.mcp.json"),
            extra: Some(("hosts/omp/.claude-plugin/plugin.json", plugin.to_string())),
        },
        Host {
            id: "horon",
            program: "horon-agent",
            args: Vec::new(),
            env: Some(("HORON_HOME", horon)),
            config: Some("hosts/horon/mcp.json"),
            extra: None,
        },
        Host {
            id: "claude",
            program: "claude",
            // `=` keeps the variadic option from swallowing the user's prompt.
            args: vec![format!("--mcp-config={claude}")],
            env: None,
            config: Some("hosts/claude/mcp.json"),
            extra: None,
        },
        Host {
            id: "codex",
            program: "codex",
            args: vec!["-c".into(), codex_command, "-c".into(), codex_args],
            env: None,
            config: None,
            extra: None,
        },
        Host {
            id: "omo",
            program: "oh-my-opencode",
            args: Vec::new(),
            env: Some(("OPENCODE_CONFIG", omo)),
            config: None,
            extra: Some(("hosts/omo/opencode.json", opencode.to_string())),
        },
    ])
}

fn script(host: &Host) -> String {
    if cfg!(windows) {
        let escape = |value: &str| value.replace('%', "%%");
        let mut lines = vec!["@echo off".to_owned()];
        let paths = host.args.iter().chain(host.env.iter().map(|(_, v)| v));
        if paths.into_iter().any(|value| !value.is_ascii()) {
            lines.push("chcp 65001 >nul".into());
        }
        lines.push("setlocal".into());
        if let Some((name, value)) = &host.env {
            lines.push(format!("set \"{name}={}\"", escape(value)));
        }
        let mut command = host.program.to_owned();
        for arg in &host.args {
            command.push_str(&format!(" \"{}\"", escape(arg)));
        }
        // No `call`: control transfers to `.cmd` shims without a second expansion pass.
        lines.push(format!("{command} %*"));
        lines.join("\r\n") + "\r\n"
    } else {
        let mut script = String::from("#!/bin/sh\n");
        if let Some((name, value)) = &host.env {
            script.push_str(&format!("export {name}={}\n", sh_quote(value)));
        }
        script.push_str("exec ");
        script.push_str(host.program);
        for arg in &host.args {
            script.push(' ');
            script.push_str(&sh_quote(arg));
        }
        script.push_str(" \"$@\"\n");
        script
    }
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Adds or refreshes our server in one client config. Returns `false` if it must be left alone.
fn plan_entry(
    manifest: &mut Manifest,
    relative: &str,
    path: PathBuf,
    server: &Value,
    pending: &mut Vec<Pending>,
) -> Result<bool> {
    let Some((mut document, exists)) = load_config(&path)? else {
        return Ok(false);
    };
    let Some(servers) = document
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
    else {
        return Ok(false);
    };
    let current = servers.get(SERVER).cloned();
    let (ours, created) = match manifest.files.get(relative) {
        Some(Record::Entry {
            value,
            prior,
            created,
        }) => (
            current.as_ref() == Some(value) || current.as_ref() == prior.as_ref(),
            *created,
        ),
        _ => (false, false),
    };
    let changed = current.as_ref() != Some(server);
    if current.is_some() && changed && !ours {
        return Ok(false);
    }
    if changed {
        servers.insert(SERVER.to_owned(), server.clone());
        pending.push(Pending {
            path,
            bytes: pretty(&document)?,
            mode: None,
        });
    }
    manifest.files.insert(
        relative.to_owned(),
        Record::Entry {
            value: server.clone(),
            prior: current.filter(|_| changed),
            created: created || !exists,
        },
    );
    Ok(true)
}

/// Returns the config object and whether the file exists, or `None` when it is not safe to edit.
fn load_config(path: &Path) -> Result<Option<(Map<String, Value>, bool)>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Some((Map::new(), false))),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > MAX_CONFIG_BYTES =>
        {
            Ok(None)
        }
        Ok(_) => {
            let mut bytes = Vec::new();
            File::open(path)
                .with_context(|| format!("cannot read {}", path.display()))?
                .take(MAX_CONFIG_BYTES + 1)
                .read_to_end(&mut bytes)
                .with_context(|| format!("cannot read {}", path.display()))?;
            if bytes.len() as u64 > MAX_CONFIG_BYTES {
                return Ok(None);
            }
            Ok(serde_json::from_slice::<Map<String, Value>>(&bytes)
                .ok()
                .filter(|document| document.get("mcpServers").is_none_or(Value::is_object))
                .map(|document| (document, true)))
        }
    }
}

fn pretty(document: &Map<String, Value>) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(document)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn check_endpoint(endpoint: &str) -> Result<()> {
    // The value is never echoed: a rejected one may contain a secret.
    ensure!(
        !endpoint.trim().is_empty() && !endpoint.chars().any(char::is_control),
        "endpoint must be a non-empty single line"
    );
    if let Some(socket) = endpoint.strip_prefix("unix:") {
        ensure!(socket.starts_with('/'), "unix endpoint must be absolute");
        return Ok(());
    }
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        bail!("endpoint must use http, https, ws, wss, or unix scheme");
    };
    ensure!(
        matches!(scheme, "http" | "https" | "ws" | "wss"),
        "endpoint must use http, https, ws, wss, or unix scheme"
    );
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    ensure!(
        !authority.is_empty() && !authority.contains('@') && !rest.contains(['\\', '?', '#']),
        "endpoint must not contain credentials, backslashes, a query, or a fragment"
    );
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "{} must be a real directory, not a symlink",
                path.display()
            );
            return Ok(());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
        }
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    Ok(())
}

fn absolute_home(home: &Path) -> Result<(PathBuf, String)> {
    let home = std::path::absolute(home).context("invalid home path")?;
    let text = home.to_str().context("home path must be UTF-8")?.to_owned();
    // `'''` would end a TOML literal; clients expand `${...}` inside MCP configs.
    if text.chars().any(char::is_control) || text.contains("'''") || text.contains("${") {
        bail!("home path must not contain control characters, ''' or ${{");
    }
    Ok((home, text))
}

/// Paths below `home` are built from a UTF-8 home and UTF-8 names, so this is lossless.
fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn binary_name(stem: &str) -> String {
    format!("{stem}{}", std::env::consts::EXE_SUFFIX)
}

/// Resolves a managed path, refusing symlinked directories that could lead outside `home`.
pub(crate) fn managed(home: &Path, relative: &str) -> Result<PathBuf> {
    let mut path = home.to_path_buf();
    let mut parts = Path::new(relative).components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            bail!("invalid managed path {relative}");
        };
        path.push(name);
        if parts.peek().is_none() {
            break;
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "{} must be a real directory inside the setup home",
                path.display()
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        }
    }
    Ok(path)
}

fn open_private_lock(path: &Path) -> Result<File> {
    let prior_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "lock path must be a regular non-symlink file: {}",
                path.display()
            );
            Some(meta)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
        }
    };
    let mut options = File::options();
    // Windows LockFileEx rejects an append-only handle.
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        options.mode(0o600).custom_flags(flags);
    }
    let file = options
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fmeta = file.metadata()?;
        ensure!(fmeta.is_file(), "lock path must be a regular file");
        if let Some(meta) = prior_meta {
            ensure!(
                fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                "lock file changed concurrently or resolved through symlink: {}",
                path.display()
            );
        } else {
            let cur = fs::symlink_metadata(path)?;
            ensure!(
                !cur.file_type().is_symlink()
                    && cur.is_file()
                    && fmeta.ino() == cur.ino()
                    && fmeta.dev() == cur.dev(),
                "lock file changed concurrently or resolved through symlink: {}",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = prior_meta;
    Ok(file)
}

fn lock(home: &Path) -> Result<File> {
    let path = home.join("setup.lock");
    let file = open_private_lock(&path)?;
    file.lock()
        .with_context(|| format!("cannot lock {}", path.display()))?;
    Ok(file)
}

pub(crate) fn read_managed_file(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
        }
    };
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "{} must be a regular non-symlink file",
        path.display()
    );
    ensure!(
        meta.len() <= max_bytes,
        "{} exceeds {max_bytes} bytes",
        path.display()
    );
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "{} exceeds {max_bytes} bytes",
        path.display()
    );
    Ok(Some(bytes))
}

fn load_manifest(home: &Path) -> Result<Option<Manifest>> {
    let path = managed(home, MANIFEST)?;
    let Some(bytes) = read_managed_file(&path, 1024 * 1024)? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .with_context(|| format!("corrupt setup manifest {}", path.display()))
        .map(Some)
}

fn save_manifest(home: &Path, manifest: &Manifest) -> Result<()> {
    write_atomic(
        &managed(home, MANIFEST)?,
        &serde_json::to_vec_pretty(manifest)?,
        None,
    )
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(TABLE[(byte >> 4) as usize]);
        out.push(TABLE[(byte & 0x0f) as usize]);
    }
    String::from_utf8(out).expect("hex bytes are valid UTF-8")
}

/// Copies `reader` into `writer` and returns the SHA-256 and byte count of the copied bytes.
fn copy_hashing(mut reader: impl Read, mut writer: impl Write) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0u64;
    loop {
        let length = match reader.read(&mut buffer) {
            Ok(0) => return Ok((hex(&hasher.finalize()), total)),
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        total = total.saturating_add(length as u64);
        hasher.update(&buffer[..length]);
        writer.write_all(&buffer[..length])?;
    }
}

/// `None` when nothing exists. Non-regular files yield an empty digest, which nothing owns.
fn digest(path: &Path) -> Result<Option<String>> {
    let context = || format!("cannot read {}", path.display());
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(context),
        Ok(metadata) if !metadata.is_file() => Ok(Some(String::new())),
        Ok(_) => File::open(path)
            .and_then(|file| copy_hashing(file, io::sink()).map(|(digest, _)| digest))
            .map(Some)
            .with_context(context),
    }
}

fn temporary_beside(path: &Path) -> Result<NamedTempFile> {
    let directory = path.parent().context("managed path has no parent")?;
    fs::create_dir_all(directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    NamedTempFile::new_in(directory)
        .with_context(|| format!("cannot write in {}", directory.display()))
}

fn stage_regular_non_symlink(destination: &Path, source: &Path) -> Result<(NamedTempFile, String)> {
    let context = || format!("cannot copy {}", source.display());
    let meta = fs::symlink_metadata(source).with_context(context)?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "{} must be a regular non-symlink file",
        source.display()
    );
    stage(destination, source)
}

/// Copies an executable next to its destination and returns it with its digest.
fn stage(destination: &Path, source: &Path) -> Result<(NamedTempFile, String)> {
    let context = || format!("cannot copy {}", source.display());
    let meta = fs::metadata(source).with_context(context)?;
    ensure!(meta.is_file(), "{} is not a regular file", source.display());
    ensure!(
        meta.len() <= manifest::MAX_ARTIFACT_BYTES,
        "{} exceeds {} bytes",
        source.display(),
        manifest::MAX_ARTIFACT_BYTES
    );
    let mut staged = temporary_beside(destination)?;
    let (sha256, copied) = File::open(source)
        .and_then(|file| {
            copy_hashing(
                file.take(manifest::MAX_ARTIFACT_BYTES + 1),
                staged.as_file_mut(),
            )
        })
        .with_context(context)?;
    ensure!(
        copied <= manifest::MAX_ARTIFACT_BYTES,
        "{} exceeds {} bytes",
        source.display(),
        manifest::MAX_ARTIFACT_BYTES
    );
    set_mode(staged.path(), 0o755)?;
    Ok((staged, sha256))
}

/// Atomically moves a staged file over `destination`.
fn commit(staged: NamedTempFile, destination: &Path) -> Result<()> {
    let context = || format!("cannot replace {}", destination.display());
    staged.as_file().sync_all().with_context(context)?;
    let Err(failure) = staged.into_temp_path().persist(destination) else {
        return Ok(());
    };
    if !(cfg!(windows) && destination.is_file()) {
        return Err(failure.error).with_context(context);
    }
    // Windows cannot overwrite a running executable but can rename it.
    let aside = set_aside(destination)?;
    if let Err(failure) = failure.path.persist(destination) {
        fs::rename(&aside, destination).with_context(context)?;
        return Err(failure.error).with_context(context);
    }
    // Deleting fails while the old image still runs; the renamed file is then left behind.
    let _ = fs::remove_file(aside);
    Ok(())
}

fn set_aside(path: &Path) -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static ASIDE_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = ASIDE_SEQ.fetch_add(1, Ordering::Relaxed);
    let aside = path.with_extension(format!("{}-{seq}.old", process::id()));
    fs::rename(path, &aside).with_context(|| format!("cannot move {}", path.display()))?;
    Ok(aside)
}

/// Deletes `path`, returning its new name if Windows only allowed renaming it.
fn remove(path: &Path) -> Result<Option<PathBuf>> {
    match fs::remove_file(path) {
        Ok(()) => Ok(None),
        Err(_) if cfg!(windows) => set_aside(path).map(Some),
        Err(error) => Err(error).with_context(|| format!("cannot remove {}", path.display())),
    }
}

/// Without `mode`, an existing file keeps its permissions and a new one is private.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let context = || format!("cannot write {}", path.display());
    let existing_perms = match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink() && metadata.is_file(),
                "{} must be a regular non-symlink file",
                path.display()
            );
            Some(metadata.permissions())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(context),
    };
    let mut staged = temporary_beside(path)?;
    staged.write_all(bytes).with_context(context)?;
    if let Some(mode) = mode {
        set_mode(staged.path(), mode)?;
    } else if let Some(perms) = existing_perms {
        fs::set_permissions(staged.path(), perms).with_context(context)?;
    }
    commit(staged, path)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}
