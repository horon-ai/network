//! Zero-downtime update orchestration, manifest verification, handover, and automatic rollback.

use crate::home::{self, Home};
use anyhow::{Context, Result, bail, ensure};
use horon_network_crypto::{Identity, Public};
use horon_network_sdk::{Action, Client, Endpoint, now};
use horon_network_setup::{
    ProtocolRange, ReleaseManifest, SignedReleaseManifest, UpdatePolicy, UpgradeAuditEvent,
    UpgradeEligibility, UpgradeRecord, UpgradeState, acquire_upgrade_lock, append_upgrade_audit,
    current_target, file_sha256,
    manifest::{MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES},
    previous_binary, restore_staged_binary, update_with_options,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_LOCAL_HEALTH_BYTES: usize = 16 * 1024;

fn parse_loopback_control_addr(raw: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = raw
        .parse()
        .with_context(|| format!("invalid daemon control address `{raw}`"))?;
    ensure!(
        addr.ip().is_loopback() && addr.port() != 0,
        "daemon control address must be a loopback host with a non-zero port"
    );
    Ok(addr)
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    read_bounded_regular_file_checked(path, max_bytes, label, false)
}

fn read_bounded_regular_file_checked(
    path: &Path,
    max_bytes: usize,
    label: &str,
    require_private: bool,
) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "{label} must be a regular non-symlink file: {}",
        path.display()
    );
    #[cfg(unix)]
    if require_private {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "{label} {} must be owner-only (chmod 600)",
            path.display()
        );
    }
    #[cfg(not(unix))]
    let _ = require_private;
    ensure!(
        meta.len() <= max_bytes as u64,
        "{label} exceeds {max_bytes} bytes"
    );
    let file = home::open_regular_nofollow(path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let fmeta = file.metadata()?;
        ensure!(
            fmeta.is_file() && fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
            "{label} changed concurrently or resolved through symlink: {}",
            path.display()
        );
        if require_private {
            ensure!(
                fmeta.permissions().mode() & 0o077 == 0,
                "{label} {} must be owner-only (chmod 600)",
                path.display()
            );
        }
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    ensure!(
        bytes.len() <= max_bytes,
        "{label} exceeds {max_bytes} bytes"
    );
    Ok(bytes)
}

fn read_bounded_log_prefix(path: &Path, max_bytes: usize) -> String {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return String::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return String::new();
    }
    let Ok(file) = home::open_regular_nofollow(path) else {
        return String::new();
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(fmeta) = file.metadata() else {
            return String::new();
        };
        if !fmeta.is_file() || fmeta.ino() != meta.ino() || fmeta.dev() != meta.dev() {
            return String::new();
        }
    }
    let mut bytes = Vec::new();
    let _ = file.take(max_bytes as u64).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).chars().take(1024).collect()
}

async fn read_bounded_health_json(mut resp: reqwest::Response) -> Result<Value> {
    if let Some(len) = resp.content_length() {
        ensure!(
            len <= MAX_LOCAL_HEALTH_BYTES as u64,
            "local health response exceeds {MAX_LOCAL_HEALTH_BYTES} bytes"
        );
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= MAX_LOCAL_HEALTH_BYTES,
            "local health response exceeds {MAX_LOCAL_HEALTH_BYTES} bytes"
        );
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).context("invalid JSON health response")
}

/// Options accepted by `horon-network update` / `upgrade`.
pub struct UpdateOptions {
    pub binary: Option<PathBuf>,
    pub sha256: Option<String>,
    pub manifest: Option<String>,
    pub signer: Option<PathBuf>,
    pub artifact: Option<PathBuf>,
    pub force: bool,
    pub allow_downgrade: bool,
    pub offline: bool,
    pub drain_secs: Option<u64>,
    pub health_secs: Option<u64>,
}

/// Options accepted by `horon-network update-policy`.
pub struct PolicyPatch {
    pub enable: bool,
    pub disable: bool,
    pub manifest_url: Option<String>,
    pub signer: Option<PathBuf>,
    pub interval_secs: Option<u64>,
    pub auto_apply: Option<bool>,
    pub drain_secs: Option<u64>,
    pub health_secs: Option<u64>,
}

struct CutoverConfig {
    force: bool,
    offline: bool,
    drain_secs: u64,
    health_secs: u64,
    required_schema: u32,
}

struct VerifiedTarget {
    source_path: PathBuf,
    _temp_dir: Option<tempfile::TempDir>,
    expected_sha256: String,
    target_version: Option<String>,
    target_schema_version: Option<u32>,
    manifest_verified: bool,
}

fn https_client(total_timeout: Duration) -> Result<reqwest::Client> {
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("too many redirects")
        } else if attempt.url().scheme() != "https" {
            attempt.error("refusing redirect to non-HTTPS URL")
        } else if attempt.url().host_str().is_none_or(str::is_empty) {
            attempt.error("refusing redirect URL without a host")
        } else if attempt.url().as_str().contains('\\') {
            attempt.error("refusing redirect URL with backslashes")
        } else if !attempt.url().username().is_empty() || attempt.url().password().is_some() {
            attempt.error("refusing redirect URL with embedded credentials")
        } else {
            attempt.follow()
        }
    });
    horon_network_sdk::net::http_client_builder()?
        .redirect(redirects)
        .connect_timeout(Duration::from_secs(10))
        .timeout(total_timeout)
        .build()
        .context("cannot initialize HTTPS client")
}

fn validate_remote_https_url(raw: &str) -> Result<()> {
    ensure!(!raw.contains('\\'), "URL must not contain backslashes");
    let parsed = reqwest::Url::parse(raw).context("invalid HTTPS URL")?;
    ensure!(parsed.scheme() == "https", "URL must use HTTPS");
    ensure!(
        parsed.host_str().is_some_and(|h| !h.is_empty()),
        "URL must include a host"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "URL must not contain embedded credentials"
    );
    Ok(())
}

fn local_probe_client() -> Result<reqwest::Client> {
    horon_network_sdk::net::local_http_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .context("cannot initialize local health probe client")
}

async fn load_manifest_bytes(source: &str) -> Result<Vec<u8>> {
    if source.starts_with("https://") {
        validate_remote_https_url(source)?;
        let client = https_client(Duration::from_secs(30))?;
        let mut res = client
            .get(source)
            .send()
            .await
            .with_context(|| format!("cannot fetch manifest from {source}"))?
            .error_for_status()
            .with_context(|| format!("manifest fetch failed from {source}"))?;
        if let Some(len) = res.content_length() {
            ensure!(
                len <= MAX_MANIFEST_BYTES as u64,
                "release manifest exceeds {MAX_MANIFEST_BYTES} bytes"
            );
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= MAX_MANIFEST_BYTES,
                "release manifest exceeds {MAX_MANIFEST_BYTES} bytes"
            );
            bytes.extend_from_slice(&chunk);
        }
        return Ok(bytes);
    }
    ensure!(
        !source.starts_with("http://"),
        "manifest URL must use HTTPS (or pass a verified local file path)"
    );
    read_bounded_regular_file(Path::new(source), MAX_MANIFEST_BYTES, "release manifest")
}

fn resolve_signer(signer_path: Option<&Path>, policy: &UpdatePolicy) -> Result<Public> {
    if let Some(path) = signer_path {
        return home::read(path)
            .with_context(|| format!("cannot read release signer public key {}", path.display()));
    }
    policy.signer.clone().context(
        "release signing public key required: pass --signer <PATH> or configure update-policy",
    )
}

async fn load_verified_manifest(
    manifest_override: Option<&str>,
    signer_override: Option<&Path>,
    policy: &UpdatePolicy,
) -> Result<(SignedReleaseManifest, String)> {
    let source = match manifest_override {
        Some(value) => value.to_owned(),
        None => policy.manifest_url.clone().context(
            "manifest source required: pass --manifest <PATH|HTTPS_URL> or configure update-policy",
        )?,
    };
    let pinned = resolve_signer(signer_override, policy)?;
    let raw = load_manifest_bytes(&source).await?;
    let signed = SignedReleaseManifest::from_bytes(&raw)?;
    signed.verify(&pinned)?;
    Ok((signed, source))
}

async fn download_artifact(
    home: &Home,
    url: &str,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<(PathBuf, tempfile::TempDir)> {
    ensure!(
        expected_size > 0 && expected_size <= MAX_ARTIFACT_BYTES,
        "artifact size outside allowed range"
    );
    validate_remote_https_url(url)?;
    let dir = tempfile::tempdir_in(&home.0)?;
    let dest = dir
        .path()
        .join(format!("download{}", std::env::consts::EXE_SUFFIX));
    let client = https_client(Duration::from_secs(300))?;
    let mut res = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("cannot download artifact from {url}"))?
        .error_for_status()
        .with_context(|| format!("artifact download failed from {url}"))?;
    if let Some(len) = res.content_length() {
        ensure!(
            len == expected_size,
            "artifact Content-Length {len} does not match manifest size {expected_size}"
        );
    }

    let mut open_opts = OpenOptions::new();
    open_opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&dest)?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(chunk) = res.chunk().await? {
        written = written
            .checked_add(chunk.len() as u64)
            .context("artifact size overflow")?;
        ensure!(
            written <= expected_size && written <= MAX_ARTIFACT_BYTES,
            "downloaded artifact exceeds manifest size {expected_size}"
        );
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }
    file.sync_all()?;
    drop(file);

    ensure!(
        written == expected_size,
        "downloaded artifact size {written} does not match manifest size {expected_size}"
    );
    let digest = hex::encode(hasher.finalize());
    ensure!(
        digest.eq_ignore_ascii_case(expected_sha256),
        "downloaded artifact SHA-256 mismatch: expected {expected_sha256}, got {digest}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
    }
    Ok((dest, dir))
}

/// Signs an unsigned `ReleaseManifest` JSON file using an ML-DSA-65 `Identity`.
pub fn sign_manifest_file(
    manifest_path: &Path,
    key_path: &Path,
    output_path: &Path,
    public_out: Option<&Path>,
) -> Result<Value> {
    let key_meta = fs::symlink_metadata(key_path)
        .with_context(|| format!("cannot inspect {}", key_path.display()))?;
    ensure!(
        !key_meta.file_type().is_symlink() && key_meta.is_file(),
        "release signing key must be a regular non-symlink file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            key_meta.permissions().mode() & 0o077 == 0,
            "release signing key {} must be owner-only (chmod 600)",
            key_path.display()
        );
    }
    let manifest: ReleaseManifest = home::read(manifest_path)?;
    let key_bytes = Zeroizing::new(read_bounded_regular_file_checked(
        key_path,
        64 * 1024,
        "release signing key",
        true,
    )?);
    let signer: Identity =
        serde_json::from_slice(&key_bytes).context("invalid release signing identity key JSON")?;
    let signed = SignedReleaseManifest::sign(manifest, &signer)?;
    let mut bytes = serde_json::to_vec_pretty(&signed)?;
    bytes.push(b'\n');
    home::save(output_path, &bytes, true)?;
    if let Some(pub_path) = public_out {
        let mut pub_bytes = serde_json::to_vec_pretty(&signed.signer)?;
        pub_bytes.push(b'\n');
        home::save(pub_path, &pub_bytes, true)?;
    }
    Ok(json!({
        "signed": true,
        "version": signed.manifest.version,
        "signer_fingerprint": signed.signer.fingerprint(),
        "output": output_path,
        "public_out": public_out,
        "targets": signed.manifest.artifacts.keys().collect::<Vec<_>>(),
    }))
}

/// Verifies a signed release manifest and reports compatibility and eligibility.
pub async fn check_update(
    home: &Home,
    manifest: Option<&str>,
    signer: Option<&Path>,
) -> Result<Value> {
    let policy = UpdatePolicy::load(&home.0)?;
    let (signed, source) = load_verified_manifest(manifest, signer, &policy).await?;
    let target = current_target();
    let artifact = signed.manifest.artifact_for(target)?;
    let eligibility = signed.manifest.check_eligibility(CURRENT_VERSION, false);
    let (eligible, status_label, reason) = match eligibility {
        Ok(UpgradeEligibility::Eligible) => (true, "update_available", None),
        Ok(UpgradeEligibility::UpToDate) => (false, "up_to_date", None),
        Err(err) => (false, "incompatible", Some(format!("{err:#}"))),
    };

    let mut state = UpgradeState::load(&home.0)?;
    let checked_at = now();
    state.last_checked_at = Some(checked_at);
    state
        .current_version
        .get_or_insert_with(|| CURRENT_VERSION.to_owned());
    state.available_version = eligible.then(|| signed.manifest.version.clone());
    let previously_failed = state.failed_versions.contains(&signed.manifest.version);
    if home.0.exists() {
        let _ = state.save(&home.0);
    }

    Ok(json!({
        "checked_at": checked_at,
        "source": source,
        "current_version": CURRENT_VERSION,
        "target_version": signed.manifest.version,
        "target_platform": target,
        "signer_fingerprint": signed.signer.fingerprint(),
        "protocol": signed.manifest.protocol,
        "eligible": eligible,
        "status": status_label,
        "previously_failed": previously_failed,
        "reason": reason,
        "artifact": {
            "url": artifact.url,
            "sha256": artifact.sha256,
            "size": artifact.size,
        },
        "notes_url": signed.manifest.notes_url,
    }))
}

/// Returns current binary version, live daemon metadata, policy, and durable upgrade state.
pub fn status(home: &Home) -> Result<Value> {
    let policy = UpdatePolicy::load(&home.0)?;
    let state = UpgradeState::load(&home.0)?;
    let daemon = home.read_daemon_state()?;
    let previous =
        previous_binary(&home.0)?.map(|(path, sha256)| json!({"path": path, "sha256": sha256}));
    let installed_binary = home.path(&format!(
        "bin/horon-network{}",
        std::env::consts::EXE_SUFFIX
    ));
    let installed_sha256 = installed_binary
        .is_file()
        .then(|| file_sha256(&installed_binary).ok())
        .flatten();
    Ok(json!({
        "version": CURRENT_VERSION,
        "target": current_target(),
        "protocol": ProtocolRange::current(),
        "daemon_running": !home.is_daemon_stopped(),
        "daemon": daemon,
        "installed_binary": installed_binary,
        "installed_sha256": installed_sha256,
        "previous_binary": previous,
        "policy": {
            "enabled": policy.enabled,
            "manifest_url": policy.manifest_url,
            "signer_fingerprint": policy.signer.as_ref().map(Public::fingerprint),
            "check_interval_secs": policy.check_interval_secs,
            "auto_apply": policy.auto_apply,
            "drain_timeout_secs": policy.drain_timeout_secs,
            "health_timeout_secs": policy.health_timeout_secs,
        },
        "state": state,
    }))
}

/// Reads or updates `home/update-policy.json`.
pub fn configure_policy(home: &Home, patch: PolicyPatch) -> Result<Value> {
    home.prepare()?;
    ensure!(
        !(patch.enable && patch.disable),
        "cannot pass both --enable and --disable"
    );
    ensure!(
        !(patch.disable && patch.auto_apply == Some(true)),
        "cannot pass --disable with --auto-apply true"
    );
    let mut policy = UpdatePolicy::load(&home.0)?;
    let mut modified = false;
    if patch.enable {
        policy.enabled = true;
        modified = true;
    }
    if patch.disable {
        policy.enabled = false;
        policy.auto_apply = false;
        modified = true;
    }
    if let Some(url) = patch.manifest_url {
        policy.manifest_url = Some(url);
        modified = true;
    }
    if let Some(signer_path) = patch.signer {
        let key: Public = home::read(&signer_path)?;
        policy.signer = Some(key);
        modified = true;
    }
    if let Some(interval) = patch.interval_secs {
        policy.check_interval_secs = interval;
        modified = true;
    }
    if let Some(auto) = patch.auto_apply {
        policy.auto_apply = auto;
        modified = true;
    }
    if let Some(drain) = patch.drain_secs {
        policy.drain_timeout_secs = drain;
        modified = true;
    }
    if let Some(health) = patch.health_secs {
        policy.health_timeout_secs = health;
        modified = true;
    }
    if modified {
        policy.save(&home.0)?;
    }
    Ok(json!({
        "saved": modified,
        "enabled": policy.enabled,
        "manifest_url": policy.manifest_url,
        "signer_fingerprint": policy.signer.as_ref().map(Public::fingerprint),
        "check_interval_secs": policy.check_interval_secs,
        "auto_apply": policy.auto_apply,
        "drain_timeout_secs": policy.drain_timeout_secs,
        "health_timeout_secs": policy.health_timeout_secs,
    }))
}

/// Runs a verified update (either legacy `update <BIN> <SHA256>` or signed manifest update)
/// with live zero-downtime handover when the daemon is running.
pub async fn run_update(home: &Home, opts: UpdateOptions) -> Result<Value> {
    let _upgrade_lock = acquire_upgrade_lock(&home.0)?;
    let policy = UpdatePolicy::load(&home.0)?;
    let drain_secs = opts.drain_secs.unwrap_or(policy.drain_timeout_secs);
    let health_secs = opts.health_secs.unwrap_or(policy.health_timeout_secs);
    ensure!(
        (1..=300).contains(&drain_secs),
        "drain_secs must be between 1 and 300"
    );
    ensure!(
        (3..=120).contains(&health_secs),
        "health_secs must be between 3 and 120"
    );

    ensure!(
        opts.binary.is_some() == opts.sha256.is_some(),
        "positional legacy update requires both <BINARY> and <SHA256>"
    );
    let db_schema =
        horon_network_core::Store::db_schema_version(&home.path("network.db"))?.unwrap_or(0);
    let target = if let (Some(binary), Some(sha256)) = (opts.binary, opts.sha256) {
        ensure!(
            opts.manifest.is_none() && opts.artifact.is_none(),
            "do not combine positional <BINARY> <SHA256> with --manifest or --artifact"
        );
        if db_schema >= 4 && (opts.offline || home.is_daemon_stopped()) {
            bail!(
                "cannot run offline positional update on a schema v{db_schema} database without a verified manifest; use --manifest with min_schema_version >= {db_schema} or run a live handover update"
            );
        }
        VerifiedTarget {
            source_path: binary,
            _temp_dir: None,
            expected_sha256: sha256,
            target_version: None,
            target_schema_version: None,
            manifest_verified: false,
        }
    } else {
        let (signed, _source) =
            load_verified_manifest(opts.manifest.as_deref(), opts.signer.as_deref(), &policy)
                .await?;
        let eligibility = signed
            .manifest
            .check_eligibility(CURRENT_VERSION, opts.allow_downgrade)?;
        if db_schema >= 4 && signed.manifest.min_schema_version < db_schema {
            bail!(
                "cannot downgrade database at schema v{db_schema} to version {} (min_schema_version {}); restore from a pre-v4 backup offline instead",
                signed.manifest.version,
                signed.manifest.min_schema_version
            );
        }
        if eligibility == UpgradeEligibility::UpToDate && !opts.force {
            return Ok(json!({
                "updated": false,
                "status": "up_to_date",
                "version": CURRENT_VERSION,
                "manifest_verified": true,
            }));
        }
        let state = UpgradeState::load(&home.0)?;
        if !opts.force && state.failed_versions.contains(&signed.manifest.version) {
            bail!(
                "version {} previously failed verification and was rolled back; pass --force to retry",
                signed.manifest.version
            );
        }
        let artifact = signed.manifest.artifact_for(current_target())?;
        let (source_path, temp_dir) = if let Some(local_artifact) = opts.artifact {
            let meta = fs::metadata(&local_artifact)
                .with_context(|| format!("cannot inspect {}", local_artifact.display()))?;
            ensure!(meta.is_file(), "artifact path must be a regular file");
            ensure!(
                meta.len() == artifact.size,
                "artifact size {} does not match manifest size {}",
                meta.len(),
                artifact.size
            );
            let actual_sha = file_sha256(&local_artifact)?;
            ensure!(
                actual_sha.eq_ignore_ascii_case(&artifact.sha256),
                "artifact SHA-256 mismatch: expected {}, got {actual_sha}",
                artifact.sha256
            );
            (local_artifact, None)
        } else {
            let (downloaded, dir) =
                download_artifact(home, &artifact.url, &artifact.sha256, artifact.size).await?;
            (downloaded, Some(dir))
        };
        VerifiedTarget {
            source_path,
            _temp_dir: temp_dir,
            expected_sha256: artifact.sha256.clone(),
            target_version: Some(signed.manifest.version),
            target_schema_version: Some(signed.manifest.min_schema_version),
            manifest_verified: true,
        }
    };

    apply_and_handover(
        home,
        "upgrade",
        &target,
        CutoverConfig {
            force: opts.force,
            offline: opts.offline,
            drain_secs,
            health_secs,
            required_schema: db_schema,
        },
    )
    .await
}

/// Rolls back to the verified `home/setup/previous` binary with zero-downtime handover.
pub async fn run_rollback(
    home: &Home,
    offline: bool,
    drain_secs: Option<u64>,
    health_secs: Option<u64>,
) -> Result<Value> {
    let _upgrade_lock = acquire_upgrade_lock(&home.0)?;
    let policy = UpdatePolicy::load(&home.0)?;
    let drain_secs = drain_secs.unwrap_or(policy.drain_timeout_secs);
    let health_secs = health_secs.unwrap_or(policy.health_timeout_secs);
    ensure!(
        (1..=300).contains(&drain_secs),
        "drain_secs must be between 1 and 300"
    );
    ensure!(
        (3..=120).contains(&health_secs),
        "health_secs must be between 3 and 120"
    );

    let (prev_path, prev_sha) = previous_binary(&home.0)?
        .context("no verified previous binary is available under setup/ for rollback")?;
    let db_schema =
        horon_network_core::Store::db_schema_version(&home.path("network.db"))?.unwrap_or(0);
    let state = UpgradeState::load(&home.0)?;
    let running = !home.is_daemon_stopped();
    let prev_matches = state.previous_sha256.as_deref() == Some(prev_sha.as_str());
    let verified_prev_schema = if prev_matches {
        state.previous_schema_version
    } else {
        None
    };
    let verified_prev_version = if prev_matches {
        state.previous_version.clone()
    } else {
        None
    };
    if (!running || offline) && db_schema >= 4 && verified_prev_schema.unwrap_or(0) < db_schema {
        bail!(
            "cannot roll back schema v{db_schema} database offline to previous binary with unknown or older schema support; restore from a pre-v4 backup offline instead"
        );
    }
    let target = VerifiedTarget {
        source_path: prev_path,
        _temp_dir: None,
        expected_sha256: prev_sha,
        target_version: verified_prev_version,
        target_schema_version: verified_prev_schema,
        manifest_verified: false,
    };

    apply_and_handover(
        home,
        "rollback",
        &target,
        CutoverConfig {
            force: true,
            offline,
            drain_secs,
            health_secs,
            required_schema: db_schema,
        },
    )
    .await
}

async fn apply_and_handover(
    home: &Home,
    action_label: &str,
    target: &VerifiedTarget,
    cfg: CutoverConfig,
) -> Result<Value> {
    let CutoverConfig {
        force,
        offline,
        drain_secs,
        health_secs,
        required_schema,
    } = cfg;
    let running = !home.is_daemon_stopped();
    if (!running || offline)
        && required_schema >= 4
        && target.target_schema_version.unwrap_or(0) < required_schema
    {
        bail!(
            "cannot replace binary offline on a schema v{required_schema} database without verified schema compatibility"
        );
    }
    let old_state = if running {
        home.read_daemon_state()?
    } else {
        None
    };
    let old_pid = old_state
        .as_ref()
        .and_then(|s| s["pid"].as_u64())
        .and_then(|p| u32::try_from(p).ok());
    let old_ctrl = old_state
        .as_ref()
        .and_then(|s| s["control_addr"].as_str())
        .map(str::to_owned);

    let installed_bin_path = home.path(&format!(
        "bin/horon-network{}",
        std::env::consts::EXE_SUFFIX
    ));
    let existing_bin_sha = file_sha256(&installed_bin_path).ok();
    let mut state = UpgradeState::load(&home.0)?;

    let (old_version, old_schema_version) = if let Some(bin_sha) = existing_bin_sha.as_deref()
        && state
            .current_sha256
            .as_deref()
            .is_some_and(|sha| sha.eq_ignore_ascii_case(bin_sha))
    {
        (state.current_version.clone(), state.current_schema_version)
    } else if let (true, Some(s), Some(pid)) = (running, old_state.as_ref(), old_pid)
        && let Some(bin_sha) = existing_bin_sha.as_deref()
        && s["binary_sha256"]
            .as_str()
            .is_some_and(|sha| sha.eq_ignore_ascii_case(bin_sha))
    {
        let live_verified = if let Some(ctrl_raw) = old_ctrl.as_deref()
            && let Ok(ctrl_addr) = parse_loopback_control_addr(ctrl_raw)
            && let Ok(http) = local_probe_client()
            && let Ok(resp) = http.get(format!("http://{ctrl_addr}/health")).send().await
            && resp.status().is_success()
            && let Ok(health) = read_bounded_health_json(resp).await
        {
            health["pid"].as_u64() == Some(u64::from(pid))
        } else {
            false
        };
        if live_verified {
            (
                s["version"].as_str().map(str::to_owned),
                s["schema_version"]
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok()),
            )
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    // Preserve any existing `setup/previous` rollback binary before staging overwrites it so an
    // automatic rollback of a rejected candidate never leaves the rejected candidate in
    // `setup/previous`.
    let prior_previous: Option<(tempfile::NamedTempFile, String)> =
        if let Some((existing_prev_path, existing_prev_sha)) = previous_binary(&home.0)? {
            let setup_dir = home.path("setup");
            fs::create_dir_all(&setup_dir)?;
            let mut copy = tempfile::NamedTempFile::new_in(&setup_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(copy.path(), fs::Permissions::from_mode(0o600))?;
            }
            let mut src = File::open(&existing_prev_path).with_context(|| {
                format!(
                    "cannot snapshot existing rollback binary {}",
                    existing_prev_path.display()
                )
            })?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut total: u64 = 0;
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total
                    .checked_add(n as u64)
                    .context("existing rollback binary size overflow")?;
                ensure!(
                    total <= MAX_ARTIFACT_BYTES,
                    "existing rollback binary exceeds {MAX_ARTIFACT_BYTES} bytes"
                );
                hasher.update(&buf[..n]);
                copy.write_all(&buf[..n])?;
            }
            copy.as_file().sync_all()?;
            let copied_sha = hex::encode(hasher.finalize());
            ensure!(
                copied_sha == existing_prev_sha,
                "existing rollback binary changed while snapshotting"
            );
            Some((copy, existing_prev_sha))
        } else {
            None
        };

    state.status = "in_progress".to_owned();
    state.last_error = None;
    state.save(&home.0)?;

    let _ = append_upgrade_audit(
        &home.0,
        &UpgradeAuditEvent {
            timestamp: now(),
            event: format!("{action_label}_started"),
            from_version: old_version.clone(),
            to_version: target.target_version.clone(),
            old_pid,
            new_pid: None,
            sha256: Some(target.expected_sha256.clone()),
            outcome: "started".to_owned(),
            detail: Some(if running && !offline {
                "live handover requested".to_owned()
            } else {
                "offline replacement".to_owned()
            }),
        },
    );

    let staged =
        match update_with_options(&home.0, &target.source_path, &target.expected_sha256, force) {
            Ok(res) => res,
            Err(err) => {
                state.status = "failed".to_owned();
                state.last_error = Some(format!("{err:#}"));
                let _ = state.save(&home.0);
                let _ = append_upgrade_audit(
                    &home.0,
                    &UpgradeAuditEvent {
                        timestamp: now(),
                        event: format!("{action_label}_failed"),
                        from_version: old_version,
                        to_version: target.target_version.clone(),
                        old_pid,
                        new_pid: None,
                        sha256: Some(target.expected_sha256.clone()),
                        outcome: "failed".to_owned(),
                        detail: Some(format!("{err:#}")),
                    },
                );
                return Err(err);
            }
        };

    if staged["updated"] != true {
        state.status = "idle".to_owned();
        if let Some(ver) = old_version {
            state.current_version = Some(ver);
        }
        state.save(&home.0)?;
        return Ok(json!({
            "updated": false,
            "mode": "unchanged",
            "binary": staged["binary"],
            "sha256": staged["sha256"],
            "previous": staged["previous"],
            "manifest_verified": target.manifest_verified,
        }));
    }

    let installed_bin = PathBuf::from(
        staged["binary"]
            .as_str()
            .context("setup update returned no binary path")?,
    );
    let staged_sha = staged["sha256"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| target.expected_sha256.to_ascii_lowercase());
    let prev_backup = staged["previous"].as_object().and_then(|obj| {
        Some((
            PathBuf::from(obj.get("path")?.as_str()?),
            obj.get("sha256")?.as_str()?.to_owned(),
        ))
    });

    if !running || offline {
        let final_version = target.target_version.clone();
        state.status = "idle".to_owned();
        state.previous_sha256 = prev_backup.as_ref().map(|(_, sha)| sha.clone());
        state.previous_version = prev_backup.as_ref().and_then(|_| old_version.clone());
        state.previous_schema_version = prev_backup.as_ref().and(old_schema_version);
        state.current_version = final_version.clone();
        state.current_sha256 = Some(staged_sha.clone());
        state.current_schema_version = target.target_schema_version;
        state.available_version = None;
        state.push_history(UpgradeRecord {
            timestamp: now(),
            action: action_label.to_owned(),
            from_version: old_version.clone(),
            to_version: final_version.clone(),
            outcome: "completed".to_owned(),
            detail: Some("offline".to_owned()),
        });
        state.save(&home.0)?;
        let _ = append_upgrade_audit(
            &home.0,
            &UpgradeAuditEvent {
                timestamp: now(),
                event: format!("{action_label}_completed"),
                from_version: old_version,
                to_version: final_version,
                old_pid,
                new_pid: None,
                sha256: Some(staged_sha),
                outcome: "completed".to_owned(),
                detail: Some("offline".to_owned()),
            },
        );
        let bot_service = restart_bot_service_after_upgrade(home, offline);
        let mut resp = json!({
            "updated": true,
            "mode": "offline",
            "binary": staged["binary"],
            "sha256": staged["sha256"],
            "previous": staged["previous"],
            "manifest_verified": target.manifest_verified,
        });
        if let (Some(obj), Some(bot_val)) = (resp.as_object_mut(), bot_service) {
            obj.insert("bot_service".to_owned(), bot_val);
        }
        return Ok(resp);
    }

    let prior_prev_ref = prior_previous
        .as_ref()
        .map(|(file, sha)| (file.path(), sha.as_str()));
    let handover_result = live_cutover(
        home,
        &installed_bin,
        prev_backup.as_ref(),
        prior_prev_ref,
        old_ctrl.as_deref(),
        drain_secs,
        health_secs,
        required_schema,
    )
    .await;

    match handover_result {
        Ok((mode, new_pid, reported_version, advertised_schema)) => {
            let effective_version = target
                .target_version
                .clone()
                .unwrap_or_else(|| reported_version.clone());
            state.status = "idle".to_owned();
            state.previous_sha256 = prev_backup.as_ref().map(|(_, sha)| sha.clone());
            state.previous_version = prev_backup.as_ref().and_then(|_| old_version.clone());
            state.previous_schema_version = prev_backup.as_ref().and(old_schema_version);
            state.current_version = Some(effective_version.clone());
            state.current_sha256 = Some(staged_sha.clone());
            state.current_schema_version = advertised_schema;
            state.active_pid = Some(new_pid);
            state.available_version = None;
            state.last_error = None;
            if let Some(ver) = &target.target_version {
                state.failed_versions.remove(ver);
            }
            state.push_history(UpgradeRecord {
                timestamp: now(),
                action: action_label.to_owned(),
                from_version: old_version.clone(),
                to_version: Some(effective_version.clone()),
                outcome: "completed".to_owned(),
                detail: Some(format!("{mode}: pid {old_pid:?} -> {new_pid}")),
            });
            state.save(&home.0)?;
            let _ = append_upgrade_audit(
                &home.0,
                &UpgradeAuditEvent {
                    timestamp: now(),
                    event: format!("{action_label}_completed"),
                    from_version: old_version,
                    to_version: Some(effective_version),
                    old_pid,
                    new_pid: Some(new_pid),
                    sha256: Some(staged_sha),
                    outcome: "completed".to_owned(),
                    detail: Some(format!("{mode} (reported binary {reported_version})")),
                },
            );
            let bot_service = restart_bot_service_after_upgrade(home, false);
            let mut resp = json!({
                "updated": true,
                "mode": mode,
                "old_pid": old_pid,
                "new_pid": new_pid,
                "reported_version": reported_version,
                "target_version": target.target_version,
                "binary": staged["binary"],
                "sha256": staged["sha256"],
                "previous": staged["previous"],
                "manifest_verified": target.manifest_verified,
            });
            if let (Some(obj), Some(bot_val)) = (resp.as_object_mut(), bot_service) {
                obj.insert("bot_service".to_owned(), bot_val);
            }
            Ok(resp)
        }
        Err(err) => {
            let reason = format!("{err:#}");
            if let Some(ver) = &target.target_version {
                state.record_failed_version(ver.clone());
            }
            state.status = "rolled_back".to_owned();
            state.active_pid = old_pid;
            state.last_error = Some(reason.clone());
            state.push_history(UpgradeRecord {
                timestamp: now(),
                action: action_label.to_owned(),
                from_version: old_version.clone(),
                to_version: target.target_version.clone(),
                outcome: "rolled_back".to_owned(),
                detail: Some(reason.clone()),
            });
            let _ = state.save(&home.0);
            let _ = append_upgrade_audit(
                &home.0,
                &UpgradeAuditEvent {
                    timestamp: now(),
                    event: format!("{action_label}_rolled_back"),
                    from_version: old_version,
                    to_version: target.target_version.clone(),
                    old_pid,
                    new_pid: None,
                    sha256: Some(staged_sha),
                    outcome: "rolled_back".to_owned(),
                    detail: Some(reason.clone()),
                },
            );
            Err(err)
        }
    }
}

fn restart_bot_service_after_upgrade(home: &Home, offline: bool) -> Option<Value> {
    let opts = crate::service::ServiceOptions::default();
    let info = crate::service::service_info(home, &opts);
    let installed = info["installed"] == true;
    match home.lock_state("bot-daemon.lock") {
        Ok(false) => return None,
        Ok(true) => {}
        Err(err) => {
            return Some(json!({
                "restarted": false,
                "installed": installed,
                "running": Value::Null,
                "warning": format!(
                    "cannot inspect bot-daemon.lock ({err:#}); verify and restart the bot daemon manually"
                ),
            }));
        }
    }
    if offline {
        return Some(json!({
            "restarted": false,
            "installed": installed,
            "running": true,
            "warning": "offline mode: restart the bot daemon manually to load the updated binary",
        }));
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if installed && crate::service::is_service_active(home, &opts) {
        return Some(
            match crate::service::control_service(home, &opts, "restart") {
                Ok(res) => json!({
                    "restarted": true,
                    "installed": true,
                    "running": true,
                    "control": res,
                }),
                Err(err) => json!({
                    "restarted": false,
                    "installed": true,
                    "running": true,
                    "warning": format!("bot service restart failed after binary update: {err:#}"),
                }),
            },
        );
    }
    Some(json!({
        "restarted": false,
        "installed": installed,
        "running": true,
        "warning": "bot daemon is still running on the previous binary; restart it manually",
    }))
}

fn spawn_replacement(
    home: &Home,
    binary: &Path,
    handover: bool,
    ready_file: Option<&Path>,
    drain_secs: u64,
) -> Result<(Child, Option<PathBuf>)> {
    let mut cmd = Command::new(binary);
    cmd.env_remove("HORON_NETWORK_ACTOR")
        .env_remove("HORON_NETWORK_URL")
        .arg("--home")
        .arg(&home.0)
        .arg("--as")
        .arg("admin")
        .arg("serve")
        .arg("--control-bind")
        .arg("127.0.0.1:0")
        .arg("--drain-secs")
        .arg(drain_secs.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if handover {
        cmd.arg("--handover");
    }
    if let Some(ready) = ready_file {
        cmd.arg("--ready-file").arg(ready);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000).inherit_handles(false);
    }
    #[cfg(unix)]
    let log_path = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let path = home.path("daemon-upgrade.log");
        let prior = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "upgrade log path must be a regular non-symlink file: {}",
                    path.display()
                );
                Some(meta)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .mode(0o600)
            .custom_flags(flags)
            .open(&path)?;
        let fmeta = file.metadata()?;
        ensure!(
            fmeta.is_file() && fmeta.permissions().mode() & 0o077 == 0,
            "upgrade log must be a private regular file: {}",
            path.display()
        );
        if let Some(ref meta) = prior {
            ensure!(
                fmeta.ino() == meta.ino() && fmeta.dev() == meta.dev(),
                "upgrade log changed concurrently: {}",
                path.display()
            );
        } else {
            let cur = fs::symlink_metadata(&path)?;
            ensure!(
                !cur.file_type().is_symlink()
                    && cur.is_file()
                    && fmeta.ino() == cur.ino()
                    && fmeta.dev() == cur.dev(),
                "upgrade log changed concurrently or resolved through symlink: {}",
                path.display()
            );
        }
        file.set_len(0)?;
        cmd.stderr(Stdio::from(file));
        Some(path)
    };
    #[cfg(not(unix))]
    let log_path: Option<PathBuf> = None;

    let child = cmd
        .spawn()
        .with_context(|| format!("cannot launch replacement binary {}", binary.display()))?;
    Ok((child, log_path))
}

async fn verify_candidate(
    home: &Home,
    child: &mut Child,
    ready_file: &Path,
    log_path: Option<&Path>,
    health_secs: u64,
    required_schema: u32,
) -> Result<(u32, String, Option<u32>)> {
    let deadline = Instant::now() + Duration::from_secs(health_secs);
    let http = local_probe_client()?;
    let ep = home.endpoint()?;
    let admin = home.identity("admin")?;
    let expected_pid = child.id();

    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            let detail = log_path
                .map(|p| read_bounded_log_prefix(p, 4096))
                .unwrap_or_default();
            bail!(
                "replacement daemon exited prematurely ({status}): {}",
                detail.trim()
            );
        }
        if let Ok(raw) = read_bounded_regular_file(ready_file, MAX_LOCAL_HEALTH_BYTES, "ready file")
            && let Ok(meta) = serde_json::from_slice::<Value>(&raw)
            && meta["pid"].as_u64() == Some(u64::from(expected_pid))
            && let Some(ctrl_addr_str) = meta["control_addr"].as_str()
        {
            let ctrl_addr = parse_loopback_control_addr(ctrl_addr_str)?;
            let proto = ProtocolRange {
                min: u32::try_from(meta["protocol"]["min"].as_u64().unwrap_or(0)).unwrap_or(0),
                max: u32::try_from(meta["protocol"]["max"].as_u64().unwrap_or(0)).unwrap_or(0),
            };
            ensure!(
                proto.compatible_with(ProtocolRange::current()),
                "replacement daemon advertises incompatible protocol range {}..={}",
                proto.min,
                proto.max
            );
            if let Ok(resp) = http.get(format!("http://{ctrl_addr}/health")).send().await
                && resp.status().is_success()
                && let Ok(health) = read_bounded_health_json(resp).await
                && health["ok"] == true
                && health["draining"] == false
                && health["pid"].as_u64() == Some(u64::from(expected_pid))
            {
                let admin_bytes = Zeroizing::new(serde_json::to_vec(&admin)?);
                let ctrl_client = Client::new_direct(
                    Endpoint {
                        url: format!("http://{ctrl_addr}"),
                        relay: ep.relay.clone(),
                    },
                    "admin".into(),
                    serde_json::from_slice(&admin_bytes)?,
                )?;
                if let Ok(status) = ctrl_client.call(Action::Status { room: None }).await
                    && status["actor"] == "admin"
                {
                    let advertised_schema = status["schema_version"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok());
                    if required_schema >= 4 {
                        ensure!(
                            advertised_schema.is_some_and(|v| v >= required_schema),
                            "replacement daemon does not support on-disk database schema v{required_schema} (advertised {advertised_schema:?}); restore from a pre-v4 backup offline to downgrade"
                        );
                    }
                    let version = status["version"]
                        .as_str()
                        .or_else(|| health["version"].as_str())
                        .unwrap_or(CURRENT_VERSION)
                        .to_owned();
                    return Ok((expected_pid, version, advertised_schema));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bail!(
        "replacement daemon did not pass health and signed readiness checks within {health_secs}s"
    )
}

async fn send_shutdown(home: &Home, control_addr: Option<&str>) -> Result<()> {
    let ep = home.endpoint()?;
    let target_url = match control_addr {
        Some(raw) => format!("http://{}", parse_loopback_control_addr(raw)?),
        None => ep.url,
    };
    let client = Client::new_direct(
        Endpoint {
            url: target_url,
            relay: ep.relay,
        },
        "admin".into(),
        home.identity("admin")?,
    )?;
    client.call(Action::Shutdown).await?;
    Ok(())
}

fn restore_previous_binary(
    home: &Home,
    prev_backup: Option<&(PathBuf, String)>,
    prior_previous: Option<(&Path, &str)>,
) -> Result<()> {
    if let Some((prev_path, prev_sha)) = prev_backup {
        restore_staged_binary(&home.0, prev_path, prev_sha, prior_previous)
            .context("failed to restore previous binary during automatic rollback")?;
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn live_cutover(
    home: &Home,
    installed_bin: &Path,
    prev_backup: Option<&(PathBuf, String)>,
    prior_previous: Option<(&Path, &str)>,
    old_ctrl: Option<&str>,
    drain_secs: u64,
    health_secs: u64,
    required_schema: u32,
) -> Result<(&'static str, u32, String, Option<u32>)> {
    let validated_old_ctrl = match old_ctrl.map(parse_loopback_control_addr).transpose() {
        Ok(addr) => addr,
        Err(err) => {
            let _ = restore_previous_binary(home, prev_backup, prior_previous);
            return Err(err).context(
                "invalid previous daemon control address; rolled back automatically while keeping the running daemon alive",
            );
        }
    };
    let probe_ready = home.path(&format!(
        ".handover-probe-{}.json",
        horon_network_sdk::random_id()
    ));
    let (mut child, log_path) = match spawn_replacement(
        home,
        installed_bin,
        true,
        Some(&probe_ready),
        drain_secs,
    ) {
        Ok(spawned) => spawned,
        Err(spawn_err) => {
            let _ = restore_previous_binary(home, prev_backup, prior_previous);
            return Err(spawn_err).context(
                    "replacement binary failed to start; rolled back automatically while keeping the running daemon alive",
                );
        }
    };

    let (new_pid, reported_version, advertised_schema) = match verify_candidate(
        home,
        &mut child,
        &probe_ready,
        log_path.as_deref(),
        health_secs,
        required_schema,
    )
    .await
    {
        Ok(verified) => verified,
        Err(verify_err) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&probe_ready);
            restore_previous_binary(home, prev_backup, prior_previous)?;
            return Err(verify_err).context(
                    "replacement daemon failed readiness checks; rolled back automatically while keeping the running daemon alive",
                );
        }
    };

    // New daemon is live on the same SO_REUSEPORT address and passed signed probes.
    // Drain the previous daemon cleanly through its private control listener.
    if let Err(drain_err) = send_shutdown(home, old_ctrl).await {
        // Avoid leaving two versions splitting SO_REUSEPORT traffic if the previous daemon failed
        // to accept shutdown: stop the candidate and roll back the installed binary.
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(&probe_ready);
        let _ = restore_previous_binary(home, prev_backup, prior_previous);
        return Err(drain_err).context(
            "new daemon was ready, but draining the previous daemon failed; candidate stopped and rolled back",
        );
    }

    let drain_deadline = Instant::now() + Duration::from_secs(drain_secs.saturating_add(5));
    let http = match local_probe_client() {
        Ok(client) => client,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&probe_ready);
            let _ = restore_previous_binary(home, prev_backup, prior_previous);
            return Err(err);
        }
    };
    while Instant::now() < drain_deadline {
        let old_gone = match validated_old_ctrl {
            Some(addr) => http
                .get(format!("http://{addr}/health"))
                .send()
                .await
                .is_err(),
            None => true,
        };
        let promoted = home
            .read_daemon_state()
            .ok()
            .flatten()
            .and_then(|s| s["pid"].as_u64())
            == Some(u64::from(new_pid));
        if old_gone && promoted {
            let _ = fs::remove_file(&probe_ready);
            return Ok(("handover", new_pid, reported_version, advertised_schema));
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let _ = fs::remove_file(&probe_ready);
    // Candidate never completed promotion onto `daemon.lock`. Always kill and reap the unpromoted
    // candidate and restore on-disk binaries before returning Err so disk state stays consistent
    // with `UpgradeState` (`rolled_back`) even when the old daemon closed its control listener
    // immediately on shutdown while still draining and holding `daemon.lock`.
    let _ = child.kill();
    let _ = child.wait();
    let _ = restore_previous_binary(home, prev_backup, prior_previous);
    if !home.is_daemon_stopped() {
        bail!(
            "timed out waiting for previous daemon to drain and hand over daemon.lock (previous daemon still holds daemon.lock); candidate stopped and previous binary restored"
        );
    }
    bail!(
        "timed out waiting for replacement daemon to acquire daemon.lock and publish daemon-state.json (daemon.lock is no longer held); candidate stopped and previous binary restored"
    )
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
async fn live_cutover(
    home: &Home,
    installed_bin: &Path,
    prev_backup: Option<&(PathBuf, String)>,
    prior_previous: Option<(&Path, &str)>,
    old_ctrl: Option<&str>,
    drain_secs: u64,
    health_secs: u64,
    required_schema: u32,
) -> Result<(&'static str, u32, String, Option<u32>)> {
    if let Err(err) = send_shutdown(home, old_ctrl).await {
        let _ = restore_previous_binary(home, prev_backup, prior_previous);
        return Err(err).context("draining the previous daemon failed; restored previous binary");
    }
    let stop_timeout = Duration::from_secs(drain_secs.saturating_add(5));
    if let Err(err) = home.await_stop_within(stop_timeout).await {
        let _ = restore_previous_binary(home, prev_backup, prior_previous);
        return Err(err).context(
            "previous daemon did not stop within drain timeout; restored previous binary",
        );
    }

    let state_path = home.daemon_state_path();
    let started = spawn_replacement(home, installed_bin, false, Some(&state_path), drain_secs);
    let outcome = match started {
        Ok((mut child, log_path)) => {
            match verify_candidate(
                home,
                &mut child,
                &state_path,
                log_path.as_deref(),
                health_secs,
                required_schema,
            )
            .await
            {
                Ok(verified) => Ok(verified),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = home.await_stop().await;
                    Err(err)
                }
            }
        }
        Err(err) => Err(err),
    };

    match outcome {
        Ok((new_pid, reported_version, advertised_schema)) => {
            Ok(("cutover", new_pid, reported_version, advertised_schema))
        }
        Err(err) => {
            restore_previous_binary(home, prev_backup, prior_previous)?;
            if let Ok((mut restored, log_path)) =
                spawn_replacement(home, installed_bin, false, Some(&state_path), drain_secs)
            {
                let _ = verify_candidate(
                    home,
                    &mut restored,
                    &state_path,
                    log_path.as_deref(),
                    health_secs.max(10),
                    required_schema,
                )
                .await;
            }
            Err(err).context(
                "replacement daemon failed readiness checks; rolled back and restarted previous binary",
            )
        }
    }
}

/// Optional background update checker executed by `serve` only when `update-policy.json`
/// explicitly sets `enabled: true`.
pub async fn auto_check_loop(home: Home, mut stop_rx: tokio::sync::watch::Receiver<bool>) {
    let Ok(policy) = UpdatePolicy::load(&home.0) else {
        return;
    };
    if !policy.enabled {
        return;
    }
    let interval = Duration::from_secs(policy.check_interval_secs);
    loop {
        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        if *stop_rx.borrow() {
            break;
        }
        let Ok(current_policy) = UpdatePolicy::load(&home.0) else {
            continue;
        };
        if !current_policy.enabled {
            continue;
        }
        let Ok(report) = check_update(&home, None, None).await else {
            continue;
        };
        if current_policy.auto_apply
            && report["eligible"] == true
            && report["previously_failed"] != true
        {
            let installed = home.path(&format!(
                "bin/horon-network{}",
                std::env::consts::EXE_SUFFIX
            ));
            let is_regular = fs::symlink_metadata(&installed)
                .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file());
            if is_regular {
                let mut cmd = Command::new(&installed);
                cmd.arg("--home")
                    .arg(&home.0)
                    .arg("update")
                    .env_remove("HORON_NETWORK_URL")
                    .env_remove("HORON_NETWORK_ACTOR")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x08000000).inherit_handles(false);
                }
                if let Ok(mut child) = cmd.spawn() {
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) | Err(_) => break,
                            Ok(None) => {}
                        }
                        tokio::select! {
                            _ = stop_rx.changed() => return,
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_loopback_control_addr;

    #[test]
    fn control_addr_parser_accepts_only_loopback_with_nonzero_port() {
        assert_eq!(
            parse_loopback_control_addr("127.0.0.1:8787")
                .unwrap()
                .port(),
            8787
        );
        assert_eq!(
            parse_loopback_control_addr("[::1]:9999").unwrap().port(),
            9999
        );
        for bad in [
            "127.0.0.1:0",
            "0.0.0.0:8787",
            "192.0.2.10:8787",
            "evil.example:80",
            "127.0.0.1:8787/health",
            "",
        ] {
            assert!(
                parse_loopback_control_addr(bad).is_err(),
                "should reject non-loopback or malformed control addr: {bad}"
            );
        }
    }
}
