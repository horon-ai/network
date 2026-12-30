//! Signed release manifests, protocol compatibility checks, update policy, and upgrade audit state.

use anyhow::{Context, Result, bail, ensure};
use horon_network_crypto::{Identity, Public, sign_manifest, verify_manifest};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use crate::{hex, managed, read_managed_file, write_atomic};

/// Lowest wire protocol version supported by this release.
pub const CURRENT_PROTOCOL_MIN: u32 = 1;
/// Highest wire protocol version supported by this release.
pub const CURRENT_PROTOCOL_MAX: u32 = 1;
/// Highest SQLite schema version (`PRAGMA user_version`) supported by this release.
pub const CURRENT_SCHEMA_VERSION: u32 = 4;
/// Maximum accepted release manifest JSON size (256 KiB).
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum accepted binary artifact size (256 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

const MAX_HISTORY_RECORDS: usize = 20;
const MAX_FAILED_VERSIONS: usize = 64;
const POLICY_FILE: &str = "update-policy.json";
const STATE_FILE: &str = "setup/upgrade-state.json";
const AUDIT_FILE: &str = "setup/upgrade-audit.jsonl";

/// Inclusive wire protocol version range advertised by a release or live daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolRange {
    pub min: u32,
    pub max: u32,
}

impl ProtocolRange {
    /// Returns the wire protocol range supported by the current binary.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            min: CURRENT_PROTOCOL_MIN,
            max: CURRENT_PROTOCOL_MAX,
        }
    }

    /// Returns `true` when two protocol ranges share at least one version.
    #[must_use]
    pub const fn compatible_with(self, other: Self) -> bool {
        self.min >= 1 && other.min >= 1 && self.min <= other.max && other.min <= self.max
    }
}

/// Download metadata and integrity pin for one target triple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    pub url: String,
    pub sha256: String,
    pub size: u64,
}

/// Canonical unsigned release metadata covered by an ML-DSA-65 signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub protocol: ProtocolRange,
    pub min_schema_version: u32,
    pub published_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    pub artifacts: BTreeMap<String, ArtifactEntry>,
}

/// A release manifest paired with its signer public key and ML-DSA-65 signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReleaseManifest {
    pub manifest: ReleaseManifest,
    pub signer: Public,
    pub signature: String,
}

/// Result of evaluating a verified manifest against the currently installed version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeEligibility {
    /// Target version is strictly newer (or allowed by explicit downgrade flag) and compatible.
    Eligible,
    /// Installed version already matches the target version.
    UpToDate,
}

impl ReleaseManifest {
    /// Validates every field of the manifest without checking a cryptographic signature.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "unsupported manifest schema_version {}",
            self.schema_version
        );
        Version::parse(&self.version).context("manifest version must be valid SemVer")?;
        ensure!(
            self.protocol.min >= 1 && self.protocol.min <= self.protocol.max,
            "invalid manifest protocol range"
        );
        ensure!(
            self.min_schema_version >= 1,
            "min_schema_version must be at least 1"
        );
        ensure!(
            !self.published_at.trim().is_empty()
                && self.published_at.len() <= 64
                && !self.published_at.chars().any(char::is_control),
            "invalid published_at timestamp"
        );
        if let Some(notes) = &self.notes_url {
            validate_https_url(notes, "notes_url")?;
        }
        ensure!(
            !self.artifacts.is_empty() && self.artifacts.len() <= 16,
            "manifest must contain 1 to 16 target artifacts"
        );
        for (target, artifact) in &self.artifacts {
            ensure!(
                !target.is_empty()
                    && target.len() <= 64
                    && target
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid target triple in manifest"
            );
            validate_https_url(&artifact.url, "artifact url")?;
            ensure!(
                artifact.sha256.len() == 64
                    && artifact
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "artifact sha256 must be 64 lowercase hexadecimal characters"
            );
            ensure!(
                (1..=MAX_ARTIFACT_BYTES).contains(&artifact.size),
                "artifact size must be between 1 and {MAX_ARTIFACT_BYTES} bytes"
            );
        }
        Ok(())
    }

    /// Returns deterministic canonical JSON bytes used as the signing input.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).context("cannot serialize release manifest")
    }

    /// Checks SemVer ordering and protocol compatibility against the running version.
    pub fn check_eligibility(
        &self,
        current_version: &str,
        allow_downgrade: bool,
    ) -> Result<UpgradeEligibility> {
        self.validate()?;
        ensure!(
            self.protocol.compatible_with(ProtocolRange::current()),
            "release protocol range {}..={} is incompatible with current {}..={}",
            self.protocol.min,
            self.protocol.max,
            CURRENT_PROTOCOL_MIN,
            CURRENT_PROTOCOL_MAX
        );
        ensure!(
            self.min_schema_version <= CURRENT_SCHEMA_VERSION,
            "release requires schema version {} (current binary supports up to {}); use an offline backup/restore migration",
            self.min_schema_version,
            CURRENT_SCHEMA_VERSION
        );
        let current = Version::parse(current_version).context("invalid current version")?;
        let target = Version::parse(&self.version).context("invalid target version")?;
        if target == current {
            return Ok(UpgradeEligibility::UpToDate);
        }
        if target < current && !allow_downgrade {
            bail!(
                "refusing downgrade from {current} to {target}; use rollback or explicit downgrade"
            );
        }
        Ok(UpgradeEligibility::Eligible)
    }

    /// Looks up the artifact entry for the specified target triple.
    pub fn artifact_for(&self, target: &str) -> Result<&ArtifactEntry> {
        self.artifacts
            .get(target)
            .with_context(|| format!("release manifest has no artifact for target `{target}`"))
    }
}

impl SignedReleaseManifest {
    /// Signs `manifest` with `signer` using domain-separated ML-DSA-65.
    pub fn sign(manifest: ReleaseManifest, signer: &Identity) -> Result<Self> {
        let canonical = manifest.canonical_bytes()?;
        let sig = sign_manifest(signer, &canonical)?;
        Ok(Self {
            manifest,
            signer: signer.public(),
            signature: hex(&sig),
        })
    }

    /// Parses a signed manifest from JSON bytes with an upper size limit.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_MANIFEST_BYTES,
            "release manifest exceeds {MAX_MANIFEST_BYTES} bytes"
        );
        serde_json::from_slice(bytes).context("invalid signed release manifest JSON")
    }

    /// Verifies that the manifest matches `pinned_signer` and carries a valid ML-DSA-65 signature.
    pub fn verify(&self, pinned_signer: &Public) -> Result<()> {
        ensure!(
            self.signer == *pinned_signer,
            "release manifest signer does not match pinned key"
        );
        let canonical = self.manifest.canonical_bytes()?;
        let sig_bytes = decode_hex(&self.signature).context("invalid hex signature")?;
        verify_manifest(pinned_signer, &canonical, &sig_bytes)
    }
}

/// Returns the Rust target triple for the current host platform.
#[must_use]
pub const fn current_target() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unknown"
    }
}

/// Operator-configured automatic update check policy (`home/update-policy.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePolicy {
    /// Whether periodic background manifest checks are enabled. Off by default.
    #[serde(default)]
    pub enabled: bool,
    /// HTTPS URL pointing to the signed release manifest JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    /// Pinned ML-DSA-65/X-Wing release signing public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Public>,
    /// Seconds between automatic checks (`300..=604800`, default 24 hours).
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,
    /// Whether verified compatible updates are applied automatically. Off by default.
    #[serde(default)]
    pub auto_apply: bool,
    /// Seconds to wait for active requests and sockets to drain (`5..=300`, default 30).
    #[serde(default = "default_drain_timeout")]
    pub drain_timeout_secs: u64,
    /// Seconds to wait for the new process health and signed probe (`3..=120`, default 15).
    #[serde(default = "default_health_timeout")]
    pub health_timeout_secs: u64,
}

const fn default_check_interval() -> u64 {
    86_400
}
const fn default_drain_timeout() -> u64 {
    30
}
const fn default_health_timeout() -> u64 {
    15
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            manifest_url: None,
            signer: None,
            check_interval_secs: default_check_interval(),
            auto_apply: false,
            drain_timeout_secs: default_drain_timeout(),
            health_timeout_secs: default_health_timeout(),
        }
    }
}

impl UpdatePolicy {
    /// Validates policy bounds and required fields when enabled.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (300..=604_800).contains(&self.check_interval_secs),
            "check_interval_secs must be between 300 and 604800"
        );
        ensure!(
            (5..=300).contains(&self.drain_timeout_secs),
            "drain_timeout_secs must be between 5 and 300"
        );
        ensure!(
            (3..=120).contains(&self.health_timeout_secs),
            "health_timeout_secs must be between 3 and 120"
        );
        if let Some(url) = &self.manifest_url {
            validate_https_url(url, "manifest_url")?;
        }
        if self.enabled || self.auto_apply {
            ensure!(
                self.manifest_url.is_some() && self.signer.is_some(),
                "enabled update policy requires both manifest_url and a pinned signer key"
            );
        }
        Ok(())
    }

    /// Loads `home/update-policy.json` or returns the disabled default when absent.
    pub fn load(home: &Path) -> Result<Self> {
        let path = managed(home, POLICY_FILE)?;
        let Some(bytes) = read_managed_file(&path, MAX_MANIFEST_BYTES as u64)? else {
            return Ok(Self::default());
        };
        let policy: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("invalid update policy {}", path.display()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validates and atomically writes `home/update-policy.json`.
    pub fn save(&self, home: &Path) -> Result<()> {
        self.validate()?;
        let path = managed(home, POLICY_FILE)?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        write_atomic(&path, &bytes, Some(0o600))
    }
}

/// One historical upgrade or rollback transition stored in [`UpgradeState`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeRecord {
    pub timestamp: i64,
    pub action: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Durable upgrade and anti-loop state stored at `home/setup/upgrade-state.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeState {
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_schema_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_schema_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Versions that previously failed verification/health checks; auto-apply skips them to avoid loops.
    #[serde(default)]
    pub failed_versions: BTreeSet<String>,
    #[serde(default)]
    pub history: Vec<UpgradeRecord>,
}

fn default_status() -> String {
    "idle".to_owned()
}

impl UpgradeState {
    /// Loads `home/setup/upgrade-state.json` or returns a clean default when absent.
    pub fn load(home: &Path) -> Result<Self> {
        let path = managed(home, STATE_FILE)?;
        let Some(bytes) = read_managed_file(&path, MAX_MANIFEST_BYTES as u64)? else {
            return Ok(Self {
                status: default_status(),
                ..Self::default()
            });
        };
        let state: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("invalid upgrade state {}", path.display()))?;
        ensure!(
            state.history.len() <= MAX_HISTORY_RECORDS
                && state.failed_versions.len() <= MAX_FAILED_VERSIONS,
            "upgrade state exceeds bounded history limits"
        );
        Ok(state)
    }

    /// Records a version that failed verification while keeping `failed_versions` bounded.
    pub fn record_failed_version(&mut self, version: String) {
        self.failed_versions.insert(version);
        while self.failed_versions.len() > MAX_FAILED_VERSIONS {
            let _ = self.failed_versions.pop_first();
        }
    }

    /// Appends a bounded history record.
    pub fn push_history(&mut self, record: UpgradeRecord) {
        self.history.push(record);
        if self.history.len() > MAX_HISTORY_RECORDS {
            let extra = self.history.len() - MAX_HISTORY_RECORDS;
            self.history.drain(..extra);
        }
    }

    /// Atomically persists `home/setup/upgrade-state.json`.
    pub fn save(&self, home: &Path) -> Result<()> {
        let path = managed(home, STATE_FILE)?;
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        write_atomic(&path, &bytes, Some(0o600))
    }
}

/// One append-only audit line written to `home/setup/upgrade-audit.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpgradeAuditEvent {
    pub timestamp: i64,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Appends one structured upgrade audit record to `home/setup/upgrade-audit.jsonl`.
pub fn append_upgrade_audit(home: &Path, event: &UpgradeAuditEvent) -> Result<()> {
    let path = managed(home, AUDIT_FILE)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) => ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "upgrade audit log must be a regular non-symlink file: {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_all()?;
    Ok(())
}

fn validate_https_url(url: &str, label: &str) -> Result<()> {
    ensure!(
        url.starts_with("https://")
            && url.len() > "https://".len()
            && url.len() <= 2048
            && !url.contains(char::is_whitespace)
            && !url.chars().any(char::is_control),
        "{label} must be a single-line HTTPS URL"
    );
    let rest = &url["https://".len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    ensure!(
        !authority.is_empty()
            && !authority.starts_with(':')
            && !authority.starts_with('.')
            && !authority.contains('@')
            && !rest.contains(['\\', '#']),
        "{label} must have a valid host without credentials, backslashes, or a fragment"
    );
    Ok(())
}

fn decode_hex(input: &str) -> Result<Vec<u8>> {
    ensure!(
        !input.is_empty() && input.len().is_multiple_of(2),
        "hex string must have non-zero even length"
    );
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex character"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_enforces_schema_v4_compatibility_contract() {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            current_target().to_owned(),
            ArtifactEntry {
                url: "https://github.com/horon-ai/network/releases/download/v0.2.0/horon-network"
                    .into(),
                sha256: "a".repeat(64),
                size: 1024,
            },
        );
        let mut manifest = ReleaseManifest {
            schema_version: 1,
            version: "0.2.0".into(),
            protocol: ProtocolRange::current(),
            min_schema_version: 4,
            published_at: "2026-12-30T00:00:00Z".into(),
            notes_url: None,
            artifacts,
        };
        assert_eq!(
            manifest.check_eligibility("0.1.1", false).unwrap(),
            UpgradeEligibility::Eligible
        );
        manifest.min_schema_version = 5;
        let err = manifest.check_eligibility("0.1.1", false).unwrap_err();
        assert!(
            err.to_string().contains("schema version 5"),
            "unexpected error: {err}"
        );
    }
}
