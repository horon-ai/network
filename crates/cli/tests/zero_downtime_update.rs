use horon_network_crypto::Identity;
use horon_network_sdk::{Action, Client, Endpoint};
use horon_network_setup::{
    ArtifactEntry, ProtocolRange, ReleaseManifest, acquire_upgrade_lock, current_target,
    file_sha256,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_horon-network");

struct Node {
    _temp: tempfile::TempDir,
    home: PathBuf,
    addr: String,
}

impl Node {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("node");
        static PORTS: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
        let mut ports = PORTS.lock().unwrap();
        let base = 18500u16 + (std::process::id() as u16 % 3500);
        let addr = (0u16..2000)
            .find_map(|offset| {
                let port = base + offset;
                if ports.contains(&port) {
                    return None;
                }
                let listener = TcpListener::bind(("127.0.0.1", port)).ok()?;
                let local = listener.local_addr().ok()?;
                ports.push(local.port());
                Some(local.to_string())
            })
            .expect("free loopback test port");
        Self {
            _temp: temp,
            home,
            addr,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.arg("--home")
            .arg(&self.home)
            .arg("--json")
            .env_remove("HORON_NETWORK_URL")
            .env_remove("HORON_NETWORK_ACTOR");
        cmd
    }

    fn ok(&self, args: &[&str]) -> Value {
        decode(self.cmd().args(args).output().unwrap())
    }

    fn deny(&self, args: &[&str]) -> Value {
        let o = self.cmd().args(args).output().unwrap();
        assert!(!o.status.success(), "unexpected acceptance {args:?}");
        let err: Value = serde_json::from_slice(&o.stderr).unwrap();
        assert!(err["error"].is_string());
        err
    }

    fn setup(&self) -> Value {
        self.ok(&["setup", "--bind", &self.addr])
    }

    fn sdk_client(&self, actor: &str, scheme: &str) -> Client {
        let ep: Endpoint =
            serde_json::from_slice(&fs::read(self.home.join("endpoint.json")).unwrap()).unwrap();
        let id: Identity = serde_json::from_slice(
            &fs::read(self.home.join(format!("actor-{actor}.key"))).unwrap(),
        )
        .unwrap();
        Client::new(
            Endpoint {
                url: format!("{scheme}://{}", self.addr),
                relay: ep.relay,
            },
            actor.to_owned(),
            id,
        )
        .unwrap()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.cmd().arg("shutdown").output();
    }
}

fn decode(o: Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn write_secret_key(path: &Path, id: &Identity) {
    fs::write(path, serde_json::to_vec(id).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct SignedManifestSpec<'a> {
    version: &'a str,
    protocol: ProtocolRange,
    min_schema_version: u32,
    artifact_path: &'a Path,
    signer_key_path: &'a Path,
    stem: &'a str,
}

fn write_signed_manifest_spec(
    node: &Node,
    dir: &Path,
    spec: SignedManifestSpec<'_>,
) -> (PathBuf, PathBuf) {
    let sha256 = file_sha256(spec.artifact_path).unwrap();
    let size = fs::metadata(spec.artifact_path).unwrap().len();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target().to_owned(),
        ArtifactEntry {
            url: format!(
                "https://github.com/horon-ai/network/releases/download/v{}/bin",
                spec.version
            ),
            sha256,
            size,
        },
    );
    let unsigned = ReleaseManifest {
        schema_version: 1,
        version: spec.version.to_owned(),
        protocol: spec.protocol,
        min_schema_version: spec.min_schema_version,
        published_at: "2026-12-30T00:00:00Z".into(),
        notes_url: Some(format!(
            "https://github.com/horon-ai/network/releases/tag/v{}",
            spec.version
        )),
        artifacts,
    };
    let unsigned_path = dir.join(format!("{}.unsigned.json", spec.stem));
    let signed_path = dir.join(format!("{}.signed.json", spec.stem));
    let pub_path = dir.join(format!("{}.pub.json", spec.stem));
    fs::write(
        &unsigned_path,
        serde_json::to_vec_pretty(&unsigned).unwrap(),
    )
    .unwrap();
    node.ok(&[
        "manifest-sign",
        unsigned_path.to_str().unwrap(),
        "--key",
        spec.signer_key_path.to_str().unwrap(),
        "--output",
        signed_path.to_str().unwrap(),
        "--public-out",
        pub_path.to_str().unwrap(),
    ]);
    (signed_path, pub_path)
}

fn write_signed_manifest(
    node: &Node,
    dir: &Path,
    version: &str,
    protocol: ProtocolRange,
    artifact_path: &Path,
    signer_key_path: &Path,
    stem: &str,
) -> (PathBuf, PathBuf) {
    write_signed_manifest_spec(
        node,
        dir,
        SignedManifestSpec {
            version,
            protocol,
            min_schema_version: horon_network_setup::CURRENT_SCHEMA_VERSION,
            artifact_path,
            signer_key_path,
            stem,
        },
    )
}

#[test]
fn manifest_signing_enforces_pin_integrity_protocol_downgrade_and_lock_rules() {
    let n = Node::new();
    n.setup();
    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    let other_key = work.path().join("other.key");
    write_secret_key(&signer_key, &Identity::generate());
    let other_id = Identity::generate();
    write_secret_key(&other_key, &other_id);
    let other_pub = work.path().join("other.pub.json");
    fs::write(&other_pub, serde_json::to_vec(&other_id.public()).unwrap()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_key = work.path().join("loose.key");
        fs::write(
            &loose_key,
            serde_json::to_vec(&Identity::generate()).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&loose_key, fs::Permissions::from_mode(0o644)).unwrap();
        let dummy_unsigned = work.path().join("dummy.unsigned.json");
        fs::write(&dummy_unsigned, b"{}").unwrap();
        let err = n.deny(&[
            "manifest-sign",
            dummy_unsigned.to_str().unwrap(),
            "--key",
            loose_key.to_str().unwrap(),
            "--output",
            work.path().join("never.json").to_str().unwrap(),
        ]);
        assert!(
            err["error"].as_str().unwrap().contains("chmod 600"),
            "expected chmod 600 rejection, got: {err}"
        );
    }

    let bin_path = Path::new(BIN);
    let (signed, pub_key) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.0",
        ProtocolRange::current(),
        bin_path,
        &signer_key,
        "v020",
    );

    let check = n.ok(&[
        "update-check",
        "--manifest",
        signed.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
    ]);
    assert_eq!(check["eligible"], true);
    assert_eq!(check["target_version"], "0.2.0");

    // Local manifest loader refuses symlinks.
    #[cfg(unix)]
    {
        let manifest_link = work.path().join("manifest-link.json");
        std::os::unix::fs::symlink(&signed, &manifest_link).unwrap();
        n.deny(&[
            "update-check",
            "--manifest",
            manifest_link.to_str().unwrap(),
            "--signer",
            pub_key.to_str().unwrap(),
        ]);
    }

    // Untrusted signer key is rejected.
    n.deny(&[
        "update-check",
        "--manifest",
        signed.to_str().unwrap(),
        "--signer",
        other_pub.to_str().unwrap(),
    ]);

    // Tampered signed manifest is rejected.
    let mut tampered: Value = serde_json::from_slice(&fs::read(&signed).unwrap()).unwrap();
    tampered["manifest"]["version"] = Value::String("0.2.1".into());
    let tampered_path = work.path().join("tampered.json");
    fs::write(&tampered_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    n.deny(&[
        "update-check",
        "--manifest",
        tampered_path.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
    ]);

    // Incompatible protocol range is rejected on update.
    let (bad_proto, _) = write_signed_manifest(
        &n,
        work.path(),
        "0.3.0",
        ProtocolRange { min: 9, max: 10 },
        bin_path,
        &signer_key,
        "badproto",
    );
    n.deny(&[
        "update",
        "--manifest",
        bad_proto.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        BIN,
    ]);

    // Plain HTTP and credential-bearing HTTPS manifest URLs are rejected before network I/O.
    n.deny(&[
        "update-check",
        "--manifest",
        "http://example.invalid/release-manifest.json",
        "--signer",
        pub_key.to_str().unwrap(),
    ]);
    n.deny(&[
        "update-check",
        "--manifest",
        "https://user:pass@example.invalid/release-manifest.json",
        "--signer",
        pub_key.to_str().unwrap(),
    ]);

    // Downgrade is refused without explicit --allow-downgrade.
    let (older, _) = write_signed_manifest(
        &n,
        work.path(),
        "0.0.1",
        ProtocolRange::current(),
        bin_path,
        &signer_key,
        "older",
    );
    n.deny(&[
        "update",
        "--manifest",
        older.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        BIN,
    ]);

    // Artifact checksum mismatch is refused.
    let wrong_file = work.path().join("wrong-bin");
    fs::write(&wrong_file, b"not the expected artifact").unwrap();
    n.deny(&[
        "update",
        "--manifest",
        signed.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        wrong_file.to_str().unwrap(),
    ]);

    // Update policy round-trip validates HTTPS URL and pinned signer.
    let policy = n.ok(&[
        "update-policy",
        "--enable",
        "--manifest-url",
        "https://github.com/horon-ai/network/releases/latest/download/release-manifest.json",
        "--signer",
        pub_key.to_str().unwrap(),
        "--interval-secs",
        "600",
    ]);
    assert_eq!(policy["enabled"], true);
    assert_eq!(policy["saved"], true);

    // Concurrent upgrade lock prevents overlapping upgrades.
    let _held = acquire_upgrade_lock(&n.home).unwrap();
    n.deny(&[
        "update",
        "--manifest",
        signed.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        BIN,
        "--force",
    ]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_zero_downtime_update_and_manual_rollback_preserve_traffic() {
    let n = Node::new();
    n.setup();
    n.ok(&["create", "ops"]);
    n.ok(&["invite", "ops", "omp"]);
    n.ok(&["--as", "omp", "join", "ops"]);

    let before_status = n.ok(&["update-status"]);
    let old_pid = before_status["daemon"]["pid"].as_u64().unwrap();

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());
    let (signed, pub_key) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.0",
        ProtocolRange::current(),
        Path::new(BIN),
        &signer_key,
        "live",
    );

    let http_client = n.sdk_client("admin", "http");
    let ws_client = n.sdk_client("omp", "ws");
    let sent_count = Arc::new(AtomicUsize::new(0));
    let ws_stop = Arc::new(AtomicBool::new(false));
    let ws_ok_count = Arc::new(AtomicUsize::new(0));

    let sent_counter = sent_count.clone();
    let writer = tokio::spawn(async move {
        for i in 0..20usize {
            let reply = http_client
                .call(Action::Send {
                    room: "ops".into(),
                    text: format!("live-{i}"),
                    parent: None,
                    id: Some(format!("live-msg-{i}")),
                    permit: None,
                    link: None,
                    attachment: None,
                    ciphertext: None,
                    epoch: None,
                    responders: None,
                    require_all: false,
                    require: None,
                    no_require: false,
                    deadline: None,
                    max_retries: None,
                })
                .await
                .unwrap_or_else(|e| panic!("HTTP send {i} failed during handover: {e:#}"));
            assert!(reply["seq"].as_i64().unwrap() > 0);
            sent_counter.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });

    let ws_stop_flag = ws_stop.clone();
    let ws_counter = ws_ok_count.clone();
    let ws_reader = tokio::spawn(async move {
        while !ws_stop_flag.load(Ordering::SeqCst) {
            let rooms = ws_client
                .call(Action::Rooms)
                .await
                .unwrap_or_else(|e| panic!("WS read failed during handover: {e:#}"));
            assert!(rooms.is_array());
            ws_counter.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    });

    // Wait until live traffic is actively flowing before triggering the upgrade.
    for _ in 0..100 {
        if sent_count.load(Ordering::SeqCst) >= 3 && ws_ok_count.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let home_dir = n.home.clone();
    let signed_str = signed.to_str().unwrap().to_owned();
    let pub_str = pub_key.to_str().unwrap().to_owned();
    let upgrade_out = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(BIN);
        cmd.arg("--home")
            .arg(&home_dir)
            .arg("--json")
            .env_remove("HORON_NETWORK_URL")
            .env_remove("HORON_NETWORK_ACTOR")
            .args([
                "update",
                "--manifest",
                &signed_str,
                "--signer",
                &pub_str,
                "--artifact",
                BIN,
                "--force",
                "--drain-secs",
                "10",
                "--health-secs",
                "15",
            ]);
        decode(cmd.output().unwrap())
    })
    .await
    .unwrap();

    writer.await.unwrap();
    ws_stop.store(true, Ordering::SeqCst);
    ws_reader.await.unwrap();

    assert_eq!(upgrade_out["updated"], true);
    assert_eq!(upgrade_out["manifest_verified"], true);
    let new_pid = upgrade_out["new_pid"].as_u64().unwrap();
    assert_ne!(new_pid, old_pid);
    #[cfg(unix)]
    assert_eq!(upgrade_out["mode"], "handover");
    #[cfg(not(unix))]
    assert_eq!(upgrade_out["mode"], "cutover");
    assert!(ws_ok_count.load(Ordering::SeqCst) >= 5);

    // Every single message landed exactly once with zero loss and zero duplicates.
    let history = n.ok(&["history", "ops", "--after", "0"]);
    let rows = history.as_array().unwrap();
    assert_eq!(rows.len(), 20);
    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(row["seq"], (idx + 1) as i64);
        assert_eq!(row["untrusted"]["text"], format!("live-{idx}"));
    }

    // Audit log recorded both start and completion with PID transition.
    let audit = fs::read_to_string(n.home.join("setup/upgrade-audit.jsonl")).unwrap();
    assert!(audit.contains("upgrade_started"));
    assert!(audit.contains("upgrade_completed"));

    // Manual rollback also replaces the live daemon cleanly and preserves traffic.
    let rb = n.ok(&["rollback", "--drain-secs", "10", "--health-secs", "15"]);
    assert_eq!(rb["updated"], true);
    let rb_pid = rb["new_pid"].as_u64().unwrap();
    assert_ne!(rb_pid, new_pid);

    n.ok(&["send", "ops", "after-rollback", "--id", "after-rb-1"]);
    let tail = n.ok(&["history", "ops", "--after", "20"]);
    assert_eq!(tail[0]["untrusted"]["text"], "after-rollback");
    assert_eq!(n.ok(&["doctor"])["ok"], true);
}

#[test]
fn broken_replacement_binary_triggers_automatic_rollback_and_keeps_service_alive() {
    let n = Node::new();
    let setup = n.setup();
    let original_sha = setup["install"]["sha256"].as_str().unwrap().to_owned();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
    n.ok(&["create", "resilience"]);
    n.ok(&["send", "resilience", "before-bad-update", "--id", "r1"]);

    let pid_before = n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap();

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    let bad_bin = work
        .path()
        .join(format!("broken-horon{}", std::env::consts::EXE_SUFFIX));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&bad_bin, "#!/bin/sh\necho simulated-failure >&2\nexit 42\n").unwrap();
        fs::set_permissions(&bad_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::write(&bad_bin, b"corrupt-non-pe-executable").unwrap();
    }

    let (bad_manifest, pub_key) = write_signed_manifest(
        &n,
        work.path(),
        "0.9.9",
        ProtocolRange::current(),
        &bad_bin,
        &signer_key,
        "broken",
    );

    let err = n.deny(&[
        "update",
        "--manifest",
        bad_manifest.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        bad_bin.to_str().unwrap(),
        "--health-secs",
        "4",
    ]);
    assert!(
        err["error"].as_str().unwrap().contains("rolled back"),
        "expected rollback message, got: {err}"
    );

    // Installed binary was automatically restored to the original verified digest.
    assert_eq!(file_sha256(&installed_bin).unwrap(), original_sha);

    // Service remains healthy and accepts writes without data loss.
    assert_eq!(n.ok(&["doctor"])["ok"], true);
    n.ok(&["send", "resilience", "after-auto-rollback", "--id", "r2"]);
    let rows = n.ok(&["history", "resilience", "--after", "0"]);
    assert_eq!(rows.as_array().unwrap().len(), 2);

    let after_status = n.ok(&["update-status"]);
    #[cfg(unix)]
    assert_eq!(
        after_status["daemon"]["pid"].as_u64().unwrap(),
        pid_before,
        "original daemon should remain alive untouched on Unix handover failure"
    );
    let _ = pid_before;
    assert_eq!(after_status["state"]["status"], "rolled_back");
    assert!(
        after_status["state"]["failed_versions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "0.9.9"),
        "failed version must be recorded for anti-loop protection"
    );

    let audit = fs::read_to_string(n.home.join("setup/upgrade-audit.jsonl")).unwrap();
    assert!(audit.contains("upgrade_rolled_back"));

    // Anti-loop guard refuses retrying the failed version without --force.
    let retry_err = n.deny(&[
        "update",
        "--manifest",
        bad_manifest.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        bad_bin.to_str().unwrap(),
    ]);
    assert!(
        retry_err["error"]
            .as_str()
            .unwrap()
            .contains("previously failed"),
        "expected anti-loop rejection, got: {retry_err}"
    );
}

#[test]
fn update_policy_and_offline_update_rollback_preserve_state() {
    let n = Node::new();
    let setup = n.setup();
    let orig_sha = setup["install"]["sha256"].as_str().unwrap().to_owned();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    // Signed manifest matching the running version reports up_to_date without --force.
    let (same_manifest, pub_key) = write_signed_manifest(
        &n,
        work.path(),
        env!("CARGO_PKG_VERSION"),
        ProtocolRange::current(),
        Path::new(BIN),
        &signer_key,
        "same",
    );
    let check_same = n.ok(&[
        "update-check",
        "--manifest",
        same_manifest.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
    ]);
    assert_eq!(check_same["status"], "up_to_date");
    assert_eq!(check_same["eligible"], false);

    let noop = n.ok(&[
        "update",
        "--manifest",
        same_manifest.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        BIN,
    ]);
    assert_eq!(noop["updated"], false);
    assert_eq!(noop["status"], "up_to_date");

    // Configure update-policy, verify conflicting flags are refused, and disable cleanly.
    n.deny(&["update-policy", "--enable", "--disable"]);
    n.deny(&["update-policy", "--disable", "--auto-apply", "true"]);
    let enabled = n.ok(&[
        "update-policy",
        "--enable",
        "--manifest-url",
        "https://github.com/horon-ai/network/releases/latest/download/release-manifest.json",
        "--signer",
        pub_key.to_str().unwrap(),
        "--interval-secs",
        "3600",
        "--drain-secs",
        "15",
        "--health-secs",
        "10",
    ]);
    assert_eq!(enabled["saved"], true);
    assert_eq!(enabled["enabled"], true);
    assert_eq!(enabled["check_interval_secs"], 3600);
    assert_eq!(enabled["drain_timeout_secs"], 15);
    assert_eq!(enabled["health_timeout_secs"], 10);

    let disabled = n.ok(&["update-policy", "--disable"]);
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["auto_apply"], false);

    // Stop daemon and verify offline update + offline rollback restore the exact binary.
    n.ok(&["shutdown"]);
    let next_bin = work.path().join("offline-next-bin");
    fs::write(&next_bin, b"offline-staged-binary-payload").unwrap();
    let next_sha = file_sha256(&next_bin).unwrap();
    let (next_manifest, _) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.5",
        ProtocolRange::current(),
        &next_bin,
        &signer_key,
        "offline",
    );

    let off_upd = n.ok(&[
        "update",
        "--offline",
        "--manifest",
        next_manifest.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        next_bin.to_str().unwrap(),
    ]);
    assert_eq!(off_upd["updated"], true);
    assert_eq!(off_upd["mode"], "offline");
    assert_eq!(file_sha256(&installed_bin).unwrap(), next_sha);

    let off_rb = n.ok(&["rollback", "--offline"]);
    assert_eq!(off_rb["updated"], true);
    assert_eq!(off_rb["mode"], "offline");
    assert_eq!(file_sha256(&installed_bin).unwrap(), orig_sha);

    // Oversized signing key (> 64 KiB) is refused before parsing.
    let unsigned_manifest = work.path().join("offline.unsigned.json");
    let oversized_key = work.path().join("oversized.key");
    fs::write(&oversized_key, vec![b' '; 64 * 1024 + 16]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&oversized_key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out_ignored = work.path().join("out-ignored.json");
    n.deny(&[
        "manifest-sign",
        unsigned_manifest.to_str().unwrap(),
        "--key",
        oversized_key.to_str().unwrap(),
        "--output",
        out_ignored.to_str().unwrap(),
    ]);

    // Symlinked output destinations are refused without modifying the symlink target.
    #[cfg(unix)]
    {
        let protected = work.path().join("protected.txt");
        fs::write(&protected, "untouched").unwrap();
        let symlink_out = work.path().join("out-link.json");
        std::os::unix::fs::symlink(&protected, &symlink_out).unwrap();
        n.deny(&[
            "manifest-sign",
            unsigned_manifest.to_str().unwrap(),
            "--key",
            signer_key.to_str().unwrap(),
            "--output",
            symlink_out.to_str().unwrap(),
        ]);
        assert_eq!(fs::read_to_string(&protected).unwrap(), "untouched");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schema_v4_guards_downgrade_manifest_live_candidate_and_offline_rollback() {
    let n = Node::new();
    let setup = n.setup();
    let orig_sha = setup["install"]["sha256"].as_str().unwrap().to_owned();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
    n.ok(&["create", "schema-guard"]);
    n.ok(&["send", "schema-guard", "v4-msg-1", "--id", "sg-1"]);

    // Verify v4 daemon advertises schema_version 4 in both /health and daemon-state.json.
    let health = n.ok(&["health"]);
    assert_eq!(health["schema_version"], 4);
    let status_before = n.ok(&["update-status"]);
    let pid_before = status_before["daemon"]["pid"].as_u64().unwrap();
    assert_eq!(status_before["daemon"]["schema_version"], 4);

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    // 1. `--allow-downgrade` with a signed pre-v4 manifest (`min_schema_version: 1`, both an older
    //    SemVer release like 0.1.1 and a 0.1.2 manifest) against a v4 DB must fail closed BEFORE
    //    staging/handover.
    let fake_v012_bin = work.path().join("fake-v012-bin");
    fs::write(&fake_v012_bin, b"simulated-v012-artifact").unwrap();
    for (ver, stem) in [("0.1.1", "v011"), ("0.1.2", "v012")] {
        let (legacy_manifest, pub_key) = write_signed_manifest_spec(
            &n,
            work.path(),
            SignedManifestSpec {
                version: ver,
                protocol: ProtocolRange::current(),
                min_schema_version: 1,
                artifact_path: &fake_v012_bin,
                signer_key_path: &signer_key,
                stem,
            },
        );
        let downgrade_err = n.deny(&[
            "update",
            "--allow-downgrade",
            "--manifest",
            legacy_manifest.to_str().unwrap(),
            "--signer",
            pub_key.to_str().unwrap(),
            "--artifact",
            fake_v012_bin.to_str().unwrap(),
        ]);
        assert!(
            downgrade_err["error"]
                .as_str()
                .unwrap()
                .contains("cannot downgrade database at schema v4"),
            "expected v4 schema downgrade guard for {ver}, got: {downgrade_err}"
        );
    }
    assert_eq!(file_sha256(&installed_bin).unwrap(), orig_sha);
    assert!(
        !n.home
            .join(format!("setup/previous{}", std::env::consts::EXE_SUFFIX))
            .exists(),
        "downgrade rejection must happen before staging setup/previous"
    );
    assert_eq!(
        n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap(),
        pid_before
    );

    // 2. Live handover & live rollback against a mock v0.1.2 candidate that passes `/health` and
    //    signed `Action::Status` WITHOUT `"schema_version"` must fail closed in `verify_candidate`
    //    and leave the v4 daemon running intact.
    #[cfg(unix)]
    {
        let (mock_bin, mock_sha, mock_quit_tx, mock_server) =
            spawn_mock_v012_candidate(&n, work.path(), "mock-v012-daemon").await;

        // 2a. Live handover (`update <mock_bin> <sha>`) fails closed in verify_candidate.
        let home_dir = n.home.clone();
        let mock_bin_s = mock_bin.to_str().unwrap().to_owned();
        let mock_sha_s = mock_sha.clone();
        let live_upd_err = tokio::task::spawn_blocking(move || {
            let o = Command::new(BIN)
                .arg("--home")
                .arg(&home_dir)
                .arg("--json")
                .env_remove("HORON_NETWORK_URL")
                .env_remove("HORON_NETWORK_ACTOR")
                .args(["update", &mock_bin_s, &mock_sha_s, "--health-secs", "6"])
                .output()
                .unwrap();
            assert!(!o.status.success(), "mock v0.1.2 handover must be rejected");
            serde_json::from_slice::<Value>(&o.stderr).unwrap()
        })
        .await
        .unwrap();
        assert!(
            live_upd_err["error"]
                .as_str()
                .unwrap()
                .contains("does not support on-disk database schema v4"),
            "expected verify_candidate schema v4 error, got: {live_upd_err}"
        );
        assert_eq!(file_sha256(&installed_bin).unwrap(), orig_sha);
        assert_eq!(
            n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap(),
            pid_before,
            "original v4 daemon must remain alive untouched after candidate schema rejection"
        );
        n.ok(&["send", "schema-guard", "still-alive", "--id", "sg-2"]);

        // 2b. Live rollback when `setup/previous` is a v0.1.2 binary without `schema_version`
        //     (staged as a pre-v4 install upgraded via signed v4 manifest) also fails closed in
        //     verify_candidate and preserves the running v4 daemon.
        n.ok(&["shutdown"]);
        horon_network_setup::update(&n.home, &mock_bin, &mock_sha).unwrap();
        let (v4_manifest, v4_pub) = write_signed_manifest(
            &n,
            work.path(),
            "0.2.0",
            ProtocolRange::current(),
            Path::new(BIN),
            &signer_key,
            "v4-upgrade",
        );
        n.ok(&[
            "update",
            "--offline",
            "--manifest",
            v4_manifest.to_str().unwrap(),
            "--signer",
            v4_pub.to_str().unwrap(),
            "--artifact",
            BIN,
            "--force",
        ]);
        n.ok(&["start"]);
        let pid_restarted = n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap();

        let home_dir = n.home.clone();
        let live_rb_err = tokio::task::spawn_blocking(move || {
            let o = Command::new(BIN)
                .arg("--home")
                .arg(&home_dir)
                .arg("--json")
                .env_remove("HORON_NETWORK_URL")
                .env_remove("HORON_NETWORK_ACTOR")
                .args(["rollback", "--health-secs", "6"])
                .output()
                .unwrap();
            assert!(
                !o.status.success(),
                "mock v0.1.2 live rollback must be rejected"
            );
            serde_json::from_slice::<Value>(&o.stderr).unwrap()
        })
        .await
        .unwrap();
        assert!(
            live_rb_err["error"]
                .as_str()
                .unwrap()
                .contains("does not support on-disk database schema v4"),
            "expected verify_candidate schema v4 error on live rollback, got: {live_rb_err}"
        );
        assert_eq!(file_sha256(&installed_bin).unwrap(), orig_sha);
        assert_eq!(
            n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap(),
            pid_restarted,
            "running v4 daemon must remain untouched after rejected live rollback"
        );
        assert_eq!(n.ok(&["doctor"])["ok"], true);

        let _ = mock_quit_tx.send(());
        let _ = mock_server.await;
    }

    // 3. Stopped/offline `rollback` against a v4 DB when `UpgradeState.previous_schema_version`
    //    is absent (`None`, pre-fix upgrade-state.json) or `Some(3)` must fail closed BEFORE
    //    replacing `bin/horon-network`.
    n.ok(&["shutdown"]);
    let alt_bin = work.path().join("alt-v4-bin");
    fs::write(&alt_bin, b"staged-v4-replacement-binary").unwrap();
    let alt_sha = file_sha256(&alt_bin).unwrap();
    let (alt_manifest, alt_pub) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.1",
        ProtocolRange::current(),
        &alt_bin,
        &signer_key,
        "alt-v4",
    );
    n.ok(&[
        "update",
        "--offline",
        "--manifest",
        alt_manifest.to_str().unwrap(),
        "--signer",
        alt_pub.to_str().unwrap(),
        "--artifact",
        alt_bin.to_str().unwrap(),
    ]);
    assert_eq!(file_sha256(&installed_bin).unwrap(), alt_sha);

    let state_path = n.home.join("setup/upgrade-state.json");
    let mut raw_state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(raw_state["previous_schema_version"], 4);

    // 3a. Legacy upgrade-state.json omitting `previous_schema_version` (`None`), daemon stopped.
    raw_state
        .as_object_mut()
        .unwrap()
        .remove("previous_schema_version");
    fs::write(&state_path, serde_json::to_vec_pretty(&raw_state).unwrap()).unwrap();
    let err_none = n.deny(&["rollback"]);
    assert!(
        err_none["error"]
            .as_str()
            .unwrap()
            .contains("cannot roll back schema v4 database offline"),
        "expected offline rollback guard for unknown previous_schema_version, got: {err_none}"
    );
    assert_eq!(
        file_sha256(&installed_bin).unwrap(),
        alt_sha,
        "installed binary must stay untouched when offline rollback is refused"
    );

    // 3b. Explicit older schema support (`Some(3)`).
    raw_state["previous_schema_version"] = Value::from(3);
    fs::write(&state_path, serde_json::to_vec_pretty(&raw_state).unwrap()).unwrap();
    let err_v3 = n.deny(&["rollback", "--offline"]);
    assert!(
        err_v3["error"]
            .as_str()
            .unwrap()
            .contains("cannot roll back schema v4 database offline"),
        "expected offline rollback guard for previous_schema_version=3, got: {err_v3}"
    );
    assert_eq!(file_sha256(&installed_bin).unwrap(), alt_sha);
}

#[cfg(unix)]
async fn spawn_mock_v012_candidate(
    node: &Node,
    work: &Path,
    stem: &str,
) -> (
    PathBuf,
    String,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    use std::os::unix::fs::PermissionsExt;

    let relay_key: Identity =
        serde_json::from_slice(&fs::read(node.home.join("relay.key")).unwrap()).unwrap();
    let pid_file = work.join(format!("{stem}.pid"));
    let pid_file_health = pid_file.clone();

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_ctrl_addr = mock_listener.local_addr().unwrap();
    let (mock_quit_tx, mock_quit_rx) = tokio::sync::oneshot::channel::<()>();

    let mock_relay_key = Arc::new(relay_key);
    let mock_app = axum::Router::new()
        .route(
            "/health",
            axum::routing::get(move || {
                let pid_file = pid_file_health.clone();
                async move {
                    let pid: u32 = fs::read_to_string(&pid_file)
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "draining": false,
                        "version": "0.1.2",
                        "protocol": {"min": 1, "max": 1},
                        "pid": pid,
                        "active_requests": 0,
                        "active_sockets": 0
                    }))
                }
            }),
        )
        .route(
            "/v1/rpc",
            axum::routing::post(move |body: axum::body::Bytes| {
                let relay_key = mock_relay_key.clone();
                async move {
                    let packet = serde_json::from_slice(&body)
                        .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                    let (_public, plain, session) =
                        horon_network_crypto::accept(&relay_key, packet)
                            .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                    let req: horon_network_sdk::Request = serde_json::from_slice(&plain)
                        .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
                    let resp = match req.action {
                        Action::Status { room: None } => serde_json::json!({
                            "result": {
                                "actor": req.actor,
                                "human": true,
                                "time": horon_network_sdk::now(),
                                "protocol": 1,
                                "protocol_min": 1,
                                "protocol_max": 1,
                                "version": "0.1.2"
                            }
                        }),
                        _ => serde_json::json!({"error": "unexpected action"}),
                    };
                    let encoded = serde_json::to_vec(&resp).unwrap();
                    session
                        .reply(&encoded)
                        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
                }
            }),
        );
    let mock_server = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app)
            .with_graceful_shutdown(async move {
                let _ = mock_quit_rx.await;
            })
            .await;
    });

    let mock_bin = work.join(format!("{stem}.sh"));
    let script = format!(
        "#!/bin/sh\n\
         READY=\"\"\n\
         while [ \"$#\" -gt 0 ]; do\n\
           if [ \"$1\" = \"--ready-file\" ]; then\n\
             shift\n\
             READY=\"$1\"\n\
           fi\n\
           shift\n\
         done\n\
         printf '%s' \"$$\" > '{pid_file}'\n\
         printf '{{\"pid\":%s,\"version\":\"0.1.2\",\"protocol\":{{\"min\":1,\"max\":1}},\"bind\":\"{bind}\",\"control_addr\":\"{ctrl}\",\"started_at\":1}}' \"$$\" > \"$READY\"\n\
         trap 'exit 0' TERM INT\n\
         while :; do sleep 1; done\n",
        pid_file = pid_file.display(),
        bind = node.addr,
        ctrl = mock_ctrl_addr,
    );
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let mock_sha = file_sha256(&mock_bin).unwrap();
    (mock_bin, mock_sha, mock_quit_tx, mock_server)
}

#[test]
fn positional_offline_and_stopped_update_fail_closed_on_schema_v4() {
    let n = Node::new();
    let setup = n.setup();
    let orig_sha = setup["install"]["sha256"].as_str().unwrap().to_owned();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
    let previous_bin = n
        .home
        .join(format!("setup/previous{}", std::env::consts::EXE_SUFFIX));

    let work = tempfile::tempdir().unwrap();
    let candidate = work.path().join("unverified-positional-bin");
    fs::write(&candidate, b"unverified-pre-v4-binary").unwrap();
    let candidate_sha = file_sha256(&candidate).unwrap();

    // While running with `--offline`, positional update must fail closed before staging.
    let err_running_offline = n.deny(&[
        "update",
        "--offline",
        candidate.to_str().unwrap(),
        &candidate_sha,
    ]);
    assert!(
        err_running_offline["error"]
            .as_str()
            .unwrap()
            .contains("cannot run offline positional update on a schema v4 database"),
        "expected R14B-1 running+--offline rejection, got: {err_running_offline}"
    );
    assert_eq!(file_sha256(&installed_bin).unwrap(), orig_sha);
    assert!(!previous_bin.exists());

    // While stopped (both without and with `--offline`), positional update must fail closed.
    n.ok(&["shutdown"]);
    for args in [
        vec!["update", candidate.to_str().unwrap(), &candidate_sha],
        vec![
            "update",
            "--offline",
            candidate.to_str().unwrap(),
            &candidate_sha,
        ],
    ] {
        let err = n.deny(&args);
        assert!(
            err["error"]
                .as_str()
                .unwrap()
                .contains("cannot run offline positional update on a schema v4 database"),
            "expected R14B-1 stopped rejection for {args:?}, got: {err}"
        );
        assert_eq!(file_sha256(&installed_bin).unwrap(), orig_sha);
        assert!(!previous_bin.exists());
    }
}

#[test]
fn stopped_offline_manifest_upgrade_tracks_schema_without_false_v4_fallback() {
    let n = Node::new();
    let setup = n.setup();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
    n.ok(&["shutdown"]);
    assert!(
        !n.home.join("daemon-state.json").exists(),
        "clean shutdown removes daemon-state.json"
    );

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    // Simulate a pre-v4 (`v0.1.2`) installed binary and legacy upgrade-state.json omitting
    // `current_sha256`, `current_schema_version`, and `previous_schema_version`.
    let v012_bin = work.path().join("legacy-v012-bin");
    fs::write(&v012_bin, b"legacy-v012-binary-payload").unwrap();
    let v012_sha = file_sha256(&v012_bin).unwrap();
    horon_network_setup::update(&n.home, &v012_bin, &v012_sha).unwrap();
    let state_path = n.home.join("setup/upgrade-state.json");
    fs::write(
        &state_path,
        r#"{"status":"idle","current_version":"0.1.2"}"#,
    )
    .unwrap();

    // Upgrade stopped v0.1.2 home to v0.2.0 (min_schema_version = 4) via signed manifest.
    let v020_bin = work.path().join("v020-bin");
    fs::write(&v020_bin, b"v020-schema-v4-binary-payload").unwrap();
    let v020_sha = file_sha256(&v020_bin).unwrap();
    let (m020, pub_key) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.0",
        ProtocolRange::current(),
        &v020_bin,
        &signer_key,
        "v020",
    );
    let up020 = n.ok(&[
        "update",
        "--offline",
        "--manifest",
        m020.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        v020_bin.to_str().unwrap(),
    ]);
    assert_eq!(up020["updated"], true);
    assert_eq!(file_sha256(&installed_bin).unwrap(), v020_sha);

    let state_after_020: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert!(
        state_after_020.get("previous_schema_version").is_none(),
        "stopped v0.1.2 -> v0.2.0 upgrade must NOT fabricate previous_schema_version=4: {state_after_020}"
    );
    assert_eq!(state_after_020["previous_sha256"], v012_sha);
    assert_eq!(state_after_020["current_sha256"], v020_sha);
    assert_eq!(state_after_020["current_schema_version"], 4);

    // Subsequent stopped/`--offline` rollback over the v4 DB must fail closed.
    for args in [vec!["rollback"], vec!["rollback", "--offline"]] {
        let rb_err = n.deny(&args);
        assert!(
            rb_err["error"]
                .as_str()
                .unwrap()
                .contains("cannot roll back schema v4 database offline"),
            "expected fail-closed offline rollback over v4 DB for {args:?}, got: {rb_err}"
        );
        assert_eq!(file_sha256(&installed_bin).unwrap(), v020_sha);
    }

    // Now perform a valid v4 -> v4 stopped offline upgrade (`v0.2.0` -> `v0.2.1`) where
    // `current_sha256` matches the installed binary and `current_schema_version == 4`.
    let v021_bin = work.path().join("v021-bin");
    fs::write(&v021_bin, b"v021-schema-v4-binary-payload").unwrap();
    let v021_sha = file_sha256(&v021_bin).unwrap();
    let (m021, _) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.1",
        ProtocolRange::current(),
        &v021_bin,
        &signer_key,
        "v021",
    );
    let up021 = n.ok(&[
        "update",
        "--offline",
        "--manifest",
        m021.to_str().unwrap(),
        "--signer",
        pub_key.to_str().unwrap(),
        "--artifact",
        v021_bin.to_str().unwrap(),
    ]);
    assert_eq!(up021["updated"], true);
    assert_eq!(file_sha256(&installed_bin).unwrap(), v021_sha);

    let state_after_021: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(state_after_021["previous_schema_version"], 4);
    assert_eq!(state_after_021["previous_sha256"], v020_sha);
    assert_eq!(state_after_021["current_schema_version"], 4);
    assert_eq!(state_after_021["current_sha256"], v021_sha);

    // Valid v4 -> v4 stopped offline rollback must succeed and restore v0.2.0.
    let rb020 = n.ok(&["rollback", "--offline"]);
    assert_eq!(rb020["updated"], true);
    assert_eq!(file_sha256(&installed_bin).unwrap(), v020_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_live_candidate_preserves_prior_previous_and_rollback_verifies_previous_sha256() {
    let n = Node::new();
    let setup = n.setup();
    let sha_a = setup["install"]["sha256"].as_str().unwrap().to_owned();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
    let previous_bin = n
        .home
        .join(format!("setup/previous{}", std::env::consts::EXE_SUFFIX));
    let state_path = n.home.join("setup/upgrade-state.json");

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    #[cfg(unix)]
    let sha_b = {
        use std::os::unix::fs::PermissionsExt;

        // Build a distinct valid v4 binary `B` that execs the real CLI preserving PID.
        let bin_b = work.path().join("horon-v4-b.sh");
        let quoted_bin = BIN.replace('\'', r"'\''");
        fs::write(&bin_b, format!("#!/bin/sh\nexec '{quoted_bin}' \"$@\"\n")).unwrap();
        fs::set_permissions(&bin_b, fs::Permissions::from_mode(0o755)).unwrap();
        let sha_b = file_sha256(&bin_b).unwrap();
        assert_ne!(sha_b, sha_a);

        // Perform a valid live v4 -> v4 upgrade (`A` -> `B`).
        let (m_b, pub_key) = write_signed_manifest(
            &n,
            work.path(),
            "0.2.0",
            ProtocolRange::current(),
            &bin_b,
            &signer_key,
            "v4-b",
        );
        let home_dir = n.home.clone();
        let m_b_s = m_b.to_str().unwrap().to_owned();
        let pub_s = pub_key.to_str().unwrap().to_owned();
        let bin_b_s = bin_b.to_str().unwrap().to_owned();
        let up_b = tokio::task::spawn_blocking(move || {
            decode(
                Command::new(BIN)
                    .arg("--home")
                    .arg(&home_dir)
                    .arg("--json")
                    .env_remove("HORON_NETWORK_URL")
                    .env_remove("HORON_NETWORK_ACTOR")
                    .args([
                        "update",
                        "--manifest",
                        &m_b_s,
                        "--signer",
                        &pub_s,
                        "--artifact",
                        &bin_b_s,
                        "--drain-secs",
                        "10",
                        "--health-secs",
                        "45",
                    ])
                    .output()
                    .unwrap(),
            )
        })
        .await
        .unwrap();
        assert_eq!(up_b["updated"], true);
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_b);
        assert_eq!(file_sha256(&previous_bin).unwrap(), sha_a);

        let state_b: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(state_b["previous_sha256"], sha_a);
        assert_eq!(state_b["previous_schema_version"], 4);

        // Attempt a live positional update to a mock pre-v4 candidate `C` (omits `schema_version`).
        let (mock_c, sha_c, quit_tx, server) =
            spawn_mock_v012_candidate(&n, work.path(), "mock-c").await;
        let home_dir = n.home.clone();
        let mock_c_s = mock_c.to_str().unwrap().to_owned();
        let sha_c_s = sha_c.clone();
        let err_c = tokio::task::spawn_blocking(move || {
            let o = Command::new(BIN)
                .arg("--home")
                .arg(&home_dir)
                .arg("--json")
                .env_remove("HORON_NETWORK_URL")
                .env_remove("HORON_NETWORK_ACTOR")
                .args(["update", &mock_c_s, &sha_c_s, "--health-secs", "6"])
                .output()
                .unwrap();
            assert!(!o.status.success(), "mock pre-v4 candidate C must fail");
            serde_json::from_slice::<Value>(&o.stderr).unwrap()
        })
        .await
        .unwrap();
        let _ = quit_tx.send(());
        let _ = server.await;

        assert!(
            err_c["error"]
                .as_str()
                .unwrap()
                .contains("does not support on-disk database schema v4"),
            "expected verify_candidate schema v4 rejection, got: {err_c}"
        );

        // `bin/horon-network` must be restored to `B`, `setup/previous` must STILL hold `A`
        // (NOT poisoned with `C`), and `setup/manifest.json` must retain zero trace of `C`.
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_b);
        assert_eq!(
            file_sha256(&previous_bin).unwrap(),
            sha_a,
            "setup/previous must preserve A instead of being poisoned with rejected candidate C"
        );
        let manifest_raw = fs::read_to_string(n.home.join("setup/manifest.json")).unwrap();
        assert!(
            !manifest_raw.contains(&sha_c),
            "setup/manifest.json must contain zero trace of rejected candidate C"
        );
        let state_after_reject: Value =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(state_after_reject["previous_sha256"], sha_a);
        assert_eq!(state_after_reject["previous_schema_version"], 4);

        n.ok(&["shutdown"]);
        sha_b
    };

    #[cfg(not(unix))]
    let sha_b = {
        n.ok(&["shutdown"]);
        let bin_b = work.path().join("horon-v4-b.bin");
        fs::write(&bin_b, b"v4-b-payload").unwrap();
        let sha_b = file_sha256(&bin_b).unwrap();
        assert_ne!(sha_b, sha_a);
        let (m_b, pub_key) = write_signed_manifest(
            &n,
            work.path(),
            "0.2.0",
            ProtocolRange::current(),
            &bin_b,
            &signer_key,
            "v4-b",
        );
        n.ok(&[
            "update",
            "--offline",
            "--manifest",
            m_b.to_str().unwrap(),
            "--signer",
            pub_key.to_str().unwrap(),
            "--artifact",
            bin_b.to_str().unwrap(),
        ]);
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_b);
        assert_eq!(file_sha256(&previous_bin).unwrap(), sha_a);
        sha_b
    };

    // If `setup/previous` digest does NOT match `state.previous_sha256`, offline rollback must
    // fail closed even when `previous_schema_version == 4`.
    let mut mismatched: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    mismatched["previous_sha256"] = Value::String("f".repeat(64));
    mismatched["previous_schema_version"] = Value::from(4);
    fs::write(&state_path, serde_json::to_vec_pretty(&mismatched).unwrap()).unwrap();

    let rb_mismatch = n.deny(&["rollback", "--offline"]);
    assert!(
        rb_mismatch["error"]
            .as_str()
            .unwrap()
            .contains("cannot roll back schema v4 database offline"),
        "expected fail-closed rollback when setup/previous mismatches state.previous_sha256, got: {rb_mismatch}"
    );
    assert_eq!(file_sha256(&installed_bin).unwrap(), sha_b);
}

#[test]
fn live_daemon_metadata_requires_sha256_match_and_consecutive_offline_updates_preserve_state() {
    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    // Scenario A: Home has a pre-v4 binary at `home/bin/horon-network` (`sha_v012`) with legacy
    // `upgrade-state.json` (no `current_sha256`), while a live v4 daemon (`BIN`, `sha_v4 !=
    // sha_v012`) is running. Updating must NOT attribute the live daemon's `schema_version: 4` to
    // the unpinned v0.1.2 file on disk, and subsequent stopped/`--offline` rollback must fail
    // closed.
    {
        let n = Node::new();
        let setup = n.setup();
        let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
        let state_path = n.home.join("setup/upgrade-state.json");
        n.ok(&["shutdown"]);

        let v012_bin = work.path().join("pre-v4-installed-bin");
        fs::write(&v012_bin, b"pre-v4-horon-binary-on-disk").unwrap();
        let sha_v012 = file_sha256(&v012_bin).unwrap();
        horon_network_setup::update(&n.home, &v012_bin, &sha_v012).unwrap();
        fs::write(
            &state_path,
            r#"{"status":"idle","current_version":"0.1.2"}"#,
        )
        .unwrap();

        // Start the v4 test binary as the live daemon while `home/bin/horon-network` is v0.1.2.
        n.ok(&["start"]);
        let live_status = n.ok(&["update-status"]);
        assert_eq!(live_status["daemon"]["schema_version"], 4);
        assert_eq!(
            live_status["daemon"]["binary_sha256"],
            file_sha256(Path::new(BIN)).unwrap(),
            "live daemon-state.json must record the running executable SHA-256"
        );
        assert_ne!(
            live_status["daemon"]["binary_sha256"].as_str().unwrap(),
            sha_v012
        );

        let v4_bin = work.path().join("v4-offline-replacement");
        fs::write(&v4_bin, b"v4-offline-replacement-binary").unwrap();
        let sha_v4_next = file_sha256(&v4_bin).unwrap();
        let (v4_manifest, pub_key) = write_signed_manifest(
            &n,
            work.path(),
            "0.2.0",
            ProtocolRange::current(),
            &v4_bin,
            &signer_key,
            "scenario-a-v4",
        );

        let up = n.ok(&[
            "update",
            "--offline",
            "--manifest",
            v4_manifest.to_str().unwrap(),
            "--signer",
            pub_key.to_str().unwrap(),
            "--artifact",
            v4_bin.to_str().unwrap(),
        ]);
        assert_eq!(up["updated"], true);
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_v4_next);

        let after_state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(after_state["previous_sha256"], sha_v012);
        assert!(
            after_state.get("previous_schema_version").is_none(),
            "mismatched live daemon schema_version must NOT be attributed to home/bin/horon-network: {after_state}"
        );

        let err_offline = n.deny(&["rollback", "--offline"]);
        assert!(
            err_offline["error"]
                .as_str()
                .unwrap()
                .contains("cannot roll back schema v4 database offline"),
            "expected fail-closed offline rollback, got: {err_offline}"
        );
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_v4_next);

        n.ok(&["shutdown"]);
        let err_stopped = n.deny(&["rollback"]);
        assert!(
            err_stopped["error"]
                .as_str()
                .unwrap()
                .contains("cannot roll back schema v4 database offline"),
            "expected fail-closed stopped rollback, got: {err_stopped}"
        );
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_v4_next);
    }

    // Scenario B: Two consecutive `update --manifest ... --offline` runs while a live daemon runs
    // preserve SHA-pinned `state.current_version` and `state.current_schema_version` cleanly.
    {
        let n = Node::new();
        let setup = n.setup();
        let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
        let state_path = n.home.join("setup/upgrade-state.json");
        let live_pid = n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap();

        let bin_1 = work.path().join("offline-v020-bin");
        fs::write(&bin_1, b"offline-v020-binary-payload").unwrap();
        let sha_1 = file_sha256(&bin_1).unwrap();
        let (m1, pub_key) = write_signed_manifest(
            &n,
            work.path(),
            "0.2.0",
            ProtocolRange::current(),
            &bin_1,
            &signer_key,
            "scenario-b-1",
        );

        let bin_2 = work.path().join("offline-v021-bin");
        fs::write(&bin_2, b"offline-v021-binary-payload").unwrap();
        let sha_2 = file_sha256(&bin_2).unwrap();
        let (m2, _) = write_signed_manifest(
            &n,
            work.path(),
            "0.2.1",
            ProtocolRange::current(),
            &bin_2,
            &signer_key,
            "scenario-b-2",
        );

        let up1 = n.ok(&[
            "update",
            "--offline",
            "--manifest",
            m1.to_str().unwrap(),
            "--signer",
            pub_key.to_str().unwrap(),
            "--artifact",
            bin_1.to_str().unwrap(),
        ]);
        assert_eq!(up1["updated"], true);

        let up2 = n.ok(&[
            "update",
            "--offline",
            "--manifest",
            m2.to_str().unwrap(),
            "--signer",
            pub_key.to_str().unwrap(),
            "--artifact",
            bin_2.to_str().unwrap(),
        ]);
        assert_eq!(up2["updated"], true);
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_2);
        assert_eq!(
            n.ok(&["update-status"])["daemon"]["pid"].as_u64().unwrap(),
            live_pid,
            "offline updates must leave the running daemon untouched"
        );

        let state_after_2: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(
            state_after_2["previous_version"], "0.2.0",
            "second offline update must preserve SHA-pinned current_version rather than live daemon version: {state_after_2}"
        );
        assert_eq!(state_after_2["previous_sha256"], sha_1);
        assert_eq!(state_after_2["previous_schema_version"], 4);
        assert_eq!(state_after_2["current_version"], "0.2.1");
        assert_eq!(state_after_2["current_sha256"], sha_2);
        assert_eq!(state_after_2["current_schema_version"], 4);

        let rb = n.ok(&["rollback", "--offline"]);
        assert_eq!(rb["updated"], true);
        assert_eq!(file_sha256(&installed_bin).unwrap(), sha_1);
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_live_cutover_drain_timeout_terminates_candidate_and_restores_disk_state() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let n = Node::new();
    let setup = n.setup();
    let sha_a = setup["install"]["sha256"].as_str().unwrap().to_owned();
    let installed_bin = PathBuf::from(setup["install"]["binary"].as_str().unwrap());
    let previous_bin = n
        .home
        .join(format!("setup/previous{}", std::env::consts::EXE_SUFFIX));
    let state_path = n.home.join("setup/upgrade-state.json");

    let work = tempfile::tempdir().unwrap();
    let signer_key = work.path().join("release.key");
    write_secret_key(&signer_key, &Identity::generate());

    // Build two distinct valid v4 wrapper binaries (`B` and `C`) that exec the real CLI.
    let quoted_bin = BIN.replace('\'', r"'\''");
    let bin_b = work.path().join("horon-v4-drain-b.sh");
    fs::write(
        &bin_b,
        format!("#!/bin/sh\n# drain-b\nexec '{quoted_bin}' \"$@\"\n"),
    )
    .unwrap();
    fs::set_permissions(&bin_b, fs::Permissions::from_mode(0o755)).unwrap();
    let sha_b = file_sha256(&bin_b).unwrap();

    let bin_c = work.path().join("horon-v4-drain-c.sh");
    fs::write(
        &bin_c,
        format!("#!/bin/sh\n# drain-c\nexec '{quoted_bin}' \"$@\"\n"),
    )
    .unwrap();
    fs::set_permissions(&bin_c, fs::Permissions::from_mode(0o755)).unwrap();
    let sha_c = file_sha256(&bin_c).unwrap();
    assert_ne!(sha_a, sha_b);
    assert_ne!(sha_b, sha_c);

    // First upgrade `A -> B` so `bin/horon-network` = `B` and `setup/previous` = `A`.
    let (m_b, pub_key) = write_signed_manifest(
        &n,
        work.path(),
        "0.2.0",
        ProtocolRange::current(),
        &bin_b,
        &signer_key,
        "drain-b",
    );
    let home_dir = n.home.clone();
    let m_b_s = m_b.to_str().unwrap().to_owned();
    let pub_s = pub_key.to_str().unwrap().to_owned();
    let bin_b_s = bin_b.to_str().unwrap().to_owned();
    let up_b = tokio::task::spawn_blocking(move || {
        decode(
            Command::new(BIN)
                .arg("--home")
                .arg(&home_dir)
                .arg("--json")
                .env_remove("HORON_NETWORK_URL")
                .env_remove("HORON_NETWORK_ACTOR")
                .args([
                    "update",
                    "--manifest",
                    &m_b_s,
                    "--signer",
                    &pub_s,
                    "--artifact",
                    &bin_b_s,
                    "--drain-secs",
                    "10",
                    "--health-secs",
                    "45",
                ])
                .output()
                .unwrap(),
        )
    })
    .await
    .unwrap();
    assert_eq!(up_b["updated"], true);
    assert_eq!(file_sha256(&installed_bin).unwrap(), sha_b);
    assert_eq!(file_sha256(&previous_bin).unwrap(), sha_a);

    // Prepare manifest `C` before stalling `B` so manifest signing does not eat into `B`'s 10s
    // HTTP body-read timeout.
    let (m_c, _) = write_signed_manifest(
        &n,
        work.path(),
        "0.3.0",
        ProtocolRange::current(),
        &bin_c,
        &signer_key,
        "drain-c",
    );

    // Establish a small pool of keep-alive TCP connections directly to daemon `B` BEFORE candidate
    // `C` binds `SO_REUSEPORT`. Because `B`'s HTTP body-read timeout is 10s while `live_cutover`
    // waits `drain_secs + 5 = 6s` after `Action::Shutdown`, arming a fresh incomplete POST body
    // immediately, every 4.5s while keeping 2 connections reserved for `.handover-probe-*` (and
    // +2s after probe creation) ensures `B` always has an in-flight request spanning past the 6s
    // drain deadline even when a heavily loaded CI runner pauses for tens of seconds.
    let mut keepalives = Vec::with_capacity(12);
    for _ in 0..12 {
        let mut conn = tokio::net::TcpStream::connect(&n.addr).await.unwrap();
        conn.write_all(
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        conn.flush().await.unwrap();
        let mut health_buf = [0u8; 1024];
        let nread = conn.read(&mut health_buf).await.unwrap();
        assert!(
            std::str::from_utf8(&health_buf[..nread])
                .unwrap_or("")
                .starts_with("HTTP/1.1 200"),
            "keep-alive connection must be accepted by daemon B"
        );
        keepalives.push(conn);
    }

    // Arm connection 0 immediately so even an instant handover hits an in-flight request on `B`.
    let mut armed_conns = Vec::with_capacity(12);
    let mut first = keepalives.pop().unwrap();
    first
        .write_all(b"POST /v1/rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 128\r\n\r\n{")
        .await
        .unwrap();
    first.flush().await.unwrap();
    armed_conns.push(first);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (release_tx, mut release_rx) = tokio::sync::oneshot::channel::<()>();
    let probe_home = n.home.clone();
    let baton = tokio::spawn(async move {
        let mut probe_seen_at: Option<tokio::time::Instant> = None;
        let mut post_probe_armed = false;
        let mut last_arm = tokio::time::Instant::now();
        loop {
            if !keepalives.is_empty() {
                let probe_just_seen = probe_seen_at.is_none()
                    && fs::read_dir(&probe_home)
                        .ok()
                        .into_iter()
                        .flatten()
                        .filter_map(|e| e.ok())
                        .any(|e| {
                            e.file_name()
                                .to_str()
                                .is_some_and(|name| name.starts_with(".handover-probe-"))
                        });
                let post_probe_due = !post_probe_armed
                    && probe_seen_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(2));
                let periodic_due =
                    keepalives.len() > 2 && last_arm.elapsed() >= Duration::from_millis(4500);
                if probe_just_seen || post_probe_due || periodic_due {
                    if let Some(mut conn) = keepalives.pop() {
                        let _ = conn
                            .write_all(
                                b"POST /v1/rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 128\r\n\r\n{",
                            )
                            .await;
                        let _ = conn.flush().await;
                        armed_conns.push(conn);
                    }
                    if probe_just_seen {
                        probe_seen_at = Some(tokio::time::Instant::now());
                    } else if post_probe_due {
                        post_probe_armed = true;
                    }
                    last_arm = tokio::time::Instant::now();
                }
            }
            tokio::select! {
                _ = &mut release_rx => break,
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
        drop(armed_conns);
        drop(keepalives);
    });

    // Attempt live handover `B -> C` with `--drain-secs 1` (drain deadline = 6s < 10s body read
    // timeout on `B`).
    let home_dir = n.home.clone();
    let m_c_s = m_c.to_str().unwrap().to_owned();
    let pub_s = pub_key.to_str().unwrap().to_owned();
    let bin_c_s = bin_c.to_str().unwrap().to_owned();
    let err_c = tokio::task::spawn_blocking(move || {
        let o = Command::new(BIN)
            .arg("--home")
            .arg(&home_dir)
            .arg("--json")
            .env_remove("HORON_NETWORK_URL")
            .env_remove("HORON_NETWORK_ACTOR")
            .args([
                "update",
                "--manifest",
                &m_c_s,
                "--signer",
                &pub_s,
                "--artifact",
                &bin_c_s,
                "--drain-secs",
                "1",
                "--health-secs",
                "45",
            ])
            .output()
            .unwrap();
        assert!(!o.status.success(), "drain timeout handover must fail");
        serde_json::from_slice::<Value>(&o.stderr).unwrap()
    })
    .await
    .unwrap();

    let err_msg = err_c["error"].as_str().unwrap();
    assert!(
        err_msg.contains("daemon.lock") && err_msg.contains("still holds daemon.lock"),
        "expected drain timeout reporting daemon.lock held, got: {err_c}"
    );

    // Release all stalled requests so daemon `B` finishes draining and exits cleanly.
    let _ = release_tx.send(());
    let _ = baton.await;
    for _ in 0..80 {
        if n.ok(&["update-status"])["daemon_running"] == false {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Because `live_cutover` terminated unpromoted candidate `C`, once `B` exits no daemon holds
    // `daemon.lock` (candidate `C` did NOT survive to take over).
    assert_eq!(
        n.ok(&["update-status"])["daemon_running"],
        false,
        "unpromoted candidate C must have been killed before returning drain timeout"
    );

    // Disk binaries, setup manifest, and upgrade-state.json must match `B` installed + `A` in
    // `setup/previous`, with zero trace of `C`.
    assert_eq!(file_sha256(&installed_bin).unwrap(), sha_b);
    assert_eq!(
        file_sha256(&previous_bin).unwrap(),
        sha_a,
        "setup/previous must still preserve A after drain-timeout rollback"
    );
    let manifest_raw = fs::read_to_string(n.home.join("setup/manifest.json")).unwrap();
    assert!(
        !manifest_raw.contains(&sha_c),
        "setup/manifest.json must contain zero trace of C after drain-timeout rollback"
    );
    let state_after: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(state_after["status"], "rolled_back");
    assert_eq!(state_after["current_sha256"], sha_b);
    assert_eq!(state_after["previous_sha256"], sha_a);
    assert_eq!(state_after["previous_schema_version"], 4);
}
