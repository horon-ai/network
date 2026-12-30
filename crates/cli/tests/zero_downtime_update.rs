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

fn write_signed_manifest(
    node: &Node,
    dir: &Path,
    version: &str,
    protocol: ProtocolRange,
    artifact_path: &Path,
    signer_key_path: &Path,
    stem: &str,
) -> (PathBuf, PathBuf) {
    let sha256 = file_sha256(artifact_path).unwrap();
    let size = fs::metadata(artifact_path).unwrap().len();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target().to_owned(),
        ArtifactEntry {
            url: format!("https://github.com/horon-ai/network/releases/download/v{version}/bin"),
            sha256,
            size,
        },
    );
    let unsigned = ReleaseManifest {
        schema_version: 1,
        version: version.to_owned(),
        protocol,
        min_schema_version: 1,
        published_at: "2026-12-30T00:00:00Z".into(),
        notes_url: Some(format!(
            "https://github.com/horon-ai/network/releases/tag/v{version}"
        )),
        artifacts,
    };
    let unsigned_path = dir.join(format!("{stem}.unsigned.json"));
    let signed_path = dir.join(format!("{stem}.signed.json"));
    let pub_path = dir.join(format!("{stem}.pub.json"));
    fs::write(
        &unsigned_path,
        serde_json::to_vec_pretty(&unsigned).unwrap(),
    )
    .unwrap();
    node.ok(&[
        "manifest-sign",
        unsigned_path.to_str().unwrap(),
        "--key",
        signer_key_path.to_str().unwrap(),
        "--output",
        signed_path.to_str().unwrap(),
        "--public-out",
        pub_path.to_str().unwrap(),
    ]);
    (signed_path, pub_path)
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
