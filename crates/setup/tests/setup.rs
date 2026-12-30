use horon_network_setup::{install, uninstall, update};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const ENDPOINT: &str = "http://127.0.0.1:7777";
const V1_SHA256: &str = "3bfc269594ef649228e9a74bab00f042efc91d5acc6fbee31a382e80d42388fe";
const V2_SHA256: &str = "fb04dcb6970e4c3d1873de51fd5a50d7bb46b3383113602665c350ec40b5f990";

/// A temporary directory holding a `v1` executable and a home whose path needs quoting.
fn fixture() -> (TempDir, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let executable = temp.path().join("download");
    fs::write(&executable, "v1").unwrap();
    let home = temp.path().join("O'Brien 네트워크 home");
    (temp, executable, home)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn binary(home: &Path) -> PathBuf {
    home.join("bin")
        .join(format!("horon-network{}", std::env::consts::EXE_SUFFIX))
}

fn launcher(home: &Path, id: &str) -> PathBuf {
    let extension = if cfg!(windows) { ".cmd" } else { "" };
    home.join("bin")
        .join(format!("horon-network-{id}{extension}"))
}

#[cfg(unix)]
#[test]
fn each_launcher_starts_its_client_with_the_mcp_server_for_that_id() {
    use std::{os::unix::fs::PermissionsExt, process::Command};

    let (temp, executable, home) = fixture();
    install(&home, &executable, ENDPOINT).unwrap();
    let clients = temp.path().join("clients");
    fs::create_dir(&clients).unwrap();
    for program in ["omp", "horon-agent", "claude", "codex", "oh-my-opencode"] {
        let path = clients.join(program);
        fs::write(
            &path,
            "#!/bin/sh\nprintf '%s\\n' \"HORON_HOME=$HORON_HOME\" \"OMO=$OPENCODE_CONFIG\" \"$@\"\n",
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let run = |id: &str| -> Vec<String> {
        let output = Command::new(launcher(&home, id))
            .args(["chat", "two words"])
            .env("PATH", format!("{}:/usr/bin:/bin", clients.display()))
            .env_remove("HORON_HOME")
            .env_remove("OPENCODE_CONFIG")
            .output()
            .unwrap();
        assert!(output.status.success(), "{id}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        stdout.lines().map(str::to_owned).collect()
    };
    let home_text = home.to_str().unwrap();
    let binary = binary(&home);
    let assert_server = |config: PathBuf, id: &str| {
        assert_eq!(
            read_json(&config)["mcpServers"]["horon-network"],
            json!({"command": binary, "args": ["--home", home_text, "--as", id, "mcp"]})
        );
    };

    let plugin = home.join("hosts/omp");
    assert_eq!(
        run("omp")[2..],
        [
            "--plugin-dir",
            plugin.to_str().unwrap(),
            "chat",
            "two words"
        ]
    );
    assert_eq!(
        read_json(&plugin.join(".claude-plugin/plugin.json"))["name"],
        "horon-network"
    );
    assert_server(plugin.join(".mcp.json"), "omp");

    let horon = home.join("hosts/horon");
    let output = run("horon");
    assert_eq!(output[0], format!("HORON_HOME={}", horon.display()));
    assert_eq!(output[2..], ["chat", "two words"]);
    assert_server(horon.join("mcp.json"), "horon");

    let claude = home.join("hosts/claude/mcp.json");
    assert_eq!(
        run("claude")[2..],
        [
            format!("--mcp-config={}", claude.display()).as_str(),
            "chat",
            "two words"
        ]
    );
    assert_server(claude, "claude");

    assert_eq!(
        run("codex")[2..],
        [
            "-c",
            format!(
                "mcp_servers.horon-network.command='''{}'''",
                binary.display()
            )
            .as_str(),
            "-c",
            format!(
                "mcp_servers.horon-network.args=['''--home''', '''{home_text}''', '''--as''', '''codex''', '''mcp''']"
            )
            .as_str(),
            "chat",
            "two words"
        ]
    );

    let omo = home.join("hosts/omo/opencode.json");
    let output = run("omo");
    assert_eq!(output[1], format!("OMO={}", omo.display()));
    assert_eq!(output[2..], ["chat", "two words"]);
    assert_eq!(
        read_json(&omo)["mcp"]["horon-network"]["command"],
        json!([binary, "--home", home_text, "--as", "omo", "mcp"])
    );
}

#[test]
fn reinstall_and_uninstall_touch_only_what_setup_still_owns() {
    let (_temp, executable, home) = fixture();
    install(&home, &executable, ENDPOINT).unwrap();
    let again = install(&home, &executable, ENDPOINT).unwrap();
    assert_eq!(again["preserved"], json!([]));

    // A user adds a server to one client, rewrites our entry in another, edits a launcher, and
    // the caller stores its own configuration in the same home.
    let shared = home.join("hosts/horon/mcp.json");
    let mut config = read_json(&shared);
    config["mcpServers"]["mine"] = json!({"command": "mine"});
    fs::write(&shared, config.to_string()).unwrap();
    let rewritten = home.join("hosts/omo/opencode.json");
    let custom = json!({"mcpServers": {"horon-network": {"command": "custom"}}});
    fs::write(&rewritten, custom.to_string()).unwrap();
    let edited = launcher(&home, "codex");
    fs::write(&edited, "edited").unwrap();
    fs::write(home.join("config.json"), "caller").unwrap();

    let result = install(&home, &executable, ENDPOINT).unwrap();
    let preserved: Vec<PathBuf> = serde_json::from_value(result["preserved"].clone()).unwrap();
    assert_eq!(preserved, [edited.clone(), rewritten.clone()]);
    assert_eq!(result["hosts"]["codex"]["status"], "preserved");
    assert_eq!(result["hosts"]["omo"]["status"], "preserved");
    assert_eq!(result["hosts"]["horon"]["status"], "ready");
    assert_eq!(read_json(&shared)["mcpServers"]["mine"]["command"], "mine");

    uninstall(&home).unwrap();
    assert_eq!(fs::read_to_string(&edited).unwrap(), "edited");
    assert_eq!(read_json(&rewritten), custom);
    assert_eq!(
        read_json(&shared),
        json!({"mcpServers": {"mine": {"command": "mine"}}})
    );
    assert_eq!(
        fs::read_to_string(home.join("config.json")).unwrap(),
        "caller"
    );
    assert!(!binary(&home).exists());
    assert!(!launcher(&home, "omp").exists());
    assert!(!home.join("hosts/omp").exists());
    assert!(!home.join("hosts/claude").exists());
    assert_eq!(uninstall(&home).unwrap()["removed"], json!([]));
}

#[test]
fn install_refuses_to_replace_an_unrelated_binary() {
    let (_temp, executable, home) = fixture();
    fs::create_dir_all(home.join("bin")).unwrap();
    fs::write(binary(&home), "someone else's").unwrap();

    install(&home, &executable, ENDPOINT).unwrap_err();

    assert_eq!(fs::read_to_string(binary(&home)).unwrap(), "someone else's");
    assert!(!launcher(&home, "omp").exists());
    assert!(!home.join("hosts").exists());
}

#[test]
fn update_installs_only_a_matching_file_and_can_be_rolled_back() {
    let (temp, executable, home) = fixture();
    let next = temp.path().join("next");
    fs::write(&next, "v2").unwrap();
    update(&home, &next, V2_SHA256).unwrap_err();
    install(&home, &executable, ENDPOINT).unwrap();

    update(&home, &next, V1_SHA256).unwrap_err();
    assert_eq!(fs::read_to_string(binary(&home)).unwrap(), "v1");

    let result = update(&home, &next, &V2_SHA256.to_uppercase()).unwrap();
    assert_eq!(result["updated"], true);
    assert_eq!(fs::read_to_string(binary(&home)).unwrap(), "v2");
    assert_eq!(update(&home, &next, V2_SHA256).unwrap()["updated"], false);

    let previous = PathBuf::from(result["previous"]["path"].as_str().unwrap());
    update(&home, &previous, V1_SHA256).unwrap();
    assert_eq!(fs::read_to_string(binary(&home)).unwrap(), "v1");

    fs::write(binary(&home), "patched by user").unwrap();
    update(&home, &next, V2_SHA256).unwrap_err();
    assert_eq!(
        fs::read_to_string(binary(&home)).unwrap(),
        "patched by user"
    );
}

#[test]
fn endpoint_secrets_are_rejected_without_being_echoed() {
    let (_temp, executable, home) = fixture();
    for endpoint in [
        "https://user:hunter2@relay.example",
        "https://user:hunter2@relay.example?x=1",
        "https://evil.example\\hunter2@relay.example",
        "wss://relay.example/ws?token=hunter2",
    ] {
        let error = install(&home, &executable, endpoint).unwrap_err();
        assert!(!format!("{error:#}").contains("hunter2"));
    }
    assert!(!home.exists());
}

#[cfg(unix)]
#[test]
fn install_does_not_write_through_a_symlinked_directory() {
    let (temp, executable, home) = fixture();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(&outside, home.join("hosts")).unwrap();

    install(&home, &executable, ENDPOINT).unwrap_err();

    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert!(!binary(&home).exists());
}

#[test]
fn signed_manifest_enforces_pin_integrity_protocol_and_downgrade_rules() {
    use horon_network_crypto::Identity;
    use horon_network_setup::{
        ArtifactEntry, CURRENT_SCHEMA_VERSION, ProtocolRange, ReleaseManifest,
        SignedReleaseManifest, UpdatePolicy, UpgradeEligibility, acquire_upgrade_lock,
        current_target,
    };
    use std::collections::BTreeMap;

    let release_signer = Identity::generate();
    let other_signer = Identity::generate();
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        current_target().to_owned(),
        ArtifactEntry {
            url: "https://github.com/horon-ai/network/releases/download/v0.2.0/horon-network"
                .into(),
            sha256: V2_SHA256.into(),
            size: 1024,
        },
    );
    let manifest = ReleaseManifest {
        schema_version: 1,
        version: "0.2.0".into(),
        protocol: ProtocolRange::current(),
        min_schema_version: 1,
        published_at: "2026-12-30T00:00:00Z".into(),
        notes_url: Some("https://github.com/horon-ai/network/releases/tag/v0.2.0".into()),
        artifacts,
    };

    let signed = SignedReleaseManifest::sign(manifest.clone(), &release_signer).unwrap();
    let wire = serde_json::to_vec(&signed).unwrap();
    let parsed = SignedReleaseManifest::from_bytes(&wire).unwrap();
    parsed.verify(&release_signer.public()).unwrap();
    assert!(parsed.verify(&other_signer.public()).is_err());

    // Tampering with any field invalidates the ML-DSA-65 signature.
    let mut tampered = parsed.clone();
    tampered.manifest.version = "0.2.1".into();
    assert!(tampered.verify(&release_signer.public()).is_err());

    assert_eq!(
        parsed.manifest.check_eligibility("0.1.0", false).unwrap(),
        UpgradeEligibility::Eligible
    );
    assert_eq!(
        parsed.manifest.check_eligibility("0.2.0", false).unwrap(),
        UpgradeEligibility::UpToDate
    );
    assert!(parsed.manifest.check_eligibility("0.3.0", false).is_err());
    assert_eq!(
        parsed.manifest.check_eligibility("0.3.0", true).unwrap(),
        UpgradeEligibility::Eligible
    );

    // Incompatible protocol range or future breaking schema requirement is refused.
    let mut incompatible = manifest.clone();
    incompatible.protocol = ProtocolRange { min: 9, max: 10 };
    assert!(incompatible.check_eligibility("0.1.0", false).is_err());
    let mut breaking_schema = manifest;
    breaking_schema.min_schema_version = CURRENT_SCHEMA_VERSION + 1;
    assert!(breaking_schema.check_eligibility("0.1.0", false).is_err());

    // Update policy rejects enabled state without pinned signer and URL, and rejects backslash/credential URLs.
    let mut policy = UpdatePolicy {
        enabled: true,
        ..UpdatePolicy::default()
    };
    assert!(policy.validate().is_err());
    policy.signer = Some(release_signer.public());
    for bad_url in [
        "https://user:pass@github.com?x=1",
        "https://evil.example\\@github.com/manifest.json",
        "https://github.com/horon-ai/network/manifest\\x.json",
        "https://:443/manifest.json",
        "https://.invalid/manifest.json",
    ] {
        policy.manifest_url = Some(bad_url.into());
        assert!(policy.validate().is_err(), "should reject {bad_url}");
    }
    policy.manifest_url =
        Some("https://github.com/horon-ai/network/releases/latest/download/manifest.json".into());
    policy.validate().unwrap();

    // Upgrade lock prevents concurrent upgrade runs.
    let temp = tempfile::tempdir().unwrap();
    let _first = acquire_upgrade_lock(temp.path()).unwrap();
    assert!(acquire_upgrade_lock(temp.path()).is_err());

    // Upgrade audit log refuses appending through a symlink.
    #[cfg(unix)]
    {
        use horon_network_setup::{UpgradeAuditEvent, append_upgrade_audit};
        let outside = temp.path().join("outside-audit.txt");
        fs::write(&outside, "untouched").unwrap();
        let setup_dir = temp.path().join("setup");
        fs::create_dir_all(&setup_dir).unwrap();
        std::os::unix::fs::symlink(&outside, setup_dir.join("upgrade-audit.jsonl")).unwrap();
        let event = UpgradeAuditEvent {
            timestamp: 1,
            event: "test".into(),
            from_version: None,
            to_version: None,
            old_pid: None,
            new_pid: None,
            sha256: None,
            outcome: "ok".into(),
            detail: None,
        };
        assert!(append_upgrade_audit(temp.path(), &event).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");

        // Upgrade lock refuses a symlinked lock path.
        let lock_dir = tempfile::tempdir().unwrap();
        let outside_lock = lock_dir.path().join("outside.lock");
        fs::write(&outside_lock, "untouched").unwrap();
        let lock_home = lock_dir.path().join("home");
        fs::create_dir_all(&lock_home).unwrap();
        std::os::unix::fs::symlink(&outside_lock, lock_home.join("upgrade.lock")).unwrap();
        assert!(acquire_upgrade_lock(&lock_home).is_err());

        // Policy and upgrade state loaders and writers refuse symlinks.
        use horon_network_setup::UpgradeState;
        let outside_json = lock_dir.path().join("outside.json");
        fs::write(&outside_json, "{}").unwrap();
        std::os::unix::fs::symlink(&outside_json, lock_home.join("update-policy.json")).unwrap();
        assert!(UpdatePolicy::load(&lock_home).is_err());
        assert!(UpdatePolicy::default().save(&lock_home).is_err());
        assert_eq!(fs::read_to_string(&outside_json).unwrap(), "{}");
        let lock_setup = lock_home.join("setup");
        fs::create_dir_all(&lock_setup).unwrap();
        std::os::unix::fs::symlink(&outside_json, lock_setup.join("upgrade-state.json")).unwrap();
        assert!(UpgradeState::load(&lock_home).is_err());
        assert!(UpgradeState::default().save(&lock_home).is_err());
        assert_eq!(fs::read_to_string(&outside_json).unwrap(), "{}");

        // Symlinked home directory is refused for install and upgrade lock.
        let symlink_home = lock_dir.path().join("home-link");
        std::os::unix::fs::symlink(&lock_home, &symlink_home).unwrap();
        assert!(acquire_upgrade_lock(&symlink_home).is_err());
        let (_t, exe, _) = fixture();
        assert!(install(&symlink_home, &exe, ENDPOINT).is_err());
    }

    // UpgradeState rejects unknown fields and bounds failed_versions cleanly.
    let mut bounded_state = horon_network_setup::UpgradeState::default();
    for i in 0..80u32 {
        bounded_state.record_failed_version(format!("0.1.{i}"));
    }
    assert_eq!(bounded_state.failed_versions.len(), 64);
    assert!(
        serde_json::from_str::<horon_network_setup::UpgradeState>(r#"{"unknown_field":1}"#)
            .is_err()
    );

    // Oversized (> 1 MiB) existing client MCP config is preserved untouched during install.
    let (_t, exe, home) = fixture();
    let claude_cfg = home.join("hosts/claude/mcp.json");
    fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
    let huge = format!(r#"{{"pad":"{}"}}"#, "a".repeat(1024 * 1024 + 64));
    fs::write(&claude_cfg, &huge).unwrap();
    let report = install(&home, &exe, ENDPOINT).unwrap();
    assert_eq!(report["hosts"]["claude"]["status"], "preserved");
    assert_eq!(fs::read_to_string(&claude_cfg).unwrap(), huge);
}

#[test]
fn restore_staged_binary_restores_or_removes_previous_without_candidate_trace() {
    use horon_network_setup::{file_sha256, previous_binary, restore_staged_binary};

    let (temp, bin_a, home) = fixture();
    let bin_b = temp.path().join("bin-b");
    let bin_c = temp.path().join("bin-c");
    fs::write(&bin_b, b"v2").unwrap();
    fs::write(&bin_c, b"rejected-candidate").unwrap();
    let sha_c = file_sha256(&bin_c).unwrap();

    // Case 1: Fresh install (A) -> failed candidate (C) with no prior previous.
    install(&home, &bin_a, ENDPOINT).unwrap();
    update(&home, &bin_c, &sha_c).unwrap();
    let (staged_a_path, staged_a_sha) = previous_binary(&home).unwrap().unwrap();
    assert_eq!(staged_a_sha, V1_SHA256);

    restore_staged_binary(&home, &staged_a_path, V1_SHA256, None).unwrap();
    assert_eq!(file_sha256(&binary(&home)).unwrap(), V1_SHA256);
    assert!(previous_binary(&home).unwrap().is_none());
    assert!(
        !home
            .join(format!("setup/previous{}", std::env::consts::EXE_SUFFIX))
            .exists()
    );
    assert!(
        !fs::read_to_string(home.join("setup/manifest.json"))
            .unwrap()
            .contains(&sha_c),
        "manifest must retain zero trace of rejected candidate"
    );

    // Case 2: Upgrade A -> B, then failed candidate C preserves A in setup/previous.
    update(&home, &bin_b, V2_SHA256).unwrap();
    let prior_copy = temp.path().join("prior-a-copy");
    fs::copy(previous_binary(&home).unwrap().unwrap().0, &prior_copy).unwrap();
    update(&home, &bin_c, &sha_c).unwrap();
    let (staged_b_path, staged_b_sha) = previous_binary(&home).unwrap().unwrap();
    assert_eq!(staged_b_sha, V2_SHA256);

    restore_staged_binary(
        &home,
        &staged_b_path,
        V2_SHA256,
        Some((&prior_copy, V1_SHA256)),
    )
    .unwrap();
    assert_eq!(file_sha256(&binary(&home)).unwrap(), V2_SHA256);
    let (restored_prev_path, restored_prev_sha) = previous_binary(&home).unwrap().unwrap();
    assert_eq!(restored_prev_sha, V1_SHA256);
    assert_eq!(file_sha256(&restored_prev_path).unwrap(), V1_SHA256);
    assert!(
        !fs::read_to_string(home.join("setup/manifest.json"))
            .unwrap()
            .contains(&sha_c)
    );

    // Symlink source paths are rejected without modifying managed binaries.
    #[cfg(unix)]
    {
        let link_bin = temp.path().join("link-bin");
        std::os::unix::fs::symlink(&prior_copy, &link_bin).unwrap();
        assert!(restore_staged_binary(&home, &link_bin, V1_SHA256, None).is_err());
        assert_eq!(file_sha256(&binary(&home)).unwrap(), V2_SHA256);
        assert_eq!(previous_binary(&home).unwrap().unwrap().1, V1_SHA256);
    }
}
