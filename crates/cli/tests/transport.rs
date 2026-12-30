use serde_json::Value;
use std::{
    net::TcpListener,
    path::Path,
    process::{Command, Output},
};

fn client(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_horon-network"));
    command
        .arg("--home")
        .arg(home)
        .arg("--json")
        .env_remove("HORON_NETWORK_ACTOR")
        .env_remove("HORON_NETWORK_URL");
    command
}
fn ok(result: Output) -> Value {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn independently_generated_key_requires_explicit_trust_on_both_sides() {
    let tmp = tempfile::tempdir().unwrap();
    let relay = tmp.path().join("relay");
    let peer = tmp.path().join("peer");
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let run = |home: &Path, args: &[&str]| ok(client(home).args(args).output().unwrap());
    let setup = run(&relay, &["setup", "--no-start", "--bind", &addr]);
    let endpoint = relay.join("endpoint.json");
    let file = endpoint.to_str().unwrap();
    let url = format!("http://{addr}");
    let id = run(&peer, &["keygen", "reviewer"]);
    assert!(
        !client(&peer)
            .args(["connect", file, "wrong", &url])
            .output()
            .unwrap()
            .status
            .success()
    );
    #[cfg(unix)]
    {
        let endpoint_link = tmp.path().join("endpoint-link.json");
        std::os::unix::fs::symlink(&endpoint, &endpoint_link).unwrap();
        assert!(
            !client(&peer)
                .args([
                    "connect",
                    endpoint_link.to_str().unwrap(),
                    setup["relay"].as_str().unwrap(),
                    &url
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    run(
        &peer,
        &["connect", file, setup["relay"].as_str().unwrap(), &url],
    );
    #[cfg(unix)]
    {
        let regular = tmp.path().join("not-a-socket");
        std::fs::write(&regular, "keep").unwrap();
        assert!(
            !client(&relay)
                .args(["serve", "--socket"])
                .arg(&regular)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "keep");
    }
    let mut cmd = client(&relay);
    cmd.arg("serve");
    #[cfg(unix)]
    let socket = tmp.path().join("s");
    #[cfg(unix)]
    cmd.arg("--socket").arg(&socket);
    let mut daemon = cmd.spawn().unwrap();
    let result = std::panic::catch_unwind(|| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !client(&relay)
            .arg("status")
            .output()
            .unwrap()
            .status
            .success()
        {
            assert!(std::time::Instant::now() < deadline, "daemon did not start");
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        assert!(
            !client(&peer)
                .args(["--as", "reviewer", "rooms"])
                .output()
                .unwrap()
                .status
                .success()
        );
        run(
            &relay,
            &[
                "register",
                "reviewer",
                id["fingerprint"].as_str().unwrap(),
                "--capability",
                "analysis",
            ],
        );
        let status = run(&peer, &["--as", "reviewer", "status"]);
        assert_eq!(status["actor"], "reviewer");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&socket)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let local = ok(client(&peer)
                .env("HORON_NETWORK_URL", format!("unix:{}", socket.display()))
                .args(["--as", "reviewer", "status"])
                .output()
                .unwrap());
            assert_eq!(local["actor"], "reviewer");
        }
        let pending = run(&peer, &["rotate", "reviewer"]);
        assert_eq!(pending["pending"], "reviewer");
        run(
            &relay,
            &[
                "rekey",
                "reviewer",
                pending["fingerprint"].as_str().unwrap(),
            ],
        );
        assert_eq!(run(&peer, &["rotate", "reviewer"])["rotated"], "reviewer");
        run(&relay, &["shutdown"]);
    });
    if result.is_err() {
        let _ = daemon.kill();
    }
    let exit = daemon.wait().unwrap();
    result.unwrap();
    assert!(exit.success());
    #[cfg(unix)]
    assert!(!socket.exists());
}
