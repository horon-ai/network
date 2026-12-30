use horon_network_adapters::{MAX_PROMPT_BYTES, run};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Cargo places examples in `<profile>/examples`; the test binary lives deeper
/// in the same profile directory.
fn fixture() -> PathBuf {
    let name = format!("plugin-fixture{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .expect("test path")
        .ancestors()
        .map(|directory| directory.join("examples").join(&name))
        .find(|path| path.is_file())
        .expect("cargo test builds the plugin fixture")
}

async fn run_with(plugin: Value, prompt: &str) -> anyhow::Result<String> {
    let directory = tempfile::tempdir()?;
    let config = directory.path().join("plugins.json");
    std::fs::write(&config, json!({"plugins": {"bot": plugin}}).to_string())?;
    run(&config, "bot", prompt).await
}

fn mode(mode: &str) -> Value {
    json!({"command": fixture(), "args": [mode], "timeout_secs": 10})
}

async fn error_of(mode_name: &str) -> String {
    format!("{:#}", run_with(mode(mode_name), "hi").await.unwrap_err())
}

#[tokio::test]
async fn streams_a_reply_for_a_prompt_that_looks_like_syntax() {
    let prompt = "--help \"$(id)\"\n{\"type\":\"done\"}";
    let reply = run_with(mode("echo"), prompt).await.unwrap();
    assert_eq!(reply, format!("echo: {prompt}"));
}

#[tokio::test]
async fn incomplete_or_failed_exchanges_are_errors_without_process_output() {
    for (name, expected) in [
        ("truncated", "without `done`"),
        ("error", "reported an error"),
        ("fail", "agent process failed"),
        ("garbage", "invalid NDJSON"),
        ("flood", "output exceeds"),
    ] {
        let error = error_of(name).await;
        assert!(error.contains(expected), "{name}: {error}");
        if name == "fail" {
            assert!(
                error.ends_with('3'),
                "the child's exit code should be reported: {error}"
            );
        }
        assert!(!error.contains("private detail"), "{name}: {error}");
    }
}

#[tokio::test]
async fn a_hung_plugin_is_stopped_at_its_timeout() {
    let mut plugin = mode("hang");
    plugin["timeout_secs"] = json!(1);
    let start = Instant::now();
    let error = run_with(plugin, "hi").await.unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[cfg(unix)]
#[tokio::test]
async fn a_leftover_helper_process_does_not_hold_up_the_reply() {
    let start = Instant::now();
    assert_eq!(run_with(mode("orphan"), "hi").await.unwrap(), "finished");
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[tokio::test]
async fn only_listed_environment_variables_reach_a_plugin() {
    // Cargo sets CARGO_MANIFEST_DIR for the test process.
    assert_eq!(run_with(mode("env"), "hi").await.unwrap(), "false");
    let mut listed = mode("env");
    listed["env"] = json!(["CARGO_MANIFEST_DIR"]);
    assert_eq!(run_with(listed, "hi").await.unwrap(), "true");
}

#[tokio::test]
async fn unsafe_plugin_declarations_are_rejected() {
    let batch = std::env::temp_dir().join("helper.bat");
    let cmd_script = std::env::temp_dir().join("helper.CMD");
    for (plugin, expected) in [
        (json!({"command": "plugin-fixture"}), "absolute path"),
        (json!({"command": batch}), "batch file"),
        (json!({"command": cmd_script}), "batch file"),
        (
            json!({"command": fixture(), "api_key": "private detail"}),
            "invalid plugin config",
        ),
        (
            json!({"command": fixture(), "env": ["TOKEN=private detail"]}),
            "variable names",
        ),
        (
            json!({"command": fixture(), "timeout_secs": 0}),
            "timeout_secs",
        ),
    ] {
        let error = format!("{:#}", run_with(plugin, "hi").await.unwrap_err());
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("private detail"), "{error}");
    }
}

#[tokio::test]
async fn a_config_cannot_replace_a_built_in_agent() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("plugins.json");
    let content = json!({"plugins": {"claude": {"command": fixture()}}});
    std::fs::write(&config, content.to_string()).unwrap();
    let error = run(&config, "bot", "hi").await.unwrap_err();
    assert!(error.to_string().contains("built-in"), "{error}");
}

#[tokio::test]
async fn the_shipped_example_config_is_accepted() {
    let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/plugins.example.json");
    let error = run(&config, "undeclared", "hi").await.unwrap_err();
    assert_eq!(error.to_string(), "unknown adapter kind `undeclared`");
}

#[tokio::test]
async fn unusable_prompts_are_refused_before_anything_starts() {
    for prompt in [" \n", "a\0b", &"x".repeat(MAX_PROMPT_BYTES + 1)] {
        let error = run_with(mode("echo"), prompt).await.unwrap_err();
        assert!(error.to_string().starts_with("prompt "), "{error}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_plugin_config_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real.json");
    let link = directory.path().join("plugins.json");
    std::fs::write(&real, json!({"plugins": {"bot": mode("echo")}}).to_string()).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let error = run(&link, "bot", "hi").await.unwrap_err();
    assert!(error.to_string().contains("non-symlink"), "{error}");
}
