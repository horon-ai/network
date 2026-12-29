//! Stand-in plugin process for the integration tests. The first argument picks
//! its behaviour.

use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::time::Duration;

fn emit(event: Value) {
    println!("{event}");
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "linger" {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }

    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .expect("request");
    let request: Value = serde_json::from_str(&line).expect("JSON request");
    let prompt = request["prompt"].as_str().expect("prompt");

    match mode.as_str() {
        "echo" => {
            emit(json!({"type": "delta", "text": "echo: "}));
            emit(json!({"type": "delta", "text": prompt}));
            emit(json!({"type": "done"}));
        }
        "truncated" => emit(json!({"type": "delta", "text": "partial"})),
        "error" => emit(json!({"type": "error", "message": "private detail"})),
        "fail" => {
            eprintln!("private detail");
            emit(json!({"type": "done", "text": "ignored"}));
            std::process::exit(3);
        }
        "garbage" => println!("private detail"),
        "flood" => {
            let chunk = vec![b'x'; 1024 * 1024];
            let mut stdout = std::io::stdout().lock();
            // Ends with a broken pipe once the adapter stops reading.
            while stdout.write_all(&chunk).is_ok() {}
        }
        "hang" => std::thread::sleep(Duration::from_secs(30)),
        // The adapter has to kill this helper, so it is deliberately not waited on.
        #[expect(clippy::zombie_processes)]
        "orphan" => {
            std::process::Command::new(std::env::current_exe().expect("own path"))
                .arg("linger")
                .spawn()
                .expect("helper");
            emit(json!({"type": "done", "text": "finished"}));
        }
        "env" => {
            let visible = std::env::var_os("CARGO_MANIFEST_DIR").is_some();
            emit(json!({"type": "done", "text": visible.to_string()}));
        }
        other => panic!("unknown mode {other}"),
    }
}
