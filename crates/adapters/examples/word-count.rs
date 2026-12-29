//! A local assistant that measures the message without calling a model.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::io::{self, Read};

fn main() -> Result<()> {
    let request: Value = serde_json::from_reader(io::stdin().lock().take(512 * 1024))?;
    ensure!(
        request["type"] == "prompt" && request["protocol"] == 1,
        "unsupported request"
    );
    let text = request["prompt"].as_str().context("missing prompt")?;
    let reply = format!(
        "{} words, {} Unicode characters",
        text.split_whitespace().count(),
        text.chars().count()
    );
    println!("{}", json!({"type":"done","text":reply}));
    Ok(())
}
