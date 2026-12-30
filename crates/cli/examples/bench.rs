#![forbid(unsafe_code)]

//! Release-mode micro and end-to-end benchmarks for Horon Network.
//!
//! Emits a single JSON document to stdout for CI tracking and before/after comparisons.

use anyhow::{Context, Result};
use horon_network_adapters::{Skill, Step};
use horon_network_core::{Action, Request, Store};
use horon_network_crypto::{
    Identity, Packet, accept, derive, open, open_e2ee_message, random_key, request, seal,
    seal_e2ee_message, unwrap_room_key, wrap_room_key,
};
use horon_network_sdk::{Client, Endpoint, random_id, serve};
use serde_json::{Value, json};
use std::{
    hint::black_box,
    net::TcpListener,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

struct Metric {
    name: &'static str,
    iterations: usize,
    mean_us: f64,
    p50_us: f64,
    p95_us: f64,
    ops_per_sec: f64,
    total_ms: f64,
}

impl Metric {
    fn from_samples(name: &'static str, mut samples_us: Vec<f64>, total: Duration) -> Self {
        samples_us.sort_by(f64::total_cmp);
        let iterations = samples_us.len();
        let sum: f64 = samples_us.iter().sum();
        let mean_us = if iterations > 0 {
            sum / iterations as f64
        } else {
            0.0
        };
        let p50_us = percentile(&samples_us, 0.50);
        let p95_us = percentile(&samples_us, 0.95);
        let total_secs = total.as_secs_f64();
        let ops_per_sec = if total_secs > 0.0 {
            iterations as f64 / total_secs
        } else {
            0.0
        };
        Self {
            name,
            iterations,
            mean_us: round2(mean_us),
            p50_us: round2(p50_us),
            p95_us: round2(p95_us),
            ops_per_sec: round2(ops_per_sec),
            total_ms: round2(total_secs * 1000.0),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "iterations": self.iterations,
            "mean_us": self.mean_us,
            "p50_us": self.p50_us,
            "p95_us": self.p95_us,
            "ops_per_sec": self.ops_per_sec,
            "total_ms": self.total_ms,
        })
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn bench_sync<F>(name: &'static str, warmup: usize, iterations: usize, mut f: F) -> Result<Metric>
where
    F: FnMut(usize) -> Result<()>,
{
    for i in 0..warmup {
        f(i)?;
    }
    let mut samples = Vec::with_capacity(iterations);
    let wall = Instant::now();
    for i in 0..iterations {
        let start = Instant::now();
        f(warmup + i)?;
        samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    Ok(Metric::from_samples(name, samples, wall.elapsed()))
}

struct Clock {
    at: i64,
    ops: usize,
}

impl Clock {
    fn new(start: i64) -> Self {
        Self { at: start, ops: 0 }
    }

    fn tick(&mut self) -> i64 {
        self.ops += 1;
        if self.ops.is_multiple_of(180) {
            self.at += 61;
        }
        self.at
    }

    fn advance(&mut self, seconds: i64) -> i64 {
        self.at += seconds;
        self.ops = 0;
        self.at
    }
}

fn actor_fp(actor: &str) -> String {
    hex::encode(derive(&[42; 32], actor.as_bytes()))
}

fn apply_ok(store: &mut Store, actor: &str, at: i64, action: Action) -> Result<Value> {
    let req = Request {
        actor: actor.to_owned(),
        nonce: random_id(),
        time: at,
        action,
    };
    let result = store.apply(&actor_fp(actor), req, at)?;
    anyhow::ensure!(result.get("error").is_none(), "unexpected error: {result}");
    Ok(result)
}

fn bench_crypto() -> Result<Vec<Metric>> {
    let mut out = Vec::new();
    let client = Identity::generate();
    let relay = Identity::generate();
    let relay_pub = relay.public();
    let payload_1k = vec![b'a'; 1024];
    let payload_4k = vec![b'b'; 4096];
    let storage_key = random_key();

    out.push(bench_sync("crypto_identity_generate", 2, 16, |_| {
        let id = Identity::generate();
        black_box(id.public());
        Ok(())
    })?);

    out.push(bench_sync("crypto_fingerprint", 100, 5000, |_| {
        black_box(relay_pub.fingerprint());
        Ok(())
    })?);

    out.push(bench_sync("crypto_request", 4, 40, |_| {
        let (pkt, session) = request(&client, &relay_pub, &payload_1k)?;
        black_box((pkt, session));
        Ok(())
    })?);

    let (sample_packet, _) = request(&client, &relay_pub, &payload_1k)?;
    out.push(bench_sync("crypto_accept", 4, 40, |_| {
        let accepted = accept(&relay, sample_packet.clone())?;
        black_box(accepted.1.len());
        Ok(())
    })?);

    out.push(bench_sync("crypto_roundtrip", 2, 30, |_| {
        let (pkt, waiting) = request(&client, &relay_pub, &payload_1k)?;
        let (_sender, plain, answering) = accept(&relay, pkt)?;
        let reply = answering.reply(&plain)?;
        let opened = waiting.open(&reply)?;
        black_box(opened.len());
        Ok(())
    })?);

    out.push(bench_sync("crypto_packet_json_roundtrip", 10, 200, |_| {
        let wire = serde_json::to_vec(&sample_packet)?;
        let decoded: Packet = serde_json::from_slice(&wire)?;
        black_box(decoded);
        Ok(())
    })?);

    out.push(bench_sync("crypto_seal_open_4k", 50, 1000, |_| {
        let sealed = seal(&storage_key, b"bench/aad", &payload_4k)?;
        let opened = open(&storage_key, b"bench/aad", &sealed)?;
        black_box(opened.len());
        Ok(())
    })?);

    out.push(bench_sync("crypto_derive", 100, 5000, |_| {
        let derived = derive(&storage_key, b"horon/room/bench/1");
        black_box(derived);
        Ok(())
    })?);

    out.push(bench_sync("crypto_e2ee_wrap_unwrap_key", 2, 30, |_| {
        let wrapped = wrap_room_key(&client, &relay_pub, "vault", 1, &storage_key)?;
        let (_sender, unwrapped) = unwrap_room_key(&relay, "vault", 1, &wrapped)?;
        black_box(*unwrapped);
        Ok(())
    })?);

    out.push(bench_sync("crypto_e2ee_seal_open_1k", 50, 1000, |_| {
        let ct = seal_e2ee_message(&storage_key, "vault", 1, "alice", "m1", None, &payload_1k)?;
        let plain = open_e2ee_message(&storage_key, "vault", 1, "alice", "m1", None, &ct)?;
        black_box(plain.len());
        Ok(())
    })?);

    Ok(out)
}

fn bench_core() -> Result<Vec<Metric>> {
    let mut out = Vec::new();
    let dir = tempfile::tempdir()?;
    let mut store = Store::init(&dir.path().join("bench.db"), [19; 32], &actor_fp("admin"))?;
    let mut clock = Clock::new(1000);

    apply_ok(
        &mut store,
        "admin",
        clock.tick(),
        Action::Create {
            room: "bench".into(),
            e2ee: false,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        },
    )?;
    for name in ["bot0", "bot1", "blocked"] {
        apply_ok(
            &mut store,
            "admin",
            clock.tick(),
            Action::Register {
                id: name.into(),
                fingerprint: actor_fp(name),
                human: name == "blocked",
                capability: "chat".into(),
            },
        )?;
        apply_ok(
            &mut store,
            "admin",
            clock.tick(),
            Action::Invite {
                room: "bench".into(),
                peer: name.into(),
            },
        )?;
        apply_ok(
            &mut store,
            name,
            clock.tick(),
            Action::Join {
                room: "bench".into(),
            },
        )?;
    }
    apply_ok(
        &mut store,
        "admin",
        clock.tick(),
        Action::Filter {
            peer: "blocked".into(),
            mode: "block".into(),
        },
    )?;

    let root_seq = apply_ok(
        &mut store,
        "admin",
        clock.tick(),
        Action::Send {
            room: "bench".into(),
            text: "root message for durable benchmark".into(),
            parent: None,
            id: Some("root-0".into()),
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
        },
    )?["seq"]
        .as_i64()
        .context("missing root seq")?;

    out.push(bench_sync("core_send_durable", 5, 200, |i| {
        let at = clock.tick();
        let res = apply_ok(
            &mut store,
            "admin",
            at,
            Action::Send {
                room: "bench".into(),
                text: format!("benchmark durable payload number {i} with realistic text content"),
                parent: Some(root_seq),
                id: Some(format!("send-{i}")),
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
            },
        )?;
        black_box(res);
        Ok(())
    })?);

    // Grow room to 500+ messages for realistic history/receipt/metrics scans.
    for i in 0usize..300 {
        let at = clock.tick();
        apply_ok(
            &mut store,
            "admin",
            at,
            Action::Send {
                room: "bench".into(),
                text: format!("background message {i} in room"),
                parent: if i.is_multiple_of(10) {
                    Some(root_seq)
                } else {
                    None
                },
                id: Some(format!("fill-{i}")),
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
            },
        )?;
    }

    out.push(bench_sync("core_history_page_32", 5, 100, |_| {
        let at = clock.tick();
        let page = apply_ok(
            &mut store,
            "bot0",
            at,
            Action::History {
                room: "bench".into(),
                after: 0,
                thread: None,
            },
        )?;
        black_box(page);
        Ok(())
    })?);

    out.push(bench_sync("core_receipt_500_msgs", 5, 100, |_| {
        let at = clock.tick();
        let receipt = apply_ok(
            &mut store,
            "admin",
            at,
            Action::Receipt {
                room: "bench".into(),
                seq: root_seq,
            },
        )?;
        black_box(receipt);
        Ok(())
    })?);

    out.push(bench_sync("core_metrics_500_msgs", 5, 100, |_| {
        let at = clock.tick();
        let metrics = apply_ok(&mut store, "admin", at, Action::Metrics)?;
        black_box(metrics);
        Ok(())
    })?);

    // Prepare 10 threads with 12 prior messages each to benchmark agent echo-check sends.
    let mut echo_samples = Vec::with_capacity(20);
    let echo_wall = Instant::now();
    for t in 0..10 {
        let at = clock.advance(61);
        let thread_root = apply_ok(
            &mut store,
            "admin",
            at,
            Action::Send {
                room: "bench".into(),
                text: format!("thread {t} root topic discussing distributed systems"),
                parent: None,
                id: Some(format!("echo-root-{t}")),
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
            },
        )?["seq"]
            .as_i64()
            .context("missing echo root")?;
        for k in 0..11 {
            apply_ok(
                &mut store,
                "admin",
                at,
                Action::Send {
                    room: "bench".into(),
                    text: format!(
                        "thread {t} context line {k} with enough tokens for trigram checking"
                    ),
                    parent: Some(thread_root),
                    id: Some(format!("echo-ctx-{t}-{k}")),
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
                },
            )?;
        }
        apply_ok(
            &mut store,
            "admin",
            at,
            Action::Approve {
                room: "bench".into(),
                root: thread_root,
                turns: 4,
                depth: 4,
                ttl: horon_network_core::DEFAULT_MESSAGE_TTL_SECS,
                tokens: 32768,
                micros: 80000,
            },
        )?;
        for (bi, bot) in ["bot0", "bot1"].into_iter().enumerate() {
            let permit = apply_ok(
                &mut store,
                bot,
                at,
                Action::Claim {
                    room: "bench".into(),
                    parent: thread_root,
                    kind: "reply".into(),
                },
            )?["permit"]
                .as_str()
                .context("missing permit")?
                .to_owned();
            let reply_text = if bi == 0 {
                format!("alpha storage checkpoint verifies merkle journal latency for batch {t}")
            } else {
                format!("zulu transport socket multiplexes framed cipher packets on shard {t}")
            };
            let start = Instant::now();
            let res = apply_ok(
                &mut store,
                bot,
                at,
                Action::Send {
                    room: "bench".into(),
                    text: reply_text,
                    parent: Some(thread_root),
                    id: Some(format!("echo-rep-{t}-{bi}")),
                    permit: Some(permit),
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
                },
            )?;
            echo_samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
            black_box(res);
        }
    }
    out.push(Metric::from_samples(
        "core_agent_echo_send",
        echo_samples,
        echo_wall.elapsed(),
    ));

    // Share 50 skills (40 visible, 10 from blocked peer) to benchmark Skills list query.
    for i in 0..50 {
        let at = clock.tick();
        let author = if i < 10 { "blocked" } else { "admin" };
        let skill = Skill::template(&format!("skill-{i:02}"))?;
        apply_ok(
            &mut store,
            author,
            at,
            Action::Share {
                room: "bench".into(),
                manifest: serde_json::to_value(&skill)?,
            },
        )?;
    }

    out.push(bench_sync("core_skills_list_50", 5, 100, |_| {
        let at = clock.tick();
        let list = apply_ok(&mut store, "admin", at, Action::Skills { query: None })?;
        black_box(list);
        Ok(())
    })?);

    Ok(out)
}

async fn bench_sdk() -> Result<Vec<Metric>> {
    let mut out = Vec::new();
    let dir = tempfile::tempdir()?;
    let relay_id = Identity::generate();
    let relay_pub = relay_id.public();
    let admin_id = Identity::generate();
    let admin_fp = admin_id.public().fingerprint();

    let mut store = Store::init(&dir.path().join("sdk.db"), [23; 32], &admin_fp)?;
    let now = horon_network_core::now();
    let mut worker_ids = Vec::new();
    for i in 0..8 {
        let id = Identity::generate();
        let name = format!("worker{i}");
        store.apply(
            &admin_fp,
            Request {
                actor: "admin".into(),
                nonce: random_id(),
                time: now,
                action: Action::Register {
                    id: name.clone(),
                    fingerprint: id.public().fingerprint(),
                    human: false,
                    capability: "bench".into(),
                },
            },
            now,
        )?;
        worker_ids.push((name, id));
    }

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    drop(listener);

    let server_task = tokio::spawn(async move { serve(store, relay_id, addr, None).await });

    let http_client = Client::new(
        Endpoint {
            url: format!("http://{addr}"),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        serde_json::from_slice(&serde_json::to_vec(&admin_id)?)?,
    )?;
    let ws_client = Client::new(
        Endpoint {
            url: format!("ws://{addr}"),
            relay: relay_pub.clone(),
        },
        "admin".into(),
        admin_id,
    )?;

    // Wait for relay readiness.
    let mut ready = false;
    for _ in 0..100 {
        if http_client
            .call(Action::Status { room: None })
            .await
            .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    anyhow::ensure!(ready, "benchmark relay did not become ready");

    // Warmup + HTTP keep-alive RPC latency.
    for _ in 0..3 {
        black_box(http_client.call(Action::Rooms).await?);
    }
    let mut http_samples = Vec::with_capacity(40);
    let wall = Instant::now();
    for _ in 0..40 {
        let start = Instant::now();
        black_box(http_client.call(Action::Rooms).await?);
        http_samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    out.push(Metric::from_samples(
        "sdk_http_rpc",
        http_samples,
        wall.elapsed(),
    ));

    // Warmup + WebSocket RPC latency.
    for _ in 0..2 {
        black_box(ws_client.call(Action::Rooms).await?);
    }
    let mut ws_samples = Vec::with_capacity(20);
    let wall = Instant::now();
    for _ in 0..20 {
        let start = Instant::now();
        black_box(ws_client.call(Action::Rooms).await?);
        ws_samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    out.push(Metric::from_samples(
        "sdk_ws_rpc",
        ws_samples,
        wall.elapsed(),
    ));

    // End-to-end E2EE WebSocket send (warm owner key cache) and 32-message decrypted history page.
    ws_client
        .call(Action::Create {
            room: "bench-e2ee".into(),
            e2ee: true,
            responders: None,
            require_all: false,
            deadline: None,
            max_retries: None,
        })
        .await?;
    for i in 0..16usize {
        black_box(
            ws_client
                .call(Action::Send {
                    room: "bench-e2ee".into(),
                    text: format!("warmup e2ee payload {i} with representative message length"),
                    parent: None,
                    id: Some(format!("e2ee-warm-{i}")),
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
                .await?,
        );
    }
    let mut e2ee_send_samples = Vec::with_capacity(16);
    let wall = Instant::now();
    for i in 0..16usize {
        let start = Instant::now();
        black_box(
            ws_client
                .call(Action::Send {
                    room: "bench-e2ee".into(),
                    text: format!("measured e2ee payload {i} with representative message length"),
                    parent: None,
                    id: Some(format!("e2ee-bench-{i}")),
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
                .await?,
        );
        e2ee_send_samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    out.push(Metric::from_samples(
        "sdk_e2ee_ws_send",
        e2ee_send_samples,
        wall.elapsed(),
    ));

    let verify_page = ws_client
        .call(Action::History {
            room: "bench-e2ee".into(),
            after: 0,
            thread: None,
        })
        .await?;
    anyhow::ensure!(
        verify_page.as_array().is_some_and(|rows| rows.len() == 32)
            && verify_page[0]["decrypted"] == true,
        "expected 32 decrypted E2EE messages in benchmark room"
    );
    let mut e2ee_hist_samples = Vec::with_capacity(20);
    let wall = Instant::now();
    for _ in 0..20 {
        let start = Instant::now();
        black_box(
            ws_client
                .call(Action::History {
                    room: "bench-e2ee".into(),
                    after: 0,
                    thread: None,
                })
                .await?,
        );
        e2ee_hist_samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    out.push(Metric::from_samples(
        "sdk_e2ee_ws_history_32",
        e2ee_hist_samples,
        wall.elapsed(),
    ));

    // Concurrent 8-client HTTP RPC throughput (8 x 10 = 80 calls).
    let clients: Vec<Arc<Client>> = worker_ids
        .into_iter()
        .map(|(name, id)| {
            Client::new(
                Endpoint {
                    url: format!("http://{addr}"),
                    relay: relay_pub.clone(),
                },
                name,
                id,
            )
            .map(Arc::new)
        })
        .collect::<Result<_>>()?;

    let wall = Instant::now();
    let mut handles = Vec::with_capacity(clients.len());
    for client in clients {
        handles.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(10);
            for _ in 0..10 {
                let start = Instant::now();
                black_box(client.call(Action::Rooms).await?);
                local.push(start.elapsed().as_secs_f64() * 1_000_000.0);
            }
            Result::<Vec<f64>>::Ok(local)
        }));
    }
    let mut conc_samples = Vec::with_capacity(80);
    for handle in handles {
        conc_samples.extend(handle.await??);
    }
    out.push(Metric::from_samples(
        "sdk_http_concurrent_8",
        conc_samples,
        wall.elapsed(),
    ));

    http_client.call(Action::Shutdown).await?;
    server_task.await??;
    Ok(out)
}

fn bench_adapters() -> Result<Vec<Metric>> {
    let mut out = Vec::new();
    let mut skill = Skill::template("bench-pipeline")?;
    skill.steps = vec![
        Step::Trim {},
        Step::CollapseWhitespace {},
        Step::Replace {
            from: "cat".into(),
            to: "dog".into(),
        },
        Step::Uppercase {},
        Step::Truncate { max_chars: 180 },
        Step::Prefix { text: "> ".into() },
        Step::Suffix { text: "!".into() },
    ];
    let sample = "   the   quick   cat   jumps   over   the   lazy   cat   ".repeat(6);

    out.push(bench_sync("adapters_skill_run", 50, 2000, |_| {
        let output = skill.run(&sample)?;
        black_box(output.len());
        Ok(())
    })?);

    out.push(bench_sync("adapters_skill_digest", 50, 1000, |_| {
        let digest = skill.digest()?;
        black_box(digest.len());
        Ok(())
    })?);

    Ok(out)
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut binary: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--binary" => {
                binary = Some(PathBuf::from(
                    args.next().context("--binary requires a file path")?,
                ));
            }
            other => anyhow::bail!("unknown argument: {other}"),
        }
    }

    let binary_bytes = match binary {
        Some(path) => Some(std::fs::metadata(&path)?.len()),
        None => None,
    };

    let mut benchmarks = Vec::new();
    benchmarks.extend(bench_crypto()?);
    benchmarks.extend(bench_core()?);
    benchmarks.extend(bench_sdk().await?);
    benchmarks.extend(bench_adapters()?);

    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "binary_bytes": binary_bytes,
        "benchmarks": benchmarks.iter().map(Metric::to_json).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
