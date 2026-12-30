//! Reproducible 1,000-client WebSocket fan-out & presence contention benchmark for `cooee`.
//!
//! Usage:
//!   cargo build --release
//!   ulimit -n 8192
//!   cargo run --release --example bench -- [--bin target/release/cooee] [--clients 1000] [--broadcasts 100] [--port 18082]

use futures_util::{SinkExt, StreamExt};
use ring::hmac;
use std::{
    env, fs,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tokio_tungstenite::{connect_async, tungstenite::Message};

const BENCH_APP_KEY: &str = "0123456789abcdef0123456789abcdef01234567";

struct BenchOpts {
    bin: String,
    clients: usize,
    broadcasts: usize,
    port: u16,
}

fn parse_opts() -> BenchOpts {
    let mut opts = BenchOpts {
        bin: "target/release/cooee".to_string(),
        clients: 1000,
        broadcasts: 100,
        port: 18082,
    };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bin" => {
                if let Some(v) = it.next() {
                    opts.bin = v;
                }
            }
            "--clients" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    opts.clients = v;
                }
            }
            "--broadcasts" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    opts.broadcasts = v;
                }
            }
            "--port" => {
                if let Some(v) = it.next().and_then(|s| s.parse().ok()) {
                    opts.port = v;
                }
            }
            "-h" | "--help" => {
                println!(
                    "Usage: cargo run --release --example bench -- [--bin <path>] [--clients <N>] [--broadcasts <N>] [--port <P>]"
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }
    opts
}

fn sign_token(uid: i64) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let key = hmac::Key::new(hmac::HMAC_SHA256, BENCH_APP_KEY.as_bytes());
    let tag = hmac::sign(&key, format!("user_{}", uid).as_bytes());
    let mut out = String::with_capacity(64);
    for &b in tag.as_ref() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn read_proc_stats(pid: u32) -> (u64, u64) {
    let raw = fs::read_to_string(format!("/proc/{}/status", pid)).unwrap_or_default();
    let mut rss_kib = 0u64;
    let mut threads = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kib = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss_kib, threads)
}

fn percentile_us(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

#[tokio::main]
async fn main() {
    let opts = parse_opts();
    let mut child = Command::new(&opts.bin)
        .env("COOEE_HOST", "127.0.0.1")
        .env("COOEE_PORT", opts.port.to_string())
        .env("COOEE_APP_KEY", BENCH_APP_KEY)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {}", opts.bin, e));

    let pid = child.id();
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(64)
        .build()
        .expect("build HTTP client");

    // 1. Wait for /health readiness.
    let health_url = format!("http://127.0.0.1:{}/health", opts.port);
    let mut healthy = false;
    for _ in 0..100 {
        if http.get(&health_url).send().await.is_ok() {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(healthy, "cooee did not become healthy on {}", health_url);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (idle_rss_kib, idle_threads) = read_proc_stats(pid);

    // 2. Connect N authenticated WebSocket clients and wait for welcome envelopes.
    let t_conn = Instant::now();
    let mut client_tasks = Vec::with_capacity(opts.clients);
    let ready = Arc::new(AtomicUsize::new(0));
    let fanout_received = Arc::new(AtomicUsize::new(0));
    let fanout_done_notify = Arc::new(tokio::sync::Notify::new());
    let total_expected_fanout = opts.clients * opts.broadcasts;

    let ping_latencies = Arc::new(Mutex::new(Vec::<u64>::with_capacity(opts.clients * 4)));
    let (start_ping_tx, start_ping_rx) = tokio::sync::watch::channel(false);
    let ping_done_count = Arc::new(AtomicUsize::new(0));
    let ping_done_notify = Arc::new(tokio::sync::Notify::new());

    for uid in 1..=(opts.clients as i64) {
        let tok = sign_token(uid);
        let url = format!(
            "ws://127.0.0.1:{}/ws?user_id={}&token={}&surface=web",
            opts.port, uid, tok
        );
        let ready = ready.clone();
        let fanout_received = fanout_received.clone();
        let fanout_done_notify = fanout_done_notify.clone();
        let mut start_ping_rx = start_ping_rx.clone();
        let ping_latencies = ping_latencies.clone();
        let ping_done_count = ping_done_count.clone();
        let ping_done_notify = ping_done_notify.clone();
        let n_broadcasts = opts.broadcasts;
        let n_clients = opts.clients;

        client_tasks.push(tokio::spawn(async move {
            let (mut ws, _) = connect_async(&url).await.expect("ws connect");
            let welcome = ws.next().await.expect("welcome frame").expect("ws ok");
            assert!(welcome.to_text().expect("text").contains("\"welcome\""));
            ready.fetch_add(1, Ordering::Relaxed);

            let mut got = 0usize;
            while got < n_broadcasts {
                if let Some(Ok(Message::Text(txt))) = ws.next().await {
                    if txt.contains("\"bench.fanout\"") {
                        got += 1;
                        if fanout_received.fetch_add(1, Ordering::AcqRel) + 1
                            == total_expected_fanout
                        {
                            fanout_done_notify.notify_one();
                        }
                    }
                }
            }

            let _ = start_ping_rx.wait_for(|&v| v).await;
            let mut local_lats = Vec::with_capacity(4);
            for _ in 0..4 {
                let t0 = Instant::now();
                ws.send(Message::Text(r#"{"action":"ping","active":true}"#.into()))
                    .await
                    .expect("send ping");
                while let Some(Ok(Message::Text(txt))) = ws.next().await {
                    if txt.contains("\"pong\"") {
                        local_lats.push(t0.elapsed().as_micros() as u64);
                        break;
                    }
                }
            }
            ping_latencies.lock().await.extend(local_lats);
            if ping_done_count.fetch_add(1, Ordering::AcqRel) + 1 == n_clients {
                ping_done_notify.notify_one();
            }
            let _ = ws.next().await;
        }));
    }

    while ready.load(Ordering::Relaxed) < opts.clients {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let conn_elapsed = t_conn.elapsed();
    let (conn_rss_kib, conn_threads) = read_proc_stats(pid);

    // 3. Phase A: 1-to-N broadcast fan-out (~1 KiB payload x broadcasts).
    let big_text = "x".repeat(900);
    let broadcast_url = format!("http://127.0.0.1:{}/broadcast", opts.port);
    let mut pub_lats_us = Vec::with_capacity(opts.broadcasts);

    let t_fanout = Instant::now();
    for i in 0..opts.broadcasts {
        let t0 = Instant::now();
        let resp = http
            .post(&broadcast_url)
            .header("x-auth-key", BENCH_APP_KEY)
            .json(&serde_json::json!({
                "channel": "global",
                "event": "bench.fanout",
                "data": {"seq": i, "sdp": big_text}
            }))
            .send()
            .await
            .expect("broadcast request");
        assert_eq!(resp.status(), 200);
        pub_lats_us.push(t0.elapsed().as_micros() as u64);
    }
    if fanout_received.load(Ordering::Acquire) < total_expected_fanout {
        fanout_done_notify.notified().await;
    }
    let fanout_elapsed = t_fanout.elapsed();
    let fanout_fps = (total_expected_fanout as f64) / fanout_elapsed.as_secs_f64();

    // 4. Phase B: Concurrent presence GETs (2,000) + WebSocket ping heartbeats (N * 4).
    let _ = start_ping_tx.send(true);
    let t_pres = Instant::now();
    let pres_lats = Arc::new(Mutex::new(Vec::<u64>::with_capacity(2000)));
    let mut pres_tasks = Vec::with_capacity(16);
    for worker in 0..16usize {
        let http = http.clone();
        let pres_lats = pres_lats.clone();
        let port = opts.port;
        let n_clients = opts.clients;
        pres_tasks.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(125);
            for j in 0..125usize {
                let uid = ((worker * 125 + j) % n_clients) + 1;
                let url = format!("http://127.0.0.1:{}/internal/presence/{}", port, uid);
                let t0 = Instant::now();
                let resp = http.get(&url).send().await.expect("presence GET");
                assert_eq!(resp.status(), 200);
                let body: serde_json::Value = resp.json().await.expect("presence JSON");
                assert_eq!(body["web_online"], true);
                assert_eq!(body["surfaces"]["web"]["online"], true);
                local.push(t0.elapsed().as_micros() as u64);
            }
            pres_lats.lock().await.extend(local);
        }));
    }
    for h in pres_tasks {
        h.await.expect("presence worker");
    }
    if ping_done_count.load(Ordering::Acquire) < opts.clients {
        ping_done_notify.notified().await;
    }
    let pres_elapsed = t_pres.elapsed();
    let (peak_rss_kib, peak_threads) = read_proc_stats(pid);

    for h in client_tasks {
        h.abort();
    }
    let _ = child.kill();
    let _ = child.wait();

    pub_lats_us.sort_unstable();
    let mut pres_sorted = pres_lats.lock().await.clone();
    pres_sorted.sort_unstable();
    let mut ping_sorted = ping_latencies.lock().await.clone();
    ping_sorted.sort_unstable();

    let bin_bytes = fs::metadata(&opts.bin).map(|m| m.len()).unwrap_or(0);

    println!("=== cooee benchmark ({}) ===", opts.bin);
    println!(
        "  Binary size:       {:.2} MiB ({} B)",
        bin_bytes as f64 / 1_048_576.0,
        bin_bytes
    );
    println!(
        "  Idle RSS / thr:    {:.2} MiB / {} threads",
        idle_rss_kib as f64 / 1024.0,
        idle_threads
    );
    println!(
        "  {} WS RSS / thr:  {:.2} MiB / {} threads (connect {:.1} ms)",
        opts.clients,
        conn_rss_kib as f64 / 1024.0,
        conn_threads,
        conn_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "  Peak RSS / thr:    {:.2} MiB / {} threads",
        peak_rss_kib as f64 / 1024.0,
        peak_threads
    );
    println!(
        "  Fan-out ({} frames): {:.1} ms ({:.0} frames/s) | /broadcast P50={}us P95={}us P99={}us",
        total_expected_fanout,
        fanout_elapsed.as_secs_f64() * 1000.0,
        fanout_fps,
        percentile_us(&pub_lats_us, 0.50),
        percentile_us(&pub_lats_us, 0.95),
        percentile_us(&pub_lats_us, 0.99),
    );
    println!(
        "  Presence (2000 GET + {} pings): {:.1} ms | GET P50={}us P95={}us P99={}us | WS ping P50={}us P95={}us P99={}us",
        opts.clients * 4,
        pres_elapsed.as_secs_f64() * 1000.0,
        percentile_us(&pres_sorted, 0.50),
        percentile_us(&pres_sorted, 0.95),
        percentile_us(&pres_sorted, 0.99),
        percentile_us(&ping_sorted, 0.50),
        percentile_us(&ping_sorted, 0.95),
        percentile_us(&ping_sorted, 0.99),
    );
}
