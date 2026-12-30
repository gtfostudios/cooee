//! `cooee` — Lightweight Rust WebSocket, SSE, WebRTC signaling, and async FCM push relay.
//!
//! Ownership: standalone single-binary daemon behind reverse proxies (`dropbear-httpd` / Apache).
//! Posture: `#![forbid(unsafe_code)]`, zero external DB/Redis, hardware-accelerated HMAC/TLS via
//! `ring`, sharded cache-line-aligned state, single-task zero-copy WebSocket fan-out, kernel-tuned
//! TCP sockets (`TCP_NODELAY` + `TCP_KEEPALIVE` + Linux `TCP_USER_TIMEOUT`), per-IP connection and
//! GCRA rate limits, loopback Prometheus `/metrics`, and unprivileged Linux `Landlock` + `W^X`
//! `seccomp-bpf` self-sandboxing (quarantined in `cooee-sandbox`).

#![forbid(unsafe_code)]

mod config;
mod handlers;
mod metrics;
mod net;
mod ratelimit;
mod state;

use axum::{
    routing::{get, post},
    Router,
};
use cooee_sandbox::{apply_sandbox, SandboxPolicy, SandboxStatus};
use std::{path::Path, sync::Arc, time::Duration};

use crate::{
    config::{
        format_redacted_config, load_config, load_reloadable_config, parse_cli_args, RuntimeConfig,
    },
    handlers::{
        broadcast_handler, health_handler, metrics_handler, presence_handler, push_fcm_handler,
        sse_handler, ws_handler,
    },
    net::{PeerAddr, TunedTcpListener},
    state::AppState,
};

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { "cooee realtime WebSocket, SSE & push relay (Rust)" }),
        )
        .route("/health", get(health_handler))
        .route("/status", get(health_handler)) // compatibility alias
        .route("/metrics", get(metrics_handler))
        .route("/internal/presence/{user_id}", get(presence_handler))
        .route("/broadcast", post(broadcast_handler))
        .route("/push/fcm", post(push_fcm_handler))
        .route("/ws", get(ws_handler))
        .route("/realtime/ws", get(ws_handler)) // compatibility alias
        .route("/sse", get(sse_handler))
        .route("/realtime/sse", get(sse_handler)) // compatibility alias
        .with_state(state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Applies unprivileged Linux Landlock + W^X seccomp-bpf confinement AFTER binding the listener
/// so TCP `bind()` can be permanently denied and outbound connects restricted to HTTPS port 443.
fn enforce_kernel_sandbox(cfg: &RuntimeConfig) -> Result<SandboxStatus, String> {
    let mut policy = SandboxPolicy::standard(cfg.sandbox_mode)
        .allow_bind_tcp(false)
        .allow_tcp_ports([443]);

    let sa = Path::new(&cfg.sa_path);
    policy = policy.allow_ro(sa);
    if let Some(parent) = sa.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new("/") {
            policy = policy.allow_ro(parent);
        }
    }
    if let Some(ref cfg_path) = cfg.config_path {
        policy = policy.allow_ro(cfg_path);
        // Allow parent directory read-only so `SIGHUP` reload survives atomic rename replacements.
        if let Some(parent) = cfg_path.parent() {
            if !parent.as_os_str().is_empty() && parent != Path::new("/") {
                policy = policy.allow_ro(parent);
            }
        }
    }

    apply_sandbox(&policy).map_err(|e| e.to_string())
}

#[cfg(unix)]
fn spawn_sighup_reloader(state: Arc<AppState>) {
    tokio::spawn(async move {
        let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while sighup.recv().await.is_some() {
            match load_reloadable_config(state.config_path.as_deref()) {
                Ok(reloaded) => {
                    state.apply_reload(&reloaded);
                    println!(
                        "cooee reloaded live config (max_ws_per_ip={}, ws_msg_rate_per_sec={}, ws_msg_burst={}, metrics_enabled={}, trust_proxy_headers={})",
                        reloaded.max_ws_per_ip,
                        reloaded.ws_msg_rate_per_sec,
                        reloaded.ws_msg_burst,
                        reloaded.metrics_enabled,
                        reloaded.trust_proxy_headers
                    );
                }
                Err(e) => {
                    eprintln!(
                        "WARN: SIGHUP config reload rejected (keeping active settings): {}",
                        e
                    );
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_sighup_reloader(_state: Arc<AppState>) {}

fn print_usage() {
    println!(
        "cooee - Lightweight Rust WebSocket, SSE, WebRTC signaling, and async push relay\n\
         \n\
         USAGE:\n\
           cooee [--config <path>] [--no-sandbox] [--dump-config]\n\
         \n\
         FLAGS:\n\
           -c, --config <path>  Path to TOML v1.1 configuration file\n\
               --no-sandbox     Disable Linux Landlock + W^X seccomp-bpf self-sandbox\n\
               --dump-config    Print resolved configuration (secrets redacted) and exit\n\
           -V, --version        Print version and git revision and exit\n\
           -h, --help           Show this help message"
    );
}

fn main() {
    let cli = match parse_cli_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("FATAL: {}", e);
            std::process::exit(2);
        }
    };
    if cli.show_help {
        print_usage();
        return;
    }
    if cli.show_version {
        println!(
            "cooee {} ({})",
            env!("CARGO_PKG_VERSION"),
            env!("COOEE_GIT_SHA")
        );
        return;
    }

    let cfg = match load_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("FATAL: {}", e);
            std::process::exit(1);
        }
    };
    if cli.dump_config {
        print!("{}", format_redacted_config(&cfg));
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cfg.worker_threads)
        .enable_all()
        .build()
        .expect("Failed to build Tokio runtime");

    rt.block_on(async_main(cfg));
}

async fn async_main(cfg: RuntimeConfig) {
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(8)
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(30))
        .build()
        .expect("Failed to build HTTP client");

    // 1. Bind listening socket BEFORE sealing Landlock TCP bind rules.
    let listener = TunedTcpListener::bind(cfg.bind_addr).expect("Failed to bind cooee listener");
    let bound = listener.local_addr().unwrap_or(cfg.bind_addr);

    // 2. Apply unprivileged Linux Landlock + W^X seccomp-bpf self-sandbox.
    let sandbox_status = match enforce_kernel_sandbox(&cfg) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("FATAL: kernel sandbox failed: {}", e);
            std::process::exit(1);
        }
    };

    let state = Arc::new(AppState::from_config(&cfg, http, sandbox_status));
    spawn_sighup_reloader(state.clone());
    let app = build_router(state);

    println!(
        "cooee {} ({}) listening on http://{} ({} workers, landlock_abi={}, seccomp_wx={})",
        env!("CARGO_PKG_VERSION"),
        env!("COOEE_GIT_SHA"),
        bound,
        cfg.worker_threads,
        sandbox_status.landlock_abi,
        sandbox_status.seccomp_wx
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("Server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{load_reloadable_config, RuntimeConfig},
        ratelimit::{extract_client_ip, AcquireOutcome, IpConnTracker, ShardedGcraLimiter},
        state::{encode_hex_32, is_channel_allowed, ChannelKey, ConnPresenceSlot, Surface},
    };
    use axum::http::HeaderMap;
    use cooee_sandbox::{SandboxMode, SandboxStatus};
    use ring::hmac;
    use std::net::{IpAddr, SocketAddr};

    const TEST_KEY: &str = "0123456789abcdef0123456789abcdef01234567";

    fn test_config() -> RuntimeConfig {
        RuntimeConfig {
            config_path: None,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            worker_threads: 2,
            sandbox_mode: SandboxMode::Off,
            metrics_enabled: true,
            app_key: TEST_KEY.to_string(),
            sa_path: "/nonexistent/sa.json".to_string(),
            max_ws_per_ip: 0,
            ws_msg_rate_per_sec: 0.0,
            ws_msg_burst: 20,
            max_tracked_ips: 1024,
            trust_proxy_headers: false,
        }
    }

    fn test_state() -> Arc<AppState> {
        let http = reqwest::Client::new();
        Arc::new(AppState::from_config(
            &test_config(),
            http,
            SandboxStatus {
                landlock_abi: 0,
                seccomp_wx: false,
            },
        ))
    }

    fn sign_user_token(key: &str, user_id: i64) -> String {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes());
        let tag = hmac::sign(&k, format!("user_{}", user_id).as_bytes());
        let hex = encode_hex_32(tag.as_ref());
        String::from_utf8(hex.to_vec()).unwrap()
    }

    #[test]
    fn hmac_token_verification_matches_rfc2104_hex() {
        let st = test_state();
        let tok = sign_user_token(TEST_KEY, 42);
        assert_eq!(tok.len(), 64);
        assert!(st.verify_user_token(42, &tok));
        assert!(!st.verify_user_token(43, &tok));
        assert!(!st.verify_user_token(0, &tok));
        assert!(!st.verify_user_token(-1, &tok));
        assert!(!st.verify_user_token(42, ""));
        assert!(!st.verify_user_token(42, &tok[..63]));
    }

    #[test]
    fn auth_header_accepts_raw_and_bearer() {
        let st = test_state();
        let mut h = HeaderMap::new();
        h.insert("x-auth-key", TEST_KEY.parse().unwrap());
        assert!(st.check_auth_header(&h));

        let mut h2 = HeaderMap::new();
        h2.insert(
            "authorization",
            format!("Bearer {}", TEST_KEY).parse().unwrap(),
        );
        assert!(st.check_auth_header(&h2));

        let mut h3 = HeaderMap::new();
        h3.insert("authorization", "Bearer wrong".parse().unwrap());
        assert!(!st.check_auth_header(&h3));
    }

    #[test]
    fn channel_authorization_and_parsing_are_exact() {
        assert!(is_channel_allowed(7, "global"));
        assert!(is_channel_allowed(7, "user_7"));
        assert!(!is_channel_allowed(7, "user_07"));
        assert!(!is_channel_allowed(7, "user_8"));
        assert!(!is_channel_allowed(0, "global"));

        assert_eq!(ChannelKey::parse("global"), ChannelKey::Global);
        assert_eq!(ChannelKey::parse("user_99"), ChannelKey::User(99));
        assert_eq!(
            ChannelKey::parse("user_099"),
            ChannelKey::Named("user_099".into())
        );
        assert_eq!(
            ChannelKey::parse("room_a"),
            ChannelKey::Named("room_a".into())
        );
    }

    #[test]
    fn presence_store_lock_free_activity_and_pruning() {
        let st = test_state();
        let slot1 = Arc::new(ConnPresenceSlot::new(1, Surface::Web, 1_000));
        let slot2 = Arc::new(ConnPresenceSlot::new(2, Surface::Android, 2_000));
        let slot3 = Arc::new(ConnPresenceSlot::new(3, Surface::parse("iOS"), 3_000));
        let slot4 = Arc::new(ConnPresenceSlot::new(
            4,
            Surface::parse("kiosk_lobby-1"),
            4_000,
        ));
        st.presence.insert(55, slot1.clone());
        st.presence.insert(55, slot2.clone());
        st.presence.insert(55, slot3.clone());
        st.presence.insert(55, slot4.clone());

        // Sanitization rejects oversized or unsafe custom surface names.
        assert_eq!(Surface::parse("Desktop"), Surface::Desktop);
        assert_eq!(Surface::parse("cli"), Surface::Cli);
        assert_eq!(Surface::parse("bad/surface!"), Surface::Unknown);
        assert_eq!(
            Surface::parse("this_surface_name_is_way_too_long_to_accept"),
            Surface::Unknown
        );

        let snap = st.presence.snapshot(55, 11_000);
        assert!(snap.web_online);
        assert!(snap.web_active);
        assert_eq!(snap.web_online_secs, 10);
        assert!(snap.android_online);
        assert_eq!(snap.active_connections, 4);
        assert_eq!(snap.surfaces.len(), 4);
        let ios = snap
            .surfaces
            .iter()
            .find(|s| s.surface == Surface::Ios)
            .expect("ios surface present");
        assert!(ios.online && ios.active);
        assert_eq!(ios.online_secs, 8);
        assert_eq!(ios.connections, 1);
        let custom = snap
            .surfaces
            .iter()
            .find(|s| s.surface.as_str() == "kiosk_lobby-1")
            .expect("custom surface present");
        assert_eq!(custom.online_secs, 7);

        slot1.update_activity(Some(false), 12_000);
        let snap2 = st.presence.snapshot(55, 12_000);
        assert!(snap2.web_online);
        assert!(!snap2.web_active);

        slot1.update_activity(None, 13_000);
        assert!(!st.presence.snapshot(55, 13_000).web_active);

        slot1.update_activity(Some(true), 400_000);
        assert!(st.presence.snapshot(55, 450_000).web_active);
        assert!(!st.presence.snapshot(55, 701_000).web_active);

        st.presence.remove(55, 1);
        st.presence.remove(55, 2);
        st.presence.remove(55, 3);
        st.presence.remove(55, 4);
        let empty = st.presence.snapshot(55, 701_000);
        assert_eq!(empty.active_connections, 0);
        assert!(empty.surfaces.is_empty());
        assert!(!empty.web_online);
        assert!(!empty.android_online);
    }

    #[test]
    fn channel_hub_prunes_when_last_receiver_drops() {
        let st = test_state();
        let key = ChannelKey::User(101);
        let tx = st.channels.sender(&key);
        let rx1 = tx.subscribe();
        let rx2 = tx.subscribe();
        drop(tx);

        assert_eq!(st.channels.len(), 1);
        drop(rx1);
        st.channels.prune_if_empty(&key);
        assert_eq!(st.channels.len(), 1);

        drop(rx2);
        st.channels.prune_if_empty(&key);
        assert_eq!(st.channels.len(), 0);
    }

    #[test]
    fn ip_conn_tracker_and_gcra_enforce_normalized_limits_and_live_reload() {
        let tracker = IpConnTracker::new(2);
        let v4: IpAddr = "203.0.113.10".parse().unwrap();
        let v4_mapped: IpAddr = "::ffff:203.0.113.10".parse().unwrap();

        assert_eq!(
            tracker.try_acquire(v4),
            AcquireOutcome::Allowed { tracked: true }
        );
        assert_eq!(
            tracker.try_acquire(v4_mapped),
            AcquireOutcome::Allowed { tracked: true }
        );
        // 3rd attempt via IPv4 or IPv4-mapped IPv6 is rejected.
        assert_eq!(tracker.try_acquire(v4), AcquireOutcome::Rejected);
        assert_eq!(tracker.try_acquire(v4_mapped), AcquireOutcome::Rejected);

        // Live threshold increase allows a 3rd connection without dropping existing ones.
        tracker.update_max_per_ip(3);
        assert_eq!(
            tracker.try_acquire(v4),
            AcquireOutcome::Allowed { tracked: true }
        );
        assert_eq!(tracker.try_acquire(v4), AcquireOutcome::Rejected);

        // Disabling (`0`) allows untracked acquisitions while tracked releases stay accurate.
        tracker.update_max_per_ip(0);
        assert_eq!(
            tracker.try_acquire(v4),
            AcquireOutcome::Allowed { tracked: false }
        );
        tracker.release(v4, false);
        tracker.release(v4_mapped, true);
        tracker.release(v4, true);
        tracker.release(v4, true);

        // Re-enabling at limit 1 permits exactly one slot again.
        tracker.update_max_per_ip(1);
        assert_eq!(
            tracker.try_acquire(v4),
            AcquireOutcome::Allowed { tracked: true }
        );
        assert_eq!(tracker.try_acquire(v4), AcquireOutcome::Rejected);

        // GCRA burst enforcement and live reload.
        let limiter = ShardedGcraLimiter::new(1.0, 2, 128);
        assert!(limiter.check(v4));
        assert!(limiter.check(v4));
        assert!(limiter.check(v4_mapped));
        assert!(!limiter.check(v4));
        // Live disable via reconfigure.
        limiter.reconfigure(0.0, 20, 128);
        assert!(!limiter.is_enabled());
        assert!(limiter.check(v4));
        // Live re-enable.
        limiter.reconfigure(1.0, 1, 128);
        assert!(limiter.is_enabled());

        // Proxy header extraction only trusted from loopback.
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "198.51.100.7, 127.0.0.1".parse().unwrap(),
        );
        let loop_peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let remote_peer: SocketAddr = "203.0.113.99:44444".parse().unwrap();
        assert_eq!(
            extract_client_ip(loop_peer, &h, true),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(loop_peer, &h, false),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(remote_peer, &h, true),
            "203.0.113.99".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn reloadable_config_updates_state_and_rejects_invalid_toml() {
        let dir = std::env::temp_dir().join(format!("cooee-reload-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cooee.toml");

        std::fs::write(
            &path,
            "[server]\nmetrics_enabled = false\n[limits]\nmax_ws_per_ip = 4\nws_msg_rate_per_sec = 5.0\nws_msg_burst = 10\ntrust_proxy_headers = true\n",
        )
        .unwrap();

        let reloaded = load_reloadable_config(Some(&path)).expect("valid TOML should reload");
        assert!(!reloaded.metrics_enabled);
        assert_eq!(reloaded.max_ws_per_ip, 4);
        assert_eq!(reloaded.ws_msg_rate_per_sec, 5.0);
        assert_eq!(reloaded.ws_msg_burst, 10);
        assert!(reloaded.trust_proxy_headers);

        let st = test_state();
        st.apply_reload(&reloaded);
        assert!(!st
            .metrics_enabled
            .load(std::sync::atomic::Ordering::Relaxed));
        assert!(st
            .trust_proxy_headers
            .load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(st.ip_conns.max_per_ip(), 4);
        assert!(st.ws_msg_limiter.is_enabled());
        assert_eq!(
            st.total_config_reloads
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        // Invalid TOML must fail cleanly without panicking.
        std::fs::write(&path, "[limits]\nws_msg_rate_per_sec = -5.0\n").unwrap();
        assert!(load_reloadable_config(Some(&path)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn e2e_health_metrics_broadcast_and_presence_endpoints() {
        let st = test_state();
        let app = build_router(st.clone());
        let listener = TunedTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<PeerAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let health: serde_json::Value = client
            .get(format!("http://{}/health", addr))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["status"], "online");
        assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(health["git_sha"], env!("COOEE_GIT_SHA"));
        assert_eq!(health["config_reloads"], 0);
        assert_eq!(health["sandbox_landlock_abi"], 0);

        // Insert a custom + built-in surface slot to verify the E2E `surfaces` map shape.
        let now_ms = st.elapsed_ms();
        st.presence
            .insert(77, Arc::new(ConnPresenceSlot::new(1, Surface::Ios, now_ms)));
        st.presence.insert(
            77,
            Arc::new(ConnPresenceSlot::new(2, Surface::parse("bot_ops"), now_ms)),
        );

        let pres: serde_json::Value = client
            .get(format!("http://{}/internal/presence/77", addr))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pres["ok"], true);
        assert_eq!(pres["user_id"], 77);
        assert_eq!(pres["active_connections"], 2);
        assert_eq!(pres["web_online"], false);
        assert_eq!(pres["surfaces"]["ios"]["online"], true);
        assert_eq!(pres["surfaces"]["ios"]["connections"], 1);
        assert_eq!(pres["surfaces"]["bot_ops"]["online"], true);
        assert_eq!(pres["surfaces"]["bot_ops"]["connections"], 1);

        let unauth = client
            .post(format!("http://{}/broadcast", addr))
            .json(&serde_json::json!({"channel": "global", "event": "msg", "data": {"a": 1}}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let mut rx = st.channels.sender(&ChannelKey::Global).subscribe();
        let ok = client
            .post(format!("http://{}/broadcast", addr))
            .header("x-auth-key", TEST_KEY)
            .json(&serde_json::json!({
                "channel": "global",
                "event": "chat.msg",
                "data": {"text": "g'day", "n": 42}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);

        let item = rx.recv().await.unwrap();
        assert_eq!(&*item.event, "chat.msg");
        let parsed: serde_json::Value = serde_json::from_str(item.payload.as_str()).unwrap();
        assert_eq!(parsed["channel"], "global");
        assert_eq!(parsed["event"], "chat.msg");
        assert_eq!(parsed["data"]["text"], "g'day");
        assert_eq!(parsed["data"]["n"], 42);
        assert!(parsed["timestamp_ms"].as_u64().unwrap_or(0) > 0);

        // Loopback Prometheus /metrics check.
        let metrics_text = client
            .get(format!("http://{}/metrics", addr))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("cooee_broadcasts_total 1"));
        assert!(metrics_text.contains("cooee_broadcast_deliveries_total 1"));
        assert!(metrics_text.contains("cooee_broadcast_duration_microseconds_count 1"));

        server.abort();
    }
}
