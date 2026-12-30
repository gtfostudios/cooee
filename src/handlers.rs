//! HTTP, SSE, WebSocket, and async FCM handlers.
//!
//! Hot-path invariants:
//! - `/broadcast` splices `serde_json::value::RawValue` straight into one `Utf8Bytes` buffer
//!   (`0` DOM tree allocs, `0` per-subscriber copies on WebSocket fan-out).
//! - Each WebSocket runs in **1 single task** (`tokio::select!`, no split `BiLock`, no extra
//!   writer/subscriber tasks, no intermediate `mpsc` hop) with lock-free presence heartbeats.
//! - `/push/fcm` pre-serializes the shared payload suffix once and caps concurrency at 32 streams.

use crate::{
    net::PeerAddr,
    ratelimit::{extract_client_ip, normalize_ip, AcquireOutcome},
    state::{
        is_channel_allowed, unix_now_ms, AppState, BroadcastItem, ChannelKey, ConnPresenceSlot,
        Surface,
    },
};
use axum::{
    extract::{
        connect_info::ConnectInfo,
        ws::{Message, Utf8Bytes, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Json,
};
use futures_util::{stream, SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use std::{
    borrow::Cow,
    collections::HashMap,
    convert::Infallible,
    fmt::Write as _,
    net::IpAddr,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
use tokio::sync::broadcast;

/// Max concurrent outbound HTTP/2 FCM streams per `/push/fcm` batch.
const FCM_MAX_CONCURRENCY: usize = 32;

#[derive(Deserialize)]
pub struct StreamQuery {
    #[serde(default)]
    pub user_id: i64,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub surface: String,
}

#[derive(Deserialize)]
pub struct BroadcastRequest {
    pub channel: String,
    pub event: String,
    #[serde(default)]
    pub data: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
pub struct FcmPushRequest {
    pub tokens: Vec<String>,
    pub data: HashMap<String, String>,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default = "default_ttl")]
    pub ttl: String,
}

fn default_priority() -> String {
    "HIGH".to_string()
}

fn default_ttl() -> String {
    "86400s".to_string()
}

/// Zero-DOM borrowed control frame schema for incoming WebSocket client messages.
#[derive(Deserialize)]
#[serde(tag = "action")]
enum WsClientMsg<'a> {
    #[serde(rename = "subscribe")]
    Subscribe {
        #[serde(default, borrow)]
        channel: Option<Cow<'a, str>>,
    },
    #[serde(rename = "unsubscribe")]
    Unsubscribe {
        #[serde(default, borrow)]
        channel: Option<Cow<'a, str>>,
    },
    #[serde(rename = "ping")]
    Ping {
        #[serde(default)]
        active: Option<bool>,
    },
    #[serde(rename = "presence")]
    Presence {
        #[serde(default)]
        active: Option<bool>,
    },
}

pub async fn presence_handler(
    State(state): State<Arc<AppState>>,
    Path(target_uid): Path<i64>,
) -> impl IntoResponse {
    let snap = state.presence.snapshot(target_uid, state.elapsed_ms());
    let mut surfaces = serde_json::Map::with_capacity(snap.surfaces.len());
    for entry in &snap.surfaces {
        surfaces.insert(
            entry.surface.as_str().to_string(),
            json!({
                "online": entry.online,
                "active": entry.active,
                "online_secs": entry.online_secs,
                "connections": entry.connections,
            }),
        );
    }
    Json(json!({
        "ok": true,
        "user_id": target_uid,
        "web_online": snap.web_online,
        "web_active": snap.web_active,
        "web_online_secs": snap.web_online_secs,
        "android_online": snap.android_online,
        "active_connections": snap.active_connections,
        "surfaces": surfaces,
    }))
}

pub async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let active_channels = state.channels.len();
    Json(json!({
        "status": "online",
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": env!("COOEE_GIT_SHA"),
        "runtime": "Rust (axum + tokio)",
        "uptime_seconds": state.started_at.elapsed().as_secs(),
        "active_websockets": state.active_ws.load(Ordering::Relaxed),
        "active_sse_clients": state.active_sse.load(Ordering::Relaxed),
        "active_channels": active_channels,
        "total_broadcasts": state.total_broadcasts.load(Ordering::Relaxed),
        "total_fcm_queued": state.total_fcm_queued.load(Ordering::Relaxed),
        "total_fcm_sent": state.total_fcm_sent.load(Ordering::Relaxed),
        "total_fcm_failed": state.total_fcm_failed.load(Ordering::Relaxed),
        "config_reloads": state.total_config_reloads.load(Ordering::Relaxed),
        "sandbox_landlock_abi": state.sandbox_status.landlock_abi,
        "sandbox_seccomp_wx": state.sandbox_status.seccomp_wx,
    }))
}

/// Prometheus text exposition endpoint restricted to loopback peers or authenticated requests.
pub async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>,
    headers: HeaderMap,
) -> Response {
    if !state.metrics_enabled.load(Ordering::Relaxed) {
        return (StatusCode::NOT_FOUND, "Metrics disabled").into_response();
    }
    if !normalize_ip(peer.ip()).is_loopback() && !state.check_auth_header(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "# HELP cooee_uptime_seconds Process uptime in seconds");
    let _ = writeln!(out, "# TYPE cooee_uptime_seconds gauge");
    let _ = writeln!(
        out,
        "cooee_uptime_seconds {}",
        state.started_at.elapsed().as_secs()
    );

    let _ = writeln!(
        out,
        "# HELP cooee_active_websockets Currently connected WebSocket clients"
    );
    let _ = writeln!(out, "# TYPE cooee_active_websockets gauge");
    let _ = writeln!(
        out,
        "cooee_active_websockets {}",
        state.active_ws.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_active_sse_clients Currently connected SSE clients"
    );
    let _ = writeln!(out, "# TYPE cooee_active_sse_clients gauge");
    let _ = writeln!(
        out,
        "cooee_active_sse_clients {}",
        state.active_sse.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_active_channels Active pub/sub channels in memory"
    );
    let _ = writeln!(out, "# TYPE cooee_active_channels gauge");
    let _ = writeln!(out, "cooee_active_channels {}", state.channels.len());

    let _ = writeln!(
        out,
        "# HELP cooee_broadcasts_total Total /broadcast requests processed"
    );
    let _ = writeln!(out, "# TYPE cooee_broadcasts_total counter");
    let _ = writeln!(
        out,
        "cooee_broadcasts_total {}",
        state.total_broadcasts.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_broadcast_deliveries_total Total subscriber deliveries queued"
    );
    let _ = writeln!(out, "# TYPE cooee_broadcast_deliveries_total counter");
    let _ = writeln!(
        out,
        "cooee_broadcast_deliveries_total {}",
        state.total_broadcast_deliveries.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_ws_rate_limited_total Incoming WebSocket messages dropped by GCRA limiter"
    );
    let _ = writeln!(out, "# TYPE cooee_ws_rate_limited_total counter");
    let _ = writeln!(
        out,
        "cooee_ws_rate_limited_total {}",
        state.total_ws_rate_limited.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_ws_rejected_ip_limit_total WebSocket upgrades rejected by per-IP connection cap"
    );
    let _ = writeln!(out, "# TYPE cooee_ws_rejected_ip_limit_total counter");
    let _ = writeln!(
        out,
        "cooee_ws_rejected_ip_limit_total {}",
        state.total_ws_rejected_ip_limit.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# HELP cooee_fcm_queued_total FCM messages queued");
    let _ = writeln!(out, "# TYPE cooee_fcm_queued_total counter");
    let _ = writeln!(
        out,
        "cooee_fcm_queued_total {}",
        state.total_fcm_queued.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# HELP cooee_fcm_sent_total FCM messages delivered");
    let _ = writeln!(out, "# TYPE cooee_fcm_sent_total counter");
    let _ = writeln!(
        out,
        "cooee_fcm_sent_total {}",
        state.total_fcm_sent.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# HELP cooee_fcm_failed_total FCM delivery failures");
    let _ = writeln!(out, "# TYPE cooee_fcm_failed_total counter");
    let _ = writeln!(
        out,
        "cooee_fcm_failed_total {}",
        state.total_fcm_failed.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_config_reloads_total Successful live SIGHUP configuration reloads"
    );
    let _ = writeln!(out, "# TYPE cooee_config_reloads_total counter");
    let _ = writeln!(
        out,
        "cooee_config_reloads_total {}",
        state.total_config_reloads.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP cooee_sandbox_landlock_abi Enforced Linux Landlock ABI version (0 if inactive)"
    );
    let _ = writeln!(out, "# TYPE cooee_sandbox_landlock_abi gauge");
    let _ = writeln!(
        out,
        "cooee_sandbox_landlock_abi {}",
        state.sandbox_status.landlock_abi
    );

    let _ = writeln!(
        out,
        "# HELP cooee_sandbox_seccomp_wx Whether W^X seccomp-bpf confinement is active (0 or 1)"
    );
    let _ = writeln!(out, "# TYPE cooee_sandbox_seccomp_wx gauge");
    let _ = writeln!(
        out,
        "cooee_sandbox_seccomp_wx {}",
        u8::from(state.sandbox_status.seccomp_wx)
    );

    state.broadcast_latency_us.write_prometheus(
        &mut out,
        "cooee_broadcast_duration_microseconds",
        "Time spent encoding and queuing /broadcast frames in microseconds",
    );

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

/// Encodes a broadcast envelope directly into a single pre-sized `Utf8Bytes` buffer
/// without building any intermediate `serde_json::Value` DOM tree.
fn encode_broadcast_payload(channel: &str, event: &str, data: Option<&RawValue>) -> Utf8Bytes {
    let raw_data = match data.map(|r| r.get().trim()) {
        Some(raw) if !raw.is_empty() && raw != "null" => raw,
        _ => "{}",
    };
    let mut ts_buf = itoa::Buffer::new();
    let ts_str = ts_buf.format(unix_now_ms());

    let est = 64 + channel.len() + event.len() + raw_data.len() + ts_str.len();
    let mut out = Vec::with_capacity(est);
    out.extend_from_slice(b"{\"channel\":");
    let _ = serde_json::to_writer(&mut out, channel);
    out.extend_from_slice(b",\"event\":");
    let _ = serde_json::to_writer(&mut out, event);
    out.extend_from_slice(b",\"data\":");
    out.extend_from_slice(raw_data.as_bytes());
    out.extend_from_slice(b",\"timestamp_ms\":");
    out.extend_from_slice(ts_str.as_bytes());
    out.push(b'}');

    // Every appended chunk is guaranteed valid UTF-8 (ASCII literals, serde_json string escaping,
    // RawValue::get() `&str`, and itoa ASCII digits).
    let s = String::from_utf8(out).unwrap_or_default();
    Utf8Bytes::from(s)
}

pub async fn broadcast_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BroadcastRequest>,
) -> Response {
    if !state.check_auth_header(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Unauthorized"})),
        )
            .into_response();
    }
    if req.channel.trim().is_empty() || req.event.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Missing channel or event name"})),
        )
            .into_response();
    }

    let t0 = Instant::now();
    let channel_key = ChannelKey::parse(&req.channel);
    let receivers = match state.channels.existing_sender(&channel_key) {
        Some(tx) => {
            // Only serialize when at least one subscriber channel exists.
            let payload = encode_broadcast_payload(&req.channel, &req.event, req.data.as_deref());
            tx.send(BroadcastItem {
                event: Arc::from(req.event.as_str()),
                payload,
            })
            .unwrap_or(0)
        }
        None => 0,
    };

    state.total_broadcasts.fetch_add(1, Ordering::Relaxed);
    if receivers > 0 {
        state
            .total_broadcast_deliveries
            .fetch_add(receivers as u64, Ordering::Relaxed);
    }
    state
        .broadcast_latency_us
        .record(t0.elapsed().as_micros() as u64);

    Json(json!({
        "success": true,
        "channel": req.channel,
        "event": req.event,
        "subscribers_notified": receivers,
    }))
    .into_response()
}

/// Pre-serializes the shared FCM message tail once: `,"data":<json>,"android":{"priority":<json>,"ttl":<json>}}}`
fn build_fcm_payload_suffix(
    data: &HashMap<String, String>,
    priority: &str,
    ttl: &str,
) -> Result<String, serde_json::Error> {
    let mut buf = Vec::with_capacity(128 + data.len() * 32);
    buf.extend_from_slice(b",\"data\":");
    serde_json::to_writer(&mut buf, data)?;
    buf.extend_from_slice(b",\"android\":{\"priority\":");
    serde_json::to_writer(&mut buf, priority)?;
    buf.extend_from_slice(b",\"ttl\":");
    serde_json::to_writer(&mut buf, ttl)?;
    buf.extend_from_slice(b"}}}");
    Ok(String::from_utf8(buf).unwrap_or_default())
}

pub async fn push_fcm_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<FcmPushRequest>,
) -> Response {
    if !state.check_auth_header(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Unauthorized"})),
        )
            .into_response();
    }

    let tokens: Vec<String> = req
        .tokens
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    if tokens.is_empty() {
        return Json(json!({"ok": true, "queued": 0})).into_response();
    }

    let queued = tokens.len();
    state
        .total_fcm_queued
        .fetch_add(queued as u64, Ordering::Relaxed);

    let bg_state = state.clone();
    let priority = if req.priority.eq_ignore_ascii_case("NORMAL") {
        "NORMAL"
    } else {
        "HIGH"
    };
    let ttl = if req.ttl.trim().is_empty() {
        "86400s"
    } else {
        req.ttl.as_str()
    };

    let Ok(payload_suffix) = build_fcm_payload_suffix(&req.data, priority, ttl) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "Failed to encode FCM payload"})),
        )
            .into_response();
    };
    let payload_suffix = Arc::<str>::from(payload_suffix);

    tokio::spawn(async move {
        let (access_token, project_id) = match bg_state.get_fcm_access_token().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[fcm] OAuth error: {}", e);
                bg_state
                    .total_fcm_failed
                    .fetch_add(tokens.len() as u64, Ordering::Relaxed);
                return;
            }
        };

        let endpoint = Arc::<str>::from(format!(
            "https://fcm.googleapis.com/v1/projects/{}/messages:send",
            project_id
        ));
        let auth_header = Arc::<str>::from(format!("Bearer {}", access_token));

        // Bounded concurrency prevents unbounded HTTP/2 stream fan-out on large token batches.
        stream::iter(tokens)
            .map(|tok| {
                let client = bg_state.http.clone();
                let ep = endpoint.clone();
                let auth = auth_header.clone();
                let suffix = payload_suffix.clone();
                let st = bg_state.clone();

                async move {
                    let mut body = Vec::with_capacity(24 + tok.len() + suffix.len());
                    body.extend_from_slice(b"{\"message\":{\"token\":");
                    let _ = serde_json::to_writer(&mut body, tok.as_str());
                    body.extend_from_slice(suffix.as_bytes());

                    match client
                        .post(&*ep)
                        .header("Authorization", &*auth)
                        .header("Content-Type", "application/json")
                        .body(body)
                        .timeout(Duration::from_secs(5))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            st.total_fcm_sent.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(resp) => {
                            let code = resp.status();
                            let text = resp.text().await.unwrap_or_default();
                            eprintln!("[fcm] send failed HTTP {}: {}", code, text);
                            st.total_fcm_failed.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            eprintln!("[fcm] request error: {}", e);
                            st.total_fcm_failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
            .buffer_unordered(FCM_MAX_CONCURRENCY)
            .for_each(|_| async {})
            .await;
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "queued": queued})),
    )
        .into_response()
}

pub async fn sse_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<StreamQuery>,
) -> Response {
    if q.user_id <= 0 || !state.verify_user_token(q.user_id, &q.token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let requested = q.channel.trim();
    let (channel, channel_key) = if requested.is_empty() {
        (format!("user_{}", q.user_id), ChannelKey::User(q.user_id))
    } else if is_channel_allowed(q.user_id, requested) {
        (requested.to_string(), ChannelKey::parse(requested))
    } else {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    };

    let rx = state.channels.sender(&channel_key).subscribe();

    struct SseGuard {
        state: Arc<AppState>,
        channel_key: ChannelKey,
    }
    impl Drop for SseGuard {
        fn drop(&mut self) {
            self.state.active_sse.fetch_sub(1, Ordering::Relaxed);
            // Synchronous sharded prune — no tokio::spawn needed on disconnect.
            self.state.channels.prune_if_empty(&self.channel_key);
        }
    }

    state.active_sse.fetch_add(1, Ordering::Relaxed);
    let guard = SseGuard {
        state: state.clone(),
        channel_key,
    };

    let initial = stream::once(async move {
        Ok::<Event, Infallible>(
            Event::default()
                .event("connected")
                .data(json!({"status": "connected", "channel": channel}).to_string()),
        )
    });

    let live = stream::unfold((rx, guard), |(mut rx, guard)| async move {
        loop {
            match rx.recv().await {
                Ok(item) => {
                    let ev = Event::default()
                        .event(&*item.event)
                        .data(item.payload.as_str());
                    return Some((Ok::<Event, Infallible>(ev), (rx, guard)));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(initial.chain(live))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(20))
                .text("ping"),
        )
        .into_response()
}

struct IpConnGuard {
    state: Arc<AppState>,
    ip: IpAddr,
    tracked: bool,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        self.state.ip_conns.release(self.ip, self.tracked);
    }
}

pub async fn ws_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(PeerAddr(peer)): ConnectInfo<PeerAddr>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if q.user_id <= 0 || !state.verify_user_token(q.user_id, &q.token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let requested = q.channel.trim();
    let initial_key = if requested.is_empty() {
        ChannelKey::User(q.user_id)
    } else if is_channel_allowed(q.user_id, requested) {
        ChannelKey::parse(requested)
    } else {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    };

    let Ok(ws) = ws else {
        return (StatusCode::BAD_REQUEST, "Expected WebSocket upgrade").into_response();
    };

    let client_ip = extract_client_ip(
        peer,
        &headers,
        state.trust_proxy_headers.load(Ordering::Relaxed),
    );
    let tracked = match state.ip_conns.try_acquire(client_ip) {
        AcquireOutcome::Allowed { tracked } => tracked,
        AcquireOutcome::Rejected => {
            state
                .total_ws_rejected_ip_limit
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many WebSocket connections from IP",
            )
                .into_response();
        }
    };
    let ip_guard = IpConnGuard {
        state: state.clone(),
        ip: client_ip,
        tracked,
    };

    let surface = Surface::parse(&q.surface);
    // Keep per-connection buffers tight: incoming client frames are tiny JSON control messages
    // (<1 KiB), whereas tungstenite's 128 KiB default read buffer wastes ~64 MiB per 500 sockets.
    ws.read_buffer_size(4096)
        .write_buffer_size(8192)
        .max_write_buffer_size(64 * 1024)
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| {
            handle_ws(
                socket,
                state,
                q.user_id,
                initial_key,
                surface,
                client_ip,
                ip_guard,
            )
        })
}

/// Max queued broadcast frames coalesced into one `flush()` syscall during bursts.
const WS_FLUSH_BATCH: usize = 32;

/// Sends the first broadcast item and drains up to `WS_FLUSH_BATCH - 1` immediately queued frames
/// from `rx` into the socket buffer before issuing a single `flush()` syscall.
async fn send_broadcast_batch(
    socket: &mut WebSocket,
    first: BroadcastItem,
    rx_slot: &mut Option<broadcast::Receiver<BroadcastItem>>,
) -> Result<(), axum::Error> {
    socket.feed(Message::Text(first.payload)).await?;
    if let Some(rx) = rx_slot.as_mut() {
        for _ in 1..WS_FLUSH_BATCH {
            match rx.try_recv() {
                Ok(next) => socket.feed(Message::Text(next.payload)).await?,
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(broadcast::error::TryRecvError::Closed) => {
                    *rx_slot = None;
                    break;
                }
            }
        }
    }
    socket.flush().await
}

/// Receives the next item from an active broadcast receiver, transparently skipping lag gaps.
async fn recv_broadcast(
    slot: &mut Option<broadcast::Receiver<BroadcastItem>>,
) -> Option<BroadcastItem> {
    let rx = slot.as_mut()?;
    loop {
        match rx.recv().await {
            Ok(item) => return Some(item),
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => {
                *slot = None;
                return None;
            }
        }
    }
}

/// Fast zero-DOM JSON encoder for `{"event":"pong","timestamp":<ms>}`.
#[inline]
fn encode_pong_frame() -> Utf8Bytes {
    let mut ts_buf = itoa::Buffer::new();
    let ts_str = ts_buf.format(unix_now_ms());
    let mut s = String::with_capacity(32 + ts_str.len());
    s.push_str("{\"event\":\"pong\",\"timestamp\":");
    s.push_str(ts_str);
    s.push('}');
    Utf8Bytes::from(s)
}

/// Single-task WebSocket session:
/// - Zero extra writer/subscriber tasks and zero `mpsc` intermediate queue.
/// - Zero `BiLock` split overhead (`socket.recv()` / `socket.send()` directly).
/// - Zero-copy `Utf8Bytes` broadcast delivery and lock-free atomic presence heartbeats.
async fn handle_ws(
    mut socket: WebSocket,
    state: Arc<AppState>,
    user_id: i64,
    initial_key: ChannelKey,
    surface: Surface,
    client_ip: IpAddr,
    _ip_guard: IpConnGuard,
) {
    // 1. Register connection & RAII cleanup guard (synchronous cleanup on drop/abort).
    state.active_ws.fetch_add(1, Ordering::Relaxed);
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let slot = Arc::new(ConnPresenceSlot::new(conn_id, surface, state.elapsed_ms()));
    state.presence.insert(user_id, slot.clone());

    let user_key = ChannelKey::User(user_id);

    struct WsGuard {
        state: Arc<AppState>,
        user_id: i64,
        conn_id: u64,
        user_key: ChannelKey,
        had_user: bool,
        had_global: bool,
    }
    impl Drop for WsGuard {
        fn drop(&mut self) {
            self.state.presence.remove(self.user_id, self.conn_id);
            self.state.active_ws.fetch_sub(1, Ordering::Relaxed);
            if self.had_user {
                self.state.channels.prune_if_empty(&self.user_key);
            }
            if self.had_global {
                self.state.channels.prune_if_empty(&ChannelKey::Global);
            }
        }
    }

    // 2. Subscribe to initial channel + `"global"` (at most 2 receivers ever allowed per user).
    let mut user_rx = if initial_key == user_key {
        Some(state.channels.sender(&user_key).subscribe())
    } else {
        None
    };
    let mut global_rx = Some(state.channels.sender(&ChannelKey::Global).subscribe());

    let mut guard = WsGuard {
        state: state.clone(),
        user_id,
        conn_id,
        user_key: user_key.clone(),
        had_user: user_rx.is_some(),
        had_global: true,
    };

    // 3. Send welcome envelope matching legacy wire contract.
    let mut initial_channels = Vec::with_capacity(2);
    if user_rx.is_some() {
        initial_channels.push(format!("user_{}", user_id));
    }
    initial_channels.push("global".to_string());

    let welcome = json!({
        "event": "welcome",
        "data": {
            "user_id": user_id,
            "channels": initial_channels,
        }
    })
    .to_string();
    if socket
        .send(Message::Text(Utf8Bytes::from(welcome)))
        .await
        .is_err()
    {
        drop(user_rx);
        drop(global_rx);
        return;
    }

    // 4. Unified single-task event loop: incoming WS frames + zero-copy broadcast fan-out.
    loop {
        tokio::select! {
            biased;

            Some(item) = recv_broadcast(&mut user_rx), if user_rx.is_some() => {
                if send_broadcast_batch(&mut socket, item, &mut user_rx).await.is_err() {
                    break;
                }
            }
            Some(item) = recv_broadcast(&mut global_rx), if global_rx.is_some() => {
                if send_broadcast_batch(&mut socket, item, &mut global_rx).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                let Some(Ok(msg)) = incoming else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        if state.ws_msg_limiter.is_enabled() && !state.ws_msg_limiter.check(client_ip) {
                            state.total_ws_rate_limited.fetch_add(1, Ordering::Relaxed);
                            let err_msg = Utf8Bytes::from_static(
                                "{\"event\":\"error\",\"error\":\"Rate limited\"}",
                            );
                            if socket.send(Message::Text(err_msg)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        let Ok(cmd) = serde_json::from_str::<WsClientMsg<'_>>(text.as_str()) else {
                            continue;
                        };
                        match cmd {
                            WsClientMsg::Subscribe { channel: Some(ch) } => {
                                let ch = ch.trim();
                                if !is_channel_allowed(user_id, ch) {
                                    let err_msg = json!({
                                        "event": "error",
                                        "error": "Forbidden",
                                        "channel": ch
                                    })
                                    .to_string();
                                    if socket.send(Message::Text(Utf8Bytes::from(err_msg))).await.is_err() {
                                        break;
                                    }
                                } else {
                                    if ch == "global" {
                                        if global_rx.is_none() {
                                            global_rx = Some(state.channels.sender(&ChannelKey::Global).subscribe());
                                            guard.had_global = true;
                                        }
                                    } else if user_rx.is_none() {
                                        user_rx = Some(state.channels.sender(&user_key).subscribe());
                                        guard.had_user = true;
                                    }
                                    let ack = json!({"event": "subscribed", "channel": ch}).to_string();
                                    if socket.send(Message::Text(Utf8Bytes::from(ack))).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            WsClientMsg::Unsubscribe { channel: Some(ch) } => {
                                let ch_str = ch.as_ref();
                                if ch_str == "global" {
                                    if global_rx.take().is_some() {
                                        state.channels.prune_if_empty(&ChannelKey::Global);
                                        guard.had_global = false;
                                    }
                                } else if ChannelKey::parse(ch_str) == user_key && user_rx.take().is_some() {
                                    state.channels.prune_if_empty(&user_key);
                                    guard.had_user = false;
                                }
                                let ack = json!({"event": "unsubscribed", "channel": ch_str}).to_string();
                                if socket.send(Message::Text(Utf8Bytes::from(ack))).await.is_err() {
                                    break;
                                }
                            }
                            WsClientMsg::Ping { active } => {
                                // Lock-free atomic update (zero contention with other connections).
                                slot.update_activity(active, state.elapsed_ms());
                                if socket.send(Message::Text(encode_pong_frame())).await.is_err() {
                                    break;
                                }
                            }
                            WsClientMsg::Presence { active: Some(act) } => {
                                slot.update_activity(Some(act), state.elapsed_ms());
                            }
                            _ => {}
                        }
                    }
                    Message::Ping(payload) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    // Drop receivers BEFORE `guard` drops so `receiver_count()` reflects this disconnect immediately.
    drop(user_rx);
    drop(global_rx);
    drop(guard);
}
