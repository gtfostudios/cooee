use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use futures_util::{future::join_all, stream, SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    env, fs,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{broadcast, Mutex, RwLock};

type HmacSha256 = Hmac<Sha256>;

const LEGACY_INSECURE_APP_KEY: &str = "change-me-insecure-default-32-chars!";
const DEFAULT_SA_PATH: &str = "/etc/cooee/firebase-service-account.json";
const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

#[derive(Clone)]
struct BroadcastItem {
    event: String,
    payload: Arc<String>,
}

#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
}

#[derive(Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    3500
}

struct CachedOAuth {
    access_token: String,
    project_id: String,
    expires_at_secs: u64,
}

struct ConnPresence {
    user_id: i64,
    surface: String,
    connected_at: Instant,
    last_active_at: Instant,
    is_active: bool,
}

struct AppState {
    app_key: String,
    sa_path: String,
    started_at: Instant,
    channels: RwLock<HashMap<String, broadcast::Sender<BroadcastItem>>>,
    presence: RwLock<HashMap<u64, ConnPresence>>,
    next_conn_id: AtomicU64,
    http: reqwest::Client,
    oauth_cache: Mutex<Option<CachedOAuth>>,
    active_ws: AtomicUsize,
    active_sse: AtomicUsize,
    total_broadcasts: AtomicU64,
    total_fcm_queued: AtomicU64,
    total_fcm_sent: AtomicU64,
    total_fcm_failed: AtomicU64,
}

impl AppState {
    async fn channel_sender(&self, channel: &str) -> broadcast::Sender<BroadcastItem> {
        {
            let map = self.channels.read().await;
            if let Some(tx) = map.get(channel) {
                return tx.clone();
            }
        }
        let mut map = self.channels.write().await;
        map.entry(channel.to_string())
            .or_insert_with(|| broadcast::channel(128).0)
            .clone()
    }

    async fn existing_channel_sender(
        &self,
        channel: &str,
    ) -> Option<broadcast::Sender<BroadcastItem>> {
        let map = self.channels.read().await;
        map.get(channel).cloned()
    }

    async fn prune_channel_if_empty(&self, channel: &str) {
        let mut map = self.channels.write().await;
        if let Some(tx) = map.get(channel) {
            if tx.receiver_count() == 0 {
                map.remove(channel);
            }
        }
    }

    fn verify_user_token(&self, user_id: i64, token: &str) -> bool {
        if user_id <= 0 || token.is_empty() {
            return false;
        }
        let Ok(mut mac) = HmacSha256::new_from_slice(self.app_key.as_bytes()) else {
            return false;
        };
        mac.update(format!("user_{}", user_id).as_bytes());
        let expected = hex::encode(mac.finalize().into_bytes());
        constant_time_eq(expected.as_bytes(), token.as_bytes())
    }

    fn check_auth_header(&self, headers: &HeaderMap) -> bool {
        let header_val = headers
            .get("x-auth-key")
            .or_else(|| headers.get("authorization"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let bearer = format!("Bearer {}", self.app_key);
        constant_time_eq(header_val.as_bytes(), self.app_key.as_bytes())
            || constant_time_eq(header_val.as_bytes(), bearer.as_bytes())
    }

    async fn get_fcm_access_token(&self) -> Result<(String, String), String> {
        let now = unix_now_secs();
        let mut guard = self.oauth_cache.lock().await;
        if let Some(ref cached) = *guard {
            if cached.expires_at_secs > now + 120 {
                return Ok((cached.access_token.clone(), cached.project_id.clone()));
            }
        }

        let raw = fs::read_to_string(&self.sa_path)
            .map_err(|e| format!("Failed to read service account {}: {}", self.sa_path, e))?;
        let sa: ServiceAccount = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid service account JSON: {}", e))?;

        let claims = JwtClaims {
            iss: &sa.client_email,
            scope: FCM_SCOPE,
            aud: OAUTH_TOKEN_URL,
            iat: now,
            exp: now + 3600,
        };
        let key = EncodingKey::from_rsa_pem(sa.private_key.as_bytes())
            .map_err(|e| format!("Invalid RSA private key: {}", e))?;
        let jwt = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|e| format!("JWT encode failed: {}", e))?;

        let resp = self
            .http
            .post(OAUTH_TOKEN_URL)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", jwt.as_str()),
            ])
            .timeout(Duration::from_secs(6))
            .send()
            .await // code-audit: ignore — intentional single-flight tokio::sync::Mutex around OAuth refresh
            .map_err(|e| format!("OAuth HTTP error: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("OAuth HTTP status {}", resp.status()));
        }

        let tok: OAuthTokenResponse = resp
            .json()
            .await
            .map_err(|e| format!("OAuth JSON parse error: {}", e))?;

        let expires_at = now + tok.expires_in.saturating_sub(60).max(60);
        let access_token = tok.access_token.clone();
        let project_id = sa.project_id.clone();

        *guard = Some(CachedOAuth {
            access_token: access_token.clone(),
            project_id: project_id.clone(),
            expires_at_secs: expires_at,
        });

        Ok((access_token, project_id))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    cooee_sec::ct_eq(a, b)
}

fn is_channel_allowed(user_id: i64, channel: &str) -> bool {
    user_id > 0 && (channel == "global" || channel == format!("user_{}", user_id))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[derive(Deserialize)]
struct StreamQuery {
    #[serde(default)]
    user_id: i64,
    #[serde(default)]
    token: String,
    #[serde(default)]
    channel: String,
    #[serde(default)]
    surface: String,
}

#[derive(Deserialize)]
struct BroadcastRequest {
    channel: String,
    event: String,
    #[serde(default)]
    data: Value,
}

#[derive(Deserialize)]
struct FcmPushRequest {
    tokens: Vec<String>,
    data: HashMap<String, String>,
    #[serde(default = "default_priority")]
    priority: String,
    #[serde(default = "default_ttl")]
    ttl: String,
}

fn default_priority() -> String {
    "HIGH".to_string()
}

fn default_ttl() -> String {
    "86400s".to_string()
}

async fn presence_handler(
    State(state): State<Arc<AppState>>,
    Path(target_uid): Path<i64>,
) -> impl IntoResponse {
    let map = state.presence.read().await;
    let mut web_online = false;
    let mut web_active = false;
    let mut web_online_secs: u64 = 0;
    let mut android_online = false;
    let mut active_conns: usize = 0;

    for conn in map.values() {
        if conn.user_id != target_uid {
            continue;
        }
        active_conns += 1;
        match conn.surface.as_str() {
            "web" => {
                web_online = true;
                let dur = conn.connected_at.elapsed().as_secs();
                if dur > web_online_secs {
                    web_online_secs = dur;
                }
                if conn.is_active && conn.last_active_at.elapsed() <= Duration::from_secs(300) {
                    web_active = true;
                }
            }
            "android" => {
                android_online = true;
            }
            _ => {}
        }
    }

    Json(json!({
        "ok": true,
        "user_id": target_uid,
        "web_online": web_online,
        "web_active": web_active,
        "web_online_secs": web_online_secs,
        "android_online": android_online,
        "active_connections": active_conns,
    }))
}

async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let active_channels = state.channels.read().await.len();
    Json(json!({
        "status": "online",
        "runtime": "Rust (axum + tokio)",
        "uptime_seconds": state.started_at.elapsed().as_secs(),
        "active_websockets": state.active_ws.load(Ordering::Relaxed),
        "active_sse_clients": state.active_sse.load(Ordering::Relaxed),
        "active_channels": active_channels,
        "total_broadcasts": state.total_broadcasts.load(Ordering::Relaxed),
        "total_fcm_queued": state.total_fcm_queued.load(Ordering::Relaxed),
        "total_fcm_sent": state.total_fcm_sent.load(Ordering::Relaxed),
        "total_fcm_failed": state.total_fcm_failed.load(Ordering::Relaxed),
    }))
}

async fn broadcast_handler(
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

    let payload = Arc::new(
        json!({
            "channel": req.channel,
            "event": req.event,
            "data": if req.data.is_null() { json!({}) } else { req.data },
            "timestamp_ms": unix_now_ms(),
        })
        .to_string(),
    );

    let receivers = match state.existing_channel_sender(&req.channel).await {
        Some(tx) => tx
            .send(BroadcastItem {
                event: req.event.clone(),
                payload,
            })
            .unwrap_or(0),
        None => 0,
    };

    state.total_broadcasts.fetch_add(1, Ordering::Relaxed);

    Json(json!({
        "success": true,
        "channel": req.channel,
        "event": req.event,
        "subscribers_notified": receivers,
    }))
    .into_response()
}

async fn push_fcm_handler(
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
    let data = req.data;
    let priority = if req.priority.eq_ignore_ascii_case("NORMAL") {
        "NORMAL".to_string()
    } else {
        "HIGH".to_string()
    };
    let ttl = if req.ttl.trim().is_empty() {
        "86400s".to_string()
    } else {
        req.ttl
    };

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

        let endpoint = format!(
            "https://fcm.googleapis.com/v1/projects/{}/messages:send",
            project_id
        );
        let auth_header = format!("Bearer {}", access_token);

        let futures = tokens.into_iter().map(|tok| {
            let client = bg_state.http.clone();
            let ep = endpoint.clone();
            let auth = auth_header.clone();
            let payload_data = data.clone();
            let prio = priority.clone();
            let msg_ttl = ttl.clone();
            let st = bg_state.clone();

            async move {
                let body = json!({
                    "message": {
                        "token": tok,
                        "data": payload_data,
                        "android": {
                            "priority": prio,
                            "ttl": msg_ttl,
                        }
                    }
                });
                match client
                    .post(&ep)
                    .header("Authorization", &auth)
                    .json(&body)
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
        });

        join_all(futures).await;
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "queued": queued})),
    )
        .into_response()
}

async fn sse_handler(State(state): State<Arc<AppState>>, Query(q): Query<StreamQuery>) -> Response {
    if q.user_id <= 0 || !state.verify_user_token(q.user_id, &q.token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let requested = q.channel.trim();
    let channel = if requested.is_empty() {
        format!("user_{}", q.user_id)
    } else if is_channel_allowed(q.user_id, requested) {
        requested.to_string()
    } else {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    };

    let tx = state.channel_sender(&channel).await;
    let rx = tx.subscribe();
    drop(tx);

    struct SseGuard {
        state: Arc<AppState>,
        channel: String,
    }
    impl Drop for SseGuard {
        fn drop(&mut self) {
            self.state.active_sse.fetch_sub(1, Ordering::Relaxed);
            let st = self.state.clone();
            let ch = self.channel.clone();
            tokio::spawn(async move {
                st.prune_channel_if_empty(&ch).await;
            });
        }
    }

    state.active_sse.fetch_add(1, Ordering::Relaxed);
    let guard = Arc::new(SseGuard {
        state: state.clone(),
        channel: channel.clone(),
    });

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
                        .event(item.event)
                        .data((*item.payload).clone());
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

async fn ws_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<StreamQuery>,
    ws: Option<WebSocketUpgrade>,
) -> Response {
    if q.user_id <= 0 || !state.verify_user_token(q.user_id, &q.token) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let requested = q.channel.trim();
    let initial_channel = if requested.is_empty() {
        format!("user_{}", q.user_id)
    } else if is_channel_allowed(q.user_id, requested) {
        requested.to_string()
    } else {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    };

    let Some(ws) = ws else {
        return (StatusCode::BAD_REQUEST, "Expected WebSocket upgrade").into_response();
    };

    let surface = match q.surface.trim().to_ascii_lowercase().as_str() {
        "web" => "web".to_string(),
        "android" => "android".to_string(),
        _ => "unknown".to_string(),
    };

    ws.on_upgrade(move |socket| handle_ws(socket, state, q.user_id, initial_channel, surface))
}

async fn handle_ws(
    socket: WebSocket,
    state: Arc<AppState>,
    user_id: i64,
    initial_channel: String,
    surface: String,
) {
    state.active_ws.fetch_add(1, Ordering::Relaxed);
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let now = Instant::now();
    state.presence.write().await.insert(
        conn_id,
        ConnPresence {
            user_id,
            surface,
            connected_at: now,
            last_active_at: now,
            is_active: true,
        },
    );
    let (mut ws_tx, mut ws_rx) = socket.split();

    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<String>(64);
    let mut sub_tasks: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut channels = HashSet::new();

    struct SubGuard {
        state: Arc<AppState>,
        channel: String,
    }
    impl Drop for SubGuard {
        fn drop(&mut self) {
            let st = self.state.clone();
            let ch = self.channel.clone();
            tokio::spawn(async move {
                st.prune_channel_if_empty(&ch).await;
            });
        }
    }

    let subscribe = |ch: String,
                     st: Arc<AppState>,
                     out: tokio::sync::mpsc::Sender<String>|
     -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _guard = SubGuard {
                state: st.clone(),
                channel: ch.clone(),
            };
            let tx = st.channel_sender(&ch).await;
            let mut rx = tx.subscribe();
            drop(tx);
            loop {
                match rx.recv().await {
                    Ok(item) => {
                        if out.send((*item.payload).clone()).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    };

    for ch in [initial_channel.clone(), "global".to_string()] {
        if channels.insert(ch.clone()) {
            let h = subscribe(ch.clone(), state.clone(), out_tx.clone());
            sub_tasks.insert(ch, h);
        }
    }

    let welcome = json!({
        "event": "welcome",
        "data": {
            "user_id": user_id,
            "channels": channels.iter().collect::<Vec<_>>(),
        }
    })
    .to_string();
    let _ = out_tx.send(welcome).await;

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_tx.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(text) => {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    match action {
                        "subscribe" => {
                            if let Some(ch) = val.get("channel").and_then(|v| v.as_str()) {
                                let ch = ch.trim();
                                if !is_channel_allowed(user_id, ch) {
                                    let _ = out_tx
                                        .send(
                                            json!({
                                                "event": "error",
                                                "error": "Forbidden",
                                                "channel": ch
                                            })
                                            .to_string(),
                                        )
                                        .await;
                                } else {
                                    if channels.insert(ch.to_string()) {
                                        let h = subscribe(
                                            ch.to_string(),
                                            state.clone(),
                                            out_tx.clone(),
                                        );
                                        sub_tasks.insert(ch.to_string(), h);
                                    }
                                    let _ = out_tx
                                        .send(
                                            json!({"event": "subscribed", "channel": ch})
                                                .to_string(),
                                        )
                                        .await;
                                }
                            }
                        }
                        "unsubscribe" => {
                            if let Some(ch) = val.get("channel").and_then(|v| v.as_str()) {
                                channels.remove(ch);
                                if let Some(h) = sub_tasks.remove(ch) {
                                    h.abort();
                                }
                                let _ = out_tx
                                    .send(
                                        json!({"event": "unsubscribed", "channel": ch}).to_string(),
                                    )
                                    .await;
                            }
                        }
                        "ping" => {
                            let is_active = val.get("active").and_then(|v| v.as_bool());
                            if let Some(entry) = state.presence.write().await.get_mut(&conn_id) {
                                if let Some(act) = is_active {
                                    entry.is_active = act;
                                    if act {
                                        entry.last_active_at = Instant::now();
                                    }
                                } else {
                                    entry.last_active_at = Instant::now();
                                }
                            }
                            let _ = out_tx
                                .send(
                                    json!({"event": "pong", "timestamp": unix_now_ms()})
                                        .to_string(),
                                )
                                .await;
                        }
                        "presence" => {
                            if let Some(act) = val.get("active").and_then(|v| v.as_bool()) {
                                if let Some(entry) = state.presence.write().await.get_mut(&conn_id)
                                {
                                    entry.is_active = act;
                                    if act {
                                        entry.last_active_at = Instant::now();
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    for (_, h) in sub_tasks {
        h.abort();
    }
    writer.abort();
    state.presence.write().await.remove(&conn_id);
    state.active_ws.fetch_sub(1, Ordering::Relaxed);
}

fn read_credential_or_env(cred_name: &str, env_var: &str) -> Option<String> {
    if let Ok(dir) = env::var("CREDENTIALS_DIRECTORY") {
        let path = std::path::Path::new(&dir).join(cred_name);
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    env::var(env_var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[tokio::main]
async fn main() {
    let host = env::var("REALTIME_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port: u16 = env::var("REALTIME_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8088);
    let app_key = read_credential_or_env("app_key", "APP_KEY").unwrap_or_default();
    if app_key.len() < 32 || app_key == LEGACY_INSECURE_APP_KEY {
        eprintln!(
            "FATAL: app_key credential or APP_KEY env var must be set to a strong (>=32 char) non-default secret."
        );
        std::process::exit(1);
    }
    let sa_path =
        env::var("FCM_SERVICE_ACCOUNT_PATH").unwrap_or_else(|_| DEFAULT_SA_PATH.to_string());

    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(30))
        .build()
        .expect("Failed to build HTTP client");

    let state = Arc::new(AppState {
        app_key,
        sa_path,
        started_at: Instant::now(),
        channels: RwLock::new(HashMap::new()),
        presence: RwLock::new(HashMap::new()),
        next_conn_id: AtomicU64::new(1),
        http,
        oauth_cache: Mutex::new(None),
        active_ws: AtomicUsize::new(0),
        active_sse: AtomicUsize::new(0),
        total_broadcasts: AtomicU64::new(0),
        total_fcm_queued: AtomicU64::new(0),
        total_fcm_sent: AtomicU64::new(0),
        total_fcm_failed: AtomicU64::new(0),
    });

    let app = Router::new()
        .route(
            "/",
            get(|| async { "cooee realtime WebSocket, SSE & push relay (Rust)" }),
        )
        .route("/health", get(health_handler))
        .route("/status", get(health_handler))
        .route("/internal/presence/:user_id", get(presence_handler))
        .route("/broadcast", post(broadcast_handler))
        .route("/push/fcm", post(push_fcm_handler))
        .route("/ws", get(ws_handler))
        .route("/realtime/ws", get(ws_handler))
        .route("/sse", get(sse_handler))
        .route("/realtime/sse", get(sse_handler))
        .with_state(state);

    let addr: SocketAddr = format!("{}:{}", host, port)
        .parse()
        .expect("Invalid REALTIME_HOST:REALTIME_PORT");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind realtime hub listener");

    println!(
        "cooee realtime relay listening on http://{}",
        addr
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("Server error");
}
