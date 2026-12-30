//! TOML v1.1 configuration, 4-tier discovery, systemd credentials, and fail-closed validation.
//!
//! Precedence: CLI flags > `COOEE_*` env vars > legacy `REALTIME_*` / `APP_KEY` env vars > TOML > defaults.
//! Also supports systemd `$CREDENTIALS_DIRECTORY/app_key` and `server.app_key_file`.

use cooee_sandbox::SandboxMode;
use serde::Deserialize;
use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub const LEGACY_INSECURE_APP_KEY: &str = "change-me-insecure-default-32-chars!";
pub const DEFAULT_SA_PATH: &str = "/etc/cooee/firebase-service-account.json";
const DEFAULT_MAX_WORKERS: usize = 8;

/// Optional TOML v1.1 file schema (`<=2` nesting levels, explicit unit suffixes).
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    server: ServerFileConfig,
    limits: LimitsFileConfig,
    fcm: FcmFileConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ServerFileConfig {
    host: Option<String>,
    port: Option<u16>,
    worker_threads: Option<usize>,
    sandbox: Option<String>,
    metrics_enabled: Option<bool>,
    app_key_file: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LimitsFileConfig {
    max_ws_per_ip: Option<u32>,
    ws_msg_rate_per_sec: Option<f64>,
    ws_msg_burst: Option<u32>,
    max_tracked_ips: Option<usize>,
    trust_proxy_headers: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FcmFileConfig {
    service_account_path: Option<String>,
}

/// Validated runtime configuration consumed by `cooee`.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub config_path: Option<PathBuf>,
    pub bind_addr: SocketAddr,
    pub worker_threads: usize,
    pub sandbox_mode: SandboxMode,
    pub metrics_enabled: bool,
    pub app_key: String,
    pub sa_path: String,
    pub max_ws_per_ip: u32,
    pub ws_msg_rate_per_sec: f64,
    pub ws_msg_burst: u32,
    pub max_tracked_ips: usize,
    pub trust_proxy_headers: bool,
}

/// Subset of runtime settings that can be reloaded live via `SIGHUP` without dropping sessions.
#[derive(Debug, Clone, PartialEq)]
pub struct ReloadableConfig {
    pub metrics_enabled: bool,
    pub max_ws_per_ip: u32,
    pub ws_msg_rate_per_sec: f64,
    pub ws_msg_burst: u32,
    pub max_tracked_ips: usize,
    pub trust_proxy_headers: bool,
}

/// Parsed CLI flags (`--config <path>`, `--no-sandbox`, `--dump-config`, `--version`, `--help`).
#[derive(Debug, Default)]
pub struct CliArgs {
    pub config: Option<PathBuf>,
    pub no_sandbox: bool,
    pub dump_config: bool,
    pub show_version: bool,
    pub show_help: bool,
}

pub fn parse_cli_args() -> Result<CliArgs, String> {
    let mut out = CliArgs::default();
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => out.show_help = true,
            "-V" | "--version" => out.show_version = true,
            "--no-sandbox" => out.no_sandbox = true,
            "--dump-config" => out.dump_config = true,
            "-c" | "--config" => {
                let p = it
                    .next()
                    .ok_or_else(|| format!("{} requires a file path argument", arg))?;
                out.config = Some(PathBuf::from(p));
            }
            other if other.starts_with("--config=") => {
                out.config = Some(PathBuf::from(&other["--config=".len()..]));
            }
            other => return Err(format!("Unknown argument: {}", other)),
        }
    }
    Ok(out)
}

/// 4-tier config file discovery: explicit `--config` > `./cooee.toml` > XDG config > `/etc/cooee/cooee.toml`.
fn discover_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let cwd_cfg = PathBuf::from("cooee.toml");
    if cwd_cfg.is_file() {
        return Some(cwd_cfg);
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let p = Path::new(&xdg).join("cooee/config.toml");
        if p.is_file() {
            return Some(p);
        }
    } else if let Ok(home) = env::var("HOME") {
        let p = Path::new(&home).join(".config/cooee/config.toml");
        if p.is_file() {
            return Some(p);
        }
    }
    let etc_cfg = PathBuf::from("/etc/cooee/cooee.toml");
    if etc_cfg.is_file() {
        return Some(etc_cfg);
    }
    None
}

fn read_secret_file(path: &Path) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .map_err(|e| format!("Failed to stat secret file {}: {}", path.display(), e))?;
        if (meta.permissions().mode() & 0o007) != 0 {
            return Err(format!(
                "Secret file {} is world-readable (chmod 0640 or 0600 required)",
                path.display()
            ));
        }
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read secret file {}: {}", path.display(), e))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("Secret file {} is empty", path.display()));
    }
    Ok(trimmed)
}

fn env_first(keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Ok(val) = env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn read_app_key(file_ref: Option<&str>) -> Result<String, String> {
    if let Ok(dir) = env::var("CREDENTIALS_DIRECTORY") {
        let path = Path::new(&dir).join("app_key");
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
    }
    if let Some(val) = env_first(&["COOEE_APP_KEY", "APP_KEY"]) {
        return Ok(val);
    }
    if let Some(p) = file_ref {
        return read_secret_file(Path::new(p));
    }
    Ok(String::new())
}

fn parse_sandbox_mode(raw: &str) -> Result<SandboxMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(SandboxMode::Auto),
        "strict" => Ok(SandboxMode::Strict),
        "off" | "none" | "disabled" => Ok(SandboxMode::Off),
        other => Err(format!(
            "Invalid sandbox mode '{}' (expected: auto, strict, off)",
            other
        )),
    }
}

fn parse_env_bool(keys: &[&str]) -> Option<bool> {
    env_first(keys).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    })
}

fn resolve_reloadable(file_cfg: &FileConfig) -> Result<ReloadableConfig, String> {
    let metrics_enabled = parse_env_bool(&["COOEE_METRICS", "REALTIME_METRICS"])
        .or(file_cfg.server.metrics_enabled)
        .unwrap_or(true);

    let max_ws_per_ip = env_first(&["COOEE_MAX_WS_PER_IP", "REALTIME_MAX_WS_PER_IP"])
        .and_then(|v| v.parse::<u32>().ok())
        .or(file_cfg.limits.max_ws_per_ip)
        .unwrap_or(0);

    let ws_msg_rate_per_sec = env_first(&["COOEE_WS_MSG_RATE", "REALTIME_WS_MSG_RATE"])
        .and_then(|v| v.parse::<f64>().ok())
        .or(file_cfg.limits.ws_msg_rate_per_sec)
        .unwrap_or(0.0);
    if !ws_msg_rate_per_sec.is_finite() || ws_msg_rate_per_sec < 0.0 {
        return Err(format!(
            "ws_msg_rate_per_sec must be finite and >= 0 (got {})",
            ws_msg_rate_per_sec
        ));
    }

    let ws_msg_burst = env_first(&["COOEE_WS_MSG_BURST", "REALTIME_WS_MSG_BURST"])
        .and_then(|v| v.parse::<u32>().ok())
        .or(file_cfg.limits.ws_msg_burst)
        .unwrap_or(20);

    let max_tracked_ips = file_cfg.limits.max_tracked_ips.unwrap_or(65_536);

    let trust_proxy_headers = parse_env_bool(&["COOEE_TRUST_PROXY", "REALTIME_TRUST_PROXY"])
        .or(file_cfg.limits.trust_proxy_headers)
        .unwrap_or(false);

    Ok(ReloadableConfig {
        metrics_enabled,
        max_ws_per_ip,
        ws_msg_rate_per_sec,
        ws_msg_burst,
        max_tracked_ips,
        trust_proxy_headers,
    })
}

/// Reloads live-updatable limits and flags from `config_path` (if configured) plus env overrides.
/// Fail-safe: returns `Err` on unreadable/invalid TOML so callers keep existing settings intact.
pub fn load_reloadable_config(config_path: Option<&Path>) -> Result<ReloadableConfig, String> {
    let file_cfg: FileConfig = match config_path {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("Failed to read config {}: {}", path.display(), e))?;
            toml::from_str(&raw)
                .map_err(|e| format!("Invalid TOML in {}: {}", path.display(), e))?
        }
        None => FileConfig::default(),
    };
    resolve_reloadable(&file_cfg)
}

/// Loads, merges, and validates configuration from CLI > env > TOML v1.1 > defaults.
pub fn load_config(cli: &CliArgs) -> Result<RuntimeConfig, String> {
    let config_path = discover_config_path(cli.config.as_deref());
    let file_cfg: FileConfig = match &config_path {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("Failed to read config {}: {}", path.display(), e))?;
            toml::from_str(&raw)
                .map_err(|e| format!("Invalid TOML in {}: {}", path.display(), e))?
        }
        None => FileConfig::default(),
    };

    let host = env_first(&["COOEE_HOST", "REALTIME_HOST"])
        .or_else(|| file_cfg.server.host.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let port: u16 = env_first(&["COOEE_PORT", "REALTIME_PORT"])
        .and_then(|p| p.parse().ok())
        .or(file_cfg.server.port)
        .unwrap_or(8088);

    let bind_addr: SocketAddr = format!("{}:{}", host, port)
        .parse()
        .map_err(|e| format!("Invalid bind address {}:{}: {}", host, port, e))?;

    let default_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, DEFAULT_MAX_WORKERS);
    let worker_threads = env_first(&["COOEE_WORKERS", "REALTIME_WORKERS"])
        .and_then(|v| v.parse::<usize>().ok())
        .or(file_cfg.server.worker_threads)
        .unwrap_or(default_workers);
    if worker_threads == 0 || worker_threads > 128 {
        return Err(format!(
            "worker_threads must be in 1..=128 (got {})",
            worker_threads
        ));
    }

    let sandbox_mode = if cli.no_sandbox {
        SandboxMode::Off
    } else if let Some(v) = env_first(&["COOEE_SANDBOX", "REALTIME_SANDBOX"]) {
        parse_sandbox_mode(&v)?
    } else if let Some(ref v) = file_cfg.server.sandbox {
        parse_sandbox_mode(v)?
    } else {
        SandboxMode::Auto
    };

    let app_key = read_app_key(file_cfg.server.app_key_file.as_deref())?;
    if !cli.dump_config && (app_key.len() < 32 || app_key == LEGACY_INSECURE_APP_KEY) {
        return Err(
            "app_key credential, COOEE_APP_KEY / APP_KEY env var, or server.app_key_file must be set to a strong (>=32 char) non-default secret."
                .to_string(),
        );
    }

    let sa_path = env_first(&["COOEE_FCM_SERVICE_ACCOUNT_PATH", "FCM_SERVICE_ACCOUNT_PATH"])
        .or_else(|| file_cfg.fcm.service_account_path.clone())
        .unwrap_or_else(|| DEFAULT_SA_PATH.to_string());

    let reloadable = resolve_reloadable(&file_cfg)?;

    Ok(RuntimeConfig {
        config_path,
        bind_addr,
        worker_threads,
        sandbox_mode,
        metrics_enabled: reloadable.metrics_enabled,
        app_key,
        sa_path,
        max_ws_per_ip: reloadable.max_ws_per_ip,
        ws_msg_rate_per_sec: reloadable.ws_msg_rate_per_sec,
        ws_msg_burst: reloadable.ws_msg_burst,
        max_tracked_ips: reloadable.max_tracked_ips,
        trust_proxy_headers: reloadable.trust_proxy_headers,
    })
}

/// Prints a secret-redacted configuration dump for diagnostics (`--dump-config`).
pub fn format_redacted_config(cfg: &RuntimeConfig) -> String {
    let key_status = if cfg.app_key.is_empty() {
        "<unset>"
    } else {
        "<redacted>"
    };
    let cfg_src = cfg
        .config_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<defaults+env>".to_string());
    format!(
        "# cooee resolved configuration (source: {})\n\
         [server]\n\
         bind_addr = \"{}\"\n\
         worker_threads = {}\n\
         sandbox = \"{:?}\"\n\
         metrics_enabled = {}\n\
         app_key = \"{}\"\n\
         \n\
         [limits]\n\
         max_ws_per_ip = {}\n\
         ws_msg_rate_per_sec = {}\n\
         ws_msg_burst = {}\n\
         max_tracked_ips = {}\n\
         trust_proxy_headers = {}\n\
         \n\
         [fcm]\n\
         service_account_path = \"{}\"\n",
        cfg_src,
        cfg.bind_addr,
        cfg.worker_threads,
        cfg.sandbox_mode,
        cfg.metrics_enabled,
        key_status,
        cfg.max_ws_per_ip,
        cfg.ws_msg_rate_per_sec,
        cfg.ws_msg_burst,
        cfg.max_tracked_ips,
        cfg.trust_proxy_headers,
        cfg.sa_path,
    )
}
