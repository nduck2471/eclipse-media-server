use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub const APP_NAME: &str = "Eclipse Media Server";
pub const APP_VERSION: &str = "1.0.0";
pub const DEFAULT_UPDATE_REPO: &str = "nduck2471/eclipse-media-server-releases";

pub const TRASH_RETENTION_DAYS: f64 = 30.0;
pub const PIN_RATE_LIMIT_MAX_ATTEMPTS: usize = 5;
pub const PIN_RATE_LIMIT_LOCK_SECONDS: u64 = 900;

pub const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub const IGNORE_SCAN_DIRS: &[&str] = &[
    ".git",
    ".trash",
    ".gemini",
    "__pycache__",
    "node_modules",
    "system volume information",
    "$recycle.bin",
    ".idea",
    ".vscode",
    ".eclipse_system",
    ".lumina_system",
    "desktop.ini",
    "thumbs.db",
    ".ds_store",
];

pub const IMAGE_EXTS: &[&str] = &[
    ".jpg", ".jpeg", ".jfif", ".jpe", ".pjpeg", ".pjp", ".png", ".apng", ".webp", ".gif", ".bmp",
    ".heic", ".heif", ".avif", ".tiff", ".tif", ".ico", ".svg",
];
pub const VIDEO_EXTS: &[&str] = &[
    ".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v", ".ts", ".flv", ".wmv", ".3gp",
];
pub const AUDIO_EXTS: &[&str] = &[
    ".mp3", ".m4a", ".wav", ".flac", ".ogg", ".aac", ".opus", ".wma",
];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error while resolving configuration: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub app_version: String,
    pub env_file: PathBuf,
    pub root_dir: PathBuf,
    pub system_dir: PathBuf,
    pub db_path: PathBuf,
    pub thumbs_dir: PathBuf,
    pub trash_dir: PathBuf,
    pub chunks_dir: PathBuf,
    pub static_dir: PathBuf,
    pub templates_dir: PathBuf,
    pub admin_password: String,
    pub secret_key: String,
    pub server_port: u16,
    pub read_only_mode: bool,
    pub app_lang: String,
    pub app_theme: String,
}

/// Parses a `.env` file into key-value pairs, stripping surrounding quotes and skipping comments.
pub fn read_env_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        map.insert(key.to_string(), val.to_string());
    }
    map
}

fn format_env_value(val: &str) -> String {
    if val.contains(' ') || val.contains('\t') || val.contains('#') {
        let escaped = val.replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        val.to_string()
    }
}

/// Updates or appends keys in `.env` while preserving comments, blank lines, and normalizing legacy `LUMINA_*` keys.
pub fn save_env_values(env_path: &Path, updates: &HashMap<String, String>) -> Result<(), ConfigError> {
    let normalize_key = |k: &str| -> String {
        match k {
            "LUMINA_ROOT" => "ECLIPSE_ROOT".to_string(),
            "LUMINA_PASSWORD" => "ECLIPSE_PASSWORD".to_string(),
            "LUMINA_SECRET" => "ECLIPSE_SECRET".to_string(),
            other => other.to_string(),
        }
    };

    let mut normalized: HashMap<String, String> = HashMap::new();
    for (k, v) in updates {
        normalized.insert(normalize_key(k.trim()), v.clone());
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut existing_keys: HashSet<String> = HashSet::new();

    if env_path.exists() {
        let content = fs::read_to_string(env_path)?;
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if let Some((k_raw, _)) = trimmed.split_once('=') {
                    let k = k_raw.trim();
                    if matches!(k, "LUMINA_ROOT" | "LUMINA_PASSWORD" | "LUMINA_SECRET")
                        || existing_keys.contains(k)
                    {
                        continue;
                    }
                    existing_keys.insert(k.to_string());
                    if let Some(new_val) = normalized.get(k) {
                        out_lines.push(format!("{k}={}", format_env_value(new_val)));
                        continue;
                    }
                }
            }
            out_lines.push(raw_line.to_string());
        }
    }

    let mut new_keys: Vec<String> = normalized
        .keys()
        .filter(|k| !existing_keys.contains(*k))
        .cloned()
        .collect();
    new_keys.sort();
    for k in new_keys {
        if let Some(v) = normalized.get(&k) {
            out_lines.push(format!("{k}={}", format_env_value(v)));
        }
    }

    if let Some(parent) = env_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut final_text = out_lines.join("\n");
    if !final_text.is_empty() {
        final_text.push('\n');
    }
    fs::write(env_path, final_text)?;
    Ok(())
}

/// Strips the Windows verbatim (`\\?\` or `\\?\UNC\`) prefix added by `fs::canonicalize()`.
pub fn clean_windows_path(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p
    }
}

fn first_non_empty(candidates: &[Option<String>]) -> Option<String> {
    candidates
        .iter()
        .flatten()
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
}

fn resolve_existing_dir(candidates: &[PathBuf], fallback: PathBuf) -> PathBuf {
    for c in candidates {
        if c.is_dir() {
            return c.clone();
        }
    }
    fallback
}

/// Classifies a filename into `"dir"`, `"image"`, `"video"`, `"audio"`, or `"file"`.
pub fn get_media_type_by_name(name: &str, is_dir: bool) -> &'static str {
    if is_dir {
        return "dir";
    }
    let Some((_, ext)) = name.rsplit_once('.') else {
        return "file";
    };
    let dotted = format!(".{}", ext.to_ascii_lowercase());
    if IMAGE_EXTS.contains(&dotted.as_str()) {
        "image"
    } else if VIDEO_EXTS.contains(&dotted.as_str()) {
        "video"
    } else if AUDIO_EXTS.contains(&dotted.as_str()) {
        "audio"
    } else {
        "file"
    }
}

/// Maps file extension to clean MIME types matching Python `register_mime_types()` and `get_clean_mime()`.
pub fn get_clean_mime(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();

    match ext.as_str() {
        ".jpg" | ".jpeg" | ".jfif" | ".jpe" | ".pjpeg" | ".pjp" => "image/jpeg",
        ".png" | ".apng" => "image/png",
        ".webp" => "image/webp",
        ".gif" => "image/gif",
        ".bmp" => "image/bmp",
        ".svg" => "image/svg+xml",
        ".ico" => "image/x-icon",
        ".avif" => "image/avif",
        ".heic" => "image/heic",
        ".heif" => "image/heif",
        ".tif" | ".tiff" => "image/tiff",
        ".mp4" | ".m4v" | ".mkv" => "video/mp4",
        ".mov" => "video/quicktime",
        ".webm" => "video/webm",
        ".avi" => "video/x-msvideo",
        ".flv" => "video/x-flv",
        ".wmv" => "video/x-ms-wmv",
        ".ts" => "video/mp2t",
        ".3gp" => "video/3gpp",
        ".mp3" => "audio/mpeg",
        ".m4a" | ".aac" => "audio/mp4",
        ".wav" => "audio/wav",
        ".flac" => "audio/flac",
        ".ogg" | ".opus" => "audio/ogg",
        ".wma" => "audio/x-ms-wma",
        ".pdf" => "application/pdf",
        ".txt" | ".log" | ".ini" | ".cfg" | ".env" | ".py" | ".sh" | ".bat" | ".yaml"
        | ".yml" | ".sql" => "text/plain; charset=utf-8",
        ".md" => "text/markdown; charset=utf-8",
        ".json" => "application/json; charset=utf-8",
        ".csv" => "text/csv; charset=utf-8",
        ".html" | ".htm" => "text/html; charset=utf-8",
        ".xml" => "application/xml; charset=utf-8",
        ".js" => "application/javascript; charset=utf-8",
        ".css" => "text/css; charset=utf-8",
        ".zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Cleans a filename or directory name and rejects empty strings or Windows reserved device names.
pub fn sanitize_filename(name: &str) -> Result<String, String> {
    let mut clean = name
        .trim()
        .replace(['\0', '/', '\\'], "");
    for ch in ['<', '>', ':', '"', '|', '?', '*'] {
        clean = clean.replace(ch, "_");
    }
    clean = clean.trim_matches(|c: char| c == '.' || c.is_whitespace()).to_string();
    if clean.is_empty() {
        return Err("Tên tệp hoặc thư mục không hợp lệ".to_string());
    }
    let stem = clean
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(&clean)
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(format!(
            "Tên '{clean}' là từ khóa thiết bị hệ thống không hợp lệ"
        ));
    }
    Ok(clean)
}

/// Probes the local machine's outbound LAN IPv4 address using a non-blocking UDP connect trick.
pub fn get_lan_ip_address() -> String {
    for target in ["192.168.1.1:80", "192.168.0.1:80", "10.0.0.1:80", "8.8.8.8:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
            if sock.connect(target).is_ok() {
                if let Ok(local_addr) = sock.local_addr() {
                    let ip = local_addr.ip();
                    if !ip.is_loopback() {
                        return ip.to_string();
                    }
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

fn normalize_domain_url(raw: &str) -> String {
    let val = raw.trim().trim_end_matches('/');
    if val.is_empty() {
        return String::new();
    }
    if !val.starts_with("http://") && !val.starts_with("https://") {
        format!("https://{val}")
    } else {
        val.to_string()
    }
}

fn cfg_or_env(cfg: &HashMap<String, String>, key: &str, default: &str) -> String {
    cfg.get(key)
        .cloned()
        .or_else(|| std::env::var(key).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn resolve_cloudflare_url(
    cfg: &HashMap<String, String>,
    candidates: &[&str],
    require_https: bool,
    env_key: &str,
    normalize_env: bool,
) -> String {
    for cand in candidates {
        if !cand.is_empty()
            && cand.contains("trycloudflare.com")
            && (!require_https || cand.starts_with("https://"))
        {
            return cand.trim_end_matches('/').to_string();
        }
    }
    let raw_env = cfg_or_env(cfg, env_key, "");
    let env_dom = if normalize_env {
        normalize_domain_url(&raw_env)
    } else {
        raw_env.trim_end_matches('/').to_string()
    };
    if !env_dom.is_empty()
        && env_dom.contains("trycloudflare.com")
        && (!require_https || env_dom.starts_with("https://"))
    {
        return env_dom;
    }
    String::new()
}

fn lan_server_url(server_port: u16) -> String {
    let ip = get_lan_ip_address();
    if ip.is_empty() {
        String::new()
    } else {
        format!("http://{ip}:{server_port}")
    }
}

fn resolve_public_domain_from_ctx(
    cfg: &HashMap<String, String>,
    mode: &str,
    custom_dom: &str,
    ngrok_dom: &str,
    server_port: u16,
    fallback_origin: &str,
    runtime_db_domain: &str,
) -> String {
    if mode == "lan" {
        let lan = lan_server_url(server_port);
        return if lan.is_empty() {
            format!("http://127.0.0.1:{server_port}")
        } else {
            lan
        };
    }
    if mode == "custom" && !custom_dom.is_empty() {
        return custom_dom.to_string();
    }
    if mode == "ngrok" && !ngrok_dom.is_empty() {
        return ngrok_dom.to_string();
    }
    if mode == "cloudflare" {
        let cf = resolve_cloudflare_url(cfg, &[runtime_db_domain], true, "PUBLIC_SHARE_DOMAIN", true);
        if !cf.is_empty() {
            return cf;
        }
    }
    if !runtime_db_domain.is_empty() && runtime_db_domain.starts_with("https://") {
        return runtime_db_domain.trim_end_matches('/').to_string();
    }
    let lan = lan_server_url(server_port);
    if !lan.is_empty() {
        return lan;
    }
    let fb = fallback_origin.trim().trim_end_matches('/');
    if !fb.is_empty() {
        fb.to_string()
    } else {
        format!("http://127.0.0.1:{server_port}")
    }
}

/// Resolves the active private Admin domain respecting `TUNNEL_MODE` (`lan`, `custom`, `ngrok`, `cloudflare`).
pub fn get_active_admin_domain(
    env_path: &Path,
    server_port: u16,
    fallback_origin: &str,
    runtime_admin_domain: &str,
) -> String {
    let cfg = read_env_file(env_path);
    let mode = cfg_or_env(&cfg, "TUNNEL_MODE", "cloudflare").to_ascii_lowercase();
    let custom_dom = normalize_domain_url(&cfg_or_env(&cfg, "CUSTOM_DOMAIN", ""));
    let ngrok_dom = normalize_domain_url(&cfg_or_env(&cfg, "NGROK_DOMAIN", ""));

    if mode == "lan" {
        if !runtime_admin_domain.is_empty()
            && !runtime_admin_domain.contains("trycloudflare.com")
            && !runtime_admin_domain.contains("ngrok-free.app")
            && !runtime_admin_domain.contains("ngrok.app")
        {
            return runtime_admin_domain.trim_end_matches('/').to_string();
        }
        let lan = lan_server_url(server_port);
        if !lan.is_empty() {
            return lan;
        }
        if !fallback_origin.is_empty()
            && !fallback_origin.contains("localhost")
            && !fallback_origin.contains("127.0.0.1")
            && !fallback_origin.contains("::1")
        {
            return fallback_origin.trim_end_matches('/').to_string();
        }
        return format!("http://127.0.0.1:{server_port}");
    }

    if mode == "custom" {
        if !custom_dom.is_empty() {
            return custom_dom;
        }
        if !runtime_admin_domain.is_empty()
            && !runtime_admin_domain.contains("trycloudflare.com")
            && !runtime_admin_domain.contains("ngrok-free.app")
        {
            return runtime_admin_domain.trim_end_matches('/').to_string();
        }
    }

    if mode == "ngrok" {
        if !ngrok_dom.is_empty() {
            return ngrok_dom;
        }
        if !runtime_admin_domain.is_empty() && runtime_admin_domain.contains("ngrok") {
            return runtime_admin_domain.trim_end_matches('/').to_string();
        }
    }

    if mode == "cloudflare" {
        let cf = resolve_cloudflare_url(
            &cfg,
            &[runtime_admin_domain],
            false,
            "PUBLIC_SHARE_DOMAIN",
            true,
        );
        if !cf.is_empty() {
            return cf;
        }
    }

    if !runtime_admin_domain.is_empty() {
        return runtime_admin_domain.trim_end_matches('/').to_string();
    }

    let lan = lan_server_url(server_port);
    if !lan.is_empty() {
        return lan;
    }

    let fb = fallback_origin.trim().trim_end_matches('/');
    if !fb.is_empty() {
        fb.to_string()
    } else {
        format!("http://127.0.0.1:{server_port}")
    }
}

/// Returns the configured fixed Firebase Share Gateway origin (`https://...`), if valid.
pub fn get_firebase_share_gateway_url(env_path: &Path) -> String {
    let cfg = read_env_file(env_path);
    let raw = cfg_or_env(&cfg, "FIREBASE_SHARE_GATEWAY_URL", "");
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") && trimmed.len() > "https://".len() {
        trimmed.to_string()
    } else {
        String::new()
    }
}

/// Resolves the active public Share link domain, supporting Firebase Fixed Share Gateway and Dual Domain Isolation (`USE_ANON_SHARE_TUNNEL`).
pub fn get_active_share_domain(
    env_path: &Path,
    server_port: u16,
    fallback_origin: &str,
    runtime_share_domain: &str,
    runtime_public_domain: &str,
) -> String {
    let cfg = read_env_file(env_path);
    let mode = cfg_or_env(&cfg, "TUNNEL_MODE", "cloudflare").to_ascii_lowercase();
    let custom_dom = normalize_domain_url(&cfg_or_env(&cfg, "CUSTOM_DOMAIN", ""));
    let ngrok_dom = normalize_domain_url(&cfg_or_env(&cfg, "NGROK_DOMAIN", ""));

    if mode == "lan" {
        let lan = lan_server_url(server_port);
        return if lan.is_empty() {
            format!("http://127.0.0.1:{server_port}")
        } else {
            lan
        };
    }

    let fb_gateway = cfg_or_env(&cfg, "FIREBASE_SHARE_GATEWAY_URL", "");
    let fb_trimmed = fb_gateway.trim().trim_end_matches('/');
    if fb_trimmed.starts_with("https://") && fb_trimmed.len() > "https://".len() {
        return fb_trimmed.to_string();
    }

    if mode == "cloudflare" {
        for cand in [runtime_public_domain, runtime_share_domain] {
            if cand.starts_with("https://") && cand.contains("trycloudflare.com") {
                return cand.trim_end_matches('/').to_string();
            }
        }
        return resolve_public_domain_from_ctx(
            &cfg,
            &mode,
            &custom_dom,
            &ngrok_dom,
            server_port,
            fallback_origin,
            runtime_public_domain,
        );
    }

    let use_anon = cfg_or_env(&cfg, "USE_ANON_SHARE_TUNNEL", "1") != "0";
    let has_priv = (mode == "ngrok" && !cfg_or_env(&cfg, "NGROK_DOMAIN", "").is_empty())
        || (mode == "custom" && !cfg_or_env(&cfg, "CUSTOM_DOMAIN", "").is_empty());

    if use_anon && has_priv {
        let cf = resolve_cloudflare_url(
            &cfg,
            &[runtime_share_domain],
            true,
            "ANONYMOUS_SHARE_DOMAIN",
            false,
        );
        if !cf.is_empty() {
            return cf;
        }
    }

    resolve_public_domain_from_ctx(
        &cfg,
        &mode,
        &custom_dom,
        &ngrok_dom,
        server_port,
        fallback_origin,
        runtime_public_domain,
    )
}

fn is_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Checks if the running instance has Owner/Pro privileges (either unrestricted dev/owner edition or valid Pro key).
pub fn is_owner_edition(cfg: &AppConfig) -> bool {
    let env_map = read_env_file(&cfg.env_file);
    let lookup = |key: &str| -> Option<String> {
        std::env::var(key)
            .ok()
            .or_else(|| env_map.get(key).cloned())
    };

    if let Some(val) = lookup("ECLIPSE_OWNER_EDITION") {
        if is_truthy(&val) {
            return true;
        }
        if matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ) {
            return crate::license::is_pro_active(&cfg.env_file, None);
        }
    }

    let restricted = lookup("ECLIPSE_RELEASE_RESTRICTED")
        .or_else(|| lookup("IS_RELEASE_RESTRICTED"))
        .map(|v| is_truthy(&v))
        .unwrap_or(false);

    if restricted {
        crate::license::is_pro_active(&cfg.env_file, None)
    } else {
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDefaults {
    pub env_file: PathBuf,
    pub app_support_dir: Option<PathBuf>,
    pub default_root: PathBuf,
    pub static_dir: PathBuf,
    pub templates_dir: PathBuf,
}

fn is_macos_app_bundle_dir(exe_dir: &Path) -> bool {
    let mut comps = exe_dir.components().rev();
    matches!(
        (comps.next(), comps.next()),
        (
            Some(std::path::Component::Normal(m)),
            Some(std::path::Component::Normal(c))
        ) if m == "MacOS" && c == "Contents"
    )
}

fn dev_repo_root_from_exe_dir(exe_dir: &Path) -> Option<PathBuf> {
    let mut comps = exe_dir.components().rev();
    match (comps.next(), comps.next()) {
        (
            Some(std::path::Component::Normal(profile)),
            Some(std::path::Component::Normal(target)),
        ) if target == "target" && (profile == "release" || profile == "debug") => {
            exe_dir.parent().and_then(|p| p.parent()).map(Path::to_path_buf)
        }
        _ => None,
    }
}

fn current_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
}

/// Resolves default `.env`, media root, `static`, and `templates` paths for dev and installed app bundles.
pub fn resolve_installed_paths(
    cwd: &Path,
    exe_dir: Option<&Path>,
    home_dir: Option<&Path>,
    is_macos: bool,
) -> ResolvedDefaults {
    let cwd = clean_windows_path(cwd.to_path_buf());
    let exe_dir = exe_dir.map(|p| clean_windows_path(p.to_path_buf()));
    let home_dir = home_dir.map(|p| clean_windows_path(p.to_path_buf()));
    let dev_repo_root = exe_dir.as_deref().and_then(dev_repo_root_from_exe_dir);

    let in_app_bundle = is_macos
        && exe_dir
            .as_deref()
            .map(is_macos_app_bundle_dir)
            .unwrap_or(false);
    let app_support_dir = if in_app_bundle {
        home_dir
            .as_ref()
            .map(|h| h.join("Library").join("Application Support").join("EclipseDrive"))
    } else {
        None
    };

    let mut env_candidates = Vec::new();
    if let Some(ref app_sup) = app_support_dir {
        env_candidates.push(app_sup.join(".env"));
    }
    env_candidates.push(cwd.join(".env"));
    if let Some(ref ed) = exe_dir {
        env_candidates.push(ed.join(".env"));
    }
    if let Some(ref dev_root) = dev_repo_root {
        env_candidates.push(dev_root.join(".env"));
    }
    env_candidates.push(cwd.join("..").join(".env"));

    let env_fallback = app_support_dir
        .as_ref()
        .map(|d| d.join(".env"))
        .or_else(|| exe_dir.as_ref().map(|ed| ed.join(".env")))
        .unwrap_or_else(|| cwd.join(".env"));
    let env_file = clean_windows_path(
        env_candidates
            .into_iter()
            .find(|p| p.is_file())
            .unwrap_or(env_fallback),
    );

    let default_root = clean_windows_path(if is_macos {
        home_dir
            .as_ref()
            .map(|h| h.join("EclipseDrive"))
            .or_else(|| exe_dir.as_ref().map(|ed| ed.join("EclipseData")))
            .unwrap_or_else(|| cwd.join("EclipseData"))
    } else {
        exe_dir
            .as_ref()
            .map(|ed| ed.join("EclipseData"))
            .unwrap_or_else(|| cwd.join("EclipseData"))
    });

    let mac_resources_dir = if is_macos {
        exe_dir.as_ref().map(|ed| {
            ed.parent()
                .map(|p| p.join("Resources"))
                .unwrap_or_else(|| ed.join("..").join("Resources"))
        })
    } else {
        None
    };

    let mut static_candidates = vec![cwd.join("static")];
    if let Some(ref ed) = exe_dir {
        static_candidates.push(ed.join("static"));
    }
    if let Some(ref res) = mac_resources_dir {
        static_candidates.push(res.join("static"));
    }
    if let Some(ref dev_root) = dev_repo_root {
        static_candidates.push(dev_root.join("static"));
    }
    static_candidates.push(cwd.join("..").join("static"));
    static_candidates.push(cwd.join("..").join("..").join("static"));
    let static_fallback = exe_dir
        .as_ref()
        .map(|ed| ed.join("static"))
        .unwrap_or_else(|| cwd.join("static"));
    let static_dir = clean_windows_path(resolve_existing_dir(&static_candidates, static_fallback));

    let mut templates_candidates = vec![cwd.join("templates")];
    if let Some(ref ed) = exe_dir {
        templates_candidates.push(ed.join("templates"));
    }
    if let Some(ref res) = mac_resources_dir {
        templates_candidates.push(res.join("templates"));
    }
    if let Some(ref dev_root) = dev_repo_root {
        templates_candidates.push(dev_root.join("templates"));
    }
    templates_candidates.push(cwd.join("..").join("templates"));
    templates_candidates.push(cwd.join("..").join("..").join("templates"));
    let templates_fallback = exe_dir
        .as_ref()
        .map(|ed| ed.join("templates"))
        .unwrap_or_else(|| cwd.join("templates"));
    let templates_dir =
        clean_windows_path(resolve_existing_dir(&templates_candidates, templates_fallback));

    ResolvedDefaults {
        env_file,
        app_support_dir: app_support_dir.map(clean_windows_path),
        default_root,
        static_dir,
        templates_dir,
    }
}

impl AppConfig {
    pub fn load(
        env_override: Option<PathBuf>,
        root_override: Option<PathBuf>,
        port_override: Option<u16>,
        static_override: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let cwd = clean_windows_path(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| clean_windows_path(d.to_path_buf())));
        let home_dir = current_home_dir().map(clean_windows_path);
        let resolved = resolve_installed_paths(
            &cwd,
            exe_dir.as_deref(),
            home_dir.as_deref(),
            cfg!(target_os = "macos"),
        );

        if env_override.is_none() {
            if let Some(ref app_support) = resolved.app_support_dir {
                if !app_support.exists() {
                    fs::create_dir_all(app_support)?;
                }
            }
        }

        let env_file = clean_windows_path(env_override.unwrap_or(resolved.env_file));

        let env_map = read_env_file(&env_file);
        let env_get = |key: &str| -> Option<String> {
            env_map
                .get(key)
                .cloned()
                .or_else(|| std::env::var(key).ok())
        };

        let raw_root = clean_windows_path(root_override.unwrap_or_else(|| {
            let from_cfg = first_non_empty(&[env_get("ECLIPSE_ROOT"), env_get("LUMINA_ROOT")]);
            match from_cfg {
                Some(p) => PathBuf::from(p),
                None => resolved.default_root,
            }
        }));

        if !raw_root.exists() {
            fs::create_dir_all(&raw_root)?;
        }
        let root_dir = clean_windows_path(fs::canonicalize(&raw_root).unwrap_or(raw_root));

        let system_dir = root_dir.join(".eclipse_system");
        let thumbs_dir = system_dir.join("thumbs");
        let trash_dir = system_dir.join("trash");
        let chunks_dir = system_dir.join("upload_chunks");
        for d in [&system_dir, &thumbs_dir, &trash_dir] {
            let _ = fs::create_dir_all(d);
        }
        let db_path = system_dir.join("eclipse.db");

        let static_dir = clean_windows_path(static_override.unwrap_or(resolved.static_dir));
        let templates_dir = clean_windows_path(resolved.templates_dir);

        let admin_password = first_non_empty(&[
            env_get("ECLIPSE_PASSWORD"),
            env_get("LUMINA_PASSWORD"),
        ])
        .unwrap_or_else(|| "123456".to_string());

        let secret_key = first_non_empty(&[
            env_get("ECLIPSE_SECRET"),
            env_get("LUMINA_SECRET"),
        ])
        .unwrap_or_else(|| {
            let mut bytes = [0u8; 24];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
            let generated = hex::encode(bytes);
            let mut updates = HashMap::new();
            updates.insert("ECLIPSE_SECRET".to_string(), generated.clone());
            let _ = save_env_values(&env_file, &updates);
            generated
        });

        let server_port = port_override.unwrap_or_else(|| {
            env_get("SERVER_PORT")
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(8000)
        });

        let read_only_mode = matches!(
            env_get("READ_ONLY_MODE")
                .as_deref()
                .map(|s| s.to_ascii_lowercase())
                .as_deref(),
            Some("1" | "true" | "yes" | "on")
        );

        let app_lang = env_get("APP_LANG")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "vi".to_string());

        let app_theme = env_get("APP_THEME")
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "eclipse".to_string());

        Ok(Self {
            app_version: APP_VERSION.to_string(),
            env_file,
            root_dir,
            system_dir,
            db_path,
            thumbs_dir,
            trash_dir,
            chunks_dir,
            static_dir,
            templates_dir,
            admin_password,
            secret_key,
            server_port,
            read_only_mode,
            app_lang,
            app_theme,
        })
    }

    /// Switches the media library root directory and initializes `.eclipse_system` subdirectories.
    pub fn update_root(&mut self, new_root: PathBuf) -> Result<(), ConfigError> {
        if !new_root.exists() {
            fs::create_dir_all(&new_root)?;
        }
        let canon_root = clean_windows_path(fs::canonicalize(&new_root).unwrap_or(new_root));
        let system_dir = canon_root.join(".eclipse_system");
        let thumbs_dir = system_dir.join("thumbs");
        let trash_dir = system_dir.join("trash");
        let chunks_dir = system_dir.join("upload_chunks");
        for d in [&system_dir, &thumbs_dir, &trash_dir] {
            fs::create_dir_all(d)?;
        }
        self.db_path = system_dir.join("eclipse.db");
        self.root_dir = canon_root;
        self.system_dir = system_dir;
        self.thumbs_dir = thumbs_dir;
        self.trash_dir = trash_dir;
        self.chunks_dir = chunks_dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_env_and_resolve_legacy_keys() {
        let tmp = std::env::temp_dir().join(format!("eclipse_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let media_dir = tmp.join("media");
        fs::create_dir_all(&media_dir).unwrap();
        let env_path = tmp.join(".env");
        fs::write(
            &env_path,
            format!(
                "# comment\nLUMINA_ROOT=\"{}\"\nECLIPSE_PASSWORD='secret99'\nSERVER_PORT=8123\nREAD_ONLY_MODE=1\nAPP_LANG=en\n",
                media_dir.display()
            ),
        )
        .unwrap();

        let parsed = read_env_file(&env_path);
        assert_eq!(parsed.get("ECLIPSE_PASSWORD").unwrap(), "secret99");

        let cfg = AppConfig::load(Some(env_path), None, None, None).unwrap();
        assert_eq!(cfg.server_port, 8123);
        assert_eq!(cfg.admin_password, "secret99");
        assert!(cfg.read_only_mode);
        assert_eq!(cfg.app_lang, "en");
        assert!(cfg.db_path.ends_with("eclipse.db"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_media_type_classification() {
        assert_eq!(get_media_type_by_name("folder", true), "dir");
        assert_eq!(get_media_type_by_name("photo.HEIC", false), "image");
        assert_eq!(get_media_type_by_name("clip.MP4", false), "video");
        assert_eq!(get_media_type_by_name("song.flac", false), "audio");
        assert_eq!(get_media_type_by_name("notes.pdf", false), "file");
    }

    #[test]
    fn test_sanitize_filename_and_mime() {
        assert_eq!(sanitize_filename("  photo:01?.jpg  ").unwrap(), "photo_01_.jpg");
        assert_eq!(sanitize_filename("a/b\\c\0.png").unwrap(), "abc.png");
        assert!(sanitize_filename("   ...  ").is_err());
        assert!(sanitize_filename("CON").is_err());
        assert!(sanitize_filename("lpt1.txt").is_err());
        assert_eq!(sanitize_filename("concert.txt").unwrap(), "concert.txt");

        assert_eq!(get_clean_mime(Path::new("img.JFIF")), "image/jpeg");
        assert_eq!(get_clean_mime(Path::new("clip.mov")), "video/quicktime");
        assert_eq!(get_clean_mime(Path::new("doc.md")), "text/markdown; charset=utf-8");
        assert_eq!(get_clean_mime(Path::new("data.bin")), "application/octet-stream");
    }

    #[test]
    fn test_save_env_values_and_update_root() {
        let tmp = std::env::temp_dir().join(format!("eclipse_env_save_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let env_path = tmp.join(".env");
        fs::write(&env_path, "# Eclipse Config\nLUMINA_PASSWORD=oldpass\nSERVER_PORT=8000\n").unwrap();

        let mut updates = HashMap::new();
        updates.insert("SERVER_PORT".to_string(), "9090".to_string());
        updates.insert("ECLIPSE_ROOT".to_string(), "D:\\My Photos\\Album".to_string());
        updates.insert("LUMINA_PASSWORD".to_string(), "newpass".to_string());
        save_env_values(&env_path, &updates).unwrap();

        let content = fs::read_to_string(&env_path).unwrap();
        assert!(content.contains("# Eclipse Config"));
        assert!(!content.contains("LUMINA_PASSWORD"));
        assert!(content.contains("ECLIPSE_ROOT=\"D:\\My Photos\\Album\""));

        let parsed = read_env_file(&env_path);
        assert_eq!(parsed.get("SERVER_PORT").unwrap(), "9090");
        assert_eq!(parsed.get("ECLIPSE_ROOT").unwrap(), "D:\\My Photos\\Album");
        assert_eq!(parsed.get("ECLIPSE_PASSWORD").unwrap(), "newpass");

        let mut cfg = AppConfig::load(Some(env_path), Some(tmp.join("root1")), None, None).unwrap();
        let root2 = tmp.join("root2");
        cfg.update_root(root2.clone()).unwrap();
        assert!(cfg.system_dir.exists());
        assert!(cfg.thumbs_dir.exists());
        assert!(cfg.trash_dir.exists());
        assert!(cfg.db_path.ends_with("eclipse.db"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_domain_helpers() {
        let tmp = std::env::temp_dir().join(format!("eclipse_dom_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let env_path = tmp.join(".env");
        fs::write(
            &env_path,
            "TUNNEL_MODE=custom\nCUSTOM_DOMAIN=admin.example.com\nUSE_ANON_SHARE_TUNNEL=1\nANONYMOUS_SHARE_DOMAIN=https://rand-abc.trycloudflare.com\n",
        )
        .unwrap();

        assert_eq!(
            get_active_admin_domain(&env_path, 8000, "http://127.0.0.1:8000", ""),
            "https://admin.example.com"
        );
        assert_eq!(
            get_active_share_domain(&env_path, 8000, "http://127.0.0.1:8000", "", ""),
            "https://rand-abc.trycloudflare.com"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_clean_windows_path() {
        assert_eq!(
            clean_windows_path(PathBuf::from(r"\\?\F:\1")),
            PathBuf::from(r"F:\1")
        );
        assert_eq!(
            clean_windows_path(PathBuf::from(r"\\?\UNC\nas\media")),
            PathBuf::from(r"\\nas\media")
        );
        assert_eq!(
            clean_windows_path(PathBuf::from(r"F:\Media\Library")),
            PathBuf::from(r"F:\Media\Library")
        );
    }

    #[test]
    fn test_resolve_installed_paths_windows_installed_default() {
        let base = std::env::temp_dir().join(format!("eclipse_paths_win_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cwd = base.join("launch_cwd");
        let exe_dir = base.join("ProgramFiles").join("EclipseMediaServer");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(exe_dir.join("static")).unwrap();
        fs::create_dir_all(exe_dir.join("templates")).unwrap();

        let resolved = resolve_installed_paths(&cwd, Some(&exe_dir), None, false);
        assert_eq!(resolved.app_support_dir, None);
        assert_eq!(resolved.env_file, clean_windows_path(exe_dir.join(".env")));
        assert_eq!(
            resolved.default_root,
            clean_windows_path(exe_dir.join("EclipseData"))
        );
        assert_eq!(
            resolved.static_dir,
            clean_windows_path(exe_dir.join("static"))
        );
        assert_eq!(
            resolved.templates_dir,
            clean_windows_path(exe_dir.join("templates"))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_resolve_installed_paths_windows_dev_cwd_env() {
        let base = std::env::temp_dir().join(format!("eclipse_paths_dev_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cwd = base.join("repo");
        let exe_dir = cwd.join("target").join("debug");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(cwd.join("static")).unwrap();
        fs::create_dir_all(cwd.join("templates")).unwrap();
        fs::write(cwd.join(".env"), "SERVER_PORT=8000\n").unwrap();

        let resolved = resolve_installed_paths(&cwd, Some(&exe_dir), None, false);
        assert_eq!(resolved.env_file, clean_windows_path(cwd.join(".env")));
        assert_eq!(
            resolved.default_root,
            clean_windows_path(exe_dir.join("EclipseData"))
        );
        assert_eq!(resolved.static_dir, clean_windows_path(cwd.join("static")));
        assert_eq!(
            resolved.templates_dir,
            clean_windows_path(cwd.join("templates"))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_resolve_installed_paths_macos_app_bundle() {
        let base = std::env::temp_dir().join(format!("eclipse_paths_mac_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cwd = base.join("root_cwd");
        let home = base.join("Users").join("alice");
        let app_contents = base
            .join("Applications")
            .join("EclipseMediaServer.app")
            .join("Contents");
        let exe_dir = app_contents.join("MacOS");
        let resources_dir = app_contents.join("Resources");

        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(resources_dir.join("static")).unwrap();
        fs::create_dir_all(resources_dir.join("templates")).unwrap();

        let expected_support = home
            .join("Library")
            .join("Application Support")
            .join("EclipseDrive");
        let resolved = resolve_installed_paths(&cwd, Some(&exe_dir), Some(&home), true);

        assert_eq!(
            resolved.app_support_dir,
            Some(clean_windows_path(expected_support.clone()))
        );
        assert_eq!(
            resolved.env_file,
            clean_windows_path(expected_support.join(".env"))
        );
        assert_eq!(
            resolved.default_root,
            clean_windows_path(home.join("EclipseDrive"))
        );
        assert_eq!(
            resolved.static_dir,
            clean_windows_path(resources_dir.join("static"))
        );
        assert_eq!(
            resolved.templates_dir,
            clean_windows_path(resources_dir.join("templates"))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_resolve_installed_paths_windows_target_release_exe() {
        let base = std::env::temp_dir().join(format!("eclipse_paths_rel_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let exe_dir = repo.join("target").join("release");
        let other_cwd = base.join("other_cwd");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&other_cwd).unwrap();
        fs::create_dir_all(repo.join("static")).unwrap();
        fs::create_dir_all(repo.join("templates")).unwrap();
        fs::write(repo.join(".env"), "SERVER_PORT=8000\n").unwrap();

        // Simulate launching target\release\eclipse-desktop.exe with cwd = target\release
        let from_exe_cwd = resolve_installed_paths(&exe_dir, Some(&exe_dir), None, false);
        assert_eq!(from_exe_cwd.env_file, clean_windows_path(repo.join(".env")));
        assert_eq!(
            from_exe_cwd.static_dir,
            clean_windows_path(repo.join("static"))
        );
        assert_eq!(
            from_exe_cwd.templates_dir,
            clean_windows_path(repo.join("templates"))
        );

        // Simulate launching target\release\eclipse-desktop.exe from an unrelated cwd
        let from_other_cwd = resolve_installed_paths(&other_cwd, Some(&exe_dir), None, false);
        assert_eq!(from_other_cwd.env_file, clean_windows_path(repo.join(".env")));
        assert_eq!(
            from_other_cwd.static_dir,
            clean_windows_path(repo.join("static"))
        );
        assert_eq!(
            from_other_cwd.templates_dir,
            clean_windows_path(repo.join("templates"))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_firebase_share_gateway_domain_precedence() {
        let base = std::env::temp_dir().join(format!(
            "eclipse_cfg_fb_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let env_path = base.join(".env");

        fs::write(
            &env_path,
            "TUNNEL_MODE=custom\nCUSTOM_DOMAIN=admin.example.com\nFIREBASE_SHARE_GATEWAY_URL=https://img-box-9041.web.app/\n",
        )
        .unwrap();

        assert_eq!(
            get_firebase_share_gateway_url(&env_path),
            "https://img-box-9041.web.app"
        );
        assert_eq!(
            get_active_share_domain(
                &env_path,
                8443,
                "http://127.0.0.1:8443",
                "https://live.trycloudflare.com",
                "https://live.trycloudflare.com"
            ),
            "https://img-box-9041.web.app"
        );
        // Admin domain must stay strictly isolated from Firebase share gateway
        assert_eq!(
            get_active_admin_domain(
                &env_path,
                8443,
                "http://127.0.0.1:8443",
                "https://live.trycloudflare.com"
            ),
            "https://admin.example.com"
        );

        // Cloudflare mode still uses Firebase share gateway for shares, trycloudflare for admin
        fs::write(
            &env_path,
            "TUNNEL_MODE=cloudflare\nFIREBASE_SHARE_GATEWAY_URL=https://img-box-9041.web.app\n",
        )
        .unwrap();
        assert_eq!(
            get_active_share_domain(
                &env_path,
                8443,
                "http://127.0.0.1:8443",
                "https://live.trycloudflare.com",
                "https://live.trycloudflare.com"
            ),
            "https://img-box-9041.web.app"
        );
        assert_eq!(
            get_active_admin_domain(
                &env_path,
                8443,
                "http://127.0.0.1:8443",
                "https://live.trycloudflare.com"
            ),
            "https://live.trycloudflare.com"
        );

        // LAN mode ignores Firebase gateway and returns LAN/loopback URL
        fs::write(
            &env_path,
            "TUNNEL_MODE=lan\nFIREBASE_SHARE_GATEWAY_URL=https://img-box-9041.web.app\n",
        )
        .unwrap();
        let lan_share = get_active_share_domain(
            &env_path,
            8443,
            "http://127.0.0.1:8443",
            "https://live.trycloudflare.com",
            "https://live.trycloudflare.com",
        );
        assert!(lan_share.starts_with("http://") && lan_share.ends_with(":8443"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_app_config_persists_generated_secret_across_loads() {
        let base = std::env::temp_dir().join(format!(
            "eclipse_secret_persist_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("media");
        let static_dir = base.join("static");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&static_dir).unwrap();
        let env_path = base.join(".env");
        fs::write(&env_path, format!("ECLIPSE_ROOT={}\n", root.display())).unwrap();

        let cfg1 = AppConfig::load(Some(env_path.clone()), None, Some(0), Some(static_dir.clone())).unwrap();
        assert!(!cfg1.secret_key.is_empty());

        let cfg2 = AppConfig::load(Some(env_path), None, Some(0), Some(static_dir)).unwrap();
        assert_eq!(cfg1.secret_key, cfg2.secret_key);

        let _ = fs::remove_dir_all(&base);
    }
}
