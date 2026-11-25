use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use eclipse_core::config::{get_lan_ip_address, read_env_file};
use eclipse_core::db::{set_setting, DbPool};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tracing::{info, warn};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn binary_filename(base: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        format!("{base}.exe")
    }
    #[cfg(not(target_os = "windows"))]
    {
        base.to_string()
    }
}

fn find_binary_in_locations(app_dir: &Path, name: &str) -> Option<PathBuf> {
    let bin_name = binary_filename(name);
    let mut candidates = vec![
        app_dir.join(&bin_name),
        app_dir.join("bin").join(&bin_name),
    ];

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join(&bin_name));
            candidates.push(exe_dir.join("bin").join(&bin_name));
        }
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin").join(&bin_name));
        candidates.push(PathBuf::from("/usr/local/bin").join(&bin_name));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        candidates.push(PathBuf::from("/usr/local/bin").join(&bin_name));
        candidates.push(PathBuf::from("/usr/bin").join(&bin_name));
    }

    for cand in candidates {
        if cand.is_file() {
            return Some(cand);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(&bin_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    None
}

/// Locates `cloudflared` (or `cloudflared.exe` on Windows) in `app_dir`, executable dir, or `PATH`.
pub fn find_cloudflared_binary(app_dir: &Path) -> Option<PathBuf> {
    find_binary_in_locations(app_dir, "cloudflared")
}

/// Locates `ngrok` (or `ngrok.exe` on Windows) in `app_dir`, executable dir, or `PATH`.
pub fn find_ngrok_binary(app_dir: &Path) -> Option<PathBuf> {
    find_binary_in_locations(app_dir, "ngrok")
}

/// Extracts the first `https://[a-zA-Z0-9-]+\.trycloudflare\.com` URL from a tunnel log line.
pub fn extract_trycloudflare_url(line: &str) -> Option<String> {
    const PREFIX: &str = "https://";
    const SUFFIX: &str = ".trycloudflare.com";

    let mut search_from = 0;
    while let Some(rel_idx) = line[search_from..].find(PREFIX) {
        let start = search_from + rel_idx;
        let host_start = start + PREFIX.len();
        let rest = &line[host_start..];

        let sub_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();

        if sub_len > 0 {
            let after_sub = &rest[sub_len..];
            if after_sub.starts_with(SUFFIX) {
                let after_suffix = &after_sub[SUFFIX.len()..];
                let boundary_ok = match after_suffix.as_bytes().first().copied() {
                    None => true,
                    Some(b) => !b.is_ascii_alphanumeric() && b != b'-' && b != b'.',
                };
                if boundary_ok {
                    let sub = &rest[..sub_len];
                    return Some(format!("{PREFIX}{sub}{SUFFIX}"));
                }
            }
        }

        search_from = host_start;
    }

    None
}

fn configure_hidden_command(cmd: &mut Command) {
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.kill_on_drop(true);
}

fn normalize_domain_url(raw: &str) -> String {
    let val = raw.trim().trim_end_matches('/');
    if val.is_empty() {
        return String::new();
    }
    if val.starts_with("http://") || val.starts_with("https://") {
        val.to_string()
    } else {
        format!("https://{val}")
    }
}

fn persist_runtime_domains(
    db: &DbPool,
    share_domain: Option<&str>,
    admin_domain: Option<&str>,
) {
    let _ = db.with_conn(|conn| {
        if let Some(share) = share_domain {
            set_setting(conn, "runtime_share_domain", share)?;
        }
        if let Some(admin) = admin_domain {
            set_setting(conn, "runtime_admin_domain", admin)?;
        }
        Ok(())
    });
}

fn spawn_cloudflared_log_scanner<R>(
    stream: R,
    db: Arc<DbPool>,
    live_url: Arc<RwLock<Option<String>>>,
    is_secondary_share: bool,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(url) = extract_trycloudflare_url(&line) {
                let already_set = live_url
                    .read()
                    .map(|g| g.as_deref() == Some(url.as_str()))
                    .unwrap_or(false);
                if !already_set {
                    if is_secondary_share {
                        info!("Cloudflare anonymous share tunnel ready: {url}");
                        persist_runtime_domains(&db, Some(&url), None);
                    } else {
                        info!("Cloudflare Quick Tunnel ready: {url}");
                        if let Ok(mut guard) = live_url.write() {
                            *guard = Some(url.clone());
                        }
                        persist_runtime_domains(&db, Some(&url), Some(&url));
                    }
                }
            }
        }
    })
}

pub struct TunnelSupervisor {
    children: Arc<Mutex<Vec<Child>>>,
    tasks: Vec<JoinHandle<()>>,
    live_url: Arc<RwLock<Option<String>>>,
}

impl Default for TunnelSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelSupervisor {
    pub fn new() -> Self {
        Self {
            children: Arc::new(Mutex::new(Vec::new())),
            tasks: Vec::new(),
            live_url: Arc::new(RwLock::new(None)),
        }
    }

    pub fn live_url(&self) -> Option<String> {
        self.live_url
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn push_child(&self, child: Child) {
        let mut guard = self.children.lock().unwrap_or_else(|p| p.into_inner());
        guard.push(child);
    }

    /// Starts the configured tunnel (`cloudflare`, `ngrok`, `custom`, or `lan`) in the background.
    pub async fn start(&mut self, app_dir: &Path, env_path: &Path, port: u16, db: Arc<DbPool>) {
        self.stop().await;

        let cfg = read_env_file(env_path);
        let mode = cfg
            .get("TUNNEL_MODE")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "cloudflare".to_string());
        let use_anon_share = cfg
            .get("USE_ANON_SHARE_TUNNEL")
            .map(|s| s.trim() != "0")
            .unwrap_or(true);

        match mode.as_str() {
            "lan" => {
                let lan = format!("http://{}:{port}", get_lan_ip_address());
                if let Ok(mut guard) = self.live_url.write() {
                    *guard = Some(lan.clone());
                }
                persist_runtime_domains(&db, Some(&lan), Some(&lan));
                info!("Tunnel mode set to LAN: {lan}");
            }
            "custom" => {
                let custom = normalize_domain_url(
                    cfg.get("CUSTOM_DOMAIN").map(String::as_str).unwrap_or(""),
                );
                let admin = if custom.is_empty() {
                    format!("http://{}:{port}", get_lan_ip_address())
                } else {
                    custom
                };
                if let Ok(mut guard) = self.live_url.write() {
                    *guard = Some(admin.clone());
                }
                if use_anon_share {
                    persist_runtime_domains(&db, None, Some(&admin));
                    self.spawn_cloudflared(app_dir, port, db, true);
                } else {
                    persist_runtime_domains(&db, Some(&admin), Some(&admin));
                }
            }
            "ngrok" => {
                let token = cfg
                    .get("NGROK_TOKEN")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let domain = cfg
                    .get("NGROK_DOMAIN")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                self.spawn_ngrok(app_dir, port, db, &token, &domain, use_anon_share)
                    .await;
            }
            _ => {
                self.spawn_cloudflared(app_dir, port, db, false);
            }
        }
    }

    fn spawn_cloudflared(
        &mut self,
        app_dir: &Path,
        port: u16,
        db: Arc<DbPool>,
        is_secondary_share: bool,
    ) {
        let Some(bin) = find_cloudflared_binary(app_dir) else {
            warn!("cloudflared binary not found; skipping Cloudflare Quick Tunnel");
            return;
        };

        let mut cmd = Command::new(&bin);
        cmd.args(["tunnel", "--url", &format!("http://127.0.0.1:{port}")])
            .current_dir(app_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_hidden_command(&mut cmd);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to spawn cloudflared ({}): {e}", bin.display());
                return;
            }
        };

        info!(
            "Started cloudflared tunnel via {} (secondary_share={})",
            bin.display(),
            is_secondary_share
        );

        if let Some(stdout) = child.stdout.take() {
            self.tasks.push(spawn_cloudflared_log_scanner(
                stdout,
                db.clone(),
                self.live_url.clone(),
                is_secondary_share,
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            self.tasks.push(spawn_cloudflared_log_scanner(
                stderr,
                db,
                self.live_url.clone(),
                is_secondary_share,
            ));
        }

        self.push_child(child);
    }

    async fn spawn_ngrok(
        &mut self,
        app_dir: &Path,
        port: u16,
        db: Arc<DbPool>,
        token: &str,
        domain: &str,
        use_anon_share: bool,
    ) {
        let Some(bin) = find_ngrok_binary(app_dir) else {
            warn!("ngrok binary not found; falling back to Cloudflare Quick Tunnel");
            self.spawn_cloudflared(app_dir, port, db, false);
            return;
        };

        if !token.is_empty() {
            let mut auth_cmd = Command::new(&bin);
            auth_cmd
                .args(["config", "add-authtoken", token])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            configure_hidden_command(&mut auth_cmd);
            let _ = tokio::time::timeout(Duration::from_secs(5), auth_cmd.status()).await;
        }

        let mut cmd = Command::new(&bin);
        cmd.arg("http");
        if !domain.is_empty() {
            cmd.arg(format!("--domain={domain}"));
        }
        cmd.arg(port.to_string())
            .current_dir(app_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_hidden_command(&mut cmd);

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                warn!("Failed to spawn ngrok ({}): {e}", bin.display());
                return;
            }
        };
        self.push_child(child);
        info!("Started ngrok tunnel via {}", bin.display());

        if !domain.is_empty() {
            let admin = normalize_domain_url(domain);
            if let Ok(mut guard) = self.live_url.write() {
                *guard = Some(admin.clone());
            }
            if use_anon_share {
                persist_runtime_domains(&db, None, Some(&admin));
                self.spawn_cloudflared(app_dir, port, db, true);
            } else {
                persist_runtime_domains(&db, Some(&admin), Some(&admin));
            }
        } else {
            let live_ref = self.live_url.clone();
            let db_ref = db;
            let poll_task = tokio::spawn(async move {
                let Ok(client) = reqwest::Client::builder()
                    .timeout(Duration::from_secs(2))
                    .build()
                else {
                    return;
                };
                for _ in 0..15 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if let Ok(resp) = client.get("http://127.0.0.1:4040/api/tunnels").send().await {
                        if let Ok(json) = resp.json::<serde_json::Value>().await {
                            if let Some(tunnels) = json.get("tunnels").and_then(|v| v.as_array()) {
                                for t in tunnels {
                                    if let Some(pub_url) =
                                        t.get("public_url").and_then(|v| v.as_str())
                                    {
                                        if pub_url.starts_with("https://") {
                                            info!("Ngrok dynamic tunnel ready: {pub_url}");
                                            if let Ok(mut guard) = live_ref.write() {
                                                *guard = Some(pub_url.to_string());
                                            }
                                            persist_runtime_domains(
                                                &db_ref,
                                                Some(pub_url),
                                                Some(pub_url),
                                            );
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            });
            self.tasks.push(poll_task);
        }
    }

    /// Terminates all managed tunnel child processes and aborts background scanner tasks.
    pub async fn stop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }

        if let Ok(mut guard) = self.live_url.write() {
            *guard = None;
        }

        let mut children = {
            let mut guard = self.children.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *guard)
        };

        for mut child in children.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(3), child.kill()).await;
        }
    }
}

impl Drop for TunnelSupervisor {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Ok(mut guard) = self.children.lock() {
            for mut child in guard.drain(..) {
                let _ = child.start_kill();
                let _ = child.try_wait();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_trycloudflare_url_valid_and_noise() {
        let log_line = "2026-11-25T10:00:00Z INF |  https://amber-eclipse-42.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(log_line).as_deref(),
            Some("https://amber-eclipse-42.trycloudflare.com")
        );

        let ansi_line = "\x1b[32mYour quick Tunnel: https://a1-b2-c3.trycloudflare.com\x1b[0m";
        assert_eq!(
            extract_trycloudflare_url(ansi_line).as_deref(),
            Some("https://a1-b2-c3.trycloudflare.com")
        );

        let with_other_url =
            "Visit https://developers.cloudflare.com then https://fast-fox-9.trycloudflare.com/status";
        assert_eq!(
            extract_trycloudflare_url(with_other_url).as_deref(),
            Some("https://fast-fox-9.trycloudflare.com")
        );
    }

    #[test]
    fn test_extract_trycloudflare_url_invalid() {
        assert_eq!(extract_trycloudflare_url("http://foo.trycloudflare.com"), None);
        assert_eq!(extract_trycloudflare_url("https://.trycloudflare.com"), None);
        assert_eq!(extract_trycloudflare_url("https://trycloudflare.com"), None);
        assert_eq!(
            extract_trycloudflare_url("https://invalid_under.trycloudflare.com"),
            None
        );
        assert_eq!(
            extract_trycloudflare_url("https://sub.trycloudflare.com.evil.org"),
            None
        );
        assert_eq!(extract_trycloudflare_url("plain log message without url"), None);
    }

    #[test]
    fn test_find_tunnel_binaries_in_app_dir() {
        let tmp = std::env::temp_dir().join(format!("eclipse_bin_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let cf_path = tmp.join(binary_filename("cloudflared"));
        let ng_path = tmp.join(binary_filename("ngrok"));
        std::fs::write(&cf_path, b"stub").unwrap();
        std::fs::write(&ng_path, b"stub").unwrap();

        assert_eq!(find_cloudflared_binary(&tmp).as_deref(), Some(cf_path.as_path()));
        assert_eq!(find_ngrok_binary(&tmp).as_deref(), Some(ng_path.as_path()));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
