use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use eclipse_core::config::{
    clean_windows_path, get_lan_ip_address, read_env_file, save_env_values, AppConfig, APP_VERSION,
};
use eclipse_core::db::get_setting;
use eclipse_core::firebase_gateway::{
    deploy_gateway_to_firebase, is_valid_trycloudflare_origin, parse_service_account,
    sync_tunnel_url_to_firestore,
};
use eclipse_core::license::{activate_license_key, get_license_info};
use eclipse_core::updater::{check_for_updates, verify_file_sha256};
use eclipse_server::{build_router, AppState};
use serde::Serialize;
use serde_json::{json, Value};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::run_return::EventLoopExtRunReturn;
use tao::window::{Icon as WindowIcon, Window, WindowBuilder};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use tray_icon::menu::MenuEvent;
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconEvent};
use wry::{WebView, WebViewBuilder};

use crate::os_integration::{
    browse_folder_dialog, browse_json_file_dialog, copy_to_clipboard, disk_usage_stats,
    is_autostart_enabled, open_folder_in_explorer, open_lan_firewall, open_url_in_browser,
    set_autostart_enabled, trim_process_memory,
};
use crate::singleton::spawn_wake_signal_listener;
use crate::tray::{
    build_tray_icon, build_tray_menu, handle_tray_menu_event, load_icon_rgba, TrayConfig,
    TrayMenuAction, TrayMenuHandles,
};
use crate::tunnel::{FirebaseSyncStatus, TunnelSupervisor};

const WINDOW_TITLE: &str = "Eclipse Media Server — Control Center";
const FIREBASE_GATEWAY_S_HTML: &str =
    include_str!("../../../templates/firebase_gateway/s.html");
const FIREBASE_GATEWAY_404_HTML: &str =
    include_str!("../../../templates/firebase_gateway/404.html");
const BRIDGE_METHODS: &[&str] = &[
    "get_state",
    "start_server",
    "stop_server",
    "restart_server",
    "open_local_web",
    "open_public_web",
    "copy_public_url",
    "open_data_folder",
    "browse_folder",
    "pick_firebase_sa_json",
    "setup_firebase_gateway",
    "disable_firebase_gateway",
    "open_firewall",
    "create_desktop_shortcut",
    "toggle_readonly",
    "toggle_autostart",
    "set_language",
    "set_theme",
    "save_settings",
    "activate_license",
    "clear_logs",
    "minimize_window",
    "hide_to_tray",
    "quit_app",
    "check_update",
    "install_update",
];

#[derive(Debug)]
pub enum UserEvent {
    ShowWindow,
    HideToTray,
    MinimizeWindow,
    DragWindow,
    TrayMenu(MenuEvent),
    TrayClick,
    IpcCall {
        id: u64,
        method: String,
        args: Vec<Value>,
    },
    EvalJs(String),
    QuitApp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerStatus {
    Running,
    Starting,
    Stopped,
}

impl ServerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ServerStatus::Running => "running",
            ServerStatus::Starting => "starting",
            ServerStatus::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UiUpdateState {
    pub checking: bool,
    pub downloading: bool,
    pub progress: u8,
    pub progress_text: String,
    pub update_available: bool,
    pub latest_version: String,
    pub download_url: String,
    pub html_url: String,
    pub release_notes: String,
    pub sha256: String,
    pub error: String,
}

struct ServerHandles {
    status: ServerStatus,
    stop_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

pub struct DesktopController {
    pub app_state: AppState,
    pub app_dir: PathBuf,
    pub exe_path: PathBuf,
    pub no_tunnel: bool,
    pub rt_handle: Handle,
    pub proxy: EventLoopProxy<UserEvent>,
    pub window_open: Arc<AtomicBool>,
    pub log_cursor: Arc<AtomicUsize>,
    server: AsyncMutex<ServerHandles>,
    tunnel: AsyncMutex<TunnelSupervisor>,
    update_state: RwLock<UiUpdateState>,
}

impl DesktopController {
    fn read_cfg(&self) -> AppConfig {
        self.app_state
            .config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn current_status(&self) -> ServerStatus {
        self.server
            .try_lock()
            .map(|g| g.status)
            .unwrap_or(ServerStatus::Starting)
    }

    pub fn eval_js(&self, script: String) {
        if self.window_open.load(Ordering::Relaxed) {
            let _ = self.proxy.send_event(UserEvent::EvalJs(script));
        }
    }

    pub fn emit_event(&self, ev: &Value) {
        if !self.window_open.load(Ordering::Relaxed) {
            return;
        }
        if let Ok(json_str) = serde_json::to_string(ev) {
            let js = format!("if (window.__ccOnEvent) {{ window.__ccOnEvent({json_str}); }}");
            let _ = self.proxy.send_event(UserEvent::EvalJs(js));
        }
    }

    pub fn emit_toast(&self, message: &str, level: &str) {
        self.emit_event(&json!({
            "type": "toast",
            "message": message,
            "level": level,
        }));
    }

    pub async fn emit_state(&self) {
        let state_val = self.build_state_json().await;
        self.emit_event(&json!({
            "type": "state",
            "data": state_val,
        }));
    }

    fn emit_buffered_logs_from(&self, start_idx: usize) {
        let lines: Vec<String> = {
            let guard = self
                .app_state
                .logs
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let len = guard.len();
            let clamped = start_idx.min(len);
            let collected: Vec<String> = guard.iter().skip(clamped).cloned().collect();
            self.log_cursor.store(len, Ordering::Relaxed);
            collected
        };
        if !lines.is_empty() {
            self.emit_event(&json!({
                "type": "logs",
                "lines": lines,
            }));
        }
    }

    async fn resolve_public_url(&self, cfg: &AppConfig, running: bool) -> String {
        if !running {
            return String::new();
        }
        let env_map = read_env_file(&cfg.env_file);
        let mode = env_map
            .get("TUNNEL_MODE")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "cloudflare".to_string());

        let live = {
            let t = self.tunnel.lock().await;
            t.live_url()
        };

        let (rt_share, rt_admin, rt_public) = self
            .app_state
            .db
            .with_conn(|conn| {
                Ok((
                    get_setting(conn, "runtime_share_domain", ""),
                    get_setting(conn, "runtime_admin_domain", ""),
                    get_setting(conn, "runtime_public_domain", ""),
                ))
            })
            .unwrap_or_default();

        match mode.as_str() {
            "lan" => format!("http://{}:{}", get_lan_ip_address(), cfg.server_port),
            "custom" => {
                let raw = env_map
                    .get("CUSTOM_DOMAIN")
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .unwrap_or_default();
                if !raw.is_empty() {
                    normalize_http_url(&raw)
                } else if let Some(u) = live {
                    u
                } else {
                    rt_admin
                }
            }
            "ngrok" => {
                let raw = env_map
                    .get("NGROK_DOMAIN")
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .unwrap_or_default();
                if !raw.is_empty() {
                    normalize_http_url(&raw)
                } else if let Some(u) = live {
                    u
                } else if rt_admin.contains("ngrok") {
                    rt_admin
                } else {
                    String::new()
                }
            }
            _ => {
                if let Some(u) = live {
                    if u.starts_with("https://") {
                        return u;
                    }
                }
                for cand in [rt_share, rt_public, rt_admin] {
                    if cand.starts_with("https://") && cand.contains("trycloudflare.com") {
                        return cand;
                    }
                }
                String::new()
            }
        }
    }

    pub async fn build_state_json(&self) -> Value {
        let cfg = self.read_cfg();
        let status = {
            let g = self.server.lock().await;
            g.status
        };
        let running = status == ServerStatus::Running;
        let port = cfg.server_port;
        let local_url = format!("http://127.0.0.1:{port}");
        let lan_url = format!("http://{}:{port}", get_lan_ip_address());
        let public_url = self.resolve_public_url(&cfg, running).await;
        let disk = disk_usage_stats(&cfg.root_dir);

        let env_map = read_env_file(&cfg.env_file);
        let lang = env_map
            .get("APP_LANG")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.app_lang.clone());
        let raw_theme = env_map
            .get("APP_THEME")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cfg.app_theme.clone());
        let theme = if raw_theme == "light" {
            "light".to_string()
        } else {
            "dark".to_string()
        };

        let is_dev = is_dev_unrestricted(&cfg);
        let license = self
            .app_state
            .db
            .with_conn(|conn| Ok(get_license_info(&cfg.env_file, Some(conn), is_dev)))
            .unwrap_or_else(|_| get_license_info(&cfg.env_file, None, is_dev));

        let update = self
            .update_state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        let os_platform = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };

        let root_str = clean_windows_path(cfg.root_dir.clone())
            .to_string_lossy()
            .into_owned();
        let env_root_str = env_map
            .get("ECLIPSE_ROOT")
            .map(|s| {
                clean_windows_path(PathBuf::from(s))
                    .to_string_lossy()
                    .into_owned()
            })
            .unwrap_or_else(|| root_str.clone());
        let fb_gateway_url = env_map
            .get("FIREBASE_SHARE_GATEWAY_URL")
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("https://"))
            .unwrap_or_default();
        let fb_sa_path = env_map
            .get("FIREBASE_SA_PATH")
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty() && p.is_file())
            .or_else(|| {
                let def = cfg.system_dir.join("firebase-sa.json");
                def.is_file().then_some(def)
            });
        let fb_project_id = fb_sa_path
            .as_ref()
            .and_then(|p| parse_service_account(p).ok())
            .map(|sa| sa.project_id)
            .unwrap_or_default();
        let fb_sync = {
            let t = self.tunnel.lock().await;
            t.firebase_status()
        };

        let env_cfg = json!({
            "ECLIPSE_ROOT": env_root_str,
            "ECLIPSE_PASSWORD": env_map.get("ECLIPSE_PASSWORD").cloned().unwrap_or_else(|| cfg.admin_password.clone()),
            "TUNNEL_MODE": env_map.get("TUNNEL_MODE").cloned().unwrap_or_else(|| "cloudflare".to_string()),
            "CUSTOM_DOMAIN": env_map.get("CUSTOM_DOMAIN").cloned().unwrap_or_default(),
            "NGROK_TOKEN": env_map.get("NGROK_TOKEN").cloned().unwrap_or_default(),
            "NGROK_DOMAIN": env_map.get("NGROK_DOMAIN").cloned().unwrap_or_default(),
            "USE_ANON_SHARE_TUNNEL": env_map.get("USE_ANON_SHARE_TUNNEL").cloned().unwrap_or_else(|| "1".to_string()),
            "FIREBASE_SHARE_GATEWAY_URL": fb_gateway_url,
            "FIREBASE_SA_CONFIGURED": fb_sa_path.is_some(),
        });

        let is_first_run = !cfg.env_file.is_file();

        json!({
            "server_status": status.as_str(),
            "port": port,
            "local_url": local_url,
            "lan_url": lan_url,
            "public_url": public_url,
            "root_path": root_str,
            "disk": disk,
            "readonly": cfg.read_only_mode,
            "autostart": is_autostart_enabled(),
            "lang": lang,
            "theme": theme,
            "os_platform": os_platform,
            "version": cfg.app_version,
            "app_version": cfg.app_version,
            "is_pro": license.is_pro,
            "hwid": license.hwid,
            "is_first_run": is_first_run,
            "env_config": env_cfg,
            "firebase_gateway": {
                "enabled": !fb_gateway_url.is_empty(),
                "gateway_url": fb_gateway_url,
                "sa_configured": fb_sa_path.is_some(),
                "project_id": fb_project_id,
                "last_synced_url": fb_sync.last_synced_url,
                "last_sync_ok": fb_sync.last_sync_ok,
                "last_error": fb_sync.last_error,
            },
            "update": update,
        })
    }

    pub async fn start_with_listener(&self, listener: TcpListener) {
        let port = self.read_cfg().server_port;
        let env_file = self.read_cfg().env_file;

        {
            let mut srv = self.server.lock().await;
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let router = build_router(self.app_state.clone());
            let handle = tokio::spawn(async move {
                let res = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    while !*stop_rx.borrow() {
                        if stop_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
                if let Err(e) = res {
                    error!("Axum server stopped with error: {e}");
                }
            });
            srv.stop_tx = Some(stop_tx);
            srv.task = Some(handle);
            srv.status = ServerStatus::Running;
        }

        self.app_state
            .push_log(&format!("🚀 Máy chủ Eclipse Media Server đang chạy trên port {port}"));

        if !self.no_tunnel {
            let mut tun = self.tunnel.lock().await;
            tun.start(&self.app_dir, &env_file, port, self.app_state.db.clone())
                .await;
        }

        self.emit_state().await;
    }

    pub async fn start_server(&self) -> Result<(), String> {
        {
            let srv = self.server.lock().await;
            if srv.status == ServerStatus::Running {
                return Ok(());
            }
        }

        {
            let mut srv = self.server.lock().await;
            srv.status = ServerStatus::Starting;
        }
        self.emit_state().await;

        let port = self.read_cfg().server_port;
        let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("Không thể bind cổng {port}: {e}"))?;

        self.start_with_listener(listener).await;
        Ok(())
    }

    pub async fn stop_server(&self) {
        let (stop_tx, task) = {
            let mut srv = self.server.lock().await;
            srv.status = ServerStatus::Stopped;
            (srv.stop_tx.take(), srv.task.take())
        };

        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        if let Some(handle) = task {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }

        {
            let mut tun = self.tunnel.lock().await;
            tun.stop().await;
        }

        self.app_state
            .push_log("🛑 Đã tạm dừng Eclipse Media Server.");
        self.emit_state().await;
    }

    pub async fn restart_server(&self) -> Result<(), String> {
        self.stop_server().await;
        self.start_server().await
    }

    pub async fn run_check_update(&self, open_browser_if_headless_update: bool) -> Value {
        {
            let mut upd = self.update_state.write().unwrap_or_else(|p| p.into_inner());
            upd.checking = true;
            upd.error.clear();
        }
        self.emit_state().await;

        let info = check_for_updates(None, None).await;
        {
            let mut upd = self.update_state.write().unwrap_or_else(|p| p.into_inner());
            upd.checking = false;
            upd.update_available = info.update_available;
            upd.latest_version = info.latest_version.clone();
            upd.download_url = info.download_url.clone();
            upd.html_url = info.html_url.clone();
            upd.release_notes = info.release_notes.clone();
            upd.sha256 = info.sha256.clone();
            upd.error = info.error.clone();
        }

        if !info.error.is_empty() {
            self.app_state
                .push_log(&format!("⚠️ Kiểm tra cập nhật lỗi: {}", info.error));
            self.emit_toast(&format!("Không thể kiểm tra cập nhật: {}", info.error), "error");
        } else if info.update_available {
            self.app_state.push_log(&format!(
                "⬆️ Có phiên bản mới v{} (hiện tại v{})",
                info.latest_version, info.current_version
            ));
            self.emit_toast(
                &format!("Có bản cập nhật mới v{}! Bấm vào pill để cài đặt.", info.latest_version),
                "info",
            );
            if open_browser_if_headless_update && !self.window_open.load(Ordering::Relaxed) {
                let _ = open_url_in_browser(&info.html_url);
            }
        } else {
            self.app_state.push_log(&format!(
                "✅ Eclipse Media Server đang ở phiên bản mới nhất (v{})",
                info.current_version
            ));
            self.emit_toast(
                &format!("Bạn đang dùng phiên bản mới nhất v{}", info.current_version),
                "success",
            );
        }

        self.emit_state().await;
        serde_json::to_value(info).unwrap_or_else(|_| json!({}))
    }

    pub async fn run_install_update(&self) -> Value {
        let (dl_url, expected_sha, asset_name, html_url) = {
            let upd = self.update_state.read().unwrap_or_else(|p| p.into_inner());
            (
                upd.download_url.clone(),
                upd.sha256.clone(),
                upd.latest_version.clone(),
                upd.html_url.clone(),
            )
        };

        let (dl_url, expected_sha, html_url, asset_file_name) = if dl_url.is_empty() {
            let info = check_for_updates(None, None).await;
            (info.download_url, info.sha256, info.html_url, info.asset_name)
        } else {
            let fname = dl_url
                .split('?')
                .next()
                .and_then(|u| u.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("eclipse_update.bin")
                .to_string();
            (dl_url, expected_sha, html_url, fname)
        };

        if dl_url.is_empty() {
            let fallback_url = if html_url.is_empty() {
                "https://github.com/nduck2471/eclipse-media-server-releases/releases".to_string()
            } else {
                html_url
            };
            let _ = open_url_in_browser(&fallback_url);
            return json!({ "success": false, "message": "Không tìm thấy gói tải trực tiếp, đã mở trang Releases." });
        }

        {
            let mut upd = self.update_state.write().unwrap_or_else(|p| p.into_inner());
            upd.downloading = true;
            upd.progress = 0;
            upd.progress_text = format!("Đang tải v{asset_name}...");
        }
        self.emit_event(&json!({
            "type": "update_progress",
            "progress": 0,
            "text": "Đang kết nối máy chủ tải xuống...",
        }));

        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(format!("EclipseMediaServer/{APP_VERSION}"))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                self.finish_download_error(&format!("Lỗi HTTP client: {e}")).await;
                return json!({ "success": false, "message": e.to_string() });
            }
        };

        let mut resp = match client.get(&dl_url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                let msg = format!("Tải xuống thất bại (HTTP {})", r.status().as_u16());
                self.finish_download_error(&msg).await;
                return json!({ "success": false, "message": msg });
            }
            Err(e) => {
                let msg = format!("Lỗi tải bản cập nhật: {e}");
                self.finish_download_error(&msg).await;
                return json!({ "success": false, "message": msg });
            }
        };

        let total_len = resp.content_length().unwrap_or(0);
        let safe_name = asset_file_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
            .collect::<String>();
        let temp_path = std::env::temp_dir().join(format!("eclipse_upd_{safe_name}"));
        let mut file = match std::fs::File::create(&temp_path) {
            Ok(f) => f,
            Err(e) => {
                let msg = format!("Không thể tạo file tạm: {e}");
                self.finish_download_error(&msg).await;
                return json!({ "success": false, "message": msg });
            }
        };

        let mut downloaded: u64 = 0;
        let mut last_pct: u8 = 0;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(e) = file.write_all(&chunk) {
                        let msg = format!("Lỗi ghi file cập nhật: {e}");
                        self.finish_download_error(&msg).await;
                        return json!({ "success": false, "message": msg });
                    }
                    downloaded += chunk.len() as u64;
                    if total_len > 0 {
                        let pct = ((downloaded * 100) / total_len).min(100) as u8;
                        if pct >= last_pct.saturating_add(2) || pct == 100 {
                            last_pct = pct;
                            self.emit_event(&json!({
                                "type": "update_progress",
                                "progress": pct,
                                "text": format!("Đang tải {pct}%"),
                            }));
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let msg = format!("Gián đoạn khi tải bản cập nhật: {e}");
                    self.finish_download_error(&msg).await;
                    return json!({ "success": false, "message": msg });
                }
            }
        }
        drop(file);

        if !expected_sha.is_empty() && !verify_file_sha256(&temp_path, &expected_sha) {
            let _ = std::fs::remove_file(&temp_path);
            let msg = "Kiểm tra SHA-256 thất bại! File tải về không toàn vẹn.".to_string();
            self.finish_download_error(&msg).await;
            return json!({ "success": false, "message": msg });
        }

        {
            let mut upd = self.update_state.write().unwrap_or_else(|p| p.into_inner());
            upd.downloading = false;
            upd.progress = 100;
        }
        self.emit_state().await;

        let launch_res = launch_downloaded_installer(&temp_path, &self.exe_path);
        match launch_res {
            Ok(relaunching) => {
                self.app_state.push_log(&format!(
                    "📦 Đã tải và mở trình cài đặt cập nhật: {}",
                    temp_path.display()
                ));
                self.emit_toast("Đã khởi chạy trình cài đặt cập nhật!", "success");
                if relaunching {
                    let proxy = self.proxy.clone();
                    self.rt_handle.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        let _ = proxy.send_event(UserEvent::QuitApp);
                    });
                }
                json!({ "success": true, "relaunching": relaunching })
            }
            Err(e) => {
                warn!("Could not launch update installer directly: {e}");
                if !html_url.is_empty() {
                    let _ = open_url_in_browser(&html_url);
                }
                json!({ "success": false, "message": e })
            }
        }
    }

    async fn finish_download_error(&self, msg: &str) {
        {
            let mut upd = self.update_state.write().unwrap_or_else(|p| p.into_inner());
            upd.downloading = false;
            upd.progress = 0;
            upd.error = msg.to_string();
        }
        self.app_state.push_log(&format!("⚠️ {msg}"));
        self.emit_toast(msg, "error");
        self.emit_state().await;
    }

    pub async fn handle_ipc_call(self: Arc<Self>, method: String, args: Vec<Value>) -> Result<Value, String> {
        match method.as_str() {
            "get_state" => {
                let state = self.build_state_json().await;
                self.emit_buffered_logs_from(0);
                Ok(state)
            }
            "start_server" => {
                self.start_server().await?;
                Ok(json!({ "success": true }))
            }
            "stop_server" => {
                self.stop_server().await;
                Ok(json!({ "success": true }))
            }
            "restart_server" => {
                self.restart_server().await?;
                Ok(json!({ "success": true }))
            }
            "open_local_web" => {
                let port = self.read_cfg().server_port;
                let url = format!("http://127.0.0.1:{port}/");
                open_url_in_browser(&url)?;
                Ok(json!({ "success": true }))
            }
            "open_public_web" => {
                let cfg = self.read_cfg();
                let running = self.current_status() == ServerStatus::Running;
                let mut url = self.resolve_public_url(&cfg, running).await;
                if url.is_empty() {
                    url = format!("http://{}:{}", get_lan_ip_address(), cfg.server_port);
                }
                open_url_in_browser(&url)?;
                Ok(json!({ "success": true, "url": url }))
            }
            "copy_public_url" => {
                let cfg = self.read_cfg();
                let running = self.current_status() == ServerStatus::Running;
                let url = self.resolve_public_url(&cfg, running).await;
                if url.is_empty() {
                    return Ok(json!({ "success": false, "url": "" }));
                }
                let url_clone = url.clone();
                let _ = tokio::task::spawn_blocking(move || copy_to_clipboard(&url_clone)).await;
                Ok(json!({ "success": true, "url": url }))
            }
            "open_data_folder" => {
                let root = self.read_cfg().root_dir;
                open_folder_in_explorer(&root)?;
                Ok(json!({ "success": true }))
            }
            "browse_folder" => {
                let init_dir = self.read_cfg().root_dir;
                let chosen = tokio::task::spawn_blocking(move || browse_folder_dialog(Some(&init_dir)))
                    .await
                    .unwrap_or_default();
                Ok(Value::String(chosen))
            }
            "pick_firebase_sa_json" => {
                let init_dir = std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .map(|h| PathBuf::from(h).join("Downloads"))
                    .filter(|p| p.is_dir());
                let chosen = tokio::task::spawn_blocking(move || {
                    browse_json_file_dialog(init_dir.as_deref())
                })
                .await
                .unwrap_or_default();
                Ok(Value::String(chosen))
            }
            "setup_firebase_gateway" => {
                let sa_path_raw = args
                    .first()
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                if sa_path_raw.is_empty() {
                    return Ok(json!({ "success": false, "error": "Chưa chọn file Service Account (.json)" }));
                }
                let src_path = PathBuf::from(sa_path_raw);
                let sa = match parse_service_account(&src_path) {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        self.app_state
                            .push_log(&format!("⚠️ File Service Account không hợp lệ: {e}"));
                        return Ok(json!({ "success": false, "error": e }));
                    }
                };

                let cfg = self.read_cfg();
                if let Err(e) = std::fs::create_dir_all(&cfg.system_dir) {
                    return Ok(json!({ "success": false, "error": format!("Không tạo được thư mục hệ thống: {e}") }));
                }
                let dest_sa = cfg.system_dir.join("firebase-sa.json");
                let raw_bytes = match std::fs::read(&src_path) {
                    Ok(b) => b,
                    Err(e) => {
                        return Ok(json!({ "success": false, "error": format!("Không đọc được file .json: {e}") }));
                    }
                };
                if let Err(e) = std::fs::write(&dest_sa, &raw_bytes) {
                    return Ok(json!({ "success": false, "error": format!("Không lưu được Service Account: {e}") }));
                }

                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(30))
                    .build()
                    .map_err(|e| e.to_string())?;

                self.app_state.push_log(&format!(
                    "🔥 Đang xuất bản Cổng Share Cố Định lên Firebase Project '{}'...",
                    sa.project_id
                ));

                let gateway_url = match deploy_gateway_to_firebase(
                    &client,
                    &sa,
                    FIREBASE_GATEWAY_S_HTML,
                    FIREBASE_GATEWAY_404_HTML,
                )
                .await
                {
                    Ok(u) => u,
                    Err(e) => {
                        self.app_state
                            .push_log(&format!("❌ Xuất bản Firebase Gateway thất bại: {e}"));
                        self.emit_toast(&format!("Cài Firebase Gateway thất bại: {e}"), "error");
                        return Ok(json!({ "success": false, "error": e }));
                    }
                };

                let mut updates = HashMap::new();
                updates.insert("FIREBASE_SHARE_GATEWAY_URL".to_string(), gateway_url.clone());
                updates.insert(
                    "FIREBASE_SA_PATH".to_string(),
                    clean_windows_path(dest_sa).to_string_lossy().into_owned(),
                );
                save_env_values(&cfg.env_file, &updates).map_err(|e| e.to_string())?;

                let live_cf = {
                    let tun = self.tunnel.lock().await;
                    tun.live_url().filter(|u| is_valid_trycloudflare_origin(u))
                }
                .or_else(|| {
                    self.app_state
                        .db
                        .with_conn(|conn| {
                            let s = get_setting(conn, "runtime_share_domain", "");
                            if is_valid_trycloudflare_origin(&s) {
                                return Ok(Some(s));
                            }
                            let p = get_setting(conn, "runtime_public_domain", "");
                            if is_valid_trycloudflare_origin(&p) {
                                return Ok(Some(p));
                            }
                            Ok(None)
                        })
                        .ok()
                        .flatten()
                });

                if let Some(cf_url) = live_cf {
                    match sync_tunnel_url_to_firestore(&client, &sa, &cf_url).await {
                        Ok(()) => {
                            let tun = self.tunnel.lock().await;
                            tun.set_firebase_status(FirebaseSyncStatus {
                                last_synced_url: cf_url.clone(),
                                last_sync_ok: true,
                                last_error: String::new(),
                            });
                            self.app_state.push_log(&format!(
                                "✅ Đã xuất bản Cổng Share Cố Định {gateway_url} (đồng bộ -> {cf_url})"
                            ));
                        }
                        Err(e) => {
                            let tun = self.tunnel.lock().await;
                            tun.set_firebase_status(FirebaseSyncStatus {
                                last_synced_url: String::new(),
                                last_sync_ok: false,
                                last_error: e.clone(),
                            });
                            self.app_state.push_log(&format!(
                                "⚠️ Đã xuất bản {gateway_url}, nhưng đồng bộ URL hiện tại thất bại: {e}"
                            ));
                        }
                    }
                } else {
                    let tun = self.tunnel.lock().await;
                    tun.set_firebase_status(FirebaseSyncStatus::default());
                    self.app_state.push_log(&format!(
                        "✅ Đã xuất bản Cổng Share Cố Định {gateway_url} (sẽ tự đồng bộ khi Tunnel kết nối)"
                    ));
                }

                self.emit_toast(
                    &format!("Đã bật Cổng Share Cố Định: {gateway_url}"),
                    "success",
                );
                self.emit_state().await;
                Ok(json!({
                    "success": true,
                    "gateway_url": gateway_url,
                    "project_id": sa.project_id,
                }))
            }
            "disable_firebase_gateway" => {
                let cfg = self.read_cfg();
                let mut updates = HashMap::new();
                updates.insert("FIREBASE_SHARE_GATEWAY_URL".to_string(), String::new());
                save_env_values(&cfg.env_file, &updates).map_err(|e| e.to_string())?;
                {
                    let tun = self.tunnel.lock().await;
                    tun.set_firebase_status(FirebaseSyncStatus::default());
                }
                self.app_state
                    .push_log("⏸️ Đã tắt Cổng Share Cố Định Firebase (dùng lại link Tunnel mặc định)");
                self.emit_toast("Đã tắt Cổng Share Cố Định Firebase", "info");
                self.emit_state().await;
                Ok(json!({ "success": true }))
            }
            "open_firewall" => {
                let port = self.read_cfg().server_port;
                let res = tokio::task::spawn_blocking(move || open_lan_firewall(port))
                    .await
                    .map_err(|e| e.to_string())?;
                res?;
                self.app_state
                    .push_log(&format!("🔥 Đã mở khóa cổng LAN Firewall TCP {port}"));
                self.emit_toast(&format!("Đã mở khóa LAN Firewall (Port {port})!"), "success");
                Ok(json!({ "success": true }))
            }
            "create_desktop_shortcut" => {
                let exe = self.exe_path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    crate::os_integration::create_desktop_shortcut(&exe)
                })
                .await
                .map_err(|e| e.to_string())?;
                res?;
                self.app_state
                    .push_log("📌 Đã tạo Shortcut Desktop cho Eclipse Media Server");
                self.emit_toast("Đã tạo Shortcut trên Desktop!", "success");
                Ok(json!({ "success": true }))
            }
            "toggle_readonly" => {
                let enabled = args
                    .first()
                    .and_then(|v| v.as_bool())
                    .unwrap_or_else(|| !self.read_cfg().read_only_mode);
                {
                    let mut cfg = self
                        .app_state
                        .config
                        .write()
                        .map_err(|_| "Config lock poisoned".to_string())?;
                    let mut updates = HashMap::new();
                    updates.insert(
                        "READ_ONLY_MODE".to_string(),
                        if enabled { "1" } else { "0" }.to_string(),
                    );
                    save_env_values(&cfg.env_file, &updates).map_err(|e| e.to_string())?;
                    cfg.read_only_mode = enabled;
                }
                let msg = if enabled {
                    "🔒 Đã BẬT Chế độ Chỉ Đọc (Safe Mode)"
                } else {
                    "🔓 Đã TẮT Chế độ Chỉ Đọc (Cho phép ghi/xóa)"
                };
                self.app_state.push_log(msg);
                self.emit_state().await;
                Ok(json!({ "success": true, "readonly": enabled }))
            }
            "toggle_autostart" => {
                let enabled = args
                    .first()
                    .and_then(|v| v.as_bool())
                    .unwrap_or_else(|| !is_autostart_enabled());
                let exe = self.exe_path.clone();
                tokio::task::spawn_blocking(move || set_autostart_enabled(enabled, &exe))
                    .await
                    .map_err(|e| e.to_string())??;
                let actual = is_autostart_enabled();
                self.app_state.push_log(&format!(
                    "⚙️ Tự động chạy cùng hệ điều hành: {}",
                    if actual { "BẬT" } else { "TẮT" }
                ));
                self.emit_state().await;
                Ok(json!({ "success": true, "autostart": actual }))
            }
            "set_language" => {
                let lang = args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or("vi")
                    .trim()
                    .to_ascii_lowercase();
                if !lang.is_empty() {
                    let mut cfg = self
                        .app_state
                        .config
                        .write()
                        .map_err(|_| "Config lock poisoned".to_string())?;
                    let mut updates = HashMap::new();
                    updates.insert("APP_LANG".to_string(), lang.clone());
                    save_env_values(&cfg.env_file, &updates).map_err(|e| e.to_string())?;
                    cfg.app_lang = lang.clone();
                }
                self.emit_state().await;
                Ok(json!({ "success": true, "lang": lang }))
            }
            "set_theme" => {
                let theme = match args.first().and_then(|v| v.as_str()) {
                    Some("light") => "light".to_string(),
                    _ => "dark".to_string(),
                };
                {
                    let mut cfg = self
                        .app_state
                        .config
                        .write()
                        .map_err(|_| "Config lock poisoned".to_string())?;
                    let mut updates = HashMap::new();
                    updates.insert("APP_THEME".to_string(), theme.clone());
                    save_env_values(&cfg.env_file, &updates).map_err(|e| e.to_string())?;
                    cfg.app_theme = theme.clone();
                }
                self.emit_state().await;
                Ok(json!({ "success": true, "theme": theme }))
            }
            "save_settings" => {
                let Some(obj) = args.first().and_then(|v| v.as_object()) else {
                    return Ok(json!({ "success": false, "error": "Dữ liệu cài đặt không hợp lệ" }));
                };
                let get_str = |k: &str| -> Option<String> {
                    obj.get(k).and_then(|v| v.as_str()).map(|s| s.trim().to_string())
                };

                let mut updates: HashMap<String, String> = HashMap::new();
                let mut resolved_root: Option<PathBuf> = None;

                if let Some(root_raw) = get_str("ECLIPSE_ROOT").filter(|s| !s.is_empty()) {
                    let p = PathBuf::from(&root_raw);
                    if !p.exists() {
                        if let Err(e) = std::fs::create_dir_all(&p) {
                            return Ok(json!({ "success": false, "error": format!("Không thể tạo thư mục: {e}") }));
                        }
                    }
                    if !p.is_dir() {
                        return Ok(json!({ "success": false, "error": "Đường dẫn lưu trữ không phải thư mục hợp lệ" }));
                    }
                    let canon = clean_windows_path(std::fs::canonicalize(&p).unwrap_or(p));
                    updates.insert(
                        "ECLIPSE_ROOT".to_string(),
                        canon.to_string_lossy().into_owned(),
                    );
                    resolved_root = Some(canon);
                }

                let new_pwd = get_str("ECLIPSE_PASSWORD").filter(|s| !s.is_empty());
                if let Some(ref pwd) = new_pwd {
                    if pwd.len() < 4 {
                        return Ok(json!({ "success": false, "error": "Mật khẩu quản trị phải có ít nhất 4 ký tự" }));
                    }
                    updates.insert("ECLIPSE_PASSWORD".to_string(), pwd.clone());
                }

                let new_lang = get_str("APP_LANG").map(|s| s.to_ascii_lowercase());
                if let Some(ref l) = new_lang {
                    if !l.is_empty() {
                        updates.insert("APP_LANG".to_string(), l.clone());
                    }
                }
                let new_theme = get_str("APP_THEME").map(|s| s.to_ascii_lowercase());
                if let Some(ref t) = new_theme {
                    if !t.is_empty() {
                        updates.insert("APP_THEME".to_string(), t.clone());
                    }
                }

                for key in [
                    "TUNNEL_MODE",
                    "CUSTOM_DOMAIN",
                    "USE_ANON_SHARE_TUNNEL",
                    "NGROK_TOKEN",
                    "NGROK_DOMAIN",
                ] {
                    if let Some(val) = get_str(key) {
                        updates.insert(key.to_string(), val);
                    }
                }

                let switched_db_path = {
                    let mut cfg = self
                        .app_state
                        .config
                        .write()
                        .map_err(|_| "Config lock poisoned".to_string())?;
                    save_env_values(&cfg.env_file, &updates).map_err(|e| e.to_string())?;
                    if let Some(pwd) = new_pwd {
                        cfg.admin_password = pwd;
                    }
                    if let Some(l) = new_lang.filter(|s| !s.is_empty()) {
                        cfg.app_lang = l;
                    }
                    if let Some(t) = new_theme.filter(|s| !s.is_empty()) {
                        cfg.app_theme = t;
                    }
                    if let Some(r) = resolved_root {
                        cfg.update_root(r).map_err(|e| e.to_string())?;
                        Some(cfg.db_path.clone())
                    } else {
                        None
                    }
                };
                if let Some(db_path) = switched_db_path {
                    self.app_state
                        .db
                        .switch_database(&db_path)
                        .map_err(|e| e.to_string())?;
                }

                self.app_state
                    .push_log("💾 Đã lưu cấu hình hệ thống (.env), đang khởi động lại dịch vụ...");
                if let Err(e) = self.restart_server().await {
                    return Ok(json!({ "success": false, "error": e }));
                }
                Ok(json!({ "success": true }))
            }
            "activate_license" => {
                let key = args
                    .first()
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let env_file = self.read_cfg().env_file;
                let res = self
                    .app_state
                    .db
                    .with_conn(|conn| Ok(activate_license_key(&env_file, conn, &key)))
                    .map_err(|e| e.to_string())?;
                match res {
                    Ok(msg) => {
                        self.app_state
                            .push_log("👑 Kích hoạt thành công bản quyền Eclipse Pro Lifetime!");
                        self.emit_state().await;
                        Ok(json!({ "success": true, "message": msg }))
                    }
                    Err(msg) => Ok(json!({ "success": false, "message": msg })),
                }
            }
            "clear_logs" => {
                if let Ok(mut guard) = self.app_state.logs.lock() {
                    guard.clear();
                }
                self.log_cursor.store(0, Ordering::Relaxed);
                Ok(json!({ "success": true }))
            }
            "minimize_window" => {
                let _ = self.proxy.send_event(UserEvent::MinimizeWindow);
                Ok(json!({ "success": true }))
            }
            "hide_to_tray" => {
                let _ = self.proxy.send_event(UserEvent::HideToTray);
                Ok(json!({ "success": true }))
            }
            "quit_app" => {
                let _ = self.proxy.send_event(UserEvent::QuitApp);
                Ok(json!({ "success": true }))
            }
            "check_update" => Ok(self.run_check_update(false).await),
            "install_update" => Ok(self.run_install_update().await),
            other => Err(format!("Unsupported bridge method: {other}")),
        }
    }
}

fn normalize_http_url(raw: &str) -> String {
    let v = raw.trim().trim_end_matches('/');
    if v.is_empty() {
        String::new()
    } else if v.starts_with("http://") || v.starts_with("https://") {
        v.to_string()
    } else {
        format!("https://{v}")
    }
}

fn is_dev_unrestricted(cfg: &AppConfig) -> bool {
    let env_map = read_env_file(&cfg.env_file);
    let lookup = |key: &str| -> Option<String> {
        std::env::var(key)
            .ok()
            .or_else(|| env_map.get(key).cloned())
    };
    let is_truthy = |v: &str| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    };
    if let Some(val) = lookup("ECLIPSE_OWNER_EDITION") {
        if is_truthy(&val) {
            return true;
        }
        if matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ) {
            return false;
        }
    }
    let restricted = lookup("ECLIPSE_RELEASE_RESTRICTED")
        .or_else(|| lookup("IS_RELEASE_RESTRICTED"))
        .map(|v| is_truthy(&v))
        .unwrap_or(false);
    !restricted
}

#[cfg(any(target_os = "macos", test))]
fn posix_shell_quote(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let escaped = raw.replace('\'', "'\\''");
    format!("'{escaped}'")
}

#[cfg(any(target_os = "macos", test))]
fn resolve_macos_target_app(exe_path: &Path) -> PathBuf {
    for ancestor in exe_path.ancestors() {
        if ancestor
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return ancestor.to_path_buf();
        }
    }
    PathBuf::from("/Applications/EclipseMediaServer.app")
}

#[cfg(any(target_os = "macos", test))]
fn find_extracted_app_bundle(stage_dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(stage_dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
            {
                return Some(p);
            }
            subdirs.push(p);
        }
    }
    for sub in subdirs {
        if let Ok(inner) = std::fs::read_dir(sub) {
            for entry in inner.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn build_macos_update_script(
    pid: u32,
    new_app: &Path,
    target_app: &Path,
    stage_dir: &Path,
    zip_path: &Path,
) -> String {
    let new_q = posix_shell_quote(new_app);
    let target_q = posix_shell_quote(target_app);
    let stage_q = posix_shell_quote(stage_dir);
    let zip_q = posix_shell_quote(zip_path);
    format!(
        "#!/bin/bash\nset -e\nPID={pid}\nwhile kill -0 \"$PID\" 2>/dev/null; do\n  sleep 0.25\ndone\nrm -rf {target_q}\nmv {new_q} {target_q}\nxattr -cr {target_q} || true\nopen {target_q}\nrm -rf {stage_q} {zip_q} || true\n"
    )
}

fn launch_downloaded_installer(path: &Path, exe_path: &Path) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = exe_path;
        std::process::Command::new(path)
            .args([
                "/VERYSILENT",
                "/SUPPRESSMSGBOXES",
                "/NORESTART",
                "/CLOSEAPPLICATIONS",
                "/AUTORELAUNCH=1",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| true)
            .map_err(|e| format!("Không thể mở trình cài đặt {}: {e}", path.display()))
    }
    #[cfg(target_os = "macos")]
    {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "zip" {
            let pid = std::process::id();
            let stage_dir = std::env::temp_dir().join(format!("eclipse_upd_stage_{pid}"));
            let _ = std::fs::remove_dir_all(&stage_dir);
            std::fs::create_dir_all(&stage_dir)
                .map_err(|e| format!("Cannot create update staging dir: {e}"))?;

            let ditto_status = std::process::Command::new("ditto")
                .arg("-x")
                .arg("-k")
                .arg(path)
                .arg(&stage_dir)
                .status()
                .map_err(|e| format!("Failed to run ditto: {e}"))?;
            if !ditto_status.success() {
                return Err(format!("ditto extraction failed with status {ditto_status}"));
            }

            let new_app = find_extracted_app_bundle(&stage_dir)
                .ok_or_else(|| "No .app bundle found inside downloaded update archive".to_string())?;
            let target_app = resolve_macos_target_app(exe_path);
            let script_path = stage_dir.join("apply_mac_update.sh");
            let script = build_macos_update_script(pid, &new_app, &target_app, &stage_dir, path);
            std::fs::write(&script_path, script)
                .map_err(|e| format!("Failed to write macOS update script: {e}"))?;

            std::process::Command::new("/bin/bash")
                .arg(&script_path)
                .spawn()
                .map_err(|e| format!("Failed to spawn macOS update script: {e}"))?;
            Ok(true)
        } else {
            std::process::Command::new("open")
                .arg(path)
                .spawn()
                .map(|_| false)
                .map_err(|e| format!("Cannot open {}: {e}", path.display()))
        }
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let _ = exe_path;
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map(|_| false)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))
    }
}

/// Builds the initialization JavaScript snippet that exposes `window.pywebview.api` over `window.ipc.postMessage`.
pub fn build_pywebview_init_script() -> String {
    let methods_json = serde_json::to_string(BRIDGE_METHODS).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(function() {{
  if (window.pywebview && window.pywebview.api) return;
  const pending = new Map();
  let nextId = 1;

  window.__eclipseIpcResolve = function(id, ok, payload) {{
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    if (ok) {{
      entry.resolve(payload);
    }} else {{
      const msg = (typeof payload === 'string') ? payload : JSON.stringify(payload);
      entry.reject(new Error(msg || 'IPC call failed'));
    }}
  }};

  function invoke(method, args) {{
    return new Promise((resolve, reject) => {{
      const id = nextId++;
      pending.set(id, {{ resolve, reject }});
      try {{
        window.ipc.postMessage(JSON.stringify({{ id, method, args }}));
      }} catch (err) {{
        pending.delete(id);
        reject(err);
      }}
    }});
  }}

  const api = {{}};
  const methods = {methods_json};
  for (const name of methods) {{
    api[name] = (...args) => invoke(name, args);
  }}

  window.pywebview = {{
    api: new Proxy(api, {{
      get(target, prop) {{
        if (typeof prop !== 'string') return target[prop];
        if (prop === 'then') return undefined;
        if (typeof target[prop] === 'function') return target[prop];
        return (...args) => invoke(prop, args);
      }}
    }})
  }};

  function fireReady() {{
    try {{
      window.dispatchEvent(new Event('pywebviewready'));
    }} catch (_e) {{}}
  }}

  if (document.readyState === 'loading') {{
    document.addEventListener('DOMContentLoaded', fireReady, {{ once: true }});
  }} else {{
    setTimeout(fireReady, 0);
  }}

  document.addEventListener('mousedown', (e) => {{
    if (e.button !== 0) return;
    const target = (e.target && e.target.nodeType === 1) ? e.target : e.target && e.target.parentElement;
    if (!target || typeof target.closest !== 'function') return;
    if (!target.closest('.pywebview-drag-region')) return;
    if (target.closest('button, a, input, select, textarea, [role="button"], .no-drag')) return;
    try {{
      window.ipc.postMessage(JSON.stringify({{ id: 0, method: 'drag_window', args: [] }}));
    }} catch (_err) {{}}
  }});
}})();"#
    )
}

fn load_window_icon(static_dir: &Path) -> Option<WindowIcon> {
    let (rgba, w, h) = load_icon_rgba(static_dir, true);
    WindowIcon::from_rgba(rgba, w, h).ok()
}

#[cfg(target_os = "windows")]
fn apply_win11_rounded_corners(window: &Window) {
    use std::ffi::c_void;
    use tao::platform::windows::WindowExtWindows;

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    let hwnd = window.hwnd() as *mut c_void;
    let pref = DWMWCP_ROUND;
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&pref as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

fn create_control_center_window(
    target: &tao::event_loop::EventLoopWindowTarget<UserEvent>,
    proxy: &EventLoopProxy<UserEvent>,
    cfg: &AppConfig,
    server_running: bool,
) -> Result<(Window, WebView), String> {
    let icon = load_window_icon(&cfg.static_dir);
    let window = WindowBuilder::new()
        .with_title(WINDOW_TITLE)
        .with_inner_size(LogicalSize::new(1040.0, 720.0))
        .with_min_inner_size(LogicalSize::new(860.0, 600.0))
        .with_decorations(false)
        .with_resizable(true)
        .with_window_icon(icon)
        .build(target)
        .map_err(|e| format!("Failed to create native window: {e}"))?;

    #[cfg(target_os = "windows")]
    apply_win11_rounded_corners(&window);

    let init_script = build_pywebview_init_script();
    let ipc_proxy = proxy.clone();
    let mut builder = WebViewBuilder::new()
        .with_initialization_script(&init_script)
        .with_background_color((9, 9, 11, 255))
        .with_devtools(cfg!(debug_assertions))
        .with_ipc_handler(move |req| {
            let body = req.body();
            if let Ok(parsed) = serde_json::from_str::<Value>(body) {
                let id = parsed.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                let method = parsed
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let args = parsed
                    .get("args")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if method == "drag_window" {
                    let _ = ipc_proxy.send_event(UserEvent::DragWindow);
                } else if !method.is_empty() {
                    let _ = ipc_proxy.send_event(UserEvent::IpcCall { id, method, args });
                }
            }
        });

    if server_running {
        let url = format!("http://127.0.0.1:{}/control-center?desktop=1", cfg.server_port);
        builder = builder.with_url(&url);
    } else {
        let html_path = cfg.templates_dir.join("control_center.html");
        let html = std::fs::read_to_string(&html_path).unwrap_or_else(|_| {
            "<!DOCTYPE html><html><body style='background:#09090b;color:#f5ede0;font-family:sans-serif;padding:32px'><h2>Eclipse Media Server</h2><p>Control Center template not found.</p></body></html>".to_string()
        });
        builder = builder.with_html(html);
    }

    let webview = builder
        .build(&window)
        .map_err(|e| format!("Failed to initialize WebView: {e}"))?;

    Ok((window, webview))
}

#[allow(clippy::too_many_arguments)]
pub fn run_desktop_app(
    app_state: AppState,
    initial_listener: TcpListener,
    app_dir: PathBuf,
    exe_path: PathBuf,
    no_tunnel: bool,
    open_window_on_start: bool,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    rt_handle: Handle,
) -> Result<(), String> {
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let cfg_snapshot = app_state
        .config
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();

    let tray_cfg = TrayConfig {
        port: cfg_snapshot.server_port,
        root_dir: cfg_snapshot.root_dir.clone(),
        static_dir: cfg_snapshot.static_dir.clone(),
        exe_path: exe_path.clone(),
    };

    let tray_handles: Option<TrayMenuHandles> = match build_tray_menu() {
        Ok(h) => Some(h),
        Err(e) => {
            warn!("Failed to build tray menu: {e}");
            None
        }
    };

    let mut tray_icon: Option<TrayIcon> = tray_handles.as_ref().and_then(|handles| {
        match build_tray_icon(&tray_cfg, handles) {
            Ok(ti) => Some(ti),
            Err(e) => {
                warn!("Unable to initialize native tray icon ({e})");
                None
            }
        }
    });

    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(move |ev| {
        let _ = menu_proxy.send_event(UserEvent::TrayMenu(ev));
    }));

    let tray_click_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |ev| match ev {
        TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        }
        | TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } => {
            let _ = tray_click_proxy.send_event(UserEvent::TrayClick);
        }
        _ => {}
    }));

    let window_open = Arc::new(AtomicBool::new(false));
    let log_cursor = Arc::new(AtomicUsize::new(0));
    let controller = Arc::new(DesktopController {
        app_state: app_state.clone(),
        app_dir,
        exe_path: exe_path.clone(),
        no_tunnel,
        rt_handle: rt_handle.clone(),
        proxy: proxy.clone(),
        window_open: window_open.clone(),
        log_cursor: log_cursor.clone(),
        server: AsyncMutex::new(ServerHandles {
            status: ServerStatus::Starting,
            stop_tx: None,
            task: None,
        }),
        tunnel: AsyncMutex::new(TunnelSupervisor::new()),
        update_state: RwLock::new(UiUpdateState {
            latest_version: APP_VERSION.to_string(),
            ..Default::default()
        }),
    });

    // Start HTTP server & tunnel in background runtime
    {
        let ctrl = controller.clone();
        rt_handle.spawn(async move {
            ctrl.start_with_listener(initial_listener).await;
        });
    }

    // Ctrl+C & external shutdown signal listener
    {
        let quit_proxy = proxy.clone();
        let stx = shutdown_tx.clone();
        rt_handle.spawn(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Ctrl+C received, shutting down Eclipse Media Server...");
                    let _ = stx.send(true);
                }
                _ = shutdown_rx.changed() => {}
            }
            let _ = quit_proxy.send_event(UserEvent::QuitApp);
        });
    }

    // Secondary instance wake-up listener
    let stop_wake = Arc::new(AtomicBool::new(false));
    {
        let wake_proxy = proxy.clone();
        spawn_wake_signal_listener(stop_wake.clone(), move || {
            let _ = wake_proxy.send_event(UserEvent::ShowWindow);
        });
    }

    // Live telemetry & state push loop while window is open
    {
        let ctrl = controller.clone();
        let stop_flag = stop_wake.clone();
        rt_handle.spawn(async move {
            let mut tick_count: u64 = 0;
            while !stop_flag.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(1000)).await;
                if ctrl.window_open.load(Ordering::Relaxed) {
                    let cursor = ctrl.log_cursor.load(Ordering::Relaxed);
                    ctrl.emit_buffered_logs_from(cursor);
                    if tick_count % 3 == 0 {
                        ctrl.emit_state().await;
                    }
                    tick_count = tick_count.wrapping_add(1);
                }
            }
        });
    }

    if open_window_on_start {
        let _ = proxy.send_event(UserEvent::ShowWindow);
    }

    let mut active_window: Option<Window> = None;
    let mut active_webview: Option<WebView> = None;

    event_loop.run_return(|event, event_loop_target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let _ = proxy.send_event(UserEvent::HideToTray);
            }
            Event::UserEvent(user_ev) => match user_ev {
                UserEvent::ShowWindow | UserEvent::TrayClick => {
                    if let Some(win) = &active_window {
                        win.set_minimized(false);
                        win.set_visible(true);
                        win.set_focus();
                    } else {
                        let cfg = controller.read_cfg();
                        let running = controller.current_status() != ServerStatus::Stopped;
                        match create_control_center_window(
                            event_loop_target,
                            &proxy,
                            &cfg,
                            running,
                        ) {
                            Ok((win, wv)) => {
                                active_window = Some(win);
                                active_webview = Some(wv);
                                window_open.store(true, Ordering::Relaxed);
                            }
                            Err(e) => {
                                error!("Failed to open Control Center window: {e}");
                            }
                        }
                    }
                }
                UserEvent::HideToTray => {
                    window_open.store(false, Ordering::Relaxed);
                    active_webview.take();
                    active_window.take();
                    let _ = controller.app_state.db.with_conn(|c| {
                        let _ = c.execute_batch("PRAGMA shrink_memory;");
                        Ok(())
                    });
                    trim_process_memory();
                    let ctrl_delayed = controller.clone();
                    rt_handle.spawn(async move {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if !ctrl_delayed.window_open.load(Ordering::Relaxed) {
                            let _ = ctrl_delayed.app_state.db.with_conn(|c| {
                                let _ = c.execute_batch("PRAGMA shrink_memory;");
                                Ok(())
                            });
                            trim_process_memory();
                        }
                    });
                }
                UserEvent::MinimizeWindow => {
                    if let Some(win) = &active_window {
                        win.set_minimized(true);
                    }
                }
                UserEvent::DragWindow => {
                    if let Some(win) = &active_window {
                        let _ = win.drag_window();
                    }
                }
                UserEvent::TrayMenu(menu_ev) => {
                    if let Some(ref handles) = tray_handles {
                        let cfg = controller.read_cfg();
                        match handle_tray_menu_event(
                            &menu_ev.id,
                            handles,
                            cfg.server_port,
                            &cfg.root_dir,
                            &exe_path,
                        ) {
                            TrayMenuAction::None => {}
                            TrayMenuAction::ShowControlCenter => {
                                let _ = proxy.send_event(UserEvent::ShowWindow);
                            }
                            TrayMenuAction::CheckUpdates => {
                                let ctrl = controller.clone();
                                rt_handle.spawn(async move {
                                    let _ = ctrl.run_check_update(true).await;
                                });
                            }
                            TrayMenuAction::Quit => {
                                let _ = proxy.send_event(UserEvent::QuitApp);
                            }
                        }
                    }
                }
                UserEvent::IpcCall { id, method, args } => {
                    let ctrl = controller.clone();
                    let reply_proxy = proxy.clone();
                    rt_handle.spawn(async move {
                        let result = ctrl.handle_ipc_call(method, args).await;
                        let js = match result {
                            Ok(val) => {
                                let json_val =
                                    serde_json::to_string(&val).unwrap_or_else(|_| "null".to_string());
                                format!("if (window.__eclipseIpcResolve) {{ window.__eclipseIpcResolve({id}, true, {json_val}); }}")
                            }
                            Err(err) => {
                                let json_err =
                                    serde_json::to_string(&err).unwrap_or_else(|_| "\"Error\"".to_string());
                                format!("if (window.__eclipseIpcResolve) {{ window.__eclipseIpcResolve({id}, false, {json_err}); }}")
                            }
                        };
                        let _ = reply_proxy.send_event(UserEvent::EvalJs(js));
                    });
                }
                UserEvent::EvalJs(script) => {
                    if let Some(wv) = &active_webview {
                        if let Err(e) = wv.evaluate_script(&script) {
                            warn!("WebView evaluate_script failed: {e}");
                        }
                    }
                }
                UserEvent::QuitApp => {
                    window_open.store(false, Ordering::Relaxed);
                    active_webview.take();
                    active_window.take();
                    tray_icon.take();
                    *control_flow = ControlFlow::Exit;
                }
            },
            _ => {}
        }
    });

    stop_wake.store(true, Ordering::Relaxed);
    MenuEvent::set_event_handler::<fn(MenuEvent)>(None);
    TrayIconEvent::set_event_handler::<fn(TrayIconEvent)>(None);
    let _ = shutdown_tx.send(true);
    rt_handle.block_on(async {
        controller.stop_server().await;
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pywebview_init_script_contains_all_bridge_methods() {
        let script = build_pywebview_init_script();
        assert!(script.contains("window.ipc.postMessage"));
        assert!(script.contains("window.__eclipseIpcResolve"));
        assert!(script.contains("pywebviewready"));
        assert!(script.contains("drag_window"));
        assert!(script.contains(".pywebview-drag-region"));
        for method in BRIDGE_METHODS {
            assert!(
                script.contains(method),
                "init script missing bridge method: {method}"
            );
        }
    }

    #[test]
    fn test_normalize_http_url() {
        assert_eq!(normalize_http_url("media.example.com/"), "https://media.example.com");
        assert_eq!(normalize_http_url("https://a.b/"), "https://a.b");
        assert_eq!(normalize_http_url("http://127.0.0.1:8000"), "http://127.0.0.1:8000");
        assert_eq!(normalize_http_url("  "), "");
    }

    #[test]
    fn test_macos_update_helpers() {
        assert_eq!(
            resolve_macos_target_app(Path::new(
                "/Applications/EclipseMediaServer.app/Contents/MacOS/eclipse-desktop"
            )),
            PathBuf::from("/Applications/EclipseMediaServer.app")
        );
        assert_eq!(
            resolve_macos_target_app(Path::new("/usr/local/bin/eclipse-desktop")),
            PathBuf::from("/Applications/EclipseMediaServer.app")
        );

        let stage = std::env::temp_dir().join(format!("eclipse_mac_upd_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&stage);
        let nested_app = stage.join("EclipseMediaServer.app");
        std::fs::create_dir_all(&nested_app).unwrap();
        assert_eq!(find_extracted_app_bundle(&stage), Some(nested_app.clone()));

        let script = build_macos_update_script(
            4242,
            &nested_app,
            Path::new("/Applications/EclipseMediaServer.app"),
            &stage,
            Path::new("/tmp/update.zip"),
        );
        assert!(script.contains("PID=4242"));
        assert!(script.contains("kill -0 \"$PID\""));
        assert!(script.contains("xattr -cr '/Applications/EclipseMediaServer.app'"));
        assert!(script.contains("open '/Applications/EclipseMediaServer.app'"));

        let _ = std::fs::remove_dir_all(&stage);
    }
}
