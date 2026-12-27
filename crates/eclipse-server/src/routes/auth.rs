use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, HOST, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, SameSite};
use image::imageops::FilterType;
use image::{ImageBuffer, ImageFormat, ImageReader, Rgba, RgbaImage};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use eclipse_core::config::{
    clean_windows_path, get_active_admin_domain, get_active_share_domain, get_lan_ip_address,
    read_env_file, save_env_values, APP_VERSION,
};
use eclipse_core::db::{get_feature_flags, get_setting, run_full_sync, set_feature_flag, set_setting};
use eclipse_core::models::{
    BannedIpDto, FeatureFlagsDto, FeatureToggleReq, FirewallToggleReq, LoginReq,
    PasswordChangeReq, ReadOnlyToggleReq, SystemInfoResp, SystemSettingsReq, TotpVerifyReq,
};
use eclipse_core::security::{
    create_auth_token, create_granular_trusted_device, create_pairing_session,
    generate_totp_secret, hash_password_pbkdf2, is_loopback_ip, list_trusted_devices, now_secs,
    parse_friendly_device_name, revoke_all_trusted_devices, revoke_single_device,
    verify_admin_password, verify_pairing_credentials, verify_totp_code, TRUSTED_COOKIE_NAME,
};

use crate::middleware::{
    direct_ip_from_headers_or_ext, extract_real_client_ip, verify_trusted_device_request,
    RequireAuth,
};
use crate::state::AppState;

pub fn resolve_feature_flags(state: &AppState) -> FeatureFlagsDto {
    state
        .db
        .with_conn(|conn| Ok(get_feature_flags(conn)))
        .unwrap_or_default()
}

pub fn is_local_direct_request(headers: &HeaderMap, direct_ip: &str) -> bool {
    is_loopback_ip(direct_ip)
        && !headers.contains_key("x-forwarded-for")
        && !headers.contains_key("cf-connecting-ip")
}

pub async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "engine": "rust-axum",
        "version": APP_VERSION,
    }))
}

fn build_auth_cookie(name: &'static str, token: String, max_age_secs: i64, secure: bool) -> String {
    let base = Cookie::build((name, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .to_string();
    format!("{base}; Max-Age={max_age_secs}")
}

fn header_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("https"))
        .unwrap_or(false)
}

fn fallback_origin_from_headers(headers: &HeaderMap, server_port: u16) -> String {
    let host_hdr = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("127.0.0.1:{server_port}"));
    let scheme = if header_is_https(headers) {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{host_hdr}")
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    Json(req): Json<LoginReq>,
) -> Response {
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);

    let (env_pw, secret_key, root_dir_str) = {
        let cfg = state.config.read().unwrap_or_else(|p| p.into_inner());
        (
            cfg.admin_password.clone(),
            cfg.secret_key.clone(),
            cfg.root_dir.to_string_lossy().into_owned(),
        )
    };

    let (stored_hash, totp_enabled, totp_secret) = state
        .db
        .with_conn(|conn| {
            Ok((
                get_setting(conn, "admin_password_hash", ""),
                get_setting(conn, "totp_enabled", "0") == "1",
                get_setting(conn, "totp_secret", ""),
            ))
        })
        .unwrap_or_default();

    if !verify_admin_password(&req.password, &stored_hash, &env_pw) {
        if let Some(until) = state.security.record_failed_attempt(&client_ip) {
            let _ = state.db.with_conn(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO ip_bans (ip, banned_until, reason) VALUES (?1, ?2, ?3)",
                    params![client_ip, until, "Dò mật khẩu hệ thống Admin"],
                )?;
                Ok(())
            });
            state.push_log(&format!("🛡️ Khóa IP {client_ip} do dò mật khẩu Admin"));
        }
        let rem = state.security.get_remaining_attempts(&client_ip);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "detail": format!("Mật khẩu không chính xác! (Còn {rem} lần thử trước khi khóa IP 24h)")
            })),
        )
            .into_response();
    }

    let (already_trusted, _) = verify_trusted_device_request(&state, &headers, None, &client_ip);

    if totp_enabled && !totp_secret.is_empty() && (!already_trusted || !req.otp_code.trim().is_empty()) {
        if req.otp_code.trim().is_empty() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "detail": "Vui lòng nhập mã xác thực 2 lớp (6 số từ Google Authenticator)",
                    "require_2fa": true
                })),
            )
                .into_response();
        }
        if !verify_totp_code(&totp_secret, &req.otp_code, 1) {
            if let Some(until) = state.security.record_failed_attempt(&client_ip) {
                let _ = state.db.with_conn(|conn| {
                    conn.execute(
                        "INSERT OR REPLACE INTO ip_bans (ip, banned_until, reason) VALUES (?1, ?2, ?3)",
                        params![client_ip, until, "Nhập sai mã OTP 2FA"],
                    )?;
                    Ok(())
                });
            }
            let rem = state.security.get_remaining_attempts(&client_ip);
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "detail": format!("Mã OTP 6 số không đúng hoặc đã hết hạn! (Còn {rem} lần thử)")
                })),
            )
                .into_response();
        }
    }

    state.security.clear_failed_attempts(&client_ip);
    let token = create_auth_token(&secret_key);
    let is_https = header_is_https(&headers);

    let new_trusted_token = if totp_enabled && !totp_secret.is_empty() && !already_trusted {
        let ua = headers
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        state
            .db
            .with_conn(|conn| {
                let (tok, _) =
                    create_granular_trusted_device(conn, &secret_key, "", &client_ip, ua, 90)?;
                Ok(Some(tok))
            })
            .ok()
            .flatten()
    } else {
        None
    };

    let body = json!({
        "token": token,
        "root_dir": root_dir_str,
    });

    let mut resp = Json(body).into_response();

    if let Ok(val) = HeaderValue::from_str(&build_auth_cookie(
        "eclipse_token",
        token.clone(),
        86400 * 30,
        is_https,
    )) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    if let Some(td_tok) = new_trusted_token {
        if let Ok(val) = HeaderValue::from_str(&build_auth_cookie(
            TRUSTED_COOKIE_NAME,
            td_tok,
            86400 * 90,
            is_https,
        )) {
            resp.headers_mut().append(SET_COOKIE, val);
        }
    }
    resp
}

pub async fn logout() -> Response {
    let mut resp = Json(json!({
        "status": "ok",
        "message": "Đã đăng xuất",
    }))
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&build_auth_cookie("eclipse_token", String::new(), 0, false)) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    resp
}

pub async fn change_password(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<PasswordChangeReq>,
) -> Response {
    let env_pw = state
        .config
        .read()
        .map(|c| c.admin_password.clone())
        .unwrap_or_default();
    let stored_hash = state
        .db
        .with_conn(|conn| Ok(get_setting(conn, "admin_password_hash", "")))
        .unwrap_or_default();

    if !verify_admin_password(&req.current_password, &stored_hash, &env_pw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "Mật khẩu hiện tại không chính xác" })),
        )
            .into_response();
    }

    let trimmed_new = req.new_password.trim();
    if trimmed_new.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "Mật khẩu mới phải có ít nhất 6 ký tự" })),
        )
            .into_response();
    }

    let new_hash = hash_password_pbkdf2(trimmed_new, None);
    let _ = state
        .db
        .with_conn(|conn| set_setting(conn, "admin_password_hash", &new_hash));

    Json(json!({
        "status": "ok",
        "message": "Đã cập nhật và mã hóa mật khẩu PBKDF2-SHA256 thành công"
    }))
    .into_response()
}

#[cfg(windows)]
fn disk_usage_gb(path: &Path) -> (f64, f64) {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
    if ok != 0 {
        let gb = 1024.0 * 1024.0 * 1024.0;
        let round2 = |v: f64| (v * 100.0).round() / 100.0;
        return (round2(total as f64 / gb), round2(free as f64 / gb));
    }
    (0.0, 0.0)
}

#[cfg(not(windows))]
fn disk_usage_gb(_path: &Path) -> (f64, f64) {
    (0.0, 0.0)
}

pub async fn system_info(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
) -> Result<Json<SystemInfoResp>, (StatusCode, Json<Value>)> {
    let cfg = state
        .config
        .read()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?
        .clone();

    let (disk_total_gb, disk_free_gb) = disk_usage_gb(&cfg.root_dir);
    let now = now_secs();

    let db_data = state
        .db
        .with_conn(|conn| {
            let mut months = Vec::new();
            let mut stmt = conn.prepare(
                "SELECT DISTINCT exif_month FROM files WHERE exif_month IS NOT NULL AND is_dir=0 ORDER BY exif_month DESC",
            )?;
            for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
                months.push(row?);
            }

            let mut cameras = Vec::new();
            let mut stmt_cam = conn.prepare(
                "SELECT DISTINCT exif_camera FROM files WHERE exif_camera IS NOT NULL AND exif_camera != '' ORDER BY exif_camera",
            )?;
            for row in stmt_cam.query_map([], |r| r.get::<_, String>(0))? {
                cameras.push(row?);
            }

            let mut bans = Vec::new();
            let mut stmt_bans = conn.prepare(
                "SELECT ip, banned_until, reason FROM ip_bans WHERE banned_until > ?1",
            )?;
            for row in stmt_bans.query_map([now], |r| {
                Ok(BannedIpDto {
                    ip: r.get(0)?,
                    banned_until: r.get(1)?,
                    reason: r.get(2)?,
                })
            })? {
                bans.push(row?);
            }

            let active_shares_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM shares WHERE expires_at > ?1",
                [now],
                |r| r.get(0),
            )?;

            let geo_block_foreign = get_setting(conn, "geo_block_foreign", "0") == "1";
            let totp_secret = get_setting(conn, "totp_secret", "");
            let totp_enabled =
                get_setting(conn, "totp_enabled", "0") == "1" && !totp_secret.is_empty();
            let trusted_device_epoch = {
                let ep = get_setting(conn, "trusted_device_epoch", "");
                if ep.is_empty() {
                    "1".to_string()
                } else {
                    ep
                }
            };
            let share_dom = get_setting(conn, "runtime_share_domain", "");
            let admin_dom = get_setting(conn, "runtime_admin_domain", "");
            let public_dom = get_setting(conn, "runtime_public_domain", "");
            let features = get_feature_flags(conn);

            Ok((
                months,
                cameras,
                bans,
                active_shares_count,
                geo_block_foreign,
                totp_enabled,
                trusted_device_epoch,
                share_dom,
                admin_dom,
                public_dom,
                features,
            ))
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    let fallback_origin = fallback_origin_from_headers(&headers, cfg.server_port);
    let admin_dom =
        get_active_admin_domain(&cfg.env_file, cfg.server_port, &fallback_origin, &db_data.8);
    let share_dom = get_active_share_domain(
        &cfg.env_file,
        cfg.server_port,
        &fallback_origin,
        &db_data.7,
        &db_data.9,
    );

    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);
    let (is_remote_trusted, _) =
        verify_trusted_device_request(&state, &headers, uri.query(), &client_ip);

    let env_map = read_env_file(&cfg.env_file);
    let app_lang = env_map
        .get("APP_LANG")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.app_lang.clone());
    let app_theme = env_map
        .get("APP_THEME")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.app_theme.clone());

    Ok(Json(SystemInfoResp {
        root_dir: cfg.root_dir.to_string_lossy().into_owned(),
        os_platform: std::env::consts::OS.to_string(),
        app_lang,
        app_theme,
        disk_total_gb,
        disk_free_gb,
        months: db_data.0,
        cameras: db_data.1,
        geo_block_foreign: db_data.4,
        banned_ips: db_data.2,
        is_dual_domain_isolated: db_data.10.dual_domain_isolation && admin_dom != share_dom && share_dom.contains("trycloudflare.com"),
        public_share_domain: share_dom,
        admin_private_domain: admin_dom,
        active_shares_count: db_data.3,
        totp_enabled: db_data.5,
        trusted_device_epoch: db_data.6,
        is_remote_trusted,
        read_only_mode: cfg.read_only_mode,
        features: db_data.10,
    }))
}

pub async fn update_system_settings(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<SystemSettingsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let mut updates: HashMap<String, String> = HashMap::new();
    let mut new_lang: Option<String> = None;
    let mut new_theme: Option<String> = None;
    let mut new_root_path: Option<PathBuf> = None;

    if let Some(lang) = req.app_lang.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let low = lang.to_ascii_lowercase();
        updates.insert("APP_LANG".to_string(), low.clone());
        new_lang = Some(low);
    }
    if let Some(theme) = req
        .app_theme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = theme.to_ascii_lowercase();
        updates.insert("APP_THEME".to_string(), low.clone());
        new_theme = Some(low);
    }
    if let Some(root_raw) = req.root_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let target_p = PathBuf::from(root_raw);
        if !target_p.exists() {
            if let Err(e) = std::fs::create_dir_all(&target_p) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "detail": format!("Không thể tạo hoặc mở thư mục '{root_raw}': {e}")
                    })),
                ));
            }
        }
        if !target_p.is_dir() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "detail": format!("Đường dẫn '{root_raw}' không phải là một thư mục hợp lệ")
                })),
            ));
        }
        let resolved = clean_windows_path(std::fs::canonicalize(&target_p).unwrap_or(target_p));
        let resolved_str = resolved.to_string_lossy().into_owned();
        updates.insert("ECLIPSE_ROOT".to_string(), resolved_str);
        new_root_path = Some(resolved);
    }

    let (root_dir_out, switched_db) = {
        let mut cfg = state.config.write().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?;

        if !updates.is_empty() {
            save_env_values(&cfg.env_file, &updates).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "detail": format!("Không thể lưu .env: {e}") })),
                )
            })?;
        }
        if let Some(lang) = new_lang {
            cfg.app_lang = lang;
        }
        if let Some(theme) = new_theme {
            cfg.app_theme = theme;
        }
        let mut switched = None;
        if let Some(root_p) = new_root_path {
            cfg.update_root(root_p).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "detail": format!("Không thể cập nhật thư mục gốc: {e}") })),
                )
            })?;
            switched = Some((cfg.db_path.clone(), cfg.root_dir.clone()));
        }
        (cfg.root_dir.to_string_lossy().into_owned(), switched)
    };

    if let Some((new_db_path, new_root_dir)) = switched_db {
        state.db.switch_database(&new_db_path).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("Không thể chuyển cơ sở dữ liệu Host mới: {e}") })),
            )
        })?;
        state.invalidate_geo_block_cache();
        state.clear_trusted_token_cache();
        state.watcher.switch_root(new_root_dir.clone());
        if state
            .sync_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let db = state.db.clone();
            let flag = state.sync_running.clone();
            let name_index = state.name_index.clone();
            tokio::task::spawn_blocking(move || {
                let _ = db.with_conn(|conn| {
                    let stats = run_full_sync(conn, &new_root_dir)?;
                    if let Ok(mut idx) = name_index.write() {
                        let _ = idx.rebuild_from_db(conn);
                    }
                    Ok(stats)
                });
                flag.store(false, Ordering::SeqCst);
            });
        }
    }

    if !updates.is_empty() {
        state.push_log(&format!("⚙️ Cài đặt đồng bộ: {:?}", updates));
    }

    Ok(Json(json!({
        "status": "ok",
        "settings": updates,
        "root_dir": root_dir_out,
    })))
}

pub async fn toggle_read_only_mode(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    Json(req): Json<ReadOnlyToggleReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    if !is_local_direct_request(&headers, &direct_ip) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": "🔒 Chế độ An toàn (Chỉ Đọc) chỉ được phép thay đổi trực tiếp từ Trung tâm điều khiển trên máy tính chủ để đảm bảo an toàn tuyệt đối."
            })),
        ));
    }

    {
        let mut cfg = state.config.write().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?;
        let mut updates = HashMap::new();
        updates.insert(
            "READ_ONLY_MODE".to_string(),
            if req.enabled { "1" } else { "0" }.to_string(),
        );
        save_env_values(&cfg.env_file, &updates).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("Không thể lưu .env: {e}") })),
            )
        })?;
        cfg.read_only_mode = req.enabled;
    }

    let msg = if req.enabled {
        "Đã BẬT Chế độ Chỉ Đọc (Safe Mode)"
    } else {
        "Đã TẮT Chế độ Chỉ Đọc (Cho phép ghi/xóa)"
    };
    state.push_log(&format!("🔒 {msg}"));

    Ok(Json(json!({
        "read_only_mode": req.enabled,
        "message": msg,
    })))
}

pub async fn get_connected_devices(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let devs = state
        .db
        .with_conn(|conn| list_trusted_devices(conn))
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    let features = resolve_feature_flags(&state);
    let max_devices = if features.unlimited_remote_devices { 9999 } else { 2 };
    let device_count = devs.len();

    Ok(Json(json!({
        "devices": devs,
        "unlimited_remote_devices": features.unlimited_remote_devices,
        "max_devices": max_devices,
        "device_count": device_count,
    })))
}

pub async fn revoke_device_access(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(device_id): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let ok = state
        .db
        .with_conn(|conn| revoke_single_device(conn, &device_id))
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    if !ok {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "detail": "Không tìm thấy thiết bị hoặc thiết bị đã bị thu hồi trước đó"
            })),
        ));
    }
    state.clear_trusted_token_cache();

    Ok(Json(json!({
        "status": "ok",
        "message": "Đã thu hồi quyền truy cập của thiết bị thành công",
    })))
}

pub async fn generate_trust_device_link(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = state
        .config
        .read()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?
        .clone();

    let features = resolve_feature_flags(&state);
    let (devs_count, magic_key, pair_code, expires_at, runtime_admin) = state
        .db
        .with_conn(|conn| {
            let devs = list_trusted_devices(conn)?;
            if !features.unlimited_remote_devices && devs.len() >= 2 {
                return Ok((devs.len(), String::new(), String::new(), 0, String::new()));
            }
            let (mk, code, exp) = create_pairing_session(conn, &cfg.secret_key, 900)?;
            let adm = get_setting(conn, "runtime_admin_domain", "");
            Ok((devs.len(), mk, code, exp, adm))
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    if !features.unlimited_remote_devices && devs_count >= 2 {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": "Chế độ giới hạn tối đa 2 thiết bị từ xa đang bật. Hãy bật 'Ủy quyền Thiết bị Không Giới Hạn' trong Cài đặt Tùy biến hoặc thu hồi bớt thiết bị cũ."
            })),
        ));
    }

    let fallback_origin = fallback_origin_from_headers(&headers, cfg.server_port);
    let admin_domain = get_active_admin_domain(
        &cfg.env_file,
        cfg.server_port,
        &fallback_origin,
        &runtime_admin,
    )
    .trim_end_matches('/')
    .to_string();
    let lan_ip = get_lan_ip_address();
    let lan_origin = format!("http://{lan_ip}:{}", cfg.server_port);
    let connection_mode = read_env_file(&cfg.env_file)
        .get("TUNNEL_MODE")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cloudflare".to_string());

    Ok(Json(json!({
        "magic_url": format!("{admin_domain}/api/auth/trust-device?key={magic_key}"),
        "lan_magic_url": format!("{lan_origin}/api/auth/trust-device?key={magic_key}"),
        "pairing_code": pair_code,
        "public_domain": admin_domain,
        "lan_domain": lan_origin,
        "connection_mode": connection_mode,
        "expires_at": expires_at,
    })))
}

pub async fn revoke_trusted_devices(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let new_ep = state
        .db
        .with_conn(|conn| revoke_all_trusted_devices(conn))
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;
    state.clear_trusted_token_cache();

    Ok(Json(json!({
        "status": "ok",
        "trusted_device_epoch": new_ep,
    })))
}

#[derive(Debug, Deserialize)]
pub struct TrustDeviceQuery {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub code: String,
}

pub async fn activate_trusted_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    Query(query): Query<TrustDeviceQuery>,
) -> Response {
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);

    let cfg = state
        .config
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();

    let verified = state
        .db
        .with_conn(|conn| {
            Ok(verify_pairing_credentials(
                conn,
                &cfg.secret_key,
                &query.key,
                &query.code,
            ))
        })
        .unwrap_or(false);

    if !verified {
        if let Some(until) = state.security.record_failed_attempt(&client_ip) {
            let _ = state.db.with_conn(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO ip_bans (ip, banned_until, reason) VALUES (?1, ?2, ?3)",
                    params![client_ip, until, "Sai khóa ủy quyền thiết bị từ xa"],
                )?;
                Ok(())
            });
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "detail": "Liên kết ủy quyền không hợp lệ hoặc đã hết hạn" })),
        )
            .into_response();
    }

    let features = resolve_feature_flags(&state);
    let dev_count = state
        .db
        .with_conn(|conn| Ok(list_trusted_devices(conn)?.len()))
        .unwrap_or(0);

    if !features.unlimited_remote_devices && dev_count >= 2 {
        let html = r#"<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Giới hạn thiết bị</title></head>
        <body style="background:#020617;color:#f8fafc;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;text-align:center;padding:20px;margin:0;">
          <div style="background:#0f172a;border:1px solid #1e293b;border-radius:20px;padding:32px;max-width:420px;box-shadow:0 20px 50px rgba(0,0,0,0.6);">
            <div style="font-size:3rem;margin-bottom:12px;">🔒</div>
            <h2 style="color:#f87171;margin:0 0 10px;">Đã đạt giới hạn 2 thiết bị từ xa</h2>
            <p style="color:#94a3b8;font-size:0.9rem;line-height:1.5;margin-bottom:20px;">Chế độ giới hạn thiết bị đang bật trong Cài đặt Tùy biến. Hãy thu hồi bớt thiết bị cũ trên máy chủ hoặc bật <b>Ủy quyền Thiết bị Không Giới Hạn</b> để kết nối thêm.</p>
          </div>
        </body></html>"#;
        return (StatusCode::FORBIDDEN, Html(html)).into_response();
    }

    state.security.clear_failed_attempts(&client_ip);
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let dev_name = parse_friendly_device_name(&ua);

    let created = state.db.with_conn(|conn| {
        create_granular_trusted_device(
            conn,
            &cfg.secret_key,
            &dev_name,
            &client_ip,
            &ua,
            90,
        )
    });

    let Ok((cookie_val, _device_id)) = created else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": "Không thể đăng ký thiết bị tin cậy" })),
        )
            .into_response();
    };

    let is_https = header_is_https(&headers);
    // The device credential is delivered exclusively via the HttpOnly Set-Cookie header below,
    // never through the URL or client-accessible storage.
    let target_url = "/";
    let html = format!(
        r#"<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Kết nối thành công</title><script>
    window.location.replace("{target_url}");
    </script></head><body style="background:#020617;color:#38bdf8;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
      <p>✅ Đã xác thực thiết bị: <b>{dev_name}</b>. Đang chuyển hướng...</p>
    </body></html>"#
    );

    let mut resp = (
        StatusCode::OK,
        [(CACHE_CONTROL, "no-store")],
        Html(html),
    )
        .into_response();

    let cookie_str = build_auth_cookie(TRUSTED_COOKIE_NAME, cookie_val, 86400 * 90, is_https);
    if let Ok(val) = HeaderValue::from_str(&cookie_str) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    resp
}

pub async fn setup_totp_2fa(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let secret = generate_totp_secret();
    let totp_enabled = state
        .db
        .with_conn(|conn| {
            set_setting(conn, "totp_pending_secret", &secret)?;
            let enabled = get_setting(conn, "totp_enabled", "0") == "1"
                && !get_setting(conn, "totp_secret", "").is_empty();
            Ok(enabled)
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    let otpauth_uri = format!("otpauth://totp/EclipseDrive:Admin?secret={secret}&issuer=EclipseDrive");
    Ok(Json(json!({
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "totp_enabled": totp_enabled,
    })))
}

pub async fn enable_totp_2fa(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<TotpVerifyReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let pending = state
        .db
        .with_conn(|conn| {
            let p = get_setting(conn, "totp_pending_secret", "");
            if p.is_empty() {
                Ok(get_setting(conn, "totp_secret", ""))
            } else {
                Ok(p)
            }
        })
        .unwrap_or_default();

    if pending.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "Chưa khởi tạo mã 2FA. Vui lòng bấm tạo mã QR trước." })),
        ));
    }
    if !verify_totp_code(&pending, &req.code, 1) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "detail": "Mã OTP 6 số không chính xác! Vui lòng kiểm tra lại trên điện thoại."
            })),
        ));
    }

    state
        .db
        .with_conn(|conn| {
            set_setting(conn, "totp_secret", &pending)?;
            set_setting(conn, "totp_enabled", "1")?;
            Ok(())
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    Ok(Json(json!({
        "status": "ok",
        "totp_enabled": true,
    })))
}

pub async fn disable_totp_2fa(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<TotpVerifyReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let env_pw = state
        .config
        .read()
        .map(|c| c.admin_password.clone())
        .unwrap_or_default();

    let (stored_hash, secret) = state
        .db
        .with_conn(|conn| {
            Ok((
                get_setting(conn, "admin_password_hash", ""),
                get_setting(conn, "totp_secret", ""),
            ))
        })
        .unwrap_or_default();

    let valid_pwd =
        !req.password.is_empty() && verify_admin_password(&req.password, &stored_hash, &env_pw);
    let valid_otp = !req.code.is_empty() && verify_totp_code(&secret, &req.code, 1);
    if !(valid_pwd || valid_otp) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "detail": "Vui lòng nhập đúng Mật khẩu Admin hoặc Mã OTP hiện tại để tắt 2FA."
            })),
        ));
    }

    state
        .db
        .with_conn(|conn| set_setting(conn, "totp_enabled", "0"))
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    Ok(Json(json!({
        "status": "ok",
        "totp_enabled": false,
    })))
}

#[derive(Debug, Deserialize)]
pub struct TunnelDomainReq {
    #[serde(default)]
    pub public_share_domain: String,
    #[serde(default)]
    pub share_domain: String,
    #[serde(default)]
    pub admin_domain: String,
}

pub async fn update_runtime_tunnel_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    Json(body): Json<TunnelDomainReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    if !is_local_direct_request(&headers, &direct_ip) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "detail": "Chỉ cho phép cập nhật từ Localhost" })),
        ));
    }

    let domain = body.public_share_domain.trim().trim_end_matches('/').to_string();
    let share_dom = body.share_domain.trim().trim_end_matches('/').to_string();
    let admin_dom = body.admin_domain.trim().trim_end_matches('/').to_string();

    state
        .db
        .with_conn(|conn| {
            if !domain.is_empty() {
                set_setting(conn, "runtime_public_domain", &domain)?;
            }
            if !share_dom.is_empty() {
                set_setting(conn, "runtime_share_domain", &share_dom)?;
            } else if !domain.is_empty() {
                set_setting(conn, "runtime_share_domain", &domain)?;
            }
            if !admin_dom.is_empty() {
                set_setting(conn, "runtime_admin_domain", &admin_dom)?;
            } else if !domain.is_empty() {
                set_setting(conn, "runtime_admin_domain", &domain)?;
            }
            Ok(())
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;

    Ok(Json(json!({
        "public_share_domain": if share_dom.is_empty() { domain.clone() } else { share_dom },
        "admin_private_domain": if admin_dom.is_empty() { domain } else { admin_dom },
    })))
}

fn find_cloudflared_binary() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let cand = parent.join(bin_name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from(bin_name)
}

fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let rest = &line[idx..];
    let url: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-'))
        .collect();
    if url.contains(".trycloudflare.com") {
        Some(url.trim_end_matches('/').to_string())
    } else {
        None
    }
}

pub async fn rotate_anonymous_share_domain(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = state
        .config
        .read()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?
        .clone();

    let features = resolve_feature_flags(&state);
    if !features.dual_domain_isolation {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": "Tính năng Tách biệt Tên miền Đôi (Dual Domain Isolation) đang tắt trong Cài đặt Tùy biến."
            })),
        ));
    }

    let bin = find_cloudflared_binary();
    let mut cmd = Command::new(&bin);
    cmd.args([
        "tunnel",
        "--url",
        &format!("http://127.0.0.1:{}", cfg.server_port),
    ]);
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }

    let cf_name = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };

    let mut child = cmd.spawn().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "detail": format!(
                    "Không thể khởi tạo đường hầm Cloudflare Quick Tunnel. Vui lòng kiểm tra file {cf_name} hoặc kết nối mạng."
                )
            })),
        )
    })?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4);
    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(url) = extract_trycloudflare_url(&line) {
                    let _ = tx_out.send(url).await;
                    break;
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(url) = extract_trycloudflare_url(&line) {
                    let _ = tx_err.send(url).await;
                    break;
                }
            }
        });
    }
    drop(tx);

    let new_url = tokio::time::timeout(Duration::from_secs(14), rx.recv())
        .await
        .ok()
        .flatten();

    let Some(url) = new_url else {
        let _ = child.kill().await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "detail": format!(
                    "Không thể khởi tạo đường hầm Cloudflare Quick Tunnel. Vui lòng kiểm tra file {cf_name} hoặc kết nối mạng."
                )
            })),
        ));
    };

    // Keep child alive in background detached task until process exits
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    let _ = state
        .db
        .with_conn(|conn| set_setting(conn, "runtime_share_domain", &url));
    state.push_log(&format!("🌐 Xoay vòng Share Domain mới: {url}"));

    Ok(Json(json!({
        "status": "ok",
        "public_share_domain": url,
        "is_dual_domain_isolated": true,
    })))
}

pub async fn get_system_features(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<FeatureFlagsDto>, (StatusCode, Json<Value>)> {
    Ok(Json(resolve_feature_flags(&state)))
}

pub async fn update_system_features(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<FeatureToggleReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let features = state
        .db
        .with_conn(|conn| {
            let mut flags = get_feature_flags(conn);
            if let (Some(key), Some(val)) = (req.feature.as_deref(), req.enabled) {
                flags = set_feature_flag(conn, key, val).map_err(|msg| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        msg,
                    )))
                })?;
            }
            if let Some(v) = req.radar_visitor_ip {
                flags = set_feature_flag(conn, "radar_visitor_ip", v).map_err(|msg| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        msg,
                    )))
                })?;
            }
            if let Some(v) = req.dual_domain_isolation {
                flags = set_feature_flag(conn, "dual_domain_isolation", v).map_err(|msg| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        msg,
                    )))
                })?;
            }
            if let Some(v) = req.unlimited_remote_devices {
                flags = set_feature_flag(conn, "unlimited_remote_devices", v).map_err(|msg| {
                    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        msg,
                    )))
                })?;
            }
            Ok(flags)
        })
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "detail": format!("{e}") })),
            )
        })?;

    Ok(Json(json!({
        "status": "ok",
        "features": features,
    })))
}

pub async fn update_firewall_mode(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<FirewallToggleReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .db
        .with_conn(|conn| {
            set_setting(
                conn,
                "geo_block_foreign",
                if req.geo_block_foreign { "1" } else { "0" },
            )
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;
    state.invalidate_geo_block_cache();

    Ok(Json(json!({
        "geo_block_foreign": req.geo_block_foreign,
    })))
}

pub async fn unban_ip(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(ip_str): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state
        .db
        .with_conn(|conn| {
            conn.execute("DELETE FROM ip_bans WHERE ip = ?1", params![ip_str])?;
            Ok(())
        })
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
        })?;
    state.security.clear_failed_attempts(&ip_str);
    Ok(Json(json!({ "unbanned": ip_str })))
}

pub async fn full_index_scan(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if state
        .sync_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        let total = state
            .db
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM files WHERE is_dir = 0", [], |r| {
                    r.get::<_, i64>(0)
                })
            })
            .unwrap_or(0);
        return Ok(Json(json!({
            "status": "busy",
            "scanned": total,
            "total": total,
            "message": "Đang có tiến trình đồng bộ khác chạy, vui lòng thử lại sau.",
        })));
    }

    let root_dir = state
        .config
        .read()
        .map(|c| c.root_dir.clone())
        .unwrap_or_default();
    let db = state.db.clone();
    let sync_flag = state.sync_running.clone();
    let name_index = state.name_index.clone();

    let scan_res = tokio::task::spawn_blocking(move || {
        let res = db.with_conn(|conn| {
            let stats = run_full_sync(conn, &root_dir)?;
            if let Ok(mut idx) = name_index.write() {
                let _ = idx.rebuild_from_db(conn);
            }
            let total: i64 = conn.query_row(
                "SELECT COUNT(*) FROM files WHERE is_dir = 0",
                [],
                |r| r.get(0),
            )?;
            Ok((stats, total))
        });
        sync_flag.store(false, Ordering::SeqCst);
        res
    })
    .await
    .map_err(|e| {
        state.sync_running.store(false, Ordering::SeqCst);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("Sync task failed: {e}") })),
        )
    })?
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("DB error: {e}") })),
        )
    })?;

    let (stats, total) = scan_res;
    state.push_log(&format!(
        "🔄 Quét đồng bộ thư mục hoàn tất: {total} tệp (+{} / -{})",
        stats.upserted, stats.deleted
    ));

    Ok(Json(json!({
        "status": "ok",
        "scanned": total,
        "total": total,
        "message": format!("Đã đồng bộ hoàn tất cho {total} tệp tin."),
    })))
}

fn render_procedural_eclipse_png(size: u32, transparent: bool) -> Vec<u8> {
    let size = size.clamp(64, 4096);
    let bg = if transparent {
        Rgba([0, 0, 0, 0])
    } else {
        Rgba([2, 6, 23, 255])
    };
    let mut img: RgbaImage = ImageBuffer::from_pixel(size, size, bg);
    let cx = (size as f32) / 2.0;
    let cy = (size as f32) / 2.0;
    let r_outer = (size as f32) * 0.32;
    let r_moon = r_outer * 0.88;
    let flare_x = cx + r_outer * (-std::f32::consts::FRAC_PI_4).cos();
    let flare_y = cy + r_outer * (-std::f32::consts::FRAC_PI_4).sin();
    let flare_r = (size as f32 * 0.09).max(4.0);

    for (x, y, px) in img.enumerate_pixels_mut() {
        let dx = x as f32 - cx;
        let dy = y as f32 - cy;
        let dist = (dx * dx + dy * dy).sqrt();
        let fdx = x as f32 - flare_x;
        let fdy = y as f32 - flare_y;
        let fdist = (fdx * fdx + fdy * fdy).sqrt();

        if fdist < flare_r {
            let t = 1.0 - (fdist / flare_r);
            let alpha = (t * 255.0).clamp(0.0, 255.0) as u8;
            *px = Rgba([254, 243, 199, alpha.max(px[3])]);
        } else if dist <= r_moon {
            *px = Rgba([2, 6, 23, 255]);
        } else if (dist - r_outer).abs() <= (size as f32 * 0.035).max(2.0) {
            *px = Rgba([251, 191, 36, 255]);
        } else if dist > r_outer && dist <= r_outer * 1.25 {
            let t = 1.0 - (dist - r_outer) / (r_outer * 0.25);
            let alpha = (t * 140.0).clamp(0.0, 255.0) as u8;
            if transparent {
                *px = Rgba([245, 158, 11, alpha]);
            } else {
                *px = Rgba([
                    ((245.0 * t) + (2.0 * (1.0 - t))) as u8,
                    ((158.0 * t) + (6.0 * (1.0 - t))) as u8,
                    ((11.0 * t) + (23.0 * (1.0 - t))) as u8,
                    255,
                ]);
            }
        }
    }

    let mut out = Vec::new();
    let _ = img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png);
    out
}

fn render_eclipse_logo_png(static_dir: &Path, size: u32, transparent: bool) -> Vec<u8> {
    let size = size.clamp(64, 4096);
    let candidates = [
        static_dir.join("icons").join("eclipse_logo.png"),
        static_dir.join("logo.png"),
    ];
    for path in candidates {
        if path.is_file() {
            if let Ok(reader) = ImageReader::open(&path) {
                if let Ok(reader) = reader.with_guessed_format() {
                    if let Ok(dyn_img) = reader.decode() {
                        let out_img = if transparent {
                            dyn_img.resize_exact(size, size, FilterType::Lanczos3)
                        } else {
                            let pad = ((size as f32) * 0.04) as u32;
                            let inner = size.saturating_sub(pad * 2).max(1);
                            let resized =
                                dyn_img.resize_exact(inner, inner, FilterType::Lanczos3).to_rgba8();
                            let mut bg: RgbaImage =
                                ImageBuffer::from_pixel(size, size, Rgba([9, 9, 11, 255]));
                            image::imageops::overlay(&mut bg, &resized, pad as i64, pad as i64);
                            image::DynamicImage::ImageRgba8(bg)
                        };
                        let mut buf = Vec::new();
                        if out_img
                            .write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
                            .is_ok()
                        {
                            return buf;
                        }
                    }
                }
            }
        }
    }
    render_procedural_eclipse_png(size, transparent)
}

pub async fn get_pwa_icon(
    State(state): State<AppState>,
    AxumPath(size_file): AxumPath<String>,
) -> Response {
    let parsed_size = size_file
        .strip_suffix(".png")
        .unwrap_or(&size_file)
        .parse::<u32>()
        .unwrap_or(192);
    let eff_size = if parsed_size >= 384 { 512 } else { 192 };
    let static_dir = state
        .config
        .read()
        .map(|c| c.static_dir.clone())
        .unwrap_or_default();
    let bytes = tokio::task::spawn_blocking(move || render_eclipse_logo_png(&static_dir, eff_size, false))
        .await
        .unwrap_or_default();
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "image/png"),
            (CACHE_CONTROL, "public, max-age=604800, immutable"),
        ],
        bytes,
    )
        .into_response()
}

pub async fn get_apple_touch_icon(State(state): State<AppState>) -> Response {
    let static_dir = state
        .config
        .read()
        .map(|c| c.static_dir.clone())
        .unwrap_or_default();
    let bytes = tokio::task::spawn_blocking(move || render_eclipse_logo_png(&static_dir, 192, false))
        .await
        .unwrap_or_default();
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "image/png"),
            (CACHE_CONTROL, "public, max-age=604800, immutable"),
        ],
        bytes,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct LogoPngQuery {
    #[serde(default = "default_logo_size")]
    pub size: u32,
    #[serde(default)]
    pub transparent: bool,
}

fn default_logo_size() -> u32 {
    1024
}

pub async fn logo_png(
    State(state): State<AppState>,
    Query(query): Query<LogoPngQuery>,
) -> Response {
    let size = query.size.clamp(64, 4096);
    let transparent = query.transparent;
    let static_dir = state
        .config
        .read()
        .map(|c| c.static_dir.clone())
        .unwrap_or_default();

    let bytes = tokio::task::spawn_blocking(move || {
        render_eclipse_logo_png(&static_dir, size, transparent)
    })
    .await
    .unwrap_or_default();

    let suffix = if transparent { "-transparent" } else { "" };
    let filename = format!("eclipse-logo-{size}x{size}{suffix}.png");
    let disp = format!("inline; filename=\"{filename}\"");
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "image/png".to_string()),
            (CONTENT_DISPOSITION, disp),
            (CACHE_CONTROL, "public, max-age=604800".to_string()),
        ],
        bytes,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct LogoSvgQuery {
    #[serde(default)]
    pub transparent: bool,
    #[serde(default)]
    pub banner: bool,
    #[serde(default)]
    pub cute: bool,
}

pub async fn logo_svg(
    State(state): State<AppState>,
    Query(query): Query<LogoSvgQuery>,
) -> Response {
    let static_dir = state
        .config
        .read()
        .map(|c| c.static_dir.clone())
        .unwrap_or_default();
    let base_dir = static_dir.parent().unwrap_or(&static_dir);

    let file_name = if query.cute {
        if query.transparent {
            "logo-cute-transparent.svg"
        } else {
            "logo-cute.svg"
        }
    } else if query.banner {
        "logo-banner.svg"
    } else if query.transparent {
        "logo-transparent.svg"
    } else {
        "logo.svg"
    };

    let candidates = [
        static_dir.join(file_name),
        base_dir.join(file_name),
        static_dir.join("logo.svg"),
        base_dir.join("logo.svg"),
    ];
    for p in candidates {
        if p.is_file() {
            if let Ok(bytes) = tokio::fs::read(&p).await {
                return ([(CONTENT_TYPE, "image/svg+xml")], bytes).into_response();
            }
        }
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "detail": "Không tìm thấy file SVG" })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct QrQuery {
    #[serde(default)]
    pub data: String,
}

/// Generates an offline SVG QR code without relying on third-party external APIs.
pub async fn generate_qr_svg(_auth: RequireAuth, Query(q): Query<QrQuery>) -> Response {
    let trimmed = q.data.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "Dữ liệu QR không hợp lệ" })),
        )
            .into_response();
    }
    let Ok(code) = qrcode::QrCode::new(trimmed.as_bytes()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "Không thể mã hóa mã QR" })),
        )
            .into_response();
    };
    let svg = code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .dark_color(qrcode::render::svg::Color("#111114"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (CACHE_CONTROL, "private, max-age=300"),
        ],
        svg,
    )
        .into_response()
}

/// Reports whether `ffmpeg` is available for video transcoding / HLS streaming.
pub async fn ffmpeg_status(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let sys_dir = state
        .config
        .read()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?
        .system_dir
        .clone();
    let available = tokio::task::spawn_blocking(move || eclipse_media::is_ffmpeg_available(Some(&sys_dir)))
        .await
        .unwrap_or(false);
    Ok(Json(json!({ "available": available })))
}

/// Downloads and installs `ffmpeg` automatically into `{system_dir}` (1-click setup).
pub async fn install_ffmpeg_route(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let sys_dir = state
        .config
        .read()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
        })?
        .system_dir
        .clone();

    match eclipse_media::install_ffmpeg(&sys_dir).await {
        Ok(bin_path) => {
            state.push_log(&format!(
                "🎬 Đã cài đặt thành công ffmpeg tại {}",
                bin_path.display()
            ));
            Ok(Json(json!({
                "status": "ok",
                "available": true,
                "path": bin_path.to_string_lossy(),
                "message": "Đã tải và cài đặt ffmpeg thành công!",
            })))
        }
        Err(msg) => Err((StatusCode::BAD_REQUEST, Json(json!({ "detail": msg })))),
    }
}
