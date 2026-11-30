use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::UNIX_EPOCH;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, ETAG, HOST, IF_NONE_MATCH, RETRY_AFTER,
    USER_AGENT,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Local};
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::io::ReaderStream;

use eclipse_core::config::{
    get_active_share_domain, get_media_type_by_name, AppConfig,
    PIN_RATE_LIMIT_LOCK_SECONDS, PIN_RATE_LIMIT_MAX_ATTEMPTS,
};
use eclipse_core::db::{fetch_tags_map, get_feature_flags, get_setting};
use eclipse_core::models::{ShareAccessLogDto, ShareCreateReq, ShareDto};
use eclipse_core::sandbox::{resolve_within_shared_base, safe_resolve, to_rel_path};
use eclipse_core::security::{
    aes_gcm_encrypt_bytes, now_secs, parse_friendly_device_name, verify_pin_constant_time,
    xor_encrypt_bytes,
};
use eclipse_media::{
    build_folder_zip_bytes, ensure_thumbnail_blob, get_clean_mime, get_folder_previews,
    spawn_ffmpeg_transcode, strip_image_metadata_bytes,
};

use crate::middleware::{
    direct_ip_from_headers_or_ext, extract_real_client_ip, is_local_or_tailscale_ip, RequireAuth,
};
use crate::routes::media::build_range_file_response;
use crate::state::AppState;

type ApiErr = (StatusCode, Json<Value>);

fn err_resp(status: StatusCode, detail: impl Into<String>) -> ApiErr {
    (status, Json(json!({ "detail": detail.into() })))
}

fn read_cfg(state: &AppState) -> Result<AppConfig, ApiErr> {
    state
        .config
        .read()
        .map(|c| c.clone())
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "Config lock poisoned"))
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

fn generate_urlsafe_token(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARS.len());
            CHARS[idx] as char
        })
        .collect()
}

fn generate_random_hex(num_bytes: usize) -> String {
    let mut rng = rand::thread_rng();
    let bytes: Vec<u8> = (0..num_bytes).map(|_| rng.gen::<u8>()).collect();
    hex::encode(bytes)
}

fn system_time_to_f64(st: std::time::SystemTime) -> f64 {
    st.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn format_date(secs_f64: f64) -> String {
    DateTime::from_timestamp(secs_f64 as i64, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

#[derive(Debug, Clone)]
struct ShareRow {
    token: String,
    rel_path: String,
    expires_at: f64,
    created_at: f64,
    pin_code: String,
    strip_metadata: bool,
    hide_filename: bool,
    max_views: i64,
    view_count: i64,
    e2ee: bool,
    e2ee_key: String,
}

fn load_active_share(conn: &Connection, token: &str) -> Result<Option<ShareRow>, rusqlite::Error> {
    let now = now_secs();
    conn.query_row(
        "SELECT token, rel_path, expires_at, created_at, COALESCE(pin_code, ''), strip_metadata, hide_filename, max_views, view_count, e2ee, COALESCE(e2ee_key, '')
         FROM shares WHERE token = ?1 AND expires_at > ?2",
        params![token, now],
        |r| {
            Ok(ShareRow {
                token: r.get(0)?,
                rel_path: r.get(1)?,
                expires_at: r.get(2)?,
                created_at: r.get(3)?,
                pin_code: r.get(4)?,
                strip_metadata: r.get::<_, i64>(5)? == 1,
                hide_filename: r.get::<_, i64>(6)? == 1,
                max_views: r.get(7)?,
                view_count: r.get(8)?,
                e2ee: r.get::<_, i64>(9)? == 1,
                e2ee_key: r.get(10)?,
            })
        },
    )
    .optional()
}

pub async fn create_share_link(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ShareCreateReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let target = safe_resolve(&cfg.root_dir, &req.rel_path)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if !target.exists() {
        return Err(err_resp(StatusCode::NOT_FOUND, "Mục cần chia sẻ không tồn tại"));
    }

    let rel_path = to_rel_path(&cfg.root_dir, &target)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    let token = generate_urlsafe_token(12);
    let now = now_secs();
    let exp = now + (req.hours as f64) * 3600.0;
    let e2ee_key = if req.e2ee {
        let trimmed = req.e2ee_key.trim();
        if trimmed.is_empty() {
            generate_random_hex(12)
        } else {
            trimmed.to_string()
        }
    } else {
        String::new()
    };

    let (runtime_share, runtime_public) = state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO shares (token, rel_path, expires_at, created_at, pin_code, strip_metadata, hide_filename, max_views, view_count, e2ee, e2ee_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10)",
                params![
                    token,
                    rel_path,
                    exp,
                    now,
                    req.pin_code.trim(),
                    if req.strip_metadata { 1 } else { 0 },
                    if req.hide_filename { 1 } else { 0 },
                    req.max_views.max(0),
                    if req.e2ee { 1 } else { 0 },
                    e2ee_key
                ],
            )?;
            Ok((
                get_setting(conn, "runtime_share_domain", ""),
                get_setting(conn, "runtime_public_domain", ""),
            ))
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let fallback_origin = fallback_origin_from_headers(&headers, cfg.server_port);
    let clean_domain = get_active_share_domain(
        &cfg.env_file,
        cfg.server_port,
        &fallback_origin,
        &runtime_share,
        &runtime_public,
    )
    .trim_end_matches('/')
    .to_string();

    let hash_part = if req.e2ee && !e2ee_key.is_empty() {
        format!("#{e2ee_key}")
    } else {
        String::new()
    };

    Ok(Json(json!({
        "token": token,
        "share_path": format!("/s/{token}{hash_part}"),
        "share_url": format!("{clean_domain}/s/{token}{hash_part}"),
        "public_domain": clean_domain,
        "expires_at": exp,
        "e2ee": req.e2ee,
        "e2ee_key": e2ee_key,
    })))
}

pub async fn list_active_shares(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ShareDto>>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let radar_enabled = state
        .db
        .with_conn(|c| Ok(get_feature_flags(c).radar_visitor_ip))
        .unwrap_or(true);
    let now = now_secs();

    let (rows, runtime_share, runtime_public, mut logs_by_token) = state
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT token, rel_path, expires_at, created_at, COALESCE(pin_code, ''), strip_metadata, hide_filename, max_views, view_count, e2ee, COALESCE(e2ee_key, '')
                 FROM shares WHERE expires_at IS NULL OR expires_at >= ?1 ORDER BY created_at DESC",
            )?;
            let mapped = stmt.query_map([now], |r| {
                Ok(ShareRow {
                    token: r.get(0)?,
                    rel_path: r.get(1)?,
                    expires_at: r.get(2)?,
                    created_at: r.get(3)?,
                    pin_code: r.get(4)?,
                    strip_metadata: r.get::<_, i64>(5)? == 1,
                    hide_filename: r.get::<_, i64>(6)? == 1,
                    max_views: r.get(7)?,
                    view_count: r.get(8)?,
                    e2ee: r.get::<_, i64>(9)? == 1,
                    e2ee_key: r.get(10)?,
                })
            })?;
            let mut rows = Vec::new();
            for item in mapped {
                let mut row = item?;
                if row.e2ee && row.e2ee_key.is_empty() {
                    let new_k = generate_random_hex(12);
                    conn.execute(
                        "UPDATE shares SET e2ee_key = ?1 WHERE token = ?2",
                        params![new_k, row.token],
                    )?;
                    row.e2ee_key = new_k;
                }
                rows.push(row);
            }

            let r_share = get_setting(conn, "runtime_share_domain", "");
            let r_pub = get_setting(conn, "runtime_public_domain", "");

            let mut logs_map: HashMap<String, Vec<ShareAccessLogDto>> = HashMap::new();
            if radar_enabled && !rows.is_empty() {
                let tokens: Vec<String> = rows.iter().map(|r| r.token.clone()).collect();
                for chunk in tokens.chunks(500) {
                    let ph = std::iter::repeat("?")
                        .take(chunk.len())
                        .collect::<Vec<_>>()
                        .join(",");
                    let sql = format!(
                        "SELECT token, client_ip, device_name, location, user_agent, accessed_at, action
                         FROM share_access_logs WHERE token IN ({ph}) ORDER BY accessed_at DESC"
                    );
                    let mut l_stmt = conn.prepare(&sql)?;
                    let l_rows =
                        l_stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |lr| {
                            Ok((
                                lr.get::<_, String>(0)?,
                                ShareAccessLogDto {
                                    id: None,
                                    client_ip: lr.get(1)?,
                                    device_name: lr.get(2)?,
                                    location: lr.get(3)?,
                                    user_agent: lr.get(4)?,
                                    accessed_at: lr.get(5)?,
                                    action: lr.get(6)?,
                                },
                            ))
                        })?;
                    for lr in l_rows.flatten() {
                        let list = logs_map.entry(lr.0).or_default();
                        if list.len() < 30 {
                            list.push(lr.1);
                        }
                    }
                }
            }

            Ok((rows, r_share, r_pub, logs_map))
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let fallback_origin = fallback_origin_from_headers(&headers, cfg.server_port);
    let clean_domain = get_active_share_domain(
        &cfg.env_file,
        cfg.server_port,
        &fallback_origin,
        &runtime_share,
        &runtime_public,
    )
    .trim_end_matches('/')
    .to_string();

    let out = rows
        .into_iter()
        .map(|r| {
            let hash_suffix = if r.e2ee && !r.e2ee_key.is_empty() {
                format!("#{}", r.e2ee_key)
            } else {
                String::new()
            };
            let share_path = format!("/s/{}{hash_suffix}", r.token);
            let share_url = format!("{clean_domain}{share_path}");
            let is_dir = cfg.root_dir.join(&r.rel_path).is_dir();
            let recent_ips = if radar_enabled {
                logs_by_token.remove(&r.token).unwrap_or_default()
            } else {
                Vec::new()
            };
            let unique_ip_count = recent_ips
                .iter()
                .map(|l| l.client_ip.as_str())
                .collect::<HashSet<_>>()
                .len();

            ShareDto {
                token: r.token,
                rel_path: r.rel_path,
                expires_at: r.expires_at,
                created_at: r.created_at,
                pin_code: r.pin_code,
                strip_metadata: r.strip_metadata,
                hide_filename: r.hide_filename,
                max_views: r.max_views,
                view_count: r.view_count,
                e2ee: r.e2ee,
                e2ee_key: r.e2ee_key,
                share_path,
                share_url,
                is_dir,
                is_owner_edition: radar_enabled,
                recent_ips,
                unique_ip_count,
            }
        })
        .collect();

    Ok(Json(out))
}

pub async fn get_share_access_logs(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(share_token): AxumPath<String>,
) -> Result<Json<Value>, ApiErr> {
    let radar_enabled = state
        .db
        .with_conn(|c| Ok(get_feature_flags(c).radar_visitor_ip))
        .unwrap_or(true);
    if !radar_enabled {
        return Ok(Json(json!({
            "token": share_token,
            "radar_enabled": false,
            "message": "Tính năng Radar Soi Khách đang tắt trong Cài đặt Tùy biến.",
            "total_access": 0,
            "unique_ip_count": 0,
            "unique_ips": [],
            "logs": [],
        })));
    }

    let logs: Vec<ShareAccessLogDto> = state
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, client_ip, device_name, location, user_agent, accessed_at, action
                 FROM share_access_logs WHERE token = ?1 ORDER BY accessed_at DESC LIMIT 200",
            )?;
            let rows = stmt.query_map(params![share_token], |r| {
                Ok(ShareAccessLogDto {
                    id: Some(r.get(0)?),
                    client_ip: r.get(1)?,
                    device_name: r.get(2)?,
                    location: r.get(3)?,
                    user_agent: r.get(4)?,
                    accessed_at: r.get(5)?,
                    action: r.get(6)?,
                })
            })?;
            rows.collect::<Result<Vec<ShareAccessLogDto>, _>>()
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut unique_ips: Vec<String> = logs
        .iter()
        .map(|l| l.client_ip.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    unique_ips.sort();

    Ok(Json(json!({
        "token": share_token,
        "total_access": logs.len(),
        "unique_ip_count": unique_ips.len(),
        "unique_ips": unique_ips,
        "logs": logs,
    })))
}

pub async fn revoke_share_link(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(share_token): AxumPath<String>,
) -> Result<Json<Value>, ApiErr> {
    state
        .db
        .with_conn(|conn| {
            conn.execute("DELETE FROM shares WHERE token = ?1", params![share_token])?;
            Ok(())
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(Json(json!({ "revoked": share_token })))
}

fn validate_public_share_access(
    state: &AppState,
    token: &str,
    pin: &str,
    client_ip: &str,
) -> Result<ShareRow, Response> {
    let row_opt = state
        .db
        .with_conn(|conn| load_active_share(conn, token))
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": format!("DB error: {e}") })),
            )
                .into_response()
        })?;

    let Some(row) = row_opt else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Link chia sẻ không tồn tại hoặc đã hết hạn" })),
        )
            .into_response());
    };

    let (is_locked, retry_after) = state.security.is_pin_rate_locked(client_ip, token);
    if is_locked {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, retry_after.to_string())],
            Json(json!({ "detail": "Quá nhiều lần nhập sai mã PIN. Vui lòng thử lại sau 15 phút." })),
        )
            .into_response());
    }

    if !row.pin_code.is_empty() {
        if !verify_pin_constant_time(&row.pin_code, pin) {
            let (now_locked, retry) = state.security.register_pin_rate_failure(
                client_ip,
                token,
                PIN_RATE_LIMIT_MAX_ATTEMPTS,
                PIN_RATE_LIMIT_LOCK_SECONDS,
            );
            if now_locked {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    [(RETRY_AFTER, retry.to_string())],
                    Json(json!({
                        "detail": "Quá nhiều lần nhập sai mã PIN. Vui lòng thử lại sau 15 phút."
                    })),
                )
                    .into_response());
            }
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "detail": "Mã PIN bảo vệ không chính xác" })),
            )
                .into_response());
        }
        state.security.clear_pin_rate_failure(client_ip, token);
    }

    if row.max_views > 0 && row.view_count > row.max_views {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "detail": "Link chia sẻ đã vượt quá số lượt xem cho phép" })),
        )
            .into_response());
    }

    Ok(row)
}

fn is_social_preview_bot(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    [
        "zalo",
        "facebookexternalhit",
        "telegrambot",
        "twitterbot",
        "discordbot",
        "whatsapp",
    ]
    .iter()
    .any(|b| low.contains(b))
}

fn normalize_isp_name(raw_isp: &str) -> String {
    let s = raw_isp.to_ascii_lowercase();
    if s.contains("viettel") {
        "Viettel".to_string()
    } else if s.contains("vnpt") || s.contains("post and telecommunication") {
        "VNPT".to_string()
    } else if s.contains("fpt") {
        "FPT Telecom".to_string()
    } else if s.contains("mobifone") {
        "MobiFone".to_string()
    } else if s.contains("vinaphone") {
        "VinaPhone".to_string()
    } else {
        raw_isp.chars().take(20).collect()
    }
}

fn log_share_visit(
    state: &AppState,
    _cfg: &AppConfig,
    token: &str,
    headers: &HeaderMap,
    client_ip: &str,
    action: &str,
) {
    let radar_enabled = state
        .db
        .with_conn(|c| Ok(get_feature_flags(c).radar_visitor_ip))
        .unwrap_or(true);
    if !radar_enabled {
        return;
    }
    let raw_ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if is_social_preview_bot(raw_ua) {
        return;
    }

    let device_name = parse_friendly_device_name(raw_ua);
    let now = now_secs();
    let cached_loc = {
        let g = state.geo_loc_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = g.get(client_ip) {
            v.clone()
        } else if client_ip == "127.0.0.1" || client_ip == "::1" || client_ip == "localhost" {
            "Máy chủ (Localhost)".to_string()
        } else if is_local_or_tailscale_ip(client_ip) {
            "Mạng nội bộ (LAN / Wi-Fi)".to_string()
        } else {
            String::new()
        }
    };

    let ua_trunc: String = raw_ua.chars().take(255).collect();
    let log_id_opt = state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO share_access_logs (token, client_ip, user_agent, device_name, location, accessed_at, action)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![token, client_ip, ua_trunc, device_name, cached_loc, now, action],
            )?;
            Ok(conn.last_insert_rowid())
        })
        .ok();

    let act_label = match action {
        "view" => "Mở xem",
        "download" => "Tải tệp",
        _ => "Tải ZIP",
    };
    let loc_disp = if cached_loc.is_empty() {
        String::new()
    } else {
        format!(" (📍 {cached_loc})")
    };
    let short_tok: String = token.chars().take(6).collect();
    state.push_log(&format!(
        "👁️ [{act_label} Share] IP: {client_ip}{loc_disp} | {device_name} -> /s/{short_tok}"
    ));

    if cached_loc.is_empty() {
        if let Some(log_id) = log_id_opt {
            let st = state.clone();
            let ip_owned = client_ip.to_string();
            tokio::spawn(async move {
                let url = format!(
                    "http://ip-api.com/json/{ip_owned}?fields=status,countryCode,city,regionName,isp"
                );
                let mut resolved = String::new();
                if let Ok(resp) = st.http_client.get(&url).send().await {
                    if let Ok(data) = resp.json::<Value>().await {
                        if data.get("status").and_then(|s| s.as_str()) == Some("success") {
                            let city = data
                                .get("city")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .or_else(|| data.get("regionName").and_then(|v| v.as_str()))
                                .unwrap_or("");
                            let country = data
                                .get("countryCode")
                                .and_then(|v| v.as_str())
                                .unwrap_or("VN");
                            let isp = data.get("isp").and_then(|v| v.as_str()).unwrap_or("");
                            let isp_clean = normalize_isp_name(isp);
                            let parts: Vec<&str> =
                                [city, country].into_iter().filter(|s| !s.is_empty()).collect();
                            let loc_base = if parts.is_empty() {
                                "Việt Nam".to_string()
                            } else {
                                parts.join(", ")
                            };
                            resolved = if isp_clean.is_empty() {
                                loc_base
                            } else {
                                format!("{loc_base} ({isp_clean})")
                            };
                        }
                    }
                }
                if resolved.is_empty() {
                    resolved = "Internet".to_string();
                }
                {
                    let mut g = st.geo_loc_cache.lock().unwrap_or_else(|p| p.into_inner());
                    if g.len() > 5000 {
                        g.clear();
                    }
                    g.insert(ip_owned, resolved.clone());
                }
                let _ = st.db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE share_access_logs SET location = ?1 WHERE id = ?2",
                        params![resolved, log_id],
                    )?;
                    Ok(())
                });
            });
        }
    }
}

fn build_shared_listing_value(
    state: &AppState,
    cfg: &AppConfig,
    row: &ShareRow,
    dir_rel: &str,
) -> Result<Value, Response> {
    let base_target = safe_resolve(&cfg.root_dir, &row.rel_path).map_err(|e| {
        (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
    })?;
    if !base_target.exists() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Mục chia sẻ gốc không còn tồn tại" })),
        )
            .into_response());
    }

    let token = &row.token;
    let tok6: String = token.chars().take(6).collect();
    let hide_fn = row.hide_filename;

    if !base_target.is_dir() {
        let meta = fs::metadata(&base_target).map_err(|_| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "detail": "Mục chia sẻ gốc không còn tồn tại" })),
            )
                .into_response()
        })?;
        let file_name = base_target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ext_lower = base_target
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
            .unwrap_or_default();
        let mtype = get_media_type_by_name(&file_name, false);
        let shown_name = if hide_fn {
            format!("shared_{tok6}{ext_lower}")
        } else {
            file_name
        };
        let mtime = meta.modified().map(system_time_to_f64).unwrap_or(0.0);
        let exif_date = format_date(mtime);
        let base_rel = to_rel_path(&cfg.root_dir, &base_target).unwrap_or_default();
        let tags_map = state
            .db
            .with_conn(|conn| fetch_tags_map(conn, std::slice::from_ref(&base_rel)))
            .unwrap_or_default();
        let tags = tags_map.get(&base_rel).cloned().unwrap_or_default();

        return Ok(json!({
            "is_single_file": true,
            "root_title": shown_name,
            "current_dir": "",
            "breadcrumbs": [],
            "hide_filename": hide_fn,
            "e2ee": row.e2ee,
            "e2ee_key": row.e2ee_key,
            "strip_metadata": row.strip_metadata,
            "expires_at": row.expires_at,
            "view_count": row.view_count,
            "max_views": row.max_views,
            "items": [{
                "sub_path": "",
                "name": shown_name,
                "is_dir": false,
                "media_type": mtype,
                "size": meta.len(),
                "mtime": mtime,
                "exif_date": exif_date,
                "exif_month": exif_date.chars().take(7).collect::<String>(),
                "exif_camera": null,
                "preview_thumbs": [],
                "item_count": 0,
                "tags": tags,
            }]
        }));
    }

    let current_dir = resolve_within_shared_base(&cfg.root_dir, &row.rel_path, dir_rel)
        .map_err(|e| (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response())?;
    if !current_dir.exists() || !current_dir.is_dir() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Thư mục con không tồn tại" })),
        )
            .into_response());
    }

    let rel_inside = current_dir
        .strip_prefix(&base_target)
        .ok()
        .map(|p| {
            p.components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default();

    let base_name = base_target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Folder".to_string());
    let root_title = if hide_fn {
        format!("Thư mục ẩn danh ({tok6})")
    } else {
        base_name
    };

    struct RawEntry {
        name: String,
        is_dir: bool,
        size: u64,
        mtime: f64,
        path: std::path::PathBuf,
    }

    let mut raw_entries: Vec<RawEntry> = Vec::new();
    if let Ok(rd) = fs::read_dir(&current_dir) {
        for entry in rd.flatten() {
            let ename = entry.file_name().to_string_lossy().into_owned();
            if ename.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            raw_entries.push(RawEntry {
                name: ename,
                is_dir: meta.is_dir(),
                size: meta.len(),
                mtime: meta.modified().map(system_time_to_f64).unwrap_or(0.0),
                path: entry.path(),
            });
        }
    }

    raw_entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    let entry_rels: Vec<String> = raw_entries
        .iter()
        .filter_map(|e| to_rel_path(&cfg.root_dir, &e.path).ok())
        .collect();
    let tags_map = state
        .db
        .with_conn(|conn| fetch_tags_map(conn, &entry_rels))
        .unwrap_or_default();

    let base_rel = to_rel_path(&cfg.root_dir, &base_target).unwrap_or_default();
    let base_rel_prefix = if base_rel.is_empty() {
        String::new()
    } else {
        format!("{base_rel}/")
    };

    let mut items = Vec::with_capacity(raw_entries.len());
    for (idx, e) in raw_entries.into_iter().enumerate() {
        let num = idx + 1;
        let sub_rel = e
            .path
            .strip_prefix(&base_target)
            .ok()
            .map(|p| {
                p.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_else(|| e.name.clone());
        let full_rel = to_rel_path(&cfg.root_dir, &e.path).unwrap_or_default();
        let mtype = get_media_type_by_name(&e.name, e.is_dir);
        let ext_lower = Path::new(&e.name)
            .extension()
            .map(|ex| format!(".{}", ex.to_string_lossy().to_ascii_lowercase()))
            .unwrap_or_default();
        let shown_name = if hide_fn {
            if e.is_dir {
                format!("Thư mục #{num}")
            } else {
                format!("Tệp #{num}{ext_lower}")
            }
        } else {
            e.name.clone()
        };
        let exif_date = format_date(e.mtime);
        let (preview_subs, cnt) = if e.is_dir {
            let (full_previews, c) = get_folder_previews(&cfg.root_dir, &e.path, 4);
            let subs = full_previews
                .into_iter()
                .map(|fp| {
                    if !base_rel_prefix.is_empty() && fp.starts_with(&base_rel_prefix) {
                        fp[base_rel_prefix.len()..].to_string()
                    } else {
                        fp
                    }
                })
                .collect();
            (subs, c)
        } else {
            (Vec::new(), 0)
        };
        let tags = tags_map.get(&full_rel).cloned().unwrap_or_default();

        items.push(json!({
            "sub_path": sub_rel,
            "name": shown_name,
            "is_dir": e.is_dir,
            "media_type": mtype,
            "size": if e.is_dir { 0 } else { e.size },
            "mtime": e.mtime,
            "exif_date": exif_date,
            "exif_month": exif_date.chars().take(7).collect::<String>(),
            "exif_camera": null,
            "preview_thumbs": preview_subs,
            "item_count": cnt,
            "tags": tags,
        }));
    }

    let mut breadcrumbs = vec![json!({ "name": "Gốc", "path": "", "is_root": true })];
    if !rel_inside.is_empty() {
        let mut accum_path = base_target.clone();
        let mut accum_rel = String::new();
        for seg in rel_inside.split('/').filter(|s| !s.is_empty()) {
            accum_rel = if accum_rel.is_empty() {
                seg.to_string()
            } else {
                format!("{accum_rel}/{seg}")
            };
            let crumb_name = if !hide_fn {
                seg.to_string()
            } else {
                let mut sub_dirs: Vec<String> = fs::read_dir(&accum_path)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter_map(|ent| {
                        let n = ent.file_name().to_string_lossy().into_owned();
                        if !n.starts_with('.') && ent.file_type().ok().is_some_and(|ft| ft.is_dir())
                        {
                            Some(n)
                        } else {
                            None
                        }
                    })
                    .collect();
                sub_dirs.sort_by_key(|s| s.to_ascii_lowercase());
                if let Some(pos) = sub_dirs.iter().position(|d| d == seg) {
                    format!("Thư mục #{}", pos + 1)
                } else {
                    "Thư mục con".to_string()
                }
            };
            breadcrumbs.push(json!({
                "name": crumb_name,
                "path": accum_rel,
                "is_root": false,
            }));
            accum_path = accum_path.join(seg);
        }
    }

    Ok(json!({
        "is_single_file": false,
        "root_title": root_title,
        "current_dir": rel_inside,
        "breadcrumbs": breadcrumbs,
        "hide_filename": hide_fn,
        "e2ee": row.e2ee,
        "e2ee_key": row.e2ee_key,
        "strip_metadata": row.strip_metadata,
        "expires_at": row.expires_at,
        "view_count": row.view_count,
        "max_views": row.max_views,
        "items": items,
    }))
}

#[derive(Debug, Deserialize)]
pub struct PublicPinQuery {
    #[serde(default)]
    pub pin: String,
}

pub async fn public_share_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<PublicPinQuery>,
) -> Response {
    let cfg = match read_cfg(&state) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);

    let row_opt = state
        .db
        .with_conn(|conn| load_active_share(conn, &token))
        .ok()
        .flatten();
    let Some(mut row) = row_opt else {
        return (
            StatusCode::NOT_FOUND,
            Html("<h2 style='font-family:system-ui;text-align:center;margin-top:20vh;color:#ef4444'>❌ Link chia sẻ không tồn tại, đã hết hạn hoặc đã bị chủ sở hữu thu hồi.</h2>"),
        )
            .into_response();
    };

    if row.max_views > 0 && row.view_count >= row.max_views {
        return (
            StatusCode::FORBIDDEN,
            Html("<h2 style='font-family:system-ui;text-align:center;margin-top:20vh;color:#f59e0b'>🔒 Link chia sẻ này đã đạt giới hạn số lượt xem tối đa và tự động đóng.</h2>"),
        )
            .into_response();
    }

    if !row.pin_code.is_empty() {
        let (is_locked, retry_after) = state.security.is_pin_rate_locked(&client_ip, &token);
        if is_locked {
            let mins = retry_after / 60 + 1;
            let html = format!(
                r#"<!DOCTYPE html><html lang="vi" class="dark"><head><meta charset="utf-8">
                <title>Tạm khóa do nhập sai PIN</title></head>
                <body style="background:#09090b;color:#f8fafc;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
                    <div style="background:#18181c;padding:32px;border-radius:20px;text-align:center;max-width:380px;width:90%;border:1px solid rgba(239,68,68,0.3)">
                        <div style="font-size:2rem;margin-bottom:12px">⚠️</div>
                        <h3 style="color:#ef4444;margin:0 0 8px">Quá nhiều lần nhập sai mã PIN</h3>
                        <p style="color:#94a3b8;font-size:0.875rem">IP của bạn ({client_ip}) đã bị khóa tạm thời. Vui lòng thử lại sau {mins} phút.</p>
                    </div>
                </body></html>"#
            );
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(RETRY_AFTER, retry_after.to_string())],
                Html(html),
            )
                .into_response();
        }

        if !verify_pin_constant_time(&row.pin_code, &query.pin) {
            let mut has_error = false;
            if !query.pin.trim().is_empty() {
                let (now_locked, retry) = state.security.register_pin_rate_failure(
                    &client_ip,
                    &token,
                    PIN_RATE_LIMIT_MAX_ATTEMPTS,
                    PIN_RATE_LIMIT_LOCK_SECONDS,
                );
                if now_locked {
                    let html = format!(
                        r#"<!DOCTYPE html><html lang="vi" class="dark"><head><meta charset="utf-8">
                        <title>Tạm khóa do nhập sai PIN</title></head>
                        <body style="background:#09090b;color:#f8fafc;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
                            <div style="background:#18181c;padding:32px;border-radius:20px;text-align:center;max-width:380px;width:90%;border:1px solid rgba(239,68,68,0.3)">
                                <div style="font-size:2rem;margin-bottom:12px">⚠️</div>
                                <h3 style="color:#ef4444;margin:0 0 8px">Quá nhiều lần nhập sai mã PIN</h3>
                                <p style="color:#94a3b8;font-size:0.875rem">IP của bạn ({client_ip}) đã bị khóa tạm thời trong 15 phút. Vui lòng thử lại sau.</p>
                            </div>
                        </body></html>"#
                    );
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(RETRY_AFTER, retry.to_string())],
                        Html(html),
                    )
                        .into_response();
                }
                has_error = true;
            }

            let err_block = if has_error {
                r#"<p style="color:#f87171;font-size:0.8rem;margin-bottom:12px">Mã PIN không đúng! Thử sai quá 5 lần sẽ bị khóa 15 phút.</p>"#
            } else {
                ""
            };
            let html = format!(
                r#"<!DOCTYPE html><html lang="vi" class="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
                <title>Nội dung được bảo vệ bằng mã PIN</title></head>
                <body style="background:#020617;color:#f8fafc;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
                    <form id="pinForm" method="GET" action="/s/{token}" style="background:#0f172a;padding:32px;border-radius:20px;text-align:center;max-width:360px;width:90%;border:1px solid #1e293b;box-shadow:0 20px 50px rgba(0,0,0,0.6)">
                        <div style="width:52px;height:52px;background:rgba(37,99,235,0.2);color:#60a5fa;border-radius:16px;display:flex;align-items:center;justify-content:center;margin:0 auto 14px;font-size:1.5rem">🔒</div>
                        <h3 style="margin:0 0 6px">Nội dung được bảo vệ</h3>
                        <p style="color:#94a3b8;font-size:0.85rem;margin-bottom:18px">Nhập mã PIN do người chia sẻ cung cấp để mở Eclipse Studio:</p>
                        {err_block}
                        <input type="password" name="pin" placeholder="Nhập mã PIN..." required autofocus
                            style="width:100%;box-sizing:border-box;padding:12px;border-radius:12px;border:1px solid #334155;background:#1e293b;color:#fff;text-align:center;font-size:1.05rem;margin-bottom:16px;outline:none"/>
                        <button type="submit" style="width:100%;background:#2563eb;color:#fff;border:none;padding:12px;border-radius:12px;font-weight:bold;cursor:pointer;font-size:0.95rem">Mở khóa nội dung</button>
                    </form>
                    <script>
                      document.getElementById('pinForm').addEventListener('submit', function(e) {{
                        e.preventDefault();
                        const pinVal = this.querySelector('input[name="pin"]').value;
                        location.href = '/s/{token}?pin=' + encodeURIComponent(pinVal) + location.hash;
                      }});
                    </script>
                </body></html>"#
            );
            return Html(html).into_response();
        }
        state.security.clear_pin_rate_failure(&client_ip, &token);
    }

    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !is_social_preview_bot(ua) {
        if let Ok(Some(updated)) = state.db.with_conn(|conn| {
            conn.execute(
                "UPDATE shares SET view_count = view_count + 1 WHERE token = ?1",
                params![token],
            )?;
            load_active_share(conn, &token)
        }) {
            row = updated;
        }
        log_share_visit(&state, &cfg, &token, &headers, &client_ip, "view");
    }

    let initial_data = match build_shared_listing_value(&state, &cfg, &row, "") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let initial_json = serde_json::to_string(&initial_data).unwrap_or_else(|_| "{}".to_string());
    let safe_pin_js = query.pin.replace('\\', "\\\\").replace('"', "\\\"");

    let template_path = cfg.templates_dir.join("share_studio.html");
    let template_str = tokio::fs::read_to_string(&template_path)
        .await
        .unwrap_or_else(|_| {
            "<html><body><h2>Lỗi: Không tìm thấy file giao diện templates/share_studio.html</h2></body></html>".to_string()
        });

    let html_out = template_str
        .replace("__SHARE_TOKEN__", &token)
        .replace("__SHARE_PIN__", &safe_pin_js)
        .replace("__INITIAL_DATA_JSON__", &initial_json);

    Html(html_out).into_response()
}

#[derive(Debug, Deserialize)]
pub struct PublicListQuery {
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub pin: String,
}

pub async fn list_shared_items_api(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<PublicListQuery>,
) -> Response {
    let cfg = match read_cfg(&state) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);
    let row = match validate_public_share_access(&state, &token, &query.pin, &client_ip) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match build_shared_listing_value(&state, &cfg, &row, &query.dir) {
        Ok(v) => Json(v).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Debug, Deserialize)]
pub struct PublicThumbQuery {
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub pin: String,
    #[serde(default = "default_sm")]
    pub size: String,
}

fn default_sm() -> String {
    "sm".to_string()
}

pub async fn get_shared_thumbnail(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<PublicThumbQuery>,
) -> Response {
    let cfg = match read_cfg(&state) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);
    let row = match validate_public_share_access(&state, &token, &query.pin, &client_ip) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let target = match resolve_within_shared_base(&cfg.root_dir, &row.rel_path, &query.sub) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };

    let store = state.thumb_store.clone();
    let size_tier = query.size.clone();
    let res = tokio::task::spawn_blocking(move || {
        ensure_thumbnail_blob(&cfg.root_dir, &cfg.system_dir, &store, &target, &size_tier)
    })
    .await;

    match res {
        Ok(Ok(Some((bytes, mime_type, cache_key)))) => {
            let etag = format!("\"{cache_key}\"");
            if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag.as_str()) {
                return (
                    StatusCode::NOT_MODIFIED,
                    [
                        (CACHE_CONTROL, "public, max-age=31536000, immutable"),
                        (ETAG, etag.as_str()),
                    ],
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, mime_type.as_str()),
                    (CACHE_CONTROL, "public, max-age=31536000, immutable"),
                    (ETAG, etag.as_str()),
                ],
                bytes,
            )
                .into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Không có thumbnail" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct PublicRawQuery {
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub pin: String,
    #[serde(default)]
    pub download: i32,
    #[serde(default)]
    pub transcode: i32,
    #[serde(default)]
    pub start: f64,
}

pub async fn access_shared_raw(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<PublicRawQuery>,
) -> Response {
    let cfg = match read_cfg(&state) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);
    let row = match validate_public_share_access(&state, &token, &query.pin, &client_ip) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let target = match resolve_within_shared_base(&cfg.root_dir, &row.rel_path, &query.sub) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };
    if !target.exists() || target.is_dir() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Tệp không tồn tại" })),
        )
            .into_response();
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext_lower = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    let tok6: String = token.chars().take(6).collect();
    let anon_name = if row.hide_filename {
        format!("shared_{tok6}{ext_lower}")
    } else {
        file_name.clone()
    };
    let mtype = get_media_type_by_name(&file_name, false);
    let real_mime = get_clean_mime(&target);
    let file_size = fs::metadata(&target).map(|m| m.len()).unwrap_or(0);

    if query.transcode == 1 && mtype == "video" {
        if let Ok(mut child) = spawn_ffmpeg_transcode(&target, query.start).await {
            if let Some(stdout) = child.stdout.take() {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
                let stream = ReaderStream::with_capacity(stdout, 64 * 1024);
                let mut resp = Response::new(Body::from_stream(stream));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return resp;
            }
        }
    }

    let x_e2e_proof = headers
        .get("x-e2e-proof")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if row.e2ee && x_e2e_proof.is_some() && query.download == 0 && file_size <= 50 * 1024 * 1024 {
        let proof = x_e2e_proof.unwrap();
        let should_strip = mtype == "image"
            && row.strip_metadata
            && !matches!(ext_lower.as_str(), ".svg" | ".gif" | ".ico");
        let t_clone = target.clone();
        let mime_fallback = real_mime.to_string();

        let enc_res = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String, &'static str, &'static str), String> {
            let (plain, out_mime) = if should_strip {
                match strip_image_metadata_bytes(&t_clone) {
                    Ok((b, m)) => (b, m.to_string()),
                    Err(_) => (fs::read(&t_clone).map_err(|e| e.to_string())?, mime_fallback),
                }
            } else {
                (fs::read(&t_clone).map_err(|e| e.to_string())?, mime_fallback)
            };

            match aes_gcm_encrypt_bytes(&plain, &proof) {
                Ok(enc) => Ok((enc, out_mime, "AES-256-GCM", "aes-gcm")),
                Err(_) => Ok((xor_encrypt_bytes(&plain, &proof), out_mime, "XOR-64K", "xor-64k")),
            }
        })
        .await;

        if let Ok(Ok((enc_bytes, orig_mime, cipher_hdr, enc_hdr))) = enc_res {
            let safe_name = urlencoding::encode(&anon_name).into_owned();
            let mut resp = (StatusCode::OK, enc_bytes.clone()).into_response();
            let hdrs = resp.headers_mut();
            hdrs.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(v) = HeaderValue::from_str(&orig_mime) {
                hdrs.insert("x-orig-mime", v);
            }
            if let Ok(v) = HeaderValue::from_str(&safe_name) {
                hdrs.insert("x-orig-name", v);
            }
            if let Ok(v) = HeaderValue::from_str(&enc_bytes.len().to_string()) {
                hdrs.insert("x-orig-size", v);
            }
            hdrs.insert("x-e2ee-cipher", HeaderValue::from_static(cipher_hdr));
            hdrs.insert("x-eclipse-enc", HeaderValue::from_static(enc_hdr));
            hdrs.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return resp;
        }
    }

    if mtype == "image"
        && row.strip_metadata
        && !matches!(ext_lower.as_str(), ".svg" | ".gif" | ".ico")
    {
        let t_clone = target.clone();
        if let Ok(Ok((clean_bytes, mime))) =
            tokio::task::spawn_blocking(move || strip_image_metadata_bytes(&t_clone)).await
        {
            if query.download == 1 {
                log_share_visit(&state, &cfg, &token, &headers, &client_ip, "download");
            }
            let disp = if query.download == 1 {
                "attachment"
            } else {
                "inline"
            };
            let encoded = urlencoding::encode(&anon_name);
            let cd = format!("{disp}; filename*=UTF-8''{encoded}");
            return (
                StatusCode::OK,
                [(CONTENT_TYPE, mime.to_string()), (CONTENT_DISPOSITION, cd)],
                clean_bytes,
            )
                .into_response();
        }
    }

    if query.download == 1 {
        log_share_visit(&state, &cfg, &token, &headers, &client_ip, "download");
        return build_range_file_response(&target, &headers, Some(&anon_name), true).await;
    }

    build_range_file_response(&target, &headers, Some(&anon_name), false).await
}

pub async fn download_shared_folder_zip(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
    AxumPath(token): AxumPath<String>,
    Query(query): Query<PublicListQuery>,
) -> Response {
    let cfg = match read_cfg(&state) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext.as_ref());
    let client_ip = extract_real_client_ip(&headers, &direct_ip);
    let row = match validate_public_share_access(&state, &token, &query.pin, &client_ip) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    log_share_visit(&state, &cfg, &token, &headers, &client_ip, "download_zip");

    let target_dir = match resolve_within_shared_base(&cfg.root_dir, &row.rel_path, &query.dir) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };
    if !target_dir.exists() || !target_dir.is_dir() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Thư mục cần tải không tồn tại" })),
        )
            .into_response();
    }

    let tok6: String = token.chars().take(6).collect();
    let dir_name = target_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "folder".to_string());
    let zip_name = if row.hide_filename {
        format!("shared_folder_{tok6}.zip")
    } else {
        format!("{dir_name}.zip")
    };

    let t_clone = target_dir.clone();
    match tokio::task::spawn_blocking(move || build_folder_zip_bytes(&t_clone)).await {
        Ok(Ok(zip_bytes)) => {
            let encoded = urlencoding::encode(&zip_name);
            let cd = format!("attachment; filename*=UTF-8''{encoded}");
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, "application/zip".to_string()),
                    (CONTENT_DISPOSITION, cd),
                ],
                zip_bytes,
            )
                .into_response()
        }
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": "Không thể đóng gói thư mục ZIP" })),
        )
            .into_response(),
    }
}
