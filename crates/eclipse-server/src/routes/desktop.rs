use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use eclipse_core::config::{get_active_admin_domain, get_active_share_domain, read_env_file};
use eclipse_core::db::get_setting;
use eclipse_core::updater::check_for_updates;

use crate::middleware::direct_ip_from_headers_or_ext;
use crate::routes::auth::{is_local_direct_request, resolve_license_info};
use crate::state::AppState;

fn ensure_loopback_only(
    headers: &HeaderMap,
    conn_ext: Option<&ConnectInfo<SocketAddr>>,
) -> Result<(), (StatusCode, Json<Value>)> {
    let direct_ip = direct_ip_from_headers_or_ext(conn_ext);
    if !is_local_direct_request(headers, &direct_ip) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": "🔒 Control Center chỉ cho phép truy cập trực tiếp từ Localhost trên máy tính chủ."
            })),
        ));
    }
    Ok(())
}

pub async fn control_center_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    if let Err(err) = ensure_loopback_only(&headers, conn_ext.as_ref()) {
        return err.into_response();
    }

    let templates_dir = state
        .config
        .read()
        .map(|c| c.templates_dir.clone())
        .unwrap_or_default();
    let html_path = templates_dir.join("control_center.html");
    match tokio::fs::read_to_string(&html_path).await {
        Ok(content) => Html(content).into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Html("<h2>Lỗi: Không tìm thấy templates/control_center.html</h2>".to_string()),
        )
            .into_response(),
    }
}

pub async fn desktop_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    ensure_loopback_only(&headers, conn_ext.as_ref())?;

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

    let (runtime_share, runtime_admin, runtime_public) = state
        .db
        .with_conn(|conn| {
            Ok((
                get_setting(conn, "runtime_share_domain", ""),
                get_setting(conn, "runtime_admin_domain", ""),
                get_setting(conn, "runtime_public_domain", ""),
            ))
        })
        .unwrap_or_default();

    let fallback_origin = format!("http://127.0.0.1:{}", cfg.server_port);
    let admin_dom =
        get_active_admin_domain(&cfg.env_file, cfg.server_port, &fallback_origin, &runtime_admin);
    let share_dom = get_active_share_domain(
        &cfg.env_file,
        cfg.server_port,
        &fallback_origin,
        &runtime_share,
        &runtime_public,
    );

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

    let license = resolve_license_info(&state, &cfg);
    let logs: Vec<String> = state
        .logs
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default();

    Ok(Json(json!({
        "app_version": cfg.app_version,
        "root_dir": cfg.root_dir.to_string_lossy().into_owned(),
        "server_port": cfg.server_port,
        "read_only_mode": cfg.read_only_mode,
        "app_lang": app_lang,
        "app_theme": app_theme,
        "public_share_domain": share_dom,
        "admin_private_domain": admin_dom,
        "license": license,
        "logs": logs,
    })))
}

pub async fn desktop_check_update(
    headers: HeaderMap,
    conn_ext: Option<ConnectInfo<SocketAddr>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    ensure_loopback_only(&headers, conn_ext.as_ref())?;
    let info = check_for_updates(None, None).await;
    let val = serde_json::to_value(info).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": format!("Serialize error: {e}") })),
        )
    })?;
    Ok(Json(val))
}
