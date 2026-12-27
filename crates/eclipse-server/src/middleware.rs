use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use axum::async_trait;
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::{HeaderName, HeaderValue, AUTHORIZATION, CACHE_CONTROL, HOST, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde_json::json;

use eclipse_core::config::read_env_file;
use eclipse_core::db::get_setting;
use eclipse_core::security::{
    is_loopback_ip, now_secs, verify_auth_token, verify_trusted_token_str, MAX_FAILED_ATTEMPTS,
    TRUSTED_COOKIE_NAME,
};

use crate::state::AppState;

const CSP_POLICY: &str = concat!(
    "default-src 'self'; ",
    "script-src 'self' 'unsafe-inline'; ",
    "style-src 'self' 'unsafe-inline'; ",
    "img-src 'self' data: blob:; ",
    "media-src 'self' blob: data:; ",
    "connect-src 'self' blob: data:; ",
    "font-src 'self' data:; ",
    "object-src 'none'; ",
    "base-uri 'self'; ",
    "form-action 'self'; ",
    "frame-ancestors 'self';"
);

const FAKE_NGINX_404_HTML: &str = concat!(
    "<html><head><title>404 Not Found</title></head>",
    "<body bgcolor='white'><center><h1>404 Not Found</h1></center>",
    "<hr><center>nginx</center></body></html>"
);

pub fn extract_real_client_ip(headers: &HeaderMap, direct_ip: &str) -> String {
    if is_loopback_ip(direct_ip) {
        if let Some(cf) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return cf.to_string();
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = xff.split(',').map(str::trim).filter(|s| !s.is_empty()).last() {
                return last.to_string();
            }
        }
    }
    direct_ip.to_string()
}

pub fn direct_ip_from_headers_or_ext(req_ext: Option<&ConnectInfo<SocketAddr>>) -> String {
    req_ext
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

pub fn is_local_or_tailscale_ip(ip_str: &str) -> bool {
    let trimmed = ip_str.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => is_local_or_tailscale_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_local_or_tailscale_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            // Unique local fc00::/7 or link-local fe80::/10
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn is_local_or_tailscale_v4(v4: std::net::Ipv4Addr) -> bool {
    if v4.is_loopback() || v4.is_private() || v4.is_link_local() {
        return true;
    }
    // Tailscale CGNAT 100.64.0.0/10
    (u32::from(v4) & 0xFFC0_0000) == 0x6440_0000
}

pub fn is_share_only_asset(path: &str) -> bool {
    path.starts_with("/s/")
        || path.starts_with("/api/public/")
        || path == "/i18n.js"
        || path == "/manifest.json"
        || path == "/sw.js"
        || path == "/apple-touch-icon.png"
        || path.starts_with("/api/system/pwa-icon/")
        || path.starts_with("/vendor/")
        || path.starts_with("/icons/")
}

fn is_allowed_public_route(path: &str) -> bool {
    is_share_only_asset(path)
        || path.starts_with("/api/auth/trust-device")
        || path.starts_with("/pair")
}

pub fn is_request_from_public_proxy(headers: &HeaderMap, direct_ip: &str) -> bool {
    if !is_local_or_tailscale_ip(direct_ip) {
        return true;
    }
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_proxy_headers =
        headers.contains_key("x-forwarded-for") || headers.contains_key("cf-connecting-ip");

    host.contains("ngrok")
        || host.contains("cloudflare")
        || host.contains("duckdns")
        || (is_loopback_ip(direct_ip) && has_proxy_headers)
}

pub fn is_disposable_share_only_host(headers: &HeaderMap, env_file: &Path) -> bool {
    let host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !host.contains("trycloudflare.com") {
        return false;
    }
    let env_map = read_env_file(env_file);
    let mode = env_map
        .get("TUNNEL_MODE")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let ngrok_dom = env_map
        .get("NGROK_DOMAIN")
        .map(|s| s.trim())
        .unwrap_or("");
    let custom_dom = env_map
        .get("CUSTOM_DOMAIN")
        .map(|s| s.trim())
        .unwrap_or("");
    (mode == "ngrok" && !ngrok_dom.is_empty()) || (mode == "custom" && !custom_dom.is_empty())
}

pub fn extract_query_param(query: Option<&str>, keys: &[&str]) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if keys.contains(&k) && !v.is_empty() {
                let decoded = urlencoding::decode(v)
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|_| v.to_string());
                if !decoded.trim().is_empty() {
                    return Some(decoded.trim().to_string());
                }
            }
        }
    }
    None
}

const TRUSTED_TOKEN_CACHE_TTL: Duration = Duration::from_secs(15);
const TRUSTED_TOKEN_CACHE_CAP: usize = 256;
const GEO_BLOCK_CACHE_TTL: Duration = Duration::from_secs(5);

fn verify_single_trusted_token(
    state: &AppState,
    secret_key: &str,
    raw_token: &str,
    client_ip: &str,
) -> bool {
    let token = raw_token.trim();
    if token.is_empty() {
        return false;
    }

    if let Ok(guard) = state.trusted_token_cache.read() {
        if let Some(cached_at) = guard.get(token) {
            if cached_at.elapsed() < TRUSTED_TOKEN_CACHE_TTL {
                return true;
            }
        }
    }

    let ok = state
        .db
        .with_conn(|conn| Ok(verify_trusted_token_str(conn, secret_key, token, client_ip)))
        .unwrap_or(false);

    if ok {
        if let Ok(mut guard) = state.trusted_token_cache.write() {
            if guard.len() >= TRUSTED_TOKEN_CACHE_CAP {
                guard.retain(|_, ts| ts.elapsed() < TRUSTED_TOKEN_CACHE_TTL);
                if guard.len() >= TRUSTED_TOKEN_CACHE_CAP {
                    if let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, ts)| *ts)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest_key);
                    }
                }
            }
            guard.insert(token.to_string(), Instant::now());
        }
    }

    ok
}

/// Verifies only explicit trusted-device credentials (cookie, `x-trusted-device`, or `trust_key`/`key`).
pub fn verify_device_cert_request(
    state: &AppState,
    headers: &HeaderMap,
    query: Option<&str>,
    client_ip: &str,
) -> (bool, Option<String>) {
    let secret_key = state
        .config
        .read()
        .map(|c| c.secret_key.clone())
        .unwrap_or_default();

    let jar = CookieJar::from_headers(headers);
    if let Some(cookie_val) = jar.get(TRUSTED_COOKIE_NAME).map(|c| c.value().to_string()) {
        if verify_single_trusted_token(state, &secret_key, &cookie_val, client_ip) {
            return (true, None);
        }
    }

    if let Some(hdr_val) = headers
        .get("x-trusted-device")
        .and_then(|v| v.to_str().ok())
    {
        if verify_single_trusted_token(state, &secret_key, hdr_val, client_ip) {
            return (true, None);
        }
    }

    if let Some(q_key) = extract_query_param(query, &["trust_key"]) {
        if verify_single_trusted_token(state, &secret_key, &q_key, client_ip) {
            return (true, Some(q_key));
        }
    }

    (false, None)
}

pub fn verify_admin_bearer_or_query_token(
    state: &AppState,
    headers: &HeaderMap,
    query: Option<&str>,
) -> bool {
    let secret_key = state
        .config
        .read()
        .map(|c| c.secret_key.clone())
        .unwrap_or_default();

    let raw_admin = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .or_else(|| extract_query_param(query, &["token"]));

    if let Some(tok) = raw_admin {
        return verify_auth_token(&tok, &secret_key);
    }

    false
}

pub fn verify_trusted_device_request(
    state: &AppState,
    headers: &HeaderMap,
    query: Option<&str>,
    client_ip: &str,
) -> (bool, Option<String>) {
    let (cert_ok, q_trust) = verify_device_cert_request(state, headers, query, client_ip);
    if cert_ok {
        return (true, q_trust);
    }

    if verify_admin_bearer_or_query_token(state, headers, query) {
        return (true, None);
    }

    (false, None)
}

async fn check_country_vn(state: &AppState, ip_str: &str, headers: &HeaderMap) -> bool {
    if is_local_or_tailscale_ip(ip_str) {
        return true;
    }
    if let Some(cf_country) = headers
        .get("cf-ipcountry")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
    {
        return cf_country == "VN";
    }
    {
        let cache = state.geo_vn_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(&allowed) = cache.get(ip_str) {
            return allowed;
        }
    }

    let url = format!("http://ip-api.com/json/{ip_str}?fields=status,countryCode");
    let fetched = match state.http_client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            match resp.json::<serde_json::Value>().await {
                Ok(v) if v.get("status").and_then(|s| s.as_str()) == Some("success") => v
                    .get("countryCode")
                    .and_then(|c| c.as_str())
                    .map(|cc| cc.trim().eq_ignore_ascii_case("VN")),
                _ => None,
            }
        }
        _ => None,
    };

    let Some(is_vn) = fetched else {
        return true;
    };

    let mut cache = state.geo_vn_cache.lock().unwrap_or_else(|p| p.into_inner());
    if cache.len() > 5000 {
        cache.clear();
    }
    cache.insert(ip_str.to_string(), is_vn);
    is_vn
}

fn request_is_https(headers: &HeaderMap, uri_scheme: Option<&str>) -> bool {
    if uri_scheme.is_some_and(|s| s.eq_ignore_ascii_case("https")) {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("https"))
        .unwrap_or(false)
}

fn apply_security_headers(resp: &mut Response, path: &str, is_https: bool, is_fake_404: bool) {
    let hdrs = resp.headers_mut();
    let base_headers: [(&str, &str); 6] = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "SAMEORIGIN"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        ),
        ("x-xss-protection", "1; mode=block"),
    ];
    for (k, v) in base_headers {
        if let (Ok(name), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v))
        {
            hdrs.insert(name, val);
        }
    }

    if is_fake_404 {
        return;
    }

    if matches!(path, "/" | "/index.html" | "/i18n.js" | "/sw.js")
        || path.starts_with("/api/fs/")
        || path.starts_with("/api/system/")
    {
        hdrs.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
        );
    }

    hdrs.insert(
        HeaderName::from_static("server"),
        HeaderValue::from_static("Eclipse-Rust-Shield"),
    );

    if is_https {
        hdrs.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
        );
    }

    if let Ok(csp_val) = HeaderValue::from_str(CSP_POLICY) {
        hdrs.insert(
            HeaderName::from_static("content-security-policy"),
            csp_val,
        );
    }
}

fn fake_404_response(path: &str, is_https: bool) -> Response {
    let mut resp = (
        StatusCode::NOT_FOUND,
        [(
            CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, max-age=0",
        )],
        Html(FAKE_NGINX_404_HTML),
    )
        .into_response();
    apply_security_headers(&mut resp, path, is_https, true);
    resp
}

pub async fn waf_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let direct_ip = direct_ip_from_headers_or_ext(req.extensions().get::<ConnectInfo<SocketAddr>>());
    let client_ip = extract_real_client_ip(req.headers(), &direct_ip);
    let path = req.uri().path().to_string();
    let query_opt = req.uri().query().map(str::to_string);
    let is_https = request_is_https(req.headers(), req.uri().scheme_str());

    if let Some(until) = state.security.is_ip_banned(&client_ip) {
        let remain_min = ((until - now_secs()) / 60.0).ceil().max(1.0) as i64;
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "detail": format!(
                    "🛡️ Tường lửa: IP của bạn ({client_ip}) đã bị khóa {remain_min} phút do nhập sai quá {MAX_FAILED_ATTEMPTS} lần."
                )
            })),
        )
            .into_response();
        apply_security_headers(&mut resp, &path, is_https, false);
        return resp;
    }

    let geo_block_enabled = {
        let cached = state
            .geo_block_cache
            .read()
            .ok()
            .and_then(|g| *g)
            .filter(|(_, ts)| ts.elapsed() < GEO_BLOCK_CACHE_TTL);
        if let Some((enabled, _)) = cached {
            enabled
        } else {
            let enabled = state
                .db
                .with_conn(|conn| Ok(get_setting(conn, "geo_block_foreign", "0") == "1"))
                .unwrap_or(false);
            if let Ok(mut guard) = state.geo_block_cache.write() {
                *guard = Some((enabled, Instant::now()));
            }
            enabled
        }
    };

    let share_only = is_share_only_asset(&path);
    if geo_block_enabled && !share_only && !check_country_vn(&state, &client_ip, req.headers()).await
    {
        let mut resp = (
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": format!("🛡️ Geo-Block: Từ chối kết nối từ địa chỉ IP nước ngoài ({client_ip}).")
            })),
        )
            .into_response();
        apply_security_headers(&mut resp, &path, is_https, false);
        return resp;
    }

    let env_file = state
        .config
        .read()
        .map(|c| c.env_file.clone())
        .unwrap_or_default();

    let (device_trusted, verified_q_trust) = verify_device_cert_request(
        &state,
        req.headers(),
        query_opt.as_deref(),
        &client_ip,
    );
    let trusted = device_trusted
        || verify_admin_bearer_or_query_token(&state, req.headers(), query_opt.as_deref());

    if is_request_from_public_proxy(req.headers(), &direct_ip) {
        if is_disposable_share_only_host(req.headers(), &env_file) && !share_only && !device_trusted {
            return fake_404_response(&path, is_https);
        }
        if !is_allowed_public_route(&path) && !trusted {
            return fake_404_response(&path, is_https);
        }
    }

    let mut resp = next.run(req).await;

    if let Some(q_trust) = verified_q_trust {
        let mut cookie_str = Cookie::build((TRUSTED_COOKIE_NAME, q_trust))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(is_https)
            .to_string();
        cookie_str.push_str("; Max-Age=7776000");
        if let Ok(val) = HeaderValue::from_str(&cookie_str) {
            resp.headers_mut().append(SET_COOKIE, val);
        }
        resp.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        );
    }

    apply_security_headers(&mut resp, &path, is_https, false);
    resp
}

pub struct RequireAuth;

#[async_trait]
impl FromRequestParts<AppState> for RequireAuth {
    type Rejection = (StatusCode, Json<serde_json::Value>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let mut raw_token: Option<String> = extract_query_param(parts.uri.query(), &["token"]);

        if raw_token.is_none() {
            if let Some(auth_hdr) = parts
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                if let Some(bearer) = auth_hdr.strip_prefix("Bearer ") {
                    if !bearer.trim().is_empty() {
                        raw_token = Some(bearer.trim().to_string());
                    }
                }
            }
        }

        if raw_token.is_none() {
            let jar = CookieJar::from_headers(&parts.headers);
            raw_token = jar
                .get("eclipse_token")
                .map(|c| c.value().to_string());
        }

        let secret = state
            .config
            .read()
            .map(|c| c.secret_key.clone())
            .unwrap_or_default();

        if let Some(tok) = raw_token {
            if verify_auth_token(&tok, &secret) {
                return Ok(RequireAuth);
            }
        }

        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "detail": "Unauthorized - Vui lòng đăng nhập" })),
        ))
    }
}
