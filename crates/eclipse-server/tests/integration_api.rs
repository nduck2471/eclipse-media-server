use std::fs;
use std::io::{Cursor, Read};
use std::path::PathBuf;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};
use serde_json::{json, Value};
use tower::ServiceExt;
use zip::ZipArchive;

use eclipse_core::config::AppConfig;
use eclipse_core::security::{aes_gcm_decrypt_bytes, compute_totp_at, now_unix};
use eclipse_server::middleware::is_local_or_tailscale_ip;
use eclipse_server::{build_router, AppState};

struct TempFixture {
    root: PathBuf,
    static_dir: PathBuf,
    templates_dir: PathBuf,
}

impl TempFixture {
    fn new(name: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "eclipse_srv_it_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("media");
        let static_dir = base.join("static");
        let templates_dir = base.join("templates");
        fs::create_dir_all(root.join("vacation")).unwrap();
        fs::create_dir_all(&static_dir).unwrap();
        fs::create_dir_all(&templates_dir).unwrap();

        // Write a real 64x64 PNG inside root and vacation
        let img = DynamicImage::ImageRgb8(ImageBuffer::from_fn(64, 64, |x, y| {
            Rgb([(x * 3) as u8, (y * 3) as u8, 120])
        }));
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();
        fs::write(root.join("photo.png"), &png_bytes).unwrap();
        fs::write(root.join("vacation/clip.png"), &png_bytes).unwrap();
        fs::write(root.join("cover.jpg"), b"fakejpg-stream-payload-0123456789").unwrap();
        fs::write(
            root.join("sub.srt"),
            "1\r\n00:00:01,000 --> 00:00:02,500\r\nXin chao\r\n",
        )
        .unwrap();

        fs::write(static_dir.join("index.html"), b"<html>Eclipse</html>").unwrap();
        fs::write(static_dir.join("logo.svg"), b"<svg><circle r='10'/></svg>").unwrap();
        fs::write(
            templates_dir.join("share_studio.html"),
            b"<html><script>const T='__SHARE_TOKEN__';const P='__SHARE_PIN__';const D=__INITIAL_DATA_JSON__;</script></html>",
        )
        .unwrap();
        fs::write(
            templates_dir.join("control_center.html"),
            b"<html>ControlCenter</html>",
        )
        .unwrap();

        Self {
            root,
            static_dir,
            templates_dir,
        }
    }

    fn base(&self) -> PathBuf {
        self.root.parent().unwrap().to_path_buf()
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

fn setup_app(fx: &TempFixture, extra_env: &str) -> (AppState, axum::Router) {
    let env_path = fx.base().join(".env");
    fs::write(
        &env_path,
        format!(
            "ECLIPSE_ROOT={}\nECLIPSE_PASSWORD=pass1234\nECLIPSE_SECRET=rust_secret_abc\n{extra_env}",
            fx.root.display()
        ),
    )
    .unwrap();

    let mut cfg =
        AppConfig::load(Some(env_path), None, Some(0), Some(fx.static_dir.clone())).unwrap();
    cfg.templates_dir = fx.templates_dir.clone();
    let state = AppState::from_config(cfg).unwrap();
    let app = build_router(state.clone());
    (state, app)
}

async fn login_token(app: &axum::Router) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"pass1234"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    v["token"].as_str().unwrap().to_string()
}

fn multipart_body(boundary: &str, field_name: &str, filename: &str, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    buf.extend_from_slice(data);
    buf.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    buf
}

#[tokio::test]
async fn test_stage1_api_parity_and_sandbox() {
    let fx = TempFixture::new("parity");
    let (state, app) = setup_app(&fx, "");

    state
        .db
        .with_conn(|conn| {
            conn.execute(
                "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime) VALUES ('cover.jpg', 'cover.jpg', 0, 'image', 31, 1700000000)",
                [],
            )?;
            conn.execute(
                "INSERT INTO tags (id, name, color) VALUES (1, 'Featured', '#c25e1a')",
                [],
            )?;
            conn.execute(
                "INSERT INTO file_tags (rel_path, tag_id) VALUES ('cover.jpg', 1)",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    // 1. Health endpoint
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["engine"], "rust-axum");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));

    // 2. Protected route rejects unauthenticated access
    let resp_unauth = app
        .clone()
        .oneshot(Request::builder().uri("/api/system/info").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Wrong password returns 401
    let resp_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid login returns 200 + token + both HttpOnly cookies
    let resp_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"pass1234"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let set_cookies: Vec<String> = resp_ok
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|h| h.to_str().unwrap().to_string())
        .collect();
    assert!(set_cookies.iter().any(|c| c.starts_with("eclipse_token=")));

    let login_bytes = axum::body::to_bytes(resp_ok.into_body(), 1024 * 64).await.unwrap();
    let login_json: Value = serde_json::from_slice(&login_bytes).unwrap();
    let token = login_json["token"].as_str().unwrap().to_string();

    // 5. Authorized /api/system/info
    let resp_info = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/info")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_info.status(), StatusCode::OK);

    // 6. Authorized /api/fs/list returns folder with previews & tagged file
    let resp_fs = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/list?path=")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_fs.status(), StatusCode::OK);
    let fs_bytes = axum::body::to_bytes(resp_fs.into_body(), 1024 * 64).await.unwrap();
    let fs_json: Value = serde_json::from_slice(&fs_bytes).unwrap();
    let items = fs_json["items"].as_array().unwrap();
    let vacation = items.iter().find(|i| i["name"] == "vacation").unwrap();
    assert_eq!(vacation["is_dir"], true);
    assert_eq!(vacation["item_count"], 1);
    assert_eq!(vacation["preview_thumbs"][0], "vacation/clip.png");
    let cover = items.iter().find(|i| i["name"] == "cover.jpg").unwrap();
    assert_eq!(cover["tags"][0]["name"], "Featured");

    // 7. Authorized /api/tags returns count = 1
    let resp_tags = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/tags")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_tags.status(), StatusCode::OK);
    let tags_bytes = axum::body::to_bytes(resp_tags.into_body(), 1024 * 64).await.unwrap();
    let tags_json: Value = serde_json::from_slice(&tags_bytes).unwrap();
    assert_eq!(tags_json[0]["name"], "Featured");
    assert_eq!(tags_json[0]["count"], 1);

    // 8. Traversal attempt blocked with 403 Forbidden
    let resp_trav = app
        .oneshot(
            Request::builder()
                .uri("/api/fs/list?path=../secret")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_trav.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_waf_dual_domain_geo_ban_and_headers() {
    assert!(is_local_or_tailscale_ip("127.0.0.1"));
    assert!(is_local_or_tailscale_ip("10.1.2.3"));
    assert!(is_local_or_tailscale_ip("192.168.1.50"));
    assert!(is_local_or_tailscale_ip("172.16.0.1"));
    assert!(is_local_or_tailscale_ip("100.64.0.1"));
    assert!(is_local_or_tailscale_ip("100.127.255.254"));
    assert!(!is_local_or_tailscale_ip("8.8.8.8"));
    assert!(!is_local_or_tailscale_ip("100.128.0.1"));

    let fx = TempFixture::new("waf");
    let (state, app) = setup_app(&fx, "TUNNEL_MODE=ngrok\nNGROK_DOMAIN=admin.ngrok-free.app\n");
    let token = login_token(&app).await;

    // Security headers on normal route + HSTS on HTTPS
    let resp_sec = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/info")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-forwarded-proto", "https")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_sec.status(), StatusCode::OK);
    assert_eq!(resp_sec.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(resp_sec.headers().get("x-frame-options").unwrap(), "SAMEORIGIN");
    assert_eq!(resp_sec.headers().get("server").unwrap(), "Eclipse-Rust-Shield");
    assert!(resp_sec.headers().get("strict-transport-security").is_some());
    assert!(resp_sec.headers().get("content-security-policy").is_some());
    assert!(resp_sec
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));

    // Disposable trycloudflare.com host blocks admin routes even with Bearer token, allows share assets
    let resp_disp_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header(header::HOST, "random-sub.trycloudflare.com")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_disp_blocked.status(), StatusCode::NOT_FOUND);
    let fake_html = String::from_utf8(
        axum::body::to_bytes(resp_disp_blocked.into_body(), 1024 * 16)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(fake_html.contains("nginx"));

    let resp_disp_asset = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/apple-touch-icon.png")
                .header(header::HOST, "random-sub.trycloudflare.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_disp_asset.status(), StatusCode::OK);

    // Public proxy (ngrok host) without trusted device returns fake nginx 404 on admin API
    let resp_proxy_untrusted = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header(header::HOST, "admin.ngrok-free.app")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_proxy_untrusted.status(), StatusCode::NOT_FOUND);

    // Public proxy with valid trust_key sets cookie and allows access
    let resp_trust_link = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/trust-link")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_trust_link.status(), StatusCode::OK);
    let tl_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_trust_link.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    let magic_url = tl_json["magic_url"].as_str().unwrap();
    let key_param = magic_url.split("key=").nth(1).unwrap();

    // The short-lived pairing key must NOT work as a standing trust_key credential.
    let resp_proxy_q = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/health?trust_key={key_param}"))
                .header(header::HOST, "admin.ngrok-free.app")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_proxy_q.status(), StatusCode::NOT_FOUND);

    // It can only be exchanged for a per-device HttpOnly cookie via /api/auth/trust-device,
    // and the resulting page/redirect must not carry the device token in the URL.
    let resp_activate = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/trust-device?key={key_param}"))
                .header(header::HOST, "admin.ngrok-free.app")
                .header(header::USER_AGENT, "Mozilla/5.0 (Windows NT 10.0) Chrome/124.0 Safari/537.36")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_activate.status(), StatusCode::OK);
    let device_cookie = resp_activate
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|v| v.starts_with("eclipse_trusted_device="))
        .expect("trusted device cookie must be set");
    assert!(device_cookie.contains("HttpOnly"));
    let activate_body = String::from_utf8(
        axum::body::to_bytes(resp_activate.into_body(), 1024 * 64)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!activate_body.contains("trust_key="));
    assert!(!activate_body.contains("document.cookie"));
    assert!(!activate_body.contains("localStorage"));
    let cookie_pair = device_cookie.split(';').next().unwrap().to_string();

    // Magic link remains reusable within its 15-minute TTL.
    let resp_reuse = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/trust-device?key={key_param}"))
                .header(header::HOST, "admin.ngrok-free.app")
                .header("x-forwarded-for", "203.0.113.99")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reuse.status(), StatusCode::OK);

    let resp_proxy_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header(header::HOST, "admin.ngrok-free.app")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_proxy_cookie.status(), StatusCode::OK);

    // Geo-Block foreign IP (using CF-IPCountry header to avoid network dependency)
    let resp_fw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/firewall")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"geo_block_foreign":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_fw.status(), StatusCode::OK);

    let resp_us = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("x-forwarded-for", "198.51.100.10")
                .header("cf-ipcountry", "US")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_us.status(), StatusCode::FORBIDDEN);

    let resp_vn = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("x-forwarded-for", "198.51.100.10")
                .header("cf-ipcountry", "VN")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_vn.status(), StatusCode::OK);

    // Turn off geo-block, test brute-force 429 ban & unban
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/firewall")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"geo_block_foreign":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    for _ in 0..5 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/login")
                    .header("x-forwarded-for", "203.0.113.55")
                    .header(header::COOKIE, &cookie_pair)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"password":"bad"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let banned_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("x-forwarded-for", "203.0.113.55")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(banned_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(state.security.is_ip_banned("203.0.113.55").is_some());

    let unban_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/system/bans/203.0.113.55")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unban_resp.status(), StatusCode::OK);
    assert!(state.security.is_ip_banned("203.0.113.55").is_none());
}

#[tokio::test]
async fn test_auth_2fa_devices_features_settings_and_logos() {
    let fx = TempFixture::new("auth_sys");
    let (_state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // 1. Open-source features default to enabled (unlimited devices, radar, dual domain)
    let feat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/features")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(feat_resp.status(), StatusCode::OK);
    let feat_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(feat_resp.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(feat_json["radar_visitor_ip"], true);
    assert_eq!(feat_json["dual_domain_isolation"], true);
    assert_eq!(feat_json["unlimited_remote_devices"], true);

    // Toggle unlimited_remote_devices OFF -> enforces 2-device limit
    let disable_unlim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/features")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "feature": "unlimited_remote_devices", "enabled": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disable_unlim.status(), StatusCode::OK);

    // 2. Pair 2 devices -> 3rd blocked while unlimited_remote_devices=false
    let mut last_code = String::new();
    for idx in 0..2 {
        let tl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/system/trust-link")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tl.status(), StatusCode::OK);
        let tl_j: Value = serde_json::from_slice(
            &axum::body::to_bytes(tl.into_body(), 1024 * 16).await.unwrap(),
        )
        .unwrap();
        let code = tl_j["pairing_code"].as_str().unwrap();
        last_code = code.to_string();
        let act = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/auth/trust-device?code={code}"))
                    .header(header::USER_AGENT, format!("TestDevice/{idx}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(act.status(), StatusCode::OK);
    }

    let tl_3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/trust-link")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tl_3.status(), StatusCode::FORBIDDEN);

    // 3. Re-enable unlimited_remote_devices -> unlimited devices unlocked
    let enable_unlim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/features")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "feature": "unlimited_remote_devices", "enabled": true }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_unlim.status(), StatusCode::OK);
    let act_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(enable_unlim.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(act_j["features"]["unlimited_remote_devices"], true);

    let devs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/devices")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let devs_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(devs_resp.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(devs_j["device_count"], 2);
    assert_eq!(devs_j["max_devices"], 9999);
    let first_dev_id = devs_j["devices"][0]["id"].as_str().unwrap().to_string();

    // 6-digit pairing code remains reusable within its 15-minute TTL once device cap is lifted.
    let reuse_code = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/trust-device?code={last_code}"))
                .header("x-forwarded-for", "203.0.113.98")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reuse_code.status(), StatusCode::OK);

    let del_dev = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/system/devices/{first_dev_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_dev.status(), StatusCode::OK);

    let revoke_all = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/trust-revoke")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_all.status(), StatusCode::OK);

    // 4. 2FA setup / enable / login with OTP / disable
    let setup_2fa = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/2fa/setup")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let setup_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(setup_2fa.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    let secret = setup_j["secret"].as_str().unwrap();
    let otp = compute_totp_at(secret, now_unix() / 30).unwrap();

    let enable_2fa = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/2fa/enable")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": otp }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_2fa.status(), StatusCode::OK);

    let login_no_otp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"password":"pass1234"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_no_otp.status(), StatusCode::UNAUTHORIZED);

    let login_with_otp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "password": "pass1234", "otp_code": otp }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_with_otp.status(), StatusCode::OK);
    let login_cookies: Vec<String> = login_with_otp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(
        login_cookies
            .iter()
            .any(|c| c.starts_with("eclipse_trusted_device=") && c.contains("HttpOnly")),
        "login with OTP must set HttpOnly eclipse_trusted_device cookie"
    );
    let login_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(login_with_otp.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        login_json.get("trusted_device_token").is_none(),
        "login JSON response must not expose trusted_device_token"
    );

    let disable_2fa = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/2fa/disable")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": "", "password": "pass1234" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disable_2fa.status(), StatusCode::OK);

    // 5. Settings, tunnel-domain, scan, logos, logout
    let settings_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/settings")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"app_lang":"en","app_theme":"light"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settings_resp.status(), StatusCode::OK);

    let tunnel_proxy_reject = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/tunnel-domain")
                .header("x-forwarded-for", "1.2.3.4")
                .header("x-trusted-device", "")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tunnel_proxy_reject.status(), StatusCode::NOT_FOUND);

    let tunnel_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/tunnel-domain")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"share_domain":"https://share.trycloudflare.com","admin_domain":"https://adm.ngrok.app"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tunnel_ok.status(), StatusCode::OK);

    let scan_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/scan")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_resp.status(), StatusCode::OK);

    let logo_png = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/logo.png?size=128&transparent=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logo_png.status(), StatusCode::OK);
    let png_bytes = axum::body::to_bytes(logo_png.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(png_bytes.starts_with(b"\x89PNG"));

    let logo_svg = app
        .clone()
        .oneshot(Request::builder().uri("/logo.svg").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(logo_svg.status(), StatusCode::OK);

    let pwa_icon = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/pwa-icon/512.png")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pwa_icon.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_files_chunk_upload_trash_readonly_tags_and_search() {
    let fx = TempFixture::new("files");
    let (_state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // 1. Mkdir, rename, move, tree
    let mkdir_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/mkdir")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"parent_dir":"","folder_name":"projects"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mkdir_r.status(), StatusCode::OK);

    let rename_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/rename")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rel_path":"projects","new_name":"work"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rename_r.status(), StatusCode::OK);

    let tree_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/tree")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tree_r.status(), StatusCode::OK);
    let tree_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(tree_r.into_body(), 1024 * 64).await.unwrap(),
    )
    .unwrap();
    assert!(tree_j["folders"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rel_path"] == "work"));

    // 2. Chunked upload (2 chunks with nested rel_file_path) + status
    let b1 = "BOUND1";
    let c1_body = multipart_body(b1, "chunk", "big.txt", b"Hello_");
    let up_c1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/upload/chunk?upload_id=up123&path=work&rel_file_path=sub/big.txt&chunk_index=0&total_chunks=2&offset=0&total_size=11")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={b1}"))
                .body(Body::from(c1_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_c1.status(), StatusCode::OK);
    let c1_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(up_c1.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(c1_j["completed"], false);
    assert_eq!(c1_j["uploaded_bytes"], 6);

    let status_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/upload/status?upload_id=up123")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let st_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(status_r.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(st_j["uploaded_bytes"], 6);

    let c2_body = multipart_body(b1, "chunk", "big.txt", b"World");
    let up_c2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/upload/chunk?upload_id=up123&path=work&rel_file_path=sub/big.txt&chunk_index=1&total_chunks=2&offset=6&total_size=11")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={b1}"))
                .body(Body::from(c2_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_c2.status(), StatusCode::OK);
    let c2_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(up_c2.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(c2_j["completed"], true);
    assert_eq!(c2_j["rel_path"], "work/sub/big.txt");
    assert_eq!(fs::read(fx.root.join("work/sub/big.txt")).unwrap(), b"Hello_World");

    // 3. Read-only mode blocks mutations with 403
    let ro_on = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/read-only")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_on.status(), StatusCode::OK);

    let blocked_mkdir = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/mkdir")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"parent_dir":"","folder_name":"nope"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_mkdir.status(), StatusCode::FORBIDDEN);

    // Turn read-only off
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/read-only")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"enabled":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    // 4. Delete -> Trash -> Restore -> Delete permanently
    let del_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/delete")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rel_paths":["work/sub/big.txt"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_r.status(), StatusCode::OK);
    assert!(!fx.root.join("work/sub/big.txt").exists());

    let trash_list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/trash")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let trash_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(trash_list.into_body(), 1024 * 64).await.unwrap(),
    )
    .unwrap();
    let trash_id = trash_j[0]["id"].as_str().unwrap().to_string();

    let restore_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/trash/{trash_id}/restore"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restore_r.status(), StatusCode::OK);
    assert!(fx.root.join("work/sub/big.txt").exists());

    // 5. Tags CRUD (bright color gets contrast-adjusted) + batch-action + search
    let tag_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tags")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r##"{"name":"Bright","color":"#ffffff"}"##))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tag_create.status(), StatusCode::OK);
    let tag_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(tag_create.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_ne!(tag_j["color"], "#ffffff");
    let tag_id = tag_j["id"].as_i64().unwrap();

    let batch_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/files/tags/batch-action")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "rel_paths": ["photo.png"],
                        "tag_ids": [tag_id],
                        "mode": "toggle"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_r.status(), StatusCode::OK);
    let batch_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(batch_r.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    assert_eq!(batch_j["updated_tags"]["photo.png"][0]["name"], "Bright");

    let search_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/search?tag_ids={tag_id}&only_files=true"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(search_r.status(), StatusCode::OK);
    let search_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(search_r.into_body(), 1024 * 64).await.unwrap(),
    )
    .unwrap();
    assert_eq!(search_j["items"].as_array().unwrap().len(), 1);
    assert_eq!(search_j["items"][0]["rel_path"], "photo.png");

    // Recent endpoint
    let recent_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/recent?media_type=image&limit=10")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recent_r.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_media_thumb_range_stream_and_subtitle() {
    let fx = TempFixture::new("media");
    let (_state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // 1. Thumbnail generation + ETag 304
    let thumb_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/media/thumb?path=photo.png&size=sm")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(thumb_r.status(), StatusCode::OK);
    assert_eq!(thumb_r.headers().get(header::CONTENT_TYPE).unwrap(), "image/webp");
    let etag = thumb_r.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();

    let thumb_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/media/thumb?path=photo.png&size=sm")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(thumb_304.status(), StatusCode::NOT_MODIFIED);

    // 2. Range 206 & 416 streaming
    let range_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/media/stream?path=cover.jpg")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::RANGE, "bytes=0-6")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(range_r.status(), StatusCode::PARTIAL_CONTENT);
    let part = axum::body::to_bytes(range_r.into_body(), 1024).await.unwrap();
    assert_eq!(&part[..], b"fakejpg");

    let range_416 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/media/stream?path=cover.jpg")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::RANGE, "bytes=99999-")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(range_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // 3. Subtitle .srt -> WebVTT
    let sub_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/media/subtitle?path=sub.srt")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sub_r.status(), StatusCode::OK);
    assert_eq!(
        sub_r.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/vtt; charset=utf-8"
    );
    let vtt = String::from_utf8(
        axum::body::to_bytes(sub_r.into_body(), 1024 * 16)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(vtt.starts_with("WEBVTT"));
    assert!(vtt.contains("00:00:01.000 --> 00:00:02.500"));
}

#[tokio::test]
async fn test_shares_pin_ratelimit_e2ee_zip_and_desktop() {
    let fx = TempFixture::new("shares");
    let (state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // Seed tag on photo.png
    state
        .db
        .with_conn(|conn| {
            conn.execute("INSERT INTO tags (id, name, color) VALUES (1, 'ShareTag', '#2563eb')", [])?;
            conn.execute("INSERT INTO file_tags (rel_path, tag_id) VALUES ('photo.png', 1)", [])?;
            Ok(())
        })
        .unwrap();

    // 1. Create PIN-protected E2EE share for root folder
    let create_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/share")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"rel_path":"","hours":24,"pin_code":"9999","strip_metadata":true,"hide_filename":false,"e2ee":true,"e2ee_key":"mysecretkey"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_r.status(), StatusCode::OK);
    let create_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(create_r.into_body(), 1024 * 16).await.unwrap(),
    )
    .unwrap();
    let share_tok = create_j["token"].as_str().unwrap().to_string();
    assert_eq!(share_tok.len(), 12);

    // 2. Wrong PIN 5 times -> 429 Retry-After
    for i in 0..5 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/public/s/{share_tok}/list?pin=0000"))
                    .header("x-forwarded-for", "198.51.100.77")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if i < 4 {
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        } else {
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(r.headers().get(header::RETRY_AFTER).is_some());
        }
    }

    // 3. Valid PIN from another IP -> Share Studio HTML + JSON list with tags
    let studio_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/s/{share_tok}?pin=9999"))
                .header(header::USER_AGENT, "Mozilla/5.0 (iPhone) Safari/604.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(studio_r.status(), StatusCode::OK);
    let studio_html = String::from_utf8(
        axum::body::to_bytes(studio_r.into_body(), 1024 * 128)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(studio_html.contains(&share_tok));
    assert!(studio_html.contains("ShareTag"));

    // 4. E2EE raw image fetch with X-E2E-Proof decrypts back to valid PNG
    let proof = "client-proof-xyz";
    let raw_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/public/s/{share_tok}/raw?sub=photo.png&pin=9999"))
                .header("x-e2e-proof", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_r.status(), StatusCode::OK);
    assert_eq!(raw_r.headers().get("x-eclipse-enc").unwrap(), "aes-gcm");
    assert_eq!(raw_r.headers().get("x-e2ee-cipher").unwrap(), "AES-256-GCM");
    let enc_bytes = axum::body::to_bytes(raw_r.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let dec = aes_gcm_decrypt_bytes(&enc_bytes, proof).unwrap();
    let decoded = image::load_from_memory(&dec).unwrap();
    assert_eq!(decoded.width(), 64);

    // 5. Public ZIP download
    let zip_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/public/s/{share_tok}/zip?pin=9999"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_r.status(), StatusCode::OK);
    assert_eq!(zip_r.headers().get(header::CONTENT_TYPE).unwrap(), "application/zip");
    let zip_bytes = axum::body::to_bytes(zip_r.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    assert!(archive.len() >= 3);
    let mut entry = archive.by_name("cover.jpg").unwrap();
    let mut content = Vec::new();
    entry.read_to_end(&mut content).unwrap();
    assert_eq!(content, b"fakejpg-stream-payload-0123456789");

    // 6. Owner radar logs & share list & revoke
    let logs_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/shares/{share_tok}/logs"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logs_r.status(), StatusCode::OK);
    let logs_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(logs_r.into_body(), 1024 * 64).await.unwrap(),
    )
    .unwrap();
    assert!(logs_j["total_access"].as_i64().unwrap() >= 2);

    let del_share = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/shares/{share_tok}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_share.status(), StatusCode::OK);

    // 7. Desktop Control Center routes (loopback allowed)
    let cc_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/control-center")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cc_r.status(), StatusCode::OK);

    let ds_r = app
        .oneshot(
            Request::builder()
                .uri("/api/desktop/state")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ds_r.status(), StatusCode::OK);
    let ds_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(ds_r.into_body(), 1024 * 64).await.unwrap(),
    )
    .unwrap();
    assert_eq!(ds_j["app_version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn test_firebase_share_gateway_domain_and_admin_isolation() {
    let fx = TempFixture::new("fb_gw");
    let (state, app) = setup_app(
        &fx,
        "TUNNEL_MODE=custom\nCUSTOM_DOMAIN=admin.private.example\nFIREBASE_SHARE_GATEWAY_URL=https://img-box-9041.web.app/\n",
    );
    state
        .db
        .with_conn(|conn| {
            eclipse_core::db::set_setting(
                conn,
                "runtime_share_domain",
                "https://live-random-11.trycloudflare.com",
            )?;
            eclipse_core::db::set_setting(
                conn,
                "runtime_public_domain",
                "https://live-random-11.trycloudflare.com",
            )?;
            eclipse_core::db::set_setting(
                conn,
                "runtime_admin_domain",
                "https://live-random-11.trycloudflare.com",
            )?;
            Ok(())
        })
        .unwrap();

    let token = login_token(&app).await;

    let create_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/share")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rel_path":"photo.png","hours":24}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_r.status(), StatusCode::OK);
    let create_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(create_r.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    let share_url = create_j["share_url"].as_str().unwrap();
    assert!(
        share_url.starts_with("https://img-box-9041.web.app/s/"),
        "expected Firebase gateway share_url, got {share_url}"
    );

    let list_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/shares")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_r.status(), StatusCode::OK);
    let list_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_r.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    let shares_arr = list_j.as_array().unwrap();
    assert_eq!(shares_arr.len(), 1);
    assert!(shares_arr[0]["share_url"]
        .as_str()
        .unwrap()
        .starts_with("https://img-box-9041.web.app/s/"));

    let sys_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/system/info")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sys_r.status(), StatusCode::OK);
    let sys_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(sys_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sys_j["public_share_domain"], "https://img-box-9041.web.app");
    assert_eq!(sys_j["admin_private_domain"], "https://admin.private.example");

    let ds_r = app
        .oneshot(
            Request::builder()
                .uri("/api/desktop/state")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ds_r.status(), StatusCode::OK);
    let ds_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(ds_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ds_j["public_share_domain"], "https://img-box-9041.web.app");
    assert_eq!(ds_j["admin_private_domain"], "https://admin.private.example");
}

#[tokio::test]
async fn test_recent_flexible_refresh_and_host_switch_tag_isolation() {
    let fx = TempFixture::new("recent_switch");
    let alt_root = fx.base().join("media_host_b");
    fs::create_dir_all(&alt_root).unwrap();
    fs::write(alt_root.join("hostb.png"), b"pngb").unwrap();

    let (_state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // Create a tag in Host A
    let ct_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tags")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"HostATagOnly"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ct_r.status(), StatusCode::OK);

    // Recent files must accept refresh=1 for all/24h/image/video without 400 Bad Request
    for uri in [
        "/api/fs/recent?limit=150&refresh=1",
        "/api/fs/recent?limit=150&refresh=1&hours=24",
        "/api/fs/recent?limit=150&refresh=1&media_type=image",
        "/api/fs/recent?limit=150&refresh=1&media_type=video",
    ] {
        let rec_r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rec_r.status(), StatusCode::OK, "failed recent query: {uri}");
    }

    // Switch host root_dir via POST /api/system/settings
    let sw_body = json!({ "root_dir": alt_root.to_string_lossy().into_owned() }).to_string();
    let sw_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/system/settings")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(sw_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sw_r.status(), StatusCode::OK);

    // Tags on Host B must be completely empty (Host A tags must not leak)
    let tags_r = app
        .oneshot(
            Request::builder()
                .uri("/api/tags")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tags_r.status(), StatusCode::OK);
    let tags_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(tags_r.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        tags_j.as_array().unwrap().len(),
        0,
        "Host A tags leaked into Host B"
    );
}

#[tokio::test]
async fn test_offline_qr_svg_endpoint() {
    let fx = TempFixture::new("qr_svg");
    let (_state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    let qr_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/qr?data=https%3A%2F%2Fexample.com%2Fs%2Fabc123")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(qr_r.status(), StatusCode::OK);
    assert!(qr_r
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("image/svg+xml"));
    let svg_body = String::from_utf8(
        axum::body::to_bytes(qr_r.into_body(), 1024 * 64)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(svg_body.contains("<svg"));

    let empty_r = app
        .oneshot(
            Request::builder()
                .uri("/api/qr?data=")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_r.status(), StatusCode::BAD_REQUEST);
}

fn build_test_lnk_bytes(target: &std::path::Path) -> Vec<u8> {
    let target_str = target.to_string_lossy();
    let mut buf = vec![0u8; 76];
    buf[0..4].copy_from_slice(&76u32.to_le_bytes());
    buf[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    // HAS_LINK_INFO (0x02)
    buf[0x14..0x18].copy_from_slice(&0x02u32.to_le_bytes());

    let li_header_size: u32 = 0x24;
    let ansi_bytes = b"C:\\fallback\0".to_vec();
    let mut utf16_bytes = Vec::new();
    for u in target_str.encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    utf16_bytes.extend_from_slice(&0u16.to_le_bytes());

    let local_base_path_off: u32 = li_header_size;
    let local_base_path_unicode_off: u32 = li_header_size + ansi_bytes.len() as u32;
    let link_info_size: u32 = local_base_path_unicode_off + utf16_bytes.len() as u32;

    buf.extend_from_slice(&link_info_size.to_le_bytes());
    buf.extend_from_slice(&li_header_size.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes()); // VOLUME_ID_AND_LOCAL_BASE_PATH
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&local_base_path_off.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&local_base_path_unicode_off.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&ansi_bytes);
    buf.extend_from_slice(&utf16_bytes);
    buf
}

#[tokio::test]
async fn test_windows_lnk_shortcut_list_tree_and_media_stream() {
    let fx = TempFixture::new("lnk_shortcut");
    let (_state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // External folder outside ECLIPSE_ROOT
    let ext_movies = fx.base().join("ext_movies");
    let ext_action = ext_movies.join("Action");
    fs::create_dir_all(&ext_action).unwrap();

    let clip_payload = b"external-lnk-jpg-payload-987654321";
    fs::write(ext_movies.join("clip.jpg"), clip_payload).unwrap();
    fs::write(
        ext_movies.join("sub.srt"),
        "1\r\n00:00:00,500 --> 00:00:02,000\r\nShortcut Sub\r\n",
    )
    .unwrap();

    // Real PNG inside Action subfolder
    let img = DynamicImage::ImageRgb8(ImageBuffer::from_fn(32, 32, |x, y| {
        Rgb([(x * 5) as u8, (y * 5) as u8, 200])
    }));
    let mut png_bytes = Vec::new();
    img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .unwrap();
    fs::write(ext_action.join("poster.png"), &png_bytes).unwrap();

    // Create .lnk files inside fx.root
    fs::write(fx.root.join("Movies.lnk"), build_test_lnk_bytes(&ext_movies)).unwrap();
    fs::write(
        fx.root.join("DirectClip.lnk"),
        build_test_lnk_bytes(&ext_movies.join("clip.jpg")),
    )
    .unwrap();
    fs::write(
        fx.root.join("Broken.lnk"),
        build_test_lnk_bytes(&fx.base().join("does_not_exist_target")),
    )
    .unwrap();

    // 1. Root listing shows Movies (dir shortcut), DirectClip (image shortcut), Broken.lnk (broken file)
    let list_root_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/list?path=")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_root_r.status(), StatusCode::OK);
    let list_root_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_root_r.into_body(), 1024 * 128)
            .await
            .unwrap(),
    )
    .unwrap();
    let items = list_root_j["items"].as_array().unwrap();

    let movies = items.iter().find(|i| i["rel_path"] == "Movies.lnk").unwrap();
    assert_eq!(movies["name"], "Movies");
    assert_eq!(movies["is_dir"], true);
    assert_eq!(movies["is_shortcut"], true);
    assert_eq!(movies["media_type"], "dir");
    assert_eq!(movies["item_count"], 3);
    let previews = movies["preview_thumbs"].as_array().unwrap();
    assert!(previews.iter().any(|p| p == "Movies.lnk/clip.jpg"));

    let direct = items
        .iter()
        .find(|i| i["rel_path"] == "DirectClip.lnk")
        .unwrap();
    assert_eq!(direct["name"], "DirectClip");
    assert_eq!(direct["is_dir"], false);
    assert_eq!(direct["is_shortcut"], true);
    assert_eq!(direct["media_type"], "image");
    assert_eq!(direct["size"], clip_payload.len() as u64);

    let broken = items.iter().find(|i| i["rel_path"] == "Broken.lnk").unwrap();
    assert_eq!(broken["name"], "Broken.lnk");
    assert_eq!(broken["is_dir"], false);
    assert_eq!(broken["is_shortcut"], true);
    assert_eq!(broken["media_type"], "file");

    // 2. Navigate inside Movies.lnk/Action preserves breadcrumb current_path
    let list_sub_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/list?path=Movies.lnk/Action")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_sub_r.status(), StatusCode::OK);
    let list_sub_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_sub_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list_sub_j["current_path"], "Movies.lnk/Action");
    let sub_items = list_sub_j["items"].as_array().unwrap();
    assert_eq!(sub_items.len(), 1);
    assert_eq!(sub_items[0]["rel_path"], "Movies.lnk/Action/poster.png");
    assert_eq!(sub_items[0]["is_shortcut"], false);

    // 3. Tree scan includes Movies.lnk and Movies.lnk/Action
    let tree_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/tree")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tree_r.status(), StatusCode::OK);
    let tree_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(tree_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    let folders = tree_j["folders"].as_array().unwrap();
    assert!(folders
        .iter()
        .any(|f| f["rel_path"] == "Movies.lnk" && f["name"] == "Movies"));
    assert!(folders
        .iter()
        .any(|f| f["rel_path"] == "Movies.lnk/Action" && f["name"] == "Action"));

    // 4. Stream via nested .lnk path and direct .lnk shortcut
    for stream_uri in [
        "/api/media/stream?path=Movies.lnk/clip.jpg",
        "/api/media/stream?path=DirectClip.lnk",
    ] {
        let stream_r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(stream_uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stream_r.status(), StatusCode::OK, "stream failed for {stream_uri}");
        let bytes = axum::body::to_bytes(stream_r.into_body(), 1024 * 64)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), clip_payload);
    }

    // 5. Thumbnail and subtitle through .lnk folder
    let thumb_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/media/thumb?path=Movies.lnk/Action/poster.png")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(thumb_r.status(), StatusCode::OK);

    let sub_r = app
        .oneshot(
            Request::builder()
                .uri("/api/media/subtitle?path=Movies.lnk/sub.srt")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sub_r.status(), StatusCode::OK);
    let sub_body = String::from_utf8(
        axum::body::to_bytes(sub_r.into_body(), 1024 * 16)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(sub_body.contains("Shortcut Sub"));
}

#[tokio::test]
async fn test_instant_search_pinned_folders_and_lazy_folder_previews() {
    let fx = TempFixture::new("phase1_fast_idx");
    let (state, app) = setup_app(&fx, "");
    let token = login_token(&app).await;

    // 1. Seed DB rows & tags while clearing NameIndex to verify lazy rebuild_from_db
    state
        .db
        .with_conn(|conn| {
            eclipse_core::db::run_full_sync(conn, &fx.root)?;
            conn.execute(
                "INSERT INTO tags (id, name, color) VALUES (1, 'VacationTag', '#2563eb')",
                [],
            )?;
            conn.execute(
                "INSERT INTO tags (id, name, color) VALUES (2, 'Portrait', '#059669')",
                [],
            )?;
            conn.execute(
                "INSERT INTO file_tags (rel_path, tag_id) VALUES ('vacation/clip.png', 1)",
                [],
            )?;
            // Seed one invalid and one empty pinned entry in settings to ensure GET filters them
            eclipse_core::db::set_setting(
                conn,
                "pinned_folders_json",
                r#"[{"rel_path":"","label":"empty"},{"rel_path":"../escape","label":"bad"}]"#,
            )?;
            Ok(())
        })
        .unwrap();
    {
        let mut idx = state.name_index.write().unwrap();
        idx.clear();
        assert!(idx.is_empty());
    }

    // 2. /api/search/instant lazily rebuilds NameIndex and returns folders/files/tags
    let instant_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/search/instant?q=vacation&limit=10")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(instant_r.status(), StatusCode::OK);
    let instant_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(instant_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(instant_j["total_indexed"].as_u64().unwrap() >= 5);
    assert!(instant_j["elapsed_ms"].as_f64().is_some());
    assert_eq!(instant_j["folders"][0]["rel_path"], "vacation");
    assert_eq!(instant_j["files"][0]["rel_path"], "vacation/clip.png");
    assert_eq!(instant_j["tags"][0]["name"], "VacationTag");

    // '#' query returns all tags
    let hash_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/search/instant?q=%23&limit=10")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hash_r.status(), StatusCode::OK);
    let hash_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(hash_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(hash_j["tags"].as_array().unwrap().len(), 2);

    // '#port' filters tags
    let hash_port_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/search/instant?q=%23port&limit=10")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hash_port_r.status(), StatusCode::OK);
    let hash_port_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(hash_port_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(hash_port_j["tags"].as_array().unwrap().len(), 1);
    assert_eq!(hash_port_j["tags"][0]["name"], "Portrait");

    // Mutation via /api/fs/mkdir updates NameIndex immediately
    let mkdir_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/mkdir")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"parent_dir":"","folder_name":"InstantAlbum"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mkdir_r.status(), StatusCode::OK);

    let instant_new = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/search/instant?q=instantalbum")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let instant_new_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(instant_new.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(instant_new_j["folders"][0]["rel_path"], "InstantAlbum");

    // 3. Pinned folders CRUD: GET filters invalid/empty -> empty list
    let pin_get_0 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/pinned")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pin_get_0.status(), StatusCode::OK);
    let pin_get_0_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(pin_get_0.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pin_get_0_j["items"].as_array().unwrap().len(), 0);

    // Traversal rejected
    let pin_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/pinned")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rel_path":"../secret","label":"Bad"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pin_bad.status(), StatusCode::FORBIDDEN);

    // Pin vacation & InstantAlbum
    let pin_add = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/pinned")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"rel_path":"vacation","label":"Summer Trips"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pin_add.status(), StatusCode::OK);
    let pin_add_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(pin_add.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pin_add_j["items"].as_array().unwrap().len(), 1);
    assert_eq!(pin_add_j["items"][0]["rel_path"], "vacation");
    assert_eq!(pin_add_j["items"][0]["label"], "Summer Trips");
    assert_eq!(pin_add_j["items"][0]["exists"], true);

    // Delete pinned folder
    let pin_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/fs/pinned?path=vacation")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pin_del.status(), StatusCode::OK);
    let pin_del_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(pin_del.into_body(), 1024 * 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pin_del_j["items"].as_array().unwrap().len(), 0);

    // 4. Non-blocking fs_list (>12 subdirectories) + POST /api/fs/folder-previews
    let bulk_dir = fx.root.join("bulk_dirs");
    fs::create_dir_all(&bulk_dir).unwrap();
    let sample_png = fs::read(fx.root.join("photo.png")).unwrap();
    for i in 1..=45 {
        let sub = bulk_dir.join(format!("dir_{i:02}"));
        fs::create_dir_all(&sub).unwrap();
        if i == 1 || i == 13 || i == 45 {
            fs::write(sub.join("pic.png"), &sample_png).unwrap();
        }
    }

    let list_bulk_r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/fs/list?path=bulk_dirs")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_bulk_r.status(), StatusCode::OK);
    let list_bulk_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_bulk_r.into_body(), 1024 * 256)
            .await
            .unwrap(),
    )
    .unwrap();
    let bulk_items = list_bulk_j["items"].as_array().unwrap();
    assert_eq!(bulk_items.len(), 45);
    let d01 = bulk_items.iter().find(|i| i["name"] == "dir_01").unwrap();
    assert_eq!(d01["item_count"], 1);
    assert_eq!(d01["preview_thumbs"][0], "bulk_dirs/dir_01/pic.png");
    let d13 = bulk_items.iter().find(|i| i["name"] == "dir_13").unwrap();
    assert_eq!(d13["item_count"], 0);
    assert_eq!(d13["preview_thumbs"].as_array().unwrap().len(), 0);
    let d45 = bulk_items.iter().find(|i| i["name"] == "dir_45").unwrap();
    assert_eq!(d45["item_count"], 0);
    assert_eq!(d45["preview_thumbs"].as_array().unwrap().len(), 0);

    // Lazy load previews via POST /api/fs/folder-previews
    let previews_r = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fs/folder-previews")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "paths": ["bulk_dirs/dir_45", "bulk_dirs/dir_02"] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(previews_r.status(), StatusCode::OK);
    let previews_j: Value = serde_json::from_slice(
        &axum::body::to_bytes(previews_r.into_body(), 1024 * 64)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(previews_j["previews"]["bulk_dirs/dir_45"]["item_count"], 1);
    assert_eq!(
        previews_j["previews"]["bulk_dirs/dir_45"]["preview_thumbs"][0],
        "bulk_dirs/dir_45/pic.png"
    );
    assert_eq!(previews_j["previews"]["bulk_dirs/dir_02"]["item_count"], 0);
}
