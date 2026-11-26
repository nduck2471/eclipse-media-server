use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use flate2::Compression;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_FIRESTORE_BASE: &str = "https://firestore.googleapis.com";
pub const DEFAULT_RULES_BASE: &str = "https://firebaserules.googleapis.com";
pub const DEFAULT_HOSTING_BASE: &str = "https://firebasehosting.googleapis.com";

pub const FIRESTORE_SCOPE: &str = "https://www.googleapis.com/auth/datastore";
pub const FIREBASE_SCOPE: &str = "https://www.googleapis.com/auth/firebase";
pub const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

pub const FIRESTORE_GATEWAY_RULES: &str = r#"rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /gateway/share_endpoint {
      allow read: if true;
      allow write: if false;
    }
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
"#;

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccountKey {
    #[serde(rename = "type")]
    pub key_type: String,
    pub project_id: String,
    pub client_email: String,
    pub private_key: String,
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
}

fn default_token_uri() -> String {
    DEFAULT_TOKEN_URI.to_string()
}

#[derive(Debug, Serialize)]
struct GoogleJwtClaims<'a> {
    iss: &'a str,
    scope: String,
    aud: &'a str,
    exp: i64,
    iat: i64,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResp {
    access_token: String,
}

/// Validates a Firebase `project_id` (`[a-z0-9-]`, 4..=63 chars).
pub fn is_valid_project_id(id: &str) -> bool {
    let s = id.trim();
    if s.len() < 4 || s.len() > 63 {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Strictly validates that `url` matches `^https://[a-z0-9-]+\.trycloudflare\.com$` (case-insensitive host, no path/query).
pub fn is_valid_trycloudflare_origin(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let lower = rest.to_ascii_lowercase();
    let Some(sub) = lower.strip_suffix(".trycloudflare.com") else {
        return false;
    };
    if sub.is_empty() || sub.starts_with('-') || sub.ends_with('-') {
        return false;
    }
    sub.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parses and validates a Google Service Account JSON string.
pub fn parse_service_account_str(raw: &str) -> Result<ServiceAccountKey, String> {
    let sa: ServiceAccountKey = serde_json::from_str(raw)
        .map_err(|e| format!("File JSON không hợp lệ (không phải Service Account): {e}"))?;
    if sa.key_type.trim() != "service_account" {
        return Err("File JSON không phải loại 'service_account' của Firebase/Google Cloud.".to_string());
    }
    if !is_valid_project_id(&sa.project_id) {
        return Err(format!("project_id '{}' không hợp lệ.", sa.project_id));
    }
    if sa.client_email.trim().is_empty() || !sa.client_email.contains('@') {
        return Err("Thiếu client_email hợp lệ trong file Service Account.".to_string());
    }
    if !sa.private_key.contains("BEGIN PRIVATE KEY") && !sa.private_key.contains("BEGIN RSA PRIVATE KEY") {
        return Err("Thiếu private_key hợp lệ (PEM) trong file Service Account.".to_string());
    }
    Ok(sa)
}

/// Reads and validates a Google Service Account JSON file from disk.
pub fn parse_service_account(path: &Path) -> Result<ServiceAccountKey, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Không thể đọc file Service Account '{}': {e}", path.display()))?;
    parse_service_account_str(&raw)
}

/// Builds a signed RS256 JWT assertion for Google OAuth2 Service Account token exchange.
pub fn build_google_jwt(
    sa: &ServiceAccountKey,
    scopes: &[&str],
    now_unix: i64,
) -> Result<String, String> {
    let claims = GoogleJwtClaims {
        iss: sa.client_email.trim(),
        scope: scopes.join(" "),
        aud: sa.token_uri.trim(),
        iat: now_unix,
        exp: now_unix + 3600,
    };
    let key = EncodingKey::from_rsa_pem(sa.private_key.as_bytes())
        .map_err(|e| format!("Không thể nạp RSA private_key từ Service Account: {e}"))?;
    jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
        .map_err(|e| format!("Lỗi ký JWT RS256: {e}"))
}

/// Exchanges a signed Service Account JWT for a short-lived Google OAuth2 access token.
pub async fn mint_google_access_token(
    http: &reqwest::Client,
    sa: &ServiceAccountKey,
    scopes: &[&str],
) -> Result<String, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let assertion = build_google_jwt(sa, scopes, now)?;
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", assertion.as_str()),
    ];
    let resp = http
        .post(sa.token_uri.trim())
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Không thể kết nối Google OAuth2: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Google OAuth2 từ chối ({status}): {body}"));
    }
    let parsed: OAuthTokenResp = resp
        .json()
        .await
        .map_err(|e| format!("Lỗi đọc phản hồi Google OAuth2: {e}"))?;
    if parsed.access_token.is_empty() {
        return Err("Google OAuth2 trả về access_token rỗng.".to_string());
    }
    Ok(parsed.access_token)
}

/// Compresses static bytes using gzip and returns `(gzipped_bytes, lowercase_sha256_hex)`.
pub fn gzip_and_sha256(content: &[u8]) -> Result<(Vec<u8>, String), String> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(content)
        .map_err(|e| format!("Gzip write failed: {e}"))?;
    let gz = encoder
        .finish()
        .map_err(|e| format!("Gzip finish failed: {e}"))?;
    let hash = hex::encode(Sha256::digest(&gz));
    Ok((gz, hash))
}

/// Renders `s.html` template with the target Firebase `project_id`.
pub fn render_gateway_redirect_html(s_html_template: &str, project_id: &str) -> String {
    s_html_template.replace("__FIREBASE_PROJECT_ID__", project_id.trim())
}

/// Synchronizes `tunnel_url` to Firestore `gateway/share_endpoint` with exponential backoff (`1s -> 3s -> 8s`).
pub async fn sync_tunnel_url_to_firestore(
    http: &reqwest::Client,
    sa: &ServiceAccountKey,
    tunnel_url: &str,
) -> Result<(), String> {
    let token = mint_google_access_token(http, sa, &[FIRESTORE_SCOPE, CLOUD_PLATFORM_SCOPE]).await?;
    sync_tunnel_url_to_firestore_with_base(
        http,
        DEFAULT_FIRESTORE_BASE,
        &token,
        &sa.project_id,
        tunnel_url,
        &[Duration::from_secs(1), Duration::from_secs(3), Duration::from_secs(8)],
    )
    .await
}

/// Testable Firestore sync helper allowing custom base URL and retry delays.
pub async fn sync_tunnel_url_to_firestore_with_base(
    http: &reqwest::Client,
    firestore_base: &str,
    access_token: &str,
    project_id: &str,
    tunnel_url: &str,
    retry_delays: &[Duration],
) -> Result<(), String> {
    let clean_url = tunnel_url.trim().trim_end_matches('/');
    if !is_valid_trycloudflare_origin(clean_url) {
        return Err(format!(
            "Địa chỉ tunnel '{clean_url}' không hợp lệ (chỉ chấp nhận https://*.trycloudflare.com)."
        ));
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let doc_url = format!(
        "{}/v1/projects/{}/databases/(default)/documents/gateway/share_endpoint?updateMask.fieldPaths=url&updateMask.fieldPaths=updated_at",
        firestore_base.trim_end_matches('/'),
        project_id.trim()
    );
    let payload = json!({
        "fields": {
            "url": { "stringValue": clean_url },
            "updated_at": { "integerValue": now_unix.to_string() }
        }
    });

    let mut last_err = String::new();
    for attempt in 0..=retry_delays.len() {
        match http
            .patch(&doc_url)
            .bearer_auth(access_token)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                last_err = format!("Firestore PATCH thất bại ({status}): {body}");
                if status.as_u16() == 400 || status.as_u16() == 401 || status.as_u16() == 403 {
                    return Err(last_err);
                }
            }
            Err(e) => {
                last_err = format!("Lỗi kết nối Firestore: {e}");
            }
        }
        if let Some(delay) = retry_delays.get(attempt) {
            tokio::time::sleep(*delay).await;
        }
    }
    Err(last_err)
}

/// Publishes strict read-only Firestore Security Rules for `gateway/share_endpoint`.
pub async fn deploy_firestore_rules_with_base(
    http: &reqwest::Client,
    rules_base: &str,
    access_token: &str,
    project_id: &str,
) -> Result<(), String> {
    let base = rules_base.trim_end_matches('/');
    let create_url = format!("{base}/v1/projects/{project_id}/rulesets");
    let ruleset_body = json!({
        "source": {
            "files": [
                {
                    "name": "firestore.rules",
                    "content": FIRESTORE_GATEWAY_RULES
                }
            ]
        }
    });

    let resp = http
        .post(&create_url)
        .bearer_auth(access_token)
        .json(&ruleset_body)
        .send()
        .await
        .map_err(|e| format!("Không thể tạo Firestore Ruleset: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Tạo Firestore Ruleset thất bại ({status}): {body}"));
    }
    let created: Value = resp
        .json()
        .await
        .map_err(|e| format!("Lỗi đọc phản hồi Ruleset: {e}"))?;
    let ruleset_name = created
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Thiếu ruleset name từ Firebase Rules API.".to_string())?;

    let release_name = format!("projects/{project_id}/releases/cloud.firestore");
    let patch_url = format!("{base}/v1/{release_name}");
    let patch_body = json!({
        "release": {
            "name": release_name,
            "rulesetName": ruleset_name
        },
        "updateMask": "rulesetName"
    });
    let patch_resp = http
        .patch(&patch_url)
        .bearer_auth(access_token)
        .json(&patch_body)
        .send()
        .await
        .map_err(|e| format!("Lỗi cập nhật Firestore Rules release: {e}"))?;

    if patch_resp.status().is_success() {
        return Ok(());
    }

    if patch_resp.status().as_u16() == 404 {
        let post_url = format!("{base}/v1/projects/{project_id}/releases");
        let post_body = json!({
            "name": format!("projects/{project_id}/releases/cloud.firestore"),
            "rulesetName": ruleset_name
        });
        let post_resp = http
            .post(&post_url)
            .bearer_auth(access_token)
            .json(&post_body)
            .send()
            .await
            .map_err(|e| format!("Lỗi tạo Firestore Rules release: {e}"))?;
        if post_resp.status().is_success() {
            return Ok(());
        }
        let status = post_resp.status();
        let body = post_resp.text().await.unwrap_or_default();
        return Err(format!("Tạo Firestore Rules release thất bại ({status}): {body}"));
    }

    let status = patch_resp.status();
    let body = patch_resp.text().await.unwrap_or_default();
    Err(format!("Cập nhật Firestore Rules thất bại ({status}): {body}"))
}

/// Deploys `/s.html` and `/404.html` directly to Firebase Hosting via REST API v1beta1 (Zero-NodeJS).
pub async fn deploy_hosting_site_with_base(
    http: &reqwest::Client,
    hosting_base: &str,
    access_token: &str,
    project_id: &str,
    s_html_template: &str,
    err404_html: &str,
) -> Result<String, String> {
    let base = hosting_base.trim_end_matches('/');
    let rendered_s = render_gateway_redirect_html(s_html_template, project_id);
    let (s_gz, s_hash) = gzip_and_sha256(rendered_s.as_bytes())?;
    let (e404_gz, e404_hash) = gzip_and_sha256(err404_html.as_bytes())?;

    let mut hash_to_bytes: HashMap<String, Vec<u8>> = HashMap::new();
    hash_to_bytes.insert(s_hash.clone(), s_gz);
    hash_to_bytes.insert(e404_hash.clone(), e404_gz);

    let version_url = format!("{base}/v1beta1/sites/{project_id}/versions");
    let version_cfg = json!({
        "config": {
            "rewrites": [
                { "glob": "/s/**", "path": "/s.html" },
                { "glob": "/**", "path": "/404.html" }
            ],
            "headers": [
                {
                    "glob": "/**",
                    "headers": {
                        "Cache-Control": "no-store, no-cache, must-revalidate",
                        "Referrer-Policy": "no-referrer",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY"
                    }
                }
            ]
        }
    });
    let ver_resp = http
        .post(&version_url)
        .bearer_auth(access_token)
        .json(&version_cfg)
        .send()
        .await
        .map_err(|e| format!("Không thể tạo phiên bản Firebase Hosting: {e}"))?;
    if !ver_resp.status().is_success() {
        let status = ver_resp.status();
        let body = ver_resp.text().await.unwrap_or_default();
        return Err(format!("Tạo Firebase Hosting version thất bại ({status}): {body}"));
    }
    let ver_json: Value = ver_resp
        .json()
        .await
        .map_err(|e| format!("Lỗi đọc phản hồi Hosting version: {e}"))?;
    let version_name = ver_json
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Thiếu version name từ Firebase Hosting API.".to_string())?
        .to_string();

    let populate_url = format!("{base}/v1beta1/{version_name}:populateFiles");
    let pop_body = json!({
        "files": {
            "/s.html": s_hash,
            "/404.html": e404_hash
        }
    });
    let pop_resp = http
        .post(&populate_url)
        .bearer_auth(access_token)
        .json(&pop_body)
        .send()
        .await
        .map_err(|e| format!("Lỗi populateFiles trên Firebase Hosting: {e}"))?;
    if !pop_resp.status().is_success() {
        let status = pop_resp.status();
        let body = pop_resp.text().await.unwrap_or_default();
        return Err(format!("Firebase Hosting populateFiles thất bại ({status}): {body}"));
    }
    let pop_json: Value = pop_resp
        .json()
        .await
        .map_err(|e| format!("Lỗi đọc phản hồi populateFiles: {e}"))?;

    if let Some(upload_url) = pop_json.get("uploadUrl").and_then(|v| v.as_str()) {
        if let Some(req_hashes) = pop_json
            .get("uploadRequiredHashes")
            .and_then(|v| v.as_array())
        {
            for h_val in req_hashes {
                if let Some(h) = h_val.as_str() {
                    if let Some(blob) = hash_to_bytes.get(h) {
                        let target = format!("{}/{h}", upload_url.trim_end_matches('/'));
                        let up_resp = http
                            .post(&target)
                            .bearer_auth(access_token)
                            .header("Content-Type", "application/octet-stream")
                            .body(blob.clone())
                            .send()
                            .await
                            .map_err(|e| format!("Lỗi upload file tĩnh lên Firebase Hosting: {e}"))?;
                        if !up_resp.status().is_success() {
                            let status = up_resp.status();
                            let body = up_resp.text().await.unwrap_or_default();
                            return Err(format!(
                                "Upload file tĩnh Firebase Hosting thất bại ({status}): {body}"
                            ));
                        }
                    }
                }
            }
        }
    }

    let fin_url = format!("{base}/v1beta1/{version_name}?updateMask=status");
    let fin_resp = http
        .patch(&fin_url)
        .bearer_auth(access_token)
        .json(&json!({ "status": "FINALIZED" }))
        .send()
        .await
        .map_err(|e| format!("Lỗi finalize Firebase Hosting version: {e}"))?;
    if !fin_resp.status().is_success() {
        let status = fin_resp.status();
        let body = fin_resp.text().await.unwrap_or_default();
        return Err(format!("Finalize Firebase Hosting thất bại ({status}): {body}"));
    }

    let rel_url = format!(
        "{base}/v1beta1/sites/{project_id}/releases?versionName={}",
        urlencoding::encode(&version_name)
    );
    let rel_resp = http
        .post(&rel_url)
        .bearer_auth(access_token)
        .json(&json!({}))
        .send()
        .await
        .map_err(|e| format!("Lỗi xuất bản Firebase Hosting release: {e}"))?;
    if !rel_resp.status().is_success() {
        let status = rel_resp.status();
        let body = rel_resp.text().await.unwrap_or_default();
        return Err(format!("Xuất bản Firebase Hosting thất bại ({status}): {body}"));
    }

    Ok(format!("https://{project_id}.web.app"))
}

/// End-to-end 1-click deployment: mints Google OAuth2 token, applies Firestore Security Rules, and deploys Hosting site.
pub async fn deploy_gateway_to_firebase(
    http: &reqwest::Client,
    sa: &ServiceAccountKey,
    s_html_template: &str,
    err404_html: &str,
) -> Result<String, String> {
    let token = mint_google_access_token(
        http,
        sa,
        &[FIREBASE_SCOPE, FIRESTORE_SCOPE, CLOUD_PLATFORM_SCOPE],
    )
    .await?;
    deploy_firestore_rules_with_base(http, DEFAULT_RULES_BASE, &token, &sa.project_id).await?;
    deploy_hosting_site_with_base(
        http,
        DEFAULT_HOSTING_BASE,
        &token,
        &sa.project_id,
        s_html_template,
        err404_html,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_validate_trycloudflare_origin() {
        assert!(is_valid_trycloudflare_origin("https://laser-become-aim-five.trycloudflare.com"));
        assert!(is_valid_trycloudflare_origin("https://abc-123.trycloudflare.com/"));
        assert!(!is_valid_trycloudflare_origin("http://abc-123.trycloudflare.com"));
        assert!(!is_valid_trycloudflare_origin("https://evil.com/trycloudflare.com"));
        assert!(!is_valid_trycloudflare_origin("https://abc.trycloudflare.com/s/123"));
        assert!(!is_valid_trycloudflare_origin("https://sub.abc.trycloudflare.com"));
        assert!(!is_valid_trycloudflare_origin("javascript:alert(1)"));
    }

    #[test]
    fn test_parse_service_account_validation() {
        let bad_type = r#"{"type":"authorized_user","project_id":"demo-123","client_email":"a@b.com","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}"#;
        assert!(parse_service_account_str(bad_type).is_err());

        let bad_proj = r#"{"type":"service_account","project_id":"BAD_PROJ!","client_email":"a@b.com","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}"#;
        assert!(parse_service_account_str(bad_proj).is_err());

        let ok_json = r#"{"type":"service_account","project_id":"img-box-9041","client_email":"sa@img-box-9041.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}"#;
        let sa = parse_service_account_str(ok_json).unwrap();
        assert_eq!(sa.project_id, "img-box-9041");
        assert_eq!(sa.token_uri, DEFAULT_TOKEN_URI);
    }

    #[test]
    fn test_gzip_sha256_and_rules_security() {
        let rendered = render_gateway_redirect_html("id=__FIREBASE_PROJECT_ID__", "img-box-9041");
        assert_eq!(rendered, "id=img-box-9041");

        let (gz, hash) = gzip_and_sha256(rendered.as_bytes()).unwrap();
        assert!(!gz.is_empty());
        assert_eq!(hash.len(), 64);

        assert!(FIRESTORE_GATEWAY_RULES.contains("match /gateway/share_endpoint"));
        assert!(FIRESTORE_GATEWAY_RULES.contains("allow read: if true;"));
        assert!(FIRESTORE_GATEWAY_RULES.contains("allow write: if false;"));
    }

    #[tokio::test]
    async fn test_sync_tunnel_url_to_firestore_with_mock_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut captured_req = String::new();
            for attempt in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                if attempt == 0 {
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy")
                        .await;
                } else {
                    captured_req = req_str;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
                        .await;
                }
            }
            captured_req
        });

        let http = reqwest::Client::new();
        let base = format!("http://{addr}");
        sync_tunnel_url_to_firestore_with_base(
            &http,
            &base,
            "mock-access-token",
            "img-box-9041",
            "https://fast-fox-99.trycloudflare.com",
            &[Duration::from_millis(20)],
        )
        .await
        .unwrap();

        let req = server.await.unwrap();
        assert!(req.starts_with("PATCH /v1/projects/img-box-9041/databases/(default)/documents/gateway/share_endpoint"));
        assert!(req.contains("https://fast-fox-99.trycloudflare.com"));
        assert!(req.contains("Bearer mock-access-token"));
    }
}
