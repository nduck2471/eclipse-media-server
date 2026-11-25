use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{APP_VERSION, DEFAULT_UPDATE_REPO};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub checked: bool,
    pub checked_at: i64,
    pub repo: String,
    pub platform: String,
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub asset_name: String,
    pub download_url: String,
    pub sha256: String,
    pub release_notes: String,
    pub html_url: String,
    pub error: String,
}

/// Parses a semantic version string (e.g. `"v2.1.3-beta"` or `"1.0.0"`) into `(major, minor, patch)`.
pub fn parse_semver(ver_str: &str) -> (u64, u64, u64) {
    let trimmed = ver_str.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or("");
    let mut parts = core
        .split('.')
        .filter_map(|seg| {
            let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                None
            } else {
                digits.parse::<u64>().ok()
            }
        });
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    (major, minor, patch)
}

/// Returns the platform key used in release `version.json` manifests (e.g. `"win32-x64"`, `"darwin-arm64"`).
pub fn current_platform_key() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "win32-x64"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "darwin-arm64"
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        "darwin-amd64"
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos"), target_arch = "aarch64"))]
    {
        "linux-arm64"
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos"), not(target_arch = "aarch64")))]
    {
        "linux-x64"
    }
}

fn normalize_repo(raw: Option<&str>) -> String {
    let mut repo = raw.unwrap_or(DEFAULT_UPDATE_REPO).trim().trim_matches('/').to_string();
    if let Some(rest) = repo.strip_prefix("https://github.com/") {
        repo = rest.trim_matches('/').to_string();
    }
    if let Some(rest) = repo.strip_suffix(".git") {
        repo = rest.to_string();
    }
    if repo.is_empty() {
        DEFAULT_UPDATE_REPO.to_string()
    } else {
        repo
    }
}

fn pick_asset_from_github_release(assets: &[Value]) -> (String, String) {
    if assets.is_empty() {
        return (String::new(), String::new());
    }
    let plat = current_platform_key();
    if plat.starts_with("win32") {
        for a in assets {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let low = name.to_ascii_lowercase();
            if low.ends_with(".exe") && (low.contains("setup") || low.contains("install")) {
                let url = a.get("browser_download_url").and_then(|v| v.as_str()).unwrap_or("");
                return (name.to_string(), url.to_string());
            }
        }
        for a in assets {
            let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.to_ascii_lowercase().ends_with(".exe") {
                let url = a.get("browser_download_url").and_then(|v| v.as_str()).unwrap_or("");
                return (name.to_string(), url.to_string());
            }
        }
    } else if plat.starts_with("darwin") {
        let arch = if plat.ends_with("arm64") { "arm64" } else { "amd64" };
        for ext in [".zip", ".dmg"] {
            for a in assets {
                let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let low = name.to_ascii_lowercase();
                if low.ends_with(ext) && (low.contains("mac") || low.contains("darwin")) && low.contains(arch) {
                    let url = a.get("browser_download_url").and_then(|v| v.as_str()).unwrap_or("");
                    return (name.to_string(), url.to_string());
                }
            }
        }
        for ext in [".zip", ".dmg"] {
            for a in assets {
                let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let low = name.to_ascii_lowercase();
                if low.ends_with(ext) && (low.contains("mac") || low.contains("darwin")) {
                    let url = a.get("browser_download_url").and_then(|v| v.as_str()).unwrap_or("");
                    return (name.to_string(), url.to_string());
                }
            }
        }
    }
    (String::new(), String::new())
}

/// Checks for updates from `custom_manifest_url`, release `version.json`, or GitHub Releases API.
/// Never panics or errors out; failures are surfaced cleanly in `UpdateInfo.error`.
pub async fn check_for_updates(
    repo: Option<&str>,
    custom_manifest_url: Option<&str>,
) -> UpdateInfo {
    let target_repo = normalize_repo(repo);
    let plat_key = current_platform_key().to_string();
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut result = UpdateInfo {
        checked: true,
        checked_at,
        repo: target_repo.clone(),
        platform: plat_key.clone(),
        current_version: APP_VERSION.to_string(),
        latest_version: APP_VERSION.to_string(),
        update_available: false,
        asset_name: String::new(),
        download_url: String::new(),
        sha256: String::new(),
        release_notes: String::new(),
        html_url: format!("https://github.com/{target_repo}/releases"),
        error: String::new(),
    };

    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .user_agent(format!("EclipseMediaServer/{APP_VERSION}"))
        .build()
    else {
        result.error = "Không thể khởi tạo HTTP client".to_string();
        return result;
    };

    let mut manifest_urls = Vec::new();
    if let Some(custom) = custom_manifest_url.map(str::trim).filter(|s| !s.is_empty()) {
        manifest_urls.push(custom.to_string());
    }
    manifest_urls.push(format!(
        "https://github.com/{target_repo}/releases/latest/download/version.json"
    ));

    for m_url in manifest_urls {
        if let Ok(resp) = client
            .get(&m_url)
            .header("Accept", "application/json")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(manifest) = resp.json::<Value>().await {
                    let remote_ver = manifest
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches(['v', 'V'])
                        .to_string();
                    if !remote_ver.is_empty() {
                        result.latest_version = remote_ver.clone();
                        result.release_notes = manifest
                            .get("notes")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if let Some(html) = manifest.get("html_url").and_then(|v| v.as_str()) {
                            if !html.is_empty() {
                                result.html_url = html.to_string();
                            }
                        }
                        if let Some(plat_entry) = manifest
                            .get("platforms")
                            .and_then(|p| p.get(&plat_key))
                        {
                            if let Some(url) = plat_entry.get("url").and_then(|v| v.as_str()) {
                                if !url.is_empty() {
                                    result.download_url = url.to_string();
                                    let fallback_name = url
                                        .split('?')
                                        .next()
                                        .and_then(|u| u.rsplit('/').next())
                                        .unwrap_or("")
                                        .to_string();
                                    result.asset_name = plat_entry
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                        .map(ToString::to_string)
                                        .unwrap_or(fallback_name);
                                    result.sha256 = plat_entry
                                        .get("sha256")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .trim()
                                        .to_ascii_lowercase();
                                }
                            }
                        }
                        result.update_available = parse_semver(&remote_ver) > parse_semver(APP_VERSION)
                            && !result.download_url.is_empty();
                        return result;
                    }
                }
            }
        }
    }

    let api_url = format!("https://api.github.com/repos/{target_repo}/releases/latest");
    match client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().as_u16() == 404 {
                result.error.clear();
                return result;
            }
            if !resp.status().is_success() {
                result.error = format!("HTTP {}", resp.status().as_u16());
                return result;
            }
            match resp.json::<Value>().await {
                Ok(rel) => {
                    let tag = rel
                        .get("tag_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    let remote_ver = tag.trim_start_matches(['v', 'V']);
                    let latest = if remote_ver.is_empty() {
                        APP_VERSION.to_string()
                    } else {
                        remote_ver.to_string()
                    };
                    let assets = rel
                        .get("assets")
                        .and_then(|v| v.as_array())
                        .map(|v| v.as_slice())
                        .unwrap_or(&[]);
                    let (asset_name, dl_url) = pick_asset_from_github_release(assets);
                    result.latest_version = latest.clone();
                    result.asset_name = asset_name;
                    result.download_url = dl_url.clone();
                    result.release_notes = rel
                        .get("body")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .chars()
                        .take(1000)
                        .collect();
                    if let Some(html) = rel.get("html_url").and_then(|v| v.as_str()) {
                        if !html.is_empty() {
                            result.html_url = html.to_string();
                        }
                    }
                    result.update_available =
                        parse_semver(&latest) > parse_semver(APP_VERSION) && !dl_url.is_empty();
                    result
                }
                Err(e) => {
                    result.error = e.to_string();
                    result
                }
            }
        }
        Err(e) => {
            result.error = e.to_string();
            result
        }
    }
}

/// Computes a file's SHA-256 digest in 128 KB chunks and compares it in constant time against `expected_hex`.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> bool {
    let clean_expected = expected_hex.trim().to_ascii_lowercase();
    if clean_expected.len() != 64 {
        return false;
    }
    let Ok(expected_bytes) = hex::decode(&clean_expected) else {
        return false;
    };
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 131_072];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return false,
        }
    }
    let actual = hasher.finalize();
    bool::from(actual.as_slice().ct_eq(&expected_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_semver() {
        assert_eq!(parse_semver("1.0.0"), (1, 0, 0));
        assert_eq!(parse_semver("v2.10.3"), (2, 10, 3));
        assert_eq!(parse_semver("V3.4"), (3, 4, 0));
        assert_eq!(parse_semver("2.1.5-rc1+build42"), (2, 1, 5));
        assert_eq!(parse_semver(""), (0, 0, 0));
        assert!(parse_semver("v2.0.0") > parse_semver("1.9.99"));
        assert!(parse_semver("1.2.10") > parse_semver("1.2.2"));
    }

    #[test]
    fn test_verify_file_sha256() {
        let tmp = std::env::temp_dir().join(format!("eclipse_upd_test_{}.bin", std::process::id()));
        std::fs::write(&tmp, b"eclipse-update-payload").unwrap();
        let expected = hex::encode(Sha256::digest(b"eclipse-update-payload"));
        assert!(verify_file_sha256(&tmp, &expected.to_ascii_uppercase()));
        assert!(!verify_file_sha256(&tmp, &"0".repeat(64)));
        assert!(!verify_file_sha256(&tmp, "short"));
        let _ = std::fs::remove_file(&tmp);
    }
}
