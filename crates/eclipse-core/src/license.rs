use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{read_env_file, save_env_values};
use crate::db::{get_setting, set_setting};
use crate::models::{LicenseFeaturesDto, LicenseInfoDto};

type HmacSha256 = Hmac<Sha256>;

const MASTER_SALT: &[u8] = b"ECLIPSE_PRO_LIFETIME_CORE_SECRET_SALT_2026_@_ANTIGRAVITY_SECURE";
static CACHED_HWID: OnceLock<String> = OnceLock::new();

#[cfg(target_os = "windows")]
fn query_windows_machine_guid() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    for extra_args in [
        &["/reg:64"][..],
        &[][..],
    ] {
        let mut cmd = Command::new("reg");
        cmd.args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ]);
        cmd.args(extra_args);
        cmd.creation_flags(CREATE_NO_WINDOW);

        if let Ok(out) = cmd.output() {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.contains("MachineGuid") {
                        if let Some(val) = trimmed.split_whitespace().last() {
                            let v = val.trim();
                            if !v.is_empty() && v != "MachineGuid" {
                                return Some(v.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn query_macos_platform_uuid() -> Option<String> {
    if let Ok(out) = Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if line.contains("IOPlatformUUID") {
                    if let Some((_, rhs)) = line.split_once('=') {
                        let cleaned = rhs.trim().trim_matches('"').trim();
                        if !cleaned.is_empty() {
                            return Some(cleaned.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Ok(out) = Command::new("system_profiler")
        .args(["SPHardwareDataType"])
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if let Some((_, rhs)) = line.split_once("Hardware UUID:") {
                    let cleaned = rhs.trim();
                    if !cleaned.is_empty() {
                        return Some(cleaned.to_string());
                    }
                }
            }
        }
    }
    None
}

fn fallback_machine_identifier() -> String {
    #[cfg(target_os = "linux")]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(p) {
                let t = s.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "eclipse-default-machine".to_string())
}

/// Extracts a deterministic Hardware ID (`ECL-XXXX-YYYY-ZZZZ`) matching Python `app/license.py`.
pub fn get_hardware_id() -> String {
    CACHED_HWID
        .get_or_init(|| {
            let raw_id = {
                #[cfg(target_os = "windows")]
                {
                    query_windows_machine_guid().unwrap_or_else(fallback_machine_identifier)
                }
                #[cfg(target_os = "macos")]
                {
                    query_macos_platform_uuid().unwrap_or_else(fallback_machine_identifier)
                }
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                {
                    fallback_machine_identifier()
                }
            };

            let payload = format!("ECLIPSE_HWID_{}", raw_id.trim().to_ascii_lowercase());
            let digest = hex::encode(Sha256::digest(payload.as_bytes())).to_ascii_uppercase();
            format!("ECL-{}-{}-{}", &digest[0..4], &digest[4..8], &digest[8..12])
        })
        .clone()
}

/// Computes the canonical `ECLPRO-XXXX-YYYY-ZZZZ-WWWW` license key for a Hardware ID.
pub fn compute_license_key(hwid: &str) -> String {
    let clean_hw = hwid.trim().to_ascii_uppercase();
    let msg = format!("LIFETIME_PRO::{clean_hw}::PERPETUAL");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(MASTER_SALT)
        .expect("HMAC accepts any key length");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes()).to_ascii_uppercase();
    format!(
        "ECLPRO-{}-{}-{}-{}",
        &sig[0..4],
        &sig[4..8],
        &sig[8..12],
        &sig[12..16]
    )
}

/// Constant-time verification of a license key against a Hardware ID using `subtle::ConstantTimeEq`.
pub fn verify_license_key(license_key: &str, hwid: &str) -> bool {
    if license_key.trim().is_empty() || hwid.trim().is_empty() {
        return false;
    }
    let clean_key = license_key
        .trim()
        .to_ascii_uppercase()
        .replace(' ', "");
    let expected = compute_license_key(hwid);
    clean_key.len() == expected.len() && bool::from(clean_key.as_bytes().ct_eq(expected.as_bytes()))
}

fn read_saved_license_key(env_path: &Path, conn: Option<&Connection>) -> String {
    let cfg = read_env_file(env_path);
    if let Some(v) = cfg.get("LICENSE_KEY") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(c) = conn {
        let db_val = get_setting(c, "license_key", "");
        let trimmed = db_val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

/// Returns `true` if a valid Pro Lifetime license key matching the current machine HWID is persisted.
pub fn is_pro_active(env_path: &Path, conn: Option<&Connection>) -> bool {
    let saved_key = read_saved_license_key(env_path, conn);
    if saved_key.is_empty() {
        return false;
    }
    verify_license_key(&saved_key, &get_hardware_id())
}

/// Validates and persists a Pro Lifetime license key into both `.env` and SQLite `settings`.
pub fn activate_license_key(
    env_path: &Path,
    conn: &Connection,
    key: &str,
) -> Result<String, String> {
    let clean_key = key.trim().to_ascii_uppercase().replace(' ', "");
    if clean_key.is_empty() {
        return Err("Vui lòng nhập Mã Bản Quyền (License Key).".to_string());
    }
    let current_hwid = get_hardware_id();
    if !verify_license_key(&clean_key, &current_hwid) {
        return Err(
            "Mã Bản Quyền không chính xác hoặc không khớp với Mã máy tính này. Vui lòng liên hệ Admin để nhận mã chuẩn."
                .to_string(),
        );
    }

    let mut updates = std::collections::HashMap::new();
    updates.insert("LICENSE_KEY".to_string(), clean_key.clone());
    save_env_values(env_path, &updates).map_err(|e| format!("Không thể lưu .env: {e}"))?;
    set_setting(conn, "license_key", &clean_key)
        .map_err(|e| format!("Không thể lưu license_key vào DB: {e}"))?;

    Ok(
        "🎉 Chúc mừng! Bạn đã kích hoạt thành công bản quyền Eclipse Pro Lifetime trọn đời!"
            .to_string(),
    )
}

/// Builds detailed license metadata for the `/api/system/info` and `/api/license` responses.
pub fn get_license_info(
    env_path: &Path,
    conn: Option<&Connection>,
    is_dev: bool,
) -> LicenseInfoDto {
    let pro = is_dev || is_pro_active(env_path, conn);
    let hwid = get_hardware_id();
    let saved_key = read_saved_license_key(env_path, conn);
    let masked_key = if saved_key.len() >= 12 {
        format!(
            "{}****{}",
            &saved_key[..10],
            &saved_key[saved_key.len() - 4..]
        )
    } else {
        String::new()
    };

    LicenseInfoDto {
        is_pro: pro,
        is_source_dev: is_dev,
        hwid,
        tier: if pro {
            "lifetime".to_string()
        } else {
            "standard".to_string()
        },
        tier_name: if pro {
            "Eclipse Pro Lifetime".to_string()
        } else {
            "Bản Miễn Phí (Standard)".to_string()
        },
        masked_key,
        features: LicenseFeaturesDto {
            radar_visitor_ip: pro,
            dual_domain_isolation: pro,
            unlimited_remote_devices: pro,
            pro_badge: pro,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_db;

    #[test]
    fn test_license_roundtrip_and_constant_time_verify() {
        let hwid = "ECL-1A2B-3C4D-5E6F";
        let key = compute_license_key(hwid);
        assert!(key.starts_with("ECLPRO-"));
        assert_eq!(key.len(), 26); // ECLPRO-XXXX-YYYY-ZZZZ-WWWW
        assert!(verify_license_key(&key, hwid));
        assert!(verify_license_key(&format!("  {}  ", key.to_ascii_lowercase()), hwid));

        let mut tampered = key.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(!verify_license_key(&tampered, hwid));
        assert!(!verify_license_key(&key, "ECL-0000-0000-0000"));
        assert!(!verify_license_key("", hwid));
    }

    #[test]
    fn test_activate_and_get_license_info() {
        let tmp = std::env::temp_dir().join(format!("eclipse_lic_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let env_path = tmp.join(".env");
        let db_path = tmp.join("eclipse.db");
        init_db(&db_path).unwrap();
        let conn = Connection::open(&db_path).unwrap();

        assert!(!is_pro_active(&env_path, Some(&conn)));
        assert!(activate_license_key(&env_path, &conn, "ECLPRO-0000-0000-0000-0000").is_err());

        let hwid = get_hardware_id();
        assert!(hwid.starts_with("ECL-"));
        let valid_key = compute_license_key(&hwid);
        assert!(activate_license_key(&env_path, &conn, &valid_key).is_ok());
        assert!(is_pro_active(&env_path, Some(&conn)));

        let info = get_license_info(&env_path, Some(&conn), false);
        assert!(info.is_pro);
        assert_eq!(info.tier, "lifetime");
        assert!(info.masked_key.contains("****"));

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
