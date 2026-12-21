use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::db::{get_setting, set_setting};

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

pub const MAX_FAILED_ATTEMPTS: usize = 5;
pub const FAIL_WINDOW_SECONDS: f64 = 900.0;
pub const BAN_DURATION_SECONDS: f64 = 86400.0;
pub const TRUSTED_COOKIE_NAME: &str = "eclipse_trusted_device";

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn now_unix() -> i64 {
    now_secs() as i64
}

/// Hashes password with `PBKDF2-HMAC-SHA256` matching Python `hash_password_pbkdf2` (`150_000` rounds).
pub fn hash_password_pbkdf2(password: &str, salt: Option<&str>) -> String {
    let salt_str = match salt {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            let mut b = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut b);
            hex::encode(b)
        }
    };
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt_str.as_bytes(), 150_000, &mut dk);
    format!("pbkdf2_sha256$150000${salt_str}${}", hex::encode(dk))
}

/// Constant-time admin password verification against stored PBKDF2 hash or `.env` fallback password.
pub fn verify_admin_password(input_password: &str, stored_hash: &str, env_password: &str) -> bool {
    if let Some(rest) = stored_hash.strip_prefix("pbkdf2_sha256$") {
        let mut parts = rest.splitn(3, '$');
        if let (Some(iters_s), Some(salt), Some(hash_hex)) =
            (parts.next(), parts.next(), parts.next())
        {
            if let (Ok(iters), Ok(expected_bytes)) = (iters_s.parse::<u32>(), hex::decode(hash_hex))
            {
                let mut dk = vec![0u8; expected_bytes.len()];
                pbkdf2_hmac::<Sha256>(input_password.as_bytes(), salt.as_bytes(), iters, &mut dk);
                return bool::from(dk.ct_eq(&expected_bytes));
            }
        }
    }

    let in_digest = Sha256::digest(input_password.as_bytes());
    let env_digest = Sha256::digest(env_password.as_bytes());
    bool::from(in_digest.ct_eq(&env_digest))
}

/// Constant-time share PIN verification using SHA-256 digests, matching Python `verify_pin_constant_time`.
pub fn verify_pin_constant_time(expected: &str, provided: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    let d1 = Sha256::digest(expected.trim().as_bytes());
    let d2 = Sha256::digest(provided.trim().as_bytes());
    bool::from(d1.ct_eq(&d2))
}

/// 64KB block stream XOR cipher matching Python `app/security.py::xor_encrypt_bytes` byte-for-byte.
pub fn xor_encrypt_bytes(data: &[u8], key: &str) -> Vec<u8> {
    let seed = Sha256::digest(key.as_bytes());

    let mut pad4k = [0u8; 4096];
    for s in 0..128 {
        let mut h = Sha256::new();
        h.update(seed.as_slice());
        h.update(format!(":p:{s}").as_bytes());
        let digest = h.finalize();
        pad4k[s * 32..(s + 1) * 32].copy_from_slice(&digest);
    }

    let mut out = vec![0u8; data.len()];
    let mut block_idx: usize = 0;
    for chunk_out in out.chunks_mut(65_536) {
        let start = block_idx * 65_536;
        let chunk_in = &data[start..start + chunk_out.len()];

        let mut h = Sha256::new();
        h.update(seed.as_slice());
        h.update(format!(":b:{block_idx}").as_bytes());
        let blk_hash = h.finalize();

        for i in 0..chunk_out.len() {
            let keystream_byte = pad4k[i % 4096] ^ blk_hash[i % 32];
            chunk_out[i] = chunk_in[i] ^ keystream_byte;
        }
        block_idx += 1;
    }
    out
}

/// Issues a 30-day HMAC-SHA256 session token (`{exp}.{hex_sig}`) compatible with Python `create_auth_token`.
pub fn create_auth_token(secret_key: &str) -> String {
    let exp = now_unix() + 86400 * 30;
    let msg = format!("admin:{exp}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret_key.as_bytes())
        .expect("HMAC accepts any key size");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{exp}.{sig}")
}

/// Verifies expiration and constant-time HMAC-SHA256 signature of a session token.
pub fn verify_auth_token(token: &str, secret_key: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let Some((exp_str, sig_hex)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_str.parse::<i64>() else {
        return false;
    };
    if exp < now_unix() {
        return false;
    }
    let Ok(provided_sig) = hex::decode(sig_hex) else {
        return false;
    };
    let msg = format!("admin:{exp_str}");
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(secret_key.as_bytes()) else {
        return false;
    };
    mac.update(msg.as_bytes());
    let expected = mac.finalize().into_bytes();
    provided_sig.len() == expected.len() && bool::from(provided_sig.ct_eq(&expected))
}

pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

pub fn compute_totp_at(secret_b32: &str, time_step: i64) -> Option<String> {
    let clean: String = secret_b32
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .collect();
    if clean.is_empty() {
        return None;
    }
    let key = BASE32_NOPAD.decode(clean.as_bytes()).ok()?;
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&key).ok()?;
    mac.update(&time_step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin_code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    Some(format!("{:06}", bin_code % 1_000_000))
}

pub fn verify_totp_code(secret_b32: &str, code: &str, window: i64) -> bool {
    let clean_code: String = code.trim().chars().filter(|c| !c.is_whitespace()).collect();
    if clean_code.len() != 6 || !clean_code.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let current_step = now_unix() / 30;
    for delta in -window..=window {
        if let Some(expected) = compute_totp_at(secret_b32, current_step + delta) {
            if bool::from(clean_code.as_bytes().ct_eq(expected.as_bytes())) {
                return true;
            }
        }
    }
    false
}

/// Encrypts payload using AES-256-GCM (`12-byte random nonce || ciphertext+tag`) matching Python `aes_gcm_encrypt_bytes`.
pub fn aes_gcm_encrypt_bytes(data: &[u8], key_str: &str) -> Result<Vec<u8>, &'static str> {
    let key_256 = Sha256::digest(key_str.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key_256).map_err(|_| "invalid key")?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), data)
        .map_err(|_| "encrypt failed")?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn aes_gcm_decrypt_bytes(blob: &[u8], key_str: &str) -> Result<Vec<u8>, &'static str> {
    if blob.len() < 12 {
        return Err("payload too short");
    }
    let key_256 = Sha256::digest(key_str.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key_256).map_err(|_| "invalid key")?;
    let (nonce_bytes, ct) = blob.split_at(12);
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| "decrypt failed")
}

pub fn is_loopback_ip(ip_str: &str) -> bool {
    if ip_str == "localhost" {
        return true;
    }
    ip_str
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[derive(Default)]
struct PinAttemptRecord {
    failed_timestamps: Vec<f64>,
    locked_until: f64,
}

impl PinAttemptRecord {
    fn is_locked(&self, now: f64) -> bool {
        now < self.locked_until
    }

    fn register_failure(&mut self, now: f64, max_attempts: usize, lock_duration_sec: u64) -> bool {
        let lock_dur = lock_duration_sec as f64;
        let window_start = now - lock_dur;
        self.failed_timestamps.retain(|ts| *ts > window_start);
        self.failed_timestamps.push(now);
        if self.failed_timestamps.len() >= max_attempts {
            self.locked_until = now + lock_dur;
            return true;
        }
        false
    }

    fn clear(&mut self) {
        self.failed_timestamps.clear();
        self.locked_until = 0.0;
    }
}

/// Thread-safe in-memory brute-force attempt tracker, IP ban cache, and sliding-window PIN rate limiter.
#[derive(Default)]
pub struct SecurityState {
    failed_tracker: Mutex<HashMap<String, Vec<f64>>>,
    ip_bans: Mutex<HashMap<String, f64>>,
    pin_tracker: Mutex<HashMap<(String, String), PinAttemptRecord>>,
}

impl SecurityState {
    pub fn load_bans_from_list(&self, bans: Vec<(String, f64)>) {
        let mut guard = self.ip_bans.lock().unwrap_or_else(|p| p.into_inner());
        let now = now_secs();
        for (ip, until) in bans {
            if until > now {
                guard.insert(ip, until);
            }
        }
    }

    pub fn is_ip_banned(&self, ip_str: &str) -> Option<f64> {
        if is_loopback_ip(ip_str) {
            return None;
        }
        let mut guard = self.ip_bans.lock().unwrap_or_else(|p| p.into_inner());
        let until = guard.get(ip_str).copied()?;
        if until > now_secs() {
            Some(until)
        } else {
            guard.remove(ip_str);
            None
        }
    }

    /// Registers a failed auth attempt; returns `Some(banned_until)` if IP exceeds `MAX_FAILED_ATTEMPTS`.
    pub fn record_failed_attempt(&self, ip_str: &str) -> Option<f64> {
        if is_loopback_ip(ip_str) {
            return None;
        }
        let now = now_secs();
        let mut tracker = self.failed_tracker.lock().unwrap_or_else(|p| p.into_inner());
        let hist = tracker.entry(ip_str.to_string()).or_default();
        hist.retain(|ts| now - *ts < FAIL_WINDOW_SECONDS);
        hist.push(now);
        if hist.len() >= MAX_FAILED_ATTEMPTS {
            tracker.remove(ip_str);
            let until = now + BAN_DURATION_SECONDS;
            let mut bans = self.ip_bans.lock().unwrap_or_else(|p| p.into_inner());
            bans.insert(ip_str.to_string(), until);
            return Some(until);
        }
        None
    }

    pub fn get_remaining_attempts(&self, ip_str: &str) -> usize {
        let now = now_secs();
        let tracker = self.failed_tracker.lock().unwrap_or_else(|p| p.into_inner());
        let count = tracker
            .get(ip_str)
            .map(|h| h.iter().filter(|ts| now - **ts < FAIL_WINDOW_SECONDS).count())
            .unwrap_or(0);
        MAX_FAILED_ATTEMPTS.saturating_sub(count)
    }

    pub fn clear_failed_attempts(&self, ip_str: &str) {
        self.failed_tracker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(ip_str);
        self.ip_bans
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(ip_str);
    }

    /// Checks whether `(client_ip, target_token)` is currently locked by the sliding-window PIN limiter.
    pub fn is_pin_rate_locked(&self, client_ip: &str, target_token: &str) -> (bool, u64) {
        let now = now_secs();
        let guard = self.pin_tracker.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(rec) = guard.get(&(client_ip.to_string(), target_token.to_string())) {
            if rec.is_locked(now) {
                let remain = (rec.locked_until - now).max(1.0) as u64;
                return (true, remain);
            }
        }
        (false, 0)
    }

    /// Records a failed share PIN attempt; locks the IP+token pair if `max_attempts` is reached.
    pub fn register_pin_rate_failure(
        &self,
        client_ip: &str,
        target_token: &str,
        max_attempts: usize,
        lock_duration_sec: u64,
    ) -> (bool, u64) {
        let now = now_secs();
        let mut guard = self.pin_tracker.lock().unwrap_or_else(|p| p.into_inner());
        let rec = guard
            .entry((client_ip.to_string(), target_token.to_string()))
            .or_default();
        rec.register_failure(now, max_attempts, lock_duration_sec);
        if rec.is_locked(now) {
            let remain = (rec.locked_until - now).max(1.0) as u64;
            (true, remain)
        } else {
            (false, 0)
        }
    }

    /// Clears PIN rate-limit history for `(client_ip, target_token)` after a successful PIN check.
    pub fn clear_pin_rate_failure(&self, client_ip: &str, target_token: &str) {
        let mut guard = self.pin_tracker.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(rec) = guard.get_mut(&(client_ip.to_string(), target_token.to_string())) {
            rec.clear();
        }
    }
}

/// Parses a human-friendly device & browser label from a User-Agent string matching Python `parse_friendly_device_name`.
pub fn parse_friendly_device_name(ua: &str) -> String {
    if ua.is_empty() {
        return "Thiết bị không tên".to_string();
    }
    let ua_lower = ua.to_ascii_lowercase();
    let device = if ua_lower.contains("iphone") {
        "iPhone"
    } else if ua_lower.contains("ipad") {
        "iPad"
    } else if ua_lower.contains("macintosh") || ua_lower.contains("mac os") {
        "MacBook / Mac"
    } else if ua_lower.contains("android") {
        "Điện thoại Android"
    } else if ua_lower.contains("windows") {
        "Máy tính Windows"
    } else if ua_lower.contains("linux") {
        "Máy tính Linux"
    } else {
        "Thiết bị di động"
    };

    let browser = if ua_lower.contains("edg") {
        "Edge"
    } else if ua_lower.contains("crios") {
        "Chrome iOS"
    } else if ua_lower.contains("chrome")
        && ua_lower.contains("safari")
        && !ua_lower.contains("edg")
    {
        "Chrome"
    } else if ua_lower.contains("safari") && !ua_lower.contains("chrome") {
        "Safari"
    } else if ua_lower.contains("firefox") || ua_lower.contains("fxios") {
        "Firefox"
    } else {
        ""
    };

    if browser.is_empty() {
        device.to_string()
    } else {
        format!("{device} ({browser})")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDeviceDto {
    pub id: String,
    pub device_name: String,
    pub client_ip: String,
    pub user_agent: String,
    pub created_at: f64,
    pub expires_at: f64,
    pub last_seen_at: f64,
}

pub fn get_trusted_epoch(conn: &Connection) -> String {
    let ep = get_setting(conn, "trusted_device_epoch", "");
    if ep.is_empty() {
        let _ = set_setting(conn, "trusted_device_epoch", "1");
        "1".to_string()
    } else {
        ep
    }
}

pub fn list_trusted_devices(conn: &Connection) -> Result<Vec<TrustedDeviceDto>, rusqlite::Error> {
    let now = now_secs();
    let mut stmt = conn.prepare(
        "SELECT id, device_name, client_ip, user_agent, created_at, expires_at, last_seen_at
         FROM trusted_devices
         WHERE expires_at > ?1
         ORDER BY last_seen_at DESC",
    )?;
    let rows = stmt.query_map(params![now], |row| {
        Ok(TrustedDeviceDto {
            id: row.get(0)?,
            device_name: row.get(1)?,
            client_ip: row.get(2)?,
            user_agent: row.get(3)?,
            created_at: row.get(4)?,
            expires_at: row.get(5)?,
            last_seen_at: row.get(6)?,
        })
    })?;
    rows.collect()
}

fn sign_hmac_hex(secret_key: &str, payload: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret_key.as_bytes())
        .expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn create_granular_trusted_device(
    conn: &Connection,
    secret_key: &str,
    device_name: &str,
    client_ip: &str,
    user_agent: &str,
    days: i64,
) -> Result<(String, String), rusqlite::Error> {
    let exp = now_unix() + 86400 * days;
    let device_id = random_hex(8);
    let nonce = random_hex(6);
    let payload = format!("dev:{device_id}:{exp}:{nonce}");
    let sig = sign_hmac_hex(secret_key, &payload);
    let token = format!("{payload}.{sig}");
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));

    let resolved_name = if device_name.trim().is_empty() {
        parse_friendly_device_name(user_agent)
    } else {
        device_name.to_string()
    };

    let now = now_secs();
    conn.execute(
        "INSERT OR REPLACE INTO trusted_devices
         (id, device_name, token_hash, client_ip, user_agent, created_at, expires_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            device_id,
            resolved_name,
            token_hash,
            client_ip,
            user_agent,
            now,
            exp as f64,
            now
        ],
    )?;
    Ok((token, device_id))
}

pub fn revoke_single_device(conn: &Connection, device_id: &str) -> Result<bool, rusqlite::Error> {
    let changed = conn.execute("DELETE FROM trusted_devices WHERE id = ?1", params![device_id])?;
    Ok(changed > 0)
}

pub fn revoke_all_trusted_devices(conn: &Connection) -> Result<String, rusqlite::Error> {
    let cur = get_trusted_epoch(conn).parse::<i64>().unwrap_or(1);
    let new_ep = (cur + 1).to_string();
    set_setting(conn, "trusted_device_epoch", &new_ep)?;
    set_setting(conn, "pairing_expires_at", "0")?;
    conn.execute("DELETE FROM trusted_devices", [])?;
    Ok(new_ep)
}

pub fn verify_trusted_token_str(
    conn: &Connection,
    secret_key: &str,
    raw: &str,
    client_ip: &str,
) -> bool {
    let trimmed = raw.trim();
    let Some((payload, sig_hex)) = trimmed.rsplit_once('.') else {
        return false;
    };
    let Ok(provided_sig) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(secret_key.as_bytes()) else {
        return false;
    };
    mac.update(payload.as_bytes());
    let expected_sig = mac.finalize().into_bytes();
    if provided_sig.len() != expected_sig.len() || !bool::from(provided_sig.ct_eq(&expected_sig)) {
        return false;
    }

    let parts: Vec<&str> = payload.split(':').collect();
    if parts.len() != 4 {
        return false;
    }
    let (prefix, dev_or_epoch, exp_str) = (parts[0], parts[1], parts[2]);
    let Ok(exp) = exp_str.parse::<f64>() else {
        return false;
    };
    let now = now_secs();
    if exp < now {
        return false;
    }

    match prefix {
        "dev" => {
            let row: Option<(String, f64, f64)> = conn
                .query_row(
                    "SELECT id, expires_at, last_seen_at FROM trusted_devices WHERE id = ?1 AND expires_at > ?2",
                    params![dev_or_epoch, now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .ok()
                .flatten();
            let Some((_, _, last_seen)) = row else {
                return false;
            };
            if (now - last_seen) >= 60.0 {
                let _ = conn.execute(
                    "UPDATE trusted_devices SET last_seen_at = ?1, client_ip = COALESCE(NULLIF(?2, ''), client_ip) WHERE id = ?3",
                    params![now, client_ip, dev_or_epoch],
                );
            }
            true
        }
        "td" => dev_or_epoch == get_trusted_epoch(conn),
        _ => false,
    }
}

pub fn create_pairing_session(
    conn: &Connection,
    secret_key: &str,
    ttl_seconds: i64,
) -> Result<(String, String, i64), rusqlite::Error> {
    // The pairing key is a short-lived invitation (prefix "pk", expiry = pairing TTL).
    // It is deliberately NOT accepted by `verify_trusted_token_str`, so it can only be
    // exchanged for a per-device credential through `/api/auth/trust-device` while valid.
    let expires_at = now_unix() + ttl_seconds;
    let epoch = get_trusted_epoch(conn);
    let nonce = random_hex(8);
    let payload = format!("pk:{epoch}:{expires_at}:{nonce}");
    let sig = sign_hmac_hex(secret_key, &payload);
    let magic_key = format!("{payload}.{sig}");

    let mut rand_bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let code_num = (u32::from_be_bytes(rand_bytes) % 900_000) + 100_000;
    let pair_code = format!("{code_num:06}");

    set_setting(conn, "pairing_magic_key", &magic_key)?;
    set_setting(conn, "pairing_code_6", &pair_code)?;
    set_setting(conn, "pairing_expires_at", &expires_at.to_string())?;
    Ok((magic_key, pair_code, expires_at))
}

pub fn verify_pairing_credentials(
    conn: &Connection,
    secret_key: &str,
    key: &str,
    code: &str,
) -> bool {
    if !key.trim().is_empty() && verify_trusted_token_str(conn, secret_key, key.trim(), "") {
        return true;
    }

    let exp = get_setting(conn, "pairing_expires_at", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if now_unix() > exp {
        return false;
    }

    let saved_key = get_setting(conn, "pairing_magic_key", "");
    let saved_code = get_setting(conn, "pairing_code_6", "");

    if !key.trim().is_empty() && !saved_key.is_empty() {
        let d1 = Sha256::digest(key.trim().as_bytes());
        let d2 = Sha256::digest(saved_key.trim().as_bytes());
        if bool::from(d1.ct_eq(&d2)) {
            return true;
        }
    }

    if !code.trim().is_empty() && !saved_code.is_empty() {
        let c1 = Sha256::digest(code.trim().as_bytes());
        let c2 = Sha256::digest(saved_code.trim().as_bytes());
        if bool::from(c1.ct_eq(&c2)) {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_db;

    #[test]
    fn test_pbkdf2_python_parity() {
        let hashed = hash_password_pbkdf2("MyPass123!", Some("fixedsalt1234567"));
        assert!(hashed.starts_with("pbkdf2_sha256$150000$fixedsalt1234567$"));
        assert!(verify_admin_password("MyPass123!", &hashed, "123456"));
        assert!(!verify_admin_password("WrongPass", &hashed, "123456"));
        assert!(verify_admin_password("123456", "", "123456"));
        assert!(!verify_admin_password("654321", "", "123456"));
    }

    #[test]
    fn test_hmac_token_sign_verify_and_tamper() {
        let secret = "super_secret_key_for_eclipse";
        let tok = create_auth_token(secret);
        assert!(verify_auth_token(&tok, secret));
        assert!(!verify_auth_token(&tok, "wrong_secret"));

        let mut tampered = tok.clone();
        tampered.pop();
        tampered.push(if tok.ends_with('a') { 'b' } else { 'a' });
        assert!(!verify_auth_token(&tampered, secret));

        let expired = format!("1000.{}", tok.split('.').nth(1).unwrap());
        assert!(!verify_auth_token(&expired, secret));
    }

    #[test]
    fn test_totp_and_aes_gcm_roundtrip() {
        let secret = generate_totp_secret();
        let step = now_unix() / 30;
        let code = compute_totp_at(&secret, step).unwrap();
        assert_eq!(code.len(), 6);
        assert!(verify_totp_code(&secret, &code, 1));
        assert!(!verify_totp_code(&secret, "000000_bad", 1));

        let plain = b"Eclipse Media Server E2EE Secret Payload";
        let enc = aes_gcm_encrypt_bytes(plain, "hash_key_xyz").unwrap();
        assert_ne!(enc.as_slice(), plain);
        let dec = aes_gcm_decrypt_bytes(&enc, "hash_key_xyz").unwrap();
        assert_eq!(dec, plain);
        assert!(aes_gcm_decrypt_bytes(&enc, "wrong_key").is_err());
    }

    #[test]
    fn test_brute_force_tracker() {
        let st = SecurityState::default();
        // Loopback is never banned
        for _ in 0..10 {
            assert!(st.record_failed_attempt("127.0.0.1").is_none());
        }
        for _ in 0..4 {
            assert!(st.record_failed_attempt("203.0.113.5").is_none());
        }
        assert_eq!(st.get_remaining_attempts("203.0.113.5"), 1);
        assert!(st.record_failed_attempt("203.0.113.5").is_some());
        assert!(st.is_ip_banned("203.0.113.5").is_some());
        st.clear_failed_attempts("203.0.113.5");
        assert!(st.is_ip_banned("203.0.113.5").is_none());
    }

    #[test]
    fn test_verify_pin_constant_time_and_rate_limiter() {
        assert!(verify_pin_constant_time("", "anything"));
        assert!(verify_pin_constant_time(" 1234 ", "1234"));
        assert!(!verify_pin_constant_time("1234", "1235"));

        let st = SecurityState::default();
        assert_eq!(st.is_pin_rate_locked("10.0.0.5", "tok1"), (false, 0));
        for _ in 0..4 {
            let (locked, _) = st.register_pin_rate_failure("10.0.0.5", "tok1", 5, 900);
            assert!(!locked);
        }
        let (locked, retry) = st.register_pin_rate_failure("10.0.0.5", "tok1", 5, 900);
        assert!(locked);
        assert!(retry > 0);
        assert!(st.is_pin_rate_locked("10.0.0.5", "tok1").0);

        st.clear_pin_rate_failure("10.0.0.5", "tok1");
        assert!(!st.is_pin_rate_locked("10.0.0.5", "tok1").0);
    }

    #[test]
    fn test_xor_encrypt_bytes_symmetry_and_multi_block() {
        let data: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
        let key = "e2ee-test-key-2026";
        let enc = xor_encrypt_bytes(&data, key);
        assert_ne!(enc, data);
        let dec = xor_encrypt_bytes(&enc, key);
        assert_eq!(dec, data);

        // Deterministic parity check: first byte with empty payload / single byte
        let one = xor_encrypt_bytes(&[0x00], "k");
        assert_eq!(xor_encrypt_bytes(&one, "k"), vec![0x00]);
    }

    #[test]
    fn test_trusted_devices_and_pairing_lifecycle() {
        let tmp = std::env::temp_dir().join(format!("eclipse_td_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let db_path = tmp.join("eclipse.db");
        init_db(&db_path).unwrap();
        let conn = Connection::open(&db_path).unwrap();
        let secret = "unit_test_secret_key_12345";

        assert_eq!(
            parse_friendly_device_name("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1"),
            "iPhone (Safari)"
        );

        let (tok1, dev1) = create_granular_trusted_device(
            &conn,
            secret,
            "",
            "192.168.1.50",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0 Safari/537.36",
            30,
        )
        .unwrap();
        assert!(verify_trusted_token_str(&conn, secret, &tok1, "192.168.1.50"));

        let devs = list_trusted_devices(&conn).unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].device_name, "Máy tính Windows (Chrome)");

        assert!(revoke_single_device(&conn, &dev1).unwrap());
        assert!(!verify_trusted_token_str(&conn, secret, &tok1, "192.168.1.50"));

        let (magic, code, _) = create_pairing_session(&conn, secret, 900).unwrap();
        assert_eq!(code.len(), 6);
        assert!(verify_pairing_credentials(&conn, secret, &magic, ""));
        assert!(verify_pairing_credentials(&conn, secret, "", &code));
        assert!(!verify_pairing_credentials(&conn, secret, "", "000000"));

        let new_ep = revoke_all_trusted_devices(&conn).unwrap();
        assert_eq!(new_ep, "2");
        assert!(!verify_pairing_credentials(&conn, secret, &magic, &code));

        // A pairing key must never act as a standing trusted-device credential,
        // and an expired pairing session must be rejected.
        let (magic2, code2, _) = create_pairing_session(&conn, secret, 900).unwrap();
        assert!(!verify_trusted_token_str(&conn, secret, &magic2, "10.0.0.1"));
        let (magic3, code3, _) = create_pairing_session(&conn, secret, -10).unwrap();
        assert!(!verify_pairing_credentials(&conn, secret, &magic3, ""));
        assert!(!verify_pairing_credentials(&conn, secret, "", &code3));
        let _ = code2;

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
