use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local};
use rusqlite::{params, Connection, OptionalExtension};

use crate::config::{get_media_type_by_name, IGNORE_SCAN_DIRS, TRASH_RETENTION_DAYS};
use crate::models::{FileItem, TagDto};
use crate::sandbox::to_rel_path;

pub struct DbPool {
    db_path: Mutex<PathBuf>,
    conn: Mutex<Connection>,
}

impl DbPool {
    pub fn open_and_init(db_path: &Path) -> Result<Self, rusqlite::Error> {
        init_db(db_path)?;
        let conn = Connection::open(db_path)?;
        configure_connection(&conn, false)?;
        Ok(Self {
            db_path: Mutex::new(db_path.to_path_buf()),
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> PathBuf {
        self.db_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Switches the active SQLite connection to `new_db_path`, initializing schema if needed.
    /// Used when changing `ECLIPSE_ROOT` at runtime so tags/files/shares stay isolated per host.
    pub fn switch_database(&self, new_db_path: &Path) -> Result<(), rusqlite::Error> {
        init_db(new_db_path)?;
        let new_conn = Connection::open(new_db_path)?;
        configure_connection(&new_conn, false)?;
        {
            let mut conn_guard = self
                .conn
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let runtime_keys = [
                "runtime_share_domain",
                "runtime_admin_domain",
                "runtime_public_domain",
            ];
            let preserved: Vec<(&str, String)> = runtime_keys
                .iter()
                .map(|&key| {
                    let val = get_setting(&conn_guard, key, "");
                    (key, val.trim().to_string())
                })
                .collect();
            for (key, val) in preserved {
                if !val.is_empty() {
                    set_setting(&new_conn, key, &val)?;
                } else {
                    new_conn.execute(
                        "DELETE FROM settings WHERE key = ?1 AND value LIKE '%trycloudflare.com%'",
                        params![key],
                    )?;
                }
            }
            *conn_guard = new_conn;
        }
        let mut path_guard = self
            .db_path
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *path_guard = new_db_path.to_path_buf();
        Ok(())
    }

    pub fn with_conn<F, R>(&self, f: F) -> Result<R, rusqlite::Error>
    where
        F: FnOnce(&mut Connection) -> Result<R, rusqlite::Error>,
    {
        let mut guard = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
    }
}

pub fn configure_connection(conn: &Connection, set_wal: bool) -> Result<(), rusqlite::Error> {
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    if set_wal {
        conn.execute_batch("PRAGMA journal_mode = WAL;")?;
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -4000;
         PRAGMA busy_timeout = 30000;",
    )?;
    Ok(())
}

/// Initializes all 9 Eclipse SQLite tables and indexes matching Python `app/database.py`.
pub fn init_db(db_path: &Path) -> Result<(), rusqlite::Error> {
    if let Some(parent) = db_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(db_path)?;
    configure_connection(&conn, true)?;
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS files (
            rel_path TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            is_dir INTEGER DEFAULT 0,
            media_type TEXT DEFAULT 'other',
            size INTEGER DEFAULT 0,
            mtime REAL DEFAULT 0,
            exif_date TEXT,
            exif_month TEXT,
            exif_camera TEXT,
            exif_location TEXT,
            added_at REAL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_files_month ON files(exif_month);
        CREATE INDEX IF NOT EXISTS idx_files_camera ON files(exif_camera);
        CREATE INDEX IF NOT EXISTS idx_files_mtype ON files(media_type);
        CREATE INDEX IF NOT EXISTS idx_files_mtime ON files(is_dir DESC, mtime DESC);
        CREATE INDEX IF NOT EXISTS idx_files_name ON files(name);
        CREATE INDEX IF NOT EXISTS idx_files_added ON files(is_dir, added_at DESC);

        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            color TEXT DEFAULT '#2563eb'
        );

        CREATE TABLE IF NOT EXISTS file_tags (
            rel_path TEXT NOT NULL,
            tag_id INTEGER NOT NULL,
            PRIMARY KEY (rel_path, tag_id),
            FOREIGN KEY (tag_id) REFERENCES tags(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_file_tags_tid ON file_tags(tag_id);

        CREATE TABLE IF NOT EXISTS trash (
            id TEXT PRIMARY KEY,
            original_rel_path TEXT NOT NULL,
            trash_filename TEXT NOT NULL,
            name TEXT NOT NULL,
            is_dir INTEGER DEFAULT 0,
            size INTEGER DEFAULT 0,
            deleted_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_trash_deleted_at ON trash(deleted_at DESC);

        CREATE TABLE IF NOT EXISTS shares (
            token TEXT PRIMARY KEY,
            rel_path TEXT NOT NULL,
            expires_at REAL NOT NULL,
            created_at REAL NOT NULL,
            pin_code TEXT DEFAULT '',
            strip_metadata INTEGER DEFAULT 1,
            hide_filename INTEGER DEFAULT 1,
            max_views INTEGER DEFAULT 0,
            view_count INTEGER DEFAULT 0,
            e2ee INTEGER DEFAULT 1,
            e2ee_key TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_shares_expires ON shares(expires_at);
        CREATE INDEX IF NOT EXISTS idx_shares_rel_path ON shares(rel_path);

        CREATE TABLE IF NOT EXISTS share_access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            user_agent TEXT DEFAULT '',
            device_name TEXT DEFAULT '',
            location TEXT DEFAULT '',
            accessed_at REAL NOT NULL,
            action TEXT DEFAULT 'view',
            FOREIGN KEY (token) REFERENCES shares(token) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_share_logs_token ON share_access_logs(token);
        CREATE INDEX IF NOT EXISTS idx_share_logs_time ON share_access_logs(accessed_at DESC);

        CREATE TABLE IF NOT EXISTS ip_bans (
            ip TEXT PRIMARY KEY,
            banned_until REAL NOT NULL,
            reason TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_ip_bans_until ON ip_bans(banned_until);

        CREATE TABLE IF NOT EXISTS trusted_devices (
            id TEXT PRIMARY KEY,
            device_name TEXT NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            client_ip TEXT DEFAULT '',
            user_agent TEXT DEFAULT '',
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            last_seen_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_trusted_devices_token ON trusted_devices(token_hash);
        CREATE INDEX IF NOT EXISTS idx_trusted_devices_exp ON trusted_devices(expires_at);

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        ",
    )?;
    Ok(())
}

pub fn get_setting(conn: &Connection, key: &str, default: &str) -> String {
    conn.query_row(
        "SELECT value FROM settings WHERE key = ?1",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or_else(|| default.to_string())
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
        params![key, value],
    )?;
    Ok(())
}

fn parse_bool_setting(val: &str, default: bool) -> bool {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

/// Reads customizable Eclipse feature toggles from SQLite `settings` (all enabled by default).
pub fn get_feature_flags(conn: &Connection) -> crate::models::FeatureFlagsDto {
    let radar = get_setting(conn, "feature_radar_visitor_ip", "1");
    let dual = get_setting(conn, "feature_dual_domain_isolation", "1");
    let unlimited = get_setting(conn, "feature_unlimited_remote_devices", "1");
    crate::models::FeatureFlagsDto {
        radar_visitor_ip: parse_bool_setting(&radar, true),
        dual_domain_isolation: parse_bool_setting(&dual, true),
        unlimited_remote_devices: parse_bool_setting(&unlimited, true),
    }
}

/// Updates a customizable Eclipse feature toggle in SQLite `settings` and returns the updated flags.
pub fn set_feature_flag(
    conn: &Connection,
    feature_key: &str,
    enabled: bool,
) -> Result<crate::models::FeatureFlagsDto, String> {
    let db_key = match feature_key.trim() {
        "radar_visitor_ip" => "feature_radar_visitor_ip",
        "dual_domain_isolation" => "feature_dual_domain_isolation",
        "unlimited_remote_devices" => "feature_unlimited_remote_devices",
        other => return Err(format!("Tính năng tùy biến không hợp lệ: {other}")),
    };
    set_setting(conn, db_key, if enabled { "1" } else { "0" })
        .map_err(|e| format!("Không thể lưu cấu hình tính năng: {e}"))?;
    Ok(get_feature_flags(conn))
}

/// Loads tags for a batch of `rel_path` entries, chunking at 800 items to stay below SQLite bind limits.
pub fn fetch_tags_map(
    conn: &Connection,
    rel_paths: &[String],
) -> Result<HashMap<String, Vec<TagDto>>, rusqlite::Error> {
    let mut map: HashMap<String, Vec<TagDto>> = HashMap::new();
    if rel_paths.is_empty() {
        return Ok(map);
    }

    for chunk in rel_paths.chunks(800) {
        let placeholders: String = std::iter::repeat("?")
            .take(chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT ft.rel_path, t.id, t.name, t.color
             FROM file_tags ft
             JOIN tags t ON ft.tag_id = t.id
             WHERE ft.rel_path IN ({placeholders})
             ORDER BY t.name COLLATE NOCASE"
        );
        let mut stmt = conn.prepare(&sql)?;
        let params_iter = rusqlite::params_from_iter(chunk.iter());
        let rows = stmt.query_map(params_iter, |row| {
            Ok((
                row.get::<_, String>(0)?,
                TagDto {
                    id: row.get(1)?,
                    name: row.get(2)?,
                    color: row.get(3)?,
                },
            ))
        })?;
        for item in rows {
            let (rel, tag) = item?;
            map.entry(rel).or_default().push(tag);
        }
    }
    Ok(map)
}

fn system_time_to_secs(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn metadata_times(meta: &fs::Metadata) -> (f64, f64) {
    let mtime = meta.modified().map(system_time_to_secs).unwrap_or(0.0);
    let ctime = meta.created().map(system_time_to_secs).unwrap_or(mtime);
    (mtime, mtime.max(ctime))
}

fn format_date_and_month(mtime_secs: f64) -> (String, String) {
    let secs = mtime_secs as i64;
    let dt = DateTime::<Local>::from(UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64));
    let date_str = dt.format("%Y-%m-%d").to_string();
    let month_str = dt.format("%Y-%m").to_string();
    (date_str, month_str)
}

fn is_ignored_scan_name(name: &str) -> bool {
    if name.starts_with('.') || name.starts_with('$') {
        return true;
    }
    let low = name.to_ascii_lowercase();
    IGNORE_SCAN_DIRS.contains(&low.as_str())
}

/// Synchronizes a single file or directory into the `files` table and returns its `FileItem` DTO.
pub fn sync_item_to_db(
    conn: &Connection,
    root_dir: &Path,
    abs_path: &Path,
) -> Result<FileItem, rusqlite::Error> {
    let rel = to_rel_path(root_dir, abs_path).unwrap_or_else(|_| {
        abs_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let name = abs_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let meta = fs::metadata(abs_path).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(e))
    })?;
    let is_dir = meta.is_dir();
    let mtype = get_media_type_by_name(&name, is_dir).to_string();
    let (mtime, added_at) = metadata_times(&meta);
    let size = if is_dir { 0 } else { meta.len() };

    let existing: Option<(f64, String, Option<String>, Option<String>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT mtime, media_type, exif_date, exif_month, exif_camera, exif_location FROM files WHERE rel_path = ?1",
            params![rel],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;

    let (exif_date, exif_month, exif_camera, exif_location) = if let Some((
        old_mtime,
        old_mtype,
        old_date,
        old_month,
        old_cam,
        old_loc,
    )) = existing
    {
        if (old_mtime - mtime).abs() < 1.0 && old_mtype == mtype {
            (old_date, old_month, old_cam, old_loc)
        } else {
            let (d, m) = format_date_and_month(mtime);
            conn.execute(
                "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime, exif_date, exif_month, exif_camera, exif_location, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9)
                 ON CONFLICT(rel_path) DO UPDATE SET
                    name=excluded.name, is_dir=excluded.is_dir, media_type=excluded.media_type,
                    size=excluded.size, mtime=excluded.mtime, exif_date=excluded.exif_date,
                    exif_month=excluded.exif_month, added_at=excluded.added_at",
                params![rel, name, if is_dir { 1 } else { 0 }, mtype, size as i64, mtime, d, m, added_at],
            )?;
            (Some(d), Some(m), old_cam, old_loc)
        }
    } else {
        let (d, m) = format_date_and_month(mtime);
        conn.execute(
            "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime, exif_date, exif_month, exif_camera, exif_location, added_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9)
             ON CONFLICT(rel_path) DO UPDATE SET
                name=excluded.name, is_dir=excluded.is_dir, media_type=excluded.media_type,
                size=excluded.size, mtime=excluded.mtime, exif_date=excluded.exif_date,
                exif_month=excluded.exif_month, added_at=excluded.added_at",
            params![rel, name, if is_dir { 1 } else { 0 }, mtype, size as i64, mtime, d, m, added_at],
        )?;
        (Some(d), Some(m), None, None)
    };

    let tags_map = fetch_tags_map(conn, std::slice::from_ref(&rel))?;
    let tags = tags_map.get(&rel).cloned().unwrap_or_default();

    Ok(FileItem {
        rel_path: rel,
        name,
        is_dir,
        is_shortcut: false,
        media_type: mtype,
        size,
        mtime,
        exif_date,
        exif_month,
        exif_camera,
        exif_location,
        tags,
        preview_thumbs: Vec::new(),
        item_count: 0,
    })
}

/// Updates `rel_path` (and nested descendant paths) across `files`, `file_tags`, and `shares` on move/rename.
pub fn update_db_paths_on_move(
    conn: &Connection,
    old_rel: &str,
    new_rel: &str,
    new_name: &str,
) -> Result<(), rusqlite::Error> {
    let prefix_old = format!("{old_rel}/");
    let prefix_new = format!("{new_rel}/");
    let substr_start = (prefix_old.chars().count() + 1) as i64;

    for table in ["files", "file_tags", "shares"] {
        conn.execute(
            &format!("UPDATE {table} SET rel_path = ?1 WHERE rel_path = ?2"),
            params![new_rel, old_rel],
        )?;
        conn.execute(
            &format!(
                "UPDATE {table} SET rel_path = ?1 || SUBSTR(rel_path, ?2) WHERE SUBSTR(rel_path, 1, ?3) = ?4"
            ),
            params![prefix_new, substr_start, prefix_old.chars().count() as i64, prefix_old],
        )?;
    }

    conn.execute(
        "UPDATE files SET name = ?1 WHERE rel_path = ?2",
        params![new_name, new_rel],
    )?;
    Ok(())
}

/// Removes expired trash entries, expired shares, expired IP bans, and stale `.part` upload chunks (>24h).
pub fn cleanup_expired_trash(
    conn: &Connection,
    trash_dir: &Path,
    chunks_dir: &Path,
) -> Result<usize, rusqlite::Error> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let cutoff = now - (TRASH_RETENTION_DAYS * 86400.0);

    let mut stmt = conn.prepare("SELECT id, trash_filename FROM trash WHERE deleted_at < ?1")?;
    let expired: Vec<(String, String)> = stmt
        .query_map(params![cutoff], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    let mut removed_count = 0usize;
    for (id, trash_filename) in expired {
        let target = trash_dir.join(&trash_filename);
        if target.is_dir() {
            let _ = fs::remove_dir_all(&target);
        } else if target.exists() {
            let _ = fs::remove_file(&target);
        }
        conn.execute("DELETE FROM trash WHERE id = ?1", params![id])?;
        removed_count += 1;
    }

    conn.execute("DELETE FROM shares WHERE expires_at < ?1", params![now])?;
    conn.execute("DELETE FROM ip_bans WHERE banned_until < ?1", params![now])?;

    let chunk_cutoff = now - 86400.0;
    if let Ok(entries) = fs::read_dir(chunks_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("part") {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(modified) = meta.modified() {
                        if system_time_to_secs(modified) < chunk_cutoff {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
            }
        }
    }

    Ok(removed_count)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub upserted: usize,
    pub deleted: usize,
}

/// Scans `root_dir` recursively (ignoring `.eclipse_system`, `.git`, etc.), computing `added_at = max(mtime, ctime)`.
pub fn run_full_sync(conn: &Connection, root_dir: &Path) -> Result<SyncStats, rusqlite::Error> {
    let mut db_map: HashMap<String, (f64, i64, bool, f64)> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT rel_path, mtime, size, is_dir, added_at FROM files")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<f64>>(1)?.unwrap_or(0.0),
                row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                row.get::<_, Option<i64>>(3)?.unwrap_or(0) != 0,
                row.get::<_, Option<f64>>(4)?.unwrap_or(0.0),
            ))
        })?;
        for r in rows {
            let (rel, mtime, size, is_dir, added_at) = r?;
            db_map.insert(rel, (mtime, size, is_dir, added_at));
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut failed_prefixes: Vec<String> = Vec::new();
    let mut dir_rows: Vec<(String, String, f64, f64)> = Vec::new();
    let mut file_rows: Vec<(String, String, String, i64, f64, String, String, f64)> = Vec::new();

    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
    while let Some((abs_dir, rel_dir)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&abs_dir) else {
            failed_prefixes.push(rel_dir);
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                failed_prefixes.push(rel_dir.clone());
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_ignored_scan_name(&name) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            seen.insert(rel.clone());

            let is_dir = ft.is_dir();
            let (mtime, added_at) = metadata_times(&meta);
            let old = db_map.get(&rel);

            if is_dir {
                let needs_update = match old {
                    Some((old_m, _, old_d, old_add)) => {
                        !*old_d || *old_add == 0.0 || (*old_m - mtime).abs() >= 1.0
                    }
                    None => true,
                };
                if needs_update {
                    dir_rows.push((rel.clone(), name, mtime, added_at));
                }
                stack.push((entry.path(), rel));
            } else {
                let size = meta.len() as i64;
                let needs_update = match old {
                    Some((old_m, old_sz, old_d, old_add)) => {
                        *old_d
                            || *old_add == 0.0
                            || (*old_m - mtime).abs() >= 1.0
                            || *old_sz != size
                    }
                    None => true,
                };
                if needs_update {
                    let mtype = get_media_type_by_name(&name, false).to_string();
                    let (d, m) = format_date_and_month(mtime);
                    file_rows.push((rel, name, mtype, size, mtime, d, m, added_at));
                }
            }
        }
    }

    let under_failed = |rel: &str| -> bool {
        failed_prefixes.iter().any(|p| {
            p.is_empty() || rel == p || rel.starts_with(&format!("{p}/"))
        })
    };

    let mut deleted: Vec<String> = db_map
        .keys()
        .filter(|rel| !seen.contains(*rel) && !under_failed(rel))
        .cloned()
        .collect();

    if deleted.len() > 1000 && (deleted.len() as f64) > 0.5 * (db_map.len().max(1) as f64) {
        deleted.clear();
    }

    let upserted = dir_rows.len() + file_rows.len();
    let deleted_cnt = deleted.len();

    if upserted > 0 || deleted_cnt > 0 {
        let tx = conn.unchecked_transaction()?;
        {
            let mut dir_stmt = tx.prepare(
                "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime, added_at)
                 VALUES (?1, ?2, 1, 'dir', 0, ?3, ?4)
                 ON CONFLICT(rel_path) DO UPDATE SET
                    name=excluded.name, is_dir=1, media_type='dir', size=0,
                    mtime=excluded.mtime, added_at=excluded.added_at",
            )?;
            for (rel, name, mtime, added_at) in &dir_rows {
                dir_stmt.execute(params![rel, name, mtime, added_at])?;
            }

            let mut file_stmt = tx.prepare(
                "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime, exif_date, exif_month, added_at)
                 VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(rel_path) DO UPDATE SET
                    name=excluded.name, is_dir=0, media_type=excluded.media_type,
                    size=excluded.size, mtime=excluded.mtime, added_at=excluded.added_at,
                    exif_date=COALESCE(files.exif_date, excluded.exif_date),
                    exif_month=COALESCE(files.exif_month, excluded.exif_month)",
            )?;
            for (rel, name, mtype, size, mtime, d, m, added_at) in &file_rows {
                file_stmt.execute(params![rel, name, mtype, size, mtime, d, m, added_at])?;
            }

            for chunk in deleted.chunks(500) {
                let ph: String = std::iter::repeat("?")
                    .take(chunk.len())
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!("DELETE FROM files WHERE rel_path IN ({ph})");
                tx.execute(&sql, rusqlite::params_from_iter(chunk.iter()))?;
            }
        }
        tx.commit()?;
    }

    let _ = conn.execute_batch("PRAGMA shrink_memory;");

    Ok(SyncStats {
        upserted,
        deleted: deleted_cnt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init_db_tables_settings_and_tags() {
        let tmp = std::env::temp_dir().join(format!("eclipse_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let db_file = tmp.join("eclipse.db");

        let pool = DbPool::open_and_init(&db_file).unwrap();
        pool.with_conn(|conn| {
            let mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
            assert_eq!(mode.to_ascii_lowercase(), "wal");

            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('files','tags','file_tags','trash','shares','share_access_logs','ip_bans','trusted_devices','settings')",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(count, 9);

            set_setting(conn, "geo_block_foreign", "1")?;
            assert_eq!(get_setting(conn, "geo_block_foreign", "0"), "1");
            assert_eq!(get_setting(conn, "missing_key", "fallback"), "fallback");

            conn.execute(
                "INSERT INTO tags (id, name, color) VALUES (1, 'DuLich', '#1d4ed8')",
                [],
            )?;
            conn.execute(
                "INSERT INTO file_tags (rel_path, tag_id) VALUES ('album/a.jpg', 1)",
                [],
            )?;
            let map = fetch_tags_map(conn, &["album/a.jpg".to_string(), "none.jpg".to_string()])?;
            assert_eq!(map.get("album/a.jpg").unwrap().len(), 1);
            assert_eq!(map.get("album/a.jpg").unwrap()[0].name, "DuLich");
            assert!(!map.contains_key("none.jpg"));
            Ok(())
        })
        .unwrap();

        drop(pool);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_sync_move_trash_cleanup_and_full_sync() {
        let tmp = std::env::temp_dir().join(format!("eclipse_sync_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let root = tmp.join("root");
        let sys_dir = root.join(".eclipse_system");
        let trash_dir = sys_dir.join("trash");
        let chunks_dir = sys_dir.join("upload_chunks");
        fs::create_dir_all(root.join("album")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(&trash_dir).unwrap();
        fs::create_dir_all(&chunks_dir).unwrap();

        fs::write(root.join("album/pic.jpg"), b"jpegbytes").unwrap();
        fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main").unwrap();

        let db_file = sys_dir.join("eclipse.db");
        init_db(&db_file).unwrap();
        let conn = Connection::open(&db_file).unwrap();

        let stats = run_full_sync(&conn, &root).unwrap();
        assert_eq!(stats.upserted, 2); // album + album/pic.jpg (.git and .eclipse_system ignored)
        assert_eq!(stats.deleted, 0);

        // Moving folder updates both files and tags
        conn.execute("INSERT INTO tags (id, name) VALUES (1, 'Travel')", []).unwrap();
        conn.execute("INSERT INTO file_tags (rel_path, tag_id) VALUES ('album/pic.jpg', 1)", []).unwrap();
        update_db_paths_on_move(&conn, "album", "trips", "trips").unwrap();

        let moved_rel: String = conn
            .query_row("SELECT rel_path FROM file_tags WHERE tag_id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(moved_rel, "trips/pic.jpg");

        // Trash cleanup
        let expired_file = trash_dir.join("old_item.txt");
        fs::write(&expired_file, b"old").unwrap();
        conn.execute(
            "INSERT INTO trash (id, original_rel_path, trash_filename, name, is_dir, size, deleted_at) VALUES ('t1', 'old.txt', 'old_item.txt', 'old.txt', 0, 3, 100.0)",
            [],
        )
        .unwrap();
        let cleaned = cleanup_expired_trash(&conn, &trash_dir, &chunks_dir).unwrap();
        assert_eq!(cleaned, 1);
        assert!(!expired_file.exists());

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_db_pool_switch_database_isolates_tags() {
        let tmp = std::env::temp_dir().join(format!("eclipse_db_switch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_a = tmp.join("host_a/.eclipse_system/eclipse.db");
        let db_b = tmp.join("host_b/.eclipse_system/eclipse.db");

        let pool = DbPool::open_and_init(&db_a).unwrap();
        pool.with_conn(|conn| {
            conn.execute("INSERT INTO tags (name, color) VALUES ('HostATag', '#1d4ed8')", [])?;
            Ok(())
        })
        .unwrap();

        pool.switch_database(&db_b).unwrap();
        assert_eq!(pool.db_path(), db_b);

        let count_b: i64 = pool
            .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM tags", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(count_b, 0, "Host A tags must not leak into Host B database");

        drop(pool);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_db_pool_switch_database_carries_runtime_domains_and_clears_stale_trycloudflare() {
        let tmp = std::env::temp_dir().join(format!("eclipse_db_switch_dom_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let db_a = tmp.join("host_a/.eclipse_system/eclipse.db");
        let db_b = tmp.join("host_b/.eclipse_system/eclipse.db");
        let db_c = tmp.join("host_c/.eclipse_system/eclipse.db");

        // Pre-seed host_b with stale trycloudflare.com domains
        init_db(&db_b).unwrap();
        {
            let conn_b = Connection::open(&db_b).unwrap();
            set_setting(&conn_b, "runtime_share_domain", "https://stale-share.trycloudflare.com").unwrap();
            set_setting(&conn_b, "runtime_admin_domain", "https://stale-admin.trycloudflare.com").unwrap();
            set_setting(&conn_b, "runtime_public_domain", "https://stale-public.trycloudflare.com").unwrap();
        }

        // Pre-seed host_c with stale trycloudflare.com domains and a custom runtime_public_domain
        init_db(&db_c).unwrap();
        {
            let conn_c = Connection::open(&db_c).unwrap();
            set_setting(&conn_c, "runtime_share_domain", "https://old-share.trycloudflare.com").unwrap();
            set_setting(&conn_c, "runtime_admin_domain", "https://old-admin.trycloudflare.com").unwrap();
            set_setting(&conn_c, "runtime_public_domain", "https://custom.example.com").unwrap();
        }

        // Start on host_a with active share & admin domains, no public domain
        let pool = DbPool::open_and_init(&db_a).unwrap();
        pool.with_conn(|conn| {
            set_setting(conn, "runtime_share_domain", "https://active-share.trycloudflare.com")?;
            set_setting(conn, "runtime_admin_domain", "https://active-admin.trycloudflare.com")?;
            Ok(())
        })
        .unwrap();

        // Switching to host_b carries active share/admin domains and clears stale public trycloudflare.com
        pool.switch_database(&db_b).unwrap();
        pool.with_conn(|conn| {
            assert_eq!(
                get_setting(conn, "runtime_share_domain", ""),
                "https://active-share.trycloudflare.com"
            );
            assert_eq!(
                get_setting(conn, "runtime_admin_domain", ""),
                "https://active-admin.trycloudflare.com"
            );
            assert_eq!(get_setting(conn, "runtime_public_domain", ""), "");
            Ok(())
        })
        .unwrap();

        // Clear active runtime domains in host_b, then switch to host_c:
        // stale trycloudflare.com values must be cleared while non-trycloudflare values remain.
        pool.with_conn(|conn| {
            set_setting(conn, "runtime_share_domain", "")?;
            set_setting(conn, "runtime_admin_domain", "")?;
            Ok(())
        })
        .unwrap();
        pool.switch_database(&db_c).unwrap();
        pool.with_conn(|conn| {
            assert_eq!(get_setting(conn, "runtime_share_domain", ""), "");
            assert_eq!(get_setting(conn, "runtime_admin_domain", ""), "");
            assert_eq!(
                get_setting(conn, "runtime_public_domain", ""),
                "https://custom.example.com"
            );
            Ok(())
        })
        .unwrap();

        drop(pool);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
