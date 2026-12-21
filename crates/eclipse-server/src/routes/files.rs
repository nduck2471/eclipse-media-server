use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Instant, UNIX_EPOCH};

use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Local};
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

use eclipse_core::config::{
    get_media_type_by_name, sanitize_filename, AppConfig, IGNORE_SCAN_DIRS, TRASH_RETENTION_DAYS,
};
use eclipse_core::db::{
    fetch_tags_map, get_setting, run_full_sync, set_setting, sync_item_to_db,
    update_db_paths_on_move,
};
use eclipse_core::models::{
    DeleteReq, FileItem, FileTagAssignReq, FileTagBatchActionReq, MkdirReq, MoveReq, RenameReq,
    TagCreateReq, TagDto, TagUpdateReq, TagWithCountDto, TrashItemDto, TreeNodeDto,
};
use eclipse_core::sandbox::{safe_resolve, safe_resolve_admin, to_rel_path};
use eclipse_core::security::now_secs;
use eclipse_media::{get_folder_previews, get_folder_previews_with_rel};

use crate::middleware::RequireAuth;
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

fn check_write_permission(cfg: &AppConfig) -> Result<(), ApiErr> {
    if cfg.read_only_mode {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "🔒 Máy chủ đang ở chế độ Chỉ Đọc (Read-Only Safe Mode). Mọi thao tác thêm/sửa/xóa đều bị khóa để bảo vệ an toàn tuyệt đối cho ổ đĩa gốc.",
        ));
    }
    Ok(())
}

fn system_time_to_unix_f64(st: std::time::SystemTime) -> f64 {
    st.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn format_date_from_mtime(mtime: f64) -> String {
    let secs = mtime as i64;
    DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

fn move_path(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if src.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src)
    } else {
        fs::copy(src, dst)?;
        fs::remove_file(src)
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let s = entry.path();
        let d = dst.join(entry.file_name());
        if s.is_dir() {
            copy_dir_recursive(&s, &d)?;
        } else {
            fs::copy(&s, &d)?;
        }
    }
    Ok(())
}

type CachedMeta = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn load_cached_file_meta(
    conn: &Connection,
    rel_paths: &[String],
) -> Result<HashMap<String, CachedMeta>, rusqlite::Error> {
    let mut map = HashMap::new();
    for chunk in rel_paths.chunks(800) {
        let ph = std::iter::repeat("?")
            .take(chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT rel_path, exif_date, exif_month, exif_camera, exif_location FROM files WHERE rel_path IN ({ph})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?),
            ))
        })?;
        for row in rows {
            let (rel, meta) = row?;
            map.insert(rel, meta);
        }
    }
    Ok(map)
}

#[derive(Debug, Clone)]
struct DbFileRow {
    rel_path: String,
    name: String,
    is_dir: bool,
    media_type: String,
    size: u64,
    mtime: f64,
    exif_date: Option<String>,
    exif_month: Option<String>,
    exif_camera: Option<String>,
    exif_location: Option<String>,
}

fn hydrate_db_file_rows(
    conn: &Connection,
    rows: Vec<DbFileRow>,
    root_dir: &Path,
    load_folder_previews: bool,
) -> Result<Vec<FileItem>, rusqlite::Error> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut valid_rows: Vec<(DbFileRow, PathBuf)> = Vec::with_capacity(rows.len());
    let mut stale_rels: Vec<String> = Vec::new();
    for r in rows {
        let abs_p = root_dir.join(&r.rel_path);
        if !abs_p.exists() {
            stale_rels.push(r.rel_path);
        } else {
            valid_rows.push((r, abs_p));
        }
    }

    if !stale_rels.is_empty() {
        for chunk in stale_rels.chunks(500) {
            let ph = std::iter::repeat("?")
                .take(chunk.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!("DELETE FROM files WHERE rel_path IN ({ph})");
            let _ = conn.execute(&sql, rusqlite::params_from_iter(chunk.iter()));
        }
    }

    let valid_rels: Vec<String> = valid_rows.iter().map(|(r, _)| r.rel_path.clone()).collect();
    let tags_map = fetch_tags_map(conn, &valid_rels)?;

    let mut items = Vec::with_capacity(valid_rows.len());
    for (r, abs_p) in valid_rows {
        let (preview_thumbs, item_count) = if r.is_dir && load_folder_previews {
            get_folder_previews(root_dir, &abs_p, 4)
        } else {
            (Vec::new(), 0)
        };
        let tags = tags_map.get(&r.rel_path).cloned().unwrap_or_default();
        items.push(FileItem {
            rel_path: r.rel_path,
            name: r.name,
            is_dir: r.is_dir,
            is_shortcut: false,
            media_type: r.media_type,
            size: r.size,
            mtime: r.mtime,
            exif_date: r.exif_date,
            exif_month: r.exif_month,
            exif_camera: r.exif_camera,
            exif_location: r.exif_location,
            tags,
            preview_thumbs,
            item_count,
        });
    }
    Ok(items)
}

const FS_LIST_SYNC_PREVIEW_CAP: usize = 40;
const FOLDER_PREVIEWS_MAX_PATHS: usize = 50;
const PINNED_FOLDERS_SETTING_KEY: &str = "pinned_folders_json";

fn normalize_rel_path(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

#[derive(Debug, Deserialize)]
pub struct FsListQuery {
    #[serde(default)]
    pub path: String,
}

pub async fn fs_list(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<FsListQuery>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let root_dir = cfg.root_dir;

    let target_dir = safe_resolve_admin(&root_dir, &query.path)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;

    if !target_dir.exists() || !target_dir.is_dir() {
        return Err(err_resp(StatusCode::NOT_FOUND, "Thư mục không tồn tại"));
    }

    let current_path = normalize_rel_path(&query.path);

    struct RawEntry {
        rel: String,
        name: String,
        is_dir: bool,
        is_shortcut: bool,
        media_type: String,
        size: u64,
        mtime: f64,
        preview_target: Option<PathBuf>,
        preview_thumbs: Vec<String>,
        item_count: usize,
    }

    let current_path_bg = current_path.clone();
    let raw_entries = tokio::task::spawn_blocking(move || -> Result<Vec<RawEntry>, ApiErr> {
        let mut raw_entries = Vec::new();
        let rd = fs::read_dir(&target_dir).map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Không thể đọc thư mục: {e}"),
            )
        })?;

        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let entry_path = entry.path();
            let rel = if current_path_bg.is_empty() {
                name.clone()
            } else {
                format!("{current_path_bg}/{name}")
            };

            let (display_name, is_dir, is_shortcut, media_type, size, mtime, preview_target) =
                if !meta.is_dir() && eclipse_core::shortcut::is_lnk_name(&name) {
                    if let Some(t_path) = eclipse_core::shortcut::parse_lnk_target(&entry_path) {
                        if let Ok(t_meta) = fs::metadata(&t_path) {
                            let is_dir = t_meta.is_dir();
                            let size = if is_dir { 0 } else { t_meta.len() };
                            let mtime = t_meta.modified().map(system_time_to_unix_f64).unwrap_or(0.0);
                            let display_name =
                                eclipse_core::shortcut::strip_lnk_ext(&name).to_string();
                            let target_name = t_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&display_name);
                            let media_type = get_media_type_by_name(target_name, is_dir).to_string();
                            let p_target = if is_dir { Some(t_path) } else { None };
                            (
                                display_name,
                                is_dir,
                                true,
                                media_type,
                                size,
                                mtime,
                                p_target,
                            )
                        } else {
                            let size = meta.len();
                            let mtime = meta.modified().map(system_time_to_unix_f64).unwrap_or(0.0);
                            (name, false, true, "file".to_string(), size, mtime, None)
                        }
                    } else {
                        let size = meta.len();
                        let mtime = meta.modified().map(system_time_to_unix_f64).unwrap_or(0.0);
                        (name, false, true, "file".to_string(), size, mtime, None)
                    }
                } else {
                    let is_dir = meta.is_dir();
                    let size = if is_dir { 0 } else { meta.len() };
                    let mtime = meta.modified().map(system_time_to_unix_f64).unwrap_or(0.0);
                    let media_type = get_media_type_by_name(&name, is_dir).to_string();
                    let p_target = if is_dir { Some(entry_path) } else { None };
                    (name, is_dir, false, media_type, size, mtime, p_target)
                };

            raw_entries.push(RawEntry {
                rel,
                name: display_name,
                is_dir,
                is_shortcut,
                media_type,
                size,
                mtime,
                preview_target,
                preview_thumbs: Vec::new(),
                item_count: 0,
            });
        }

        raw_entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });

        let mut dir_preview_count = 0usize;
        for entry in &mut raw_entries {
            if entry.is_dir {
                if dir_preview_count < FS_LIST_SYNC_PREVIEW_CAP {
                    if let Some(ref target_p) = entry.preview_target {
                        let (thumbs, cnt) = get_folder_previews_with_rel(&entry.rel, target_p, 4);
                        entry.preview_thumbs = thumbs;
                        entry.item_count = cnt;
                    }
                    dir_preview_count += 1;
                } else {
                    break;
                }
            }
        }

        Ok(raw_entries)
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("List task error: {e}")))??;

    let rels: Vec<String> = raw_entries.iter().map(|e| e.rel.clone()).collect();
    let (tags_map, db_meta) = state
        .db
        .with_conn(|conn| {
            let tags = fetch_tags_map(conn, &rels)?;
            let meta = load_cached_file_meta(conn, &rels)?;
            Ok((tags, meta))
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let items: Vec<FileItem> = raw_entries
        .into_iter()
        .map(|e| {
            let cached = db_meta.get(&e.rel);
            let default_date = format_date_from_mtime(e.mtime);
            let exif_date = cached
                .and_then(|c| c.0.clone())
                .or_else(|| Some(default_date.clone()));
            let exif_month = cached
                .and_then(|c| c.1.clone())
                .or_else(|| Some(default_date.chars().take(7).collect()));
            let exif_camera = cached.and_then(|c| c.2.clone());
            let exif_location = cached.and_then(|c| c.3.clone());
            let tags = tags_map.get(&e.rel).cloned().unwrap_or_default();

            FileItem {
                rel_path: e.rel,
                name: e.name,
                is_dir: e.is_dir,
                is_shortcut: e.is_shortcut,
                media_type: e.media_type,
                size: e.size,
                mtime: e.mtime,
                exif_date,
                exif_month,
                exif_camera,
                exif_location,
                tags,
                preview_thumbs: e.preview_thumbs,
                item_count: e.item_count,
            }
        })
        .collect();

    Ok(Json(json!({
        "current_path": current_path,
        "items": items,
    })))
}

fn deserialize_flexible_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoolOrStrVisitor;

    impl<'de> serde::de::Visitor<'de> for BoolOrStrVisitor {
        type Value = bool;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a boolean or boolean-like string/integer")
        }

        fn visit_bool<E>(self, v: bool) -> Result<bool, E> {
            Ok(v)
        }

        fn visit_i64<E>(self, v: i64) -> Result<bool, E> {
            Ok(v != 0)
        }

        fn visit_u64<E>(self, v: u64) -> Result<bool, E> {
            Ok(v != 0)
        }

        fn visit_str<E>(self, v: &str) -> Result<bool, E> {
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(true),
                "0" | "false" | "no" | "off" | "" => Ok(false),
                _ => Ok(false),
            }
        }
    }

    deserializer.deserialize_any(BoolOrStrVisitor)
}

#[derive(Debug, Deserialize)]
pub struct RecentQuery {
    #[serde(default = "default_recent_limit")]
    pub limit: usize,
    #[serde(default)]
    pub media_type: String,
    #[serde(default)]
    pub hours: i64,
    #[serde(default, deserialize_with = "deserialize_flexible_bool")]
    pub refresh: bool,
}

fn default_recent_limit() -> usize {
    60
}

pub async fn fs_recent(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<RecentQuery>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let limit = query.limit.clamp(1, 300);

    let total_files: i64 = state
        .db
        .with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM files WHERE is_dir = 0", [], |r| r.get(0))
        })
        .unwrap_or(0);

    if total_files == 0 {
        if state
            .sync_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let db = state.db.clone();
            let root = cfg.root_dir.clone();
            let flag = state.sync_running.clone();
            let name_index = state.name_index.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = db.with_conn(|conn| {
                    let stats = run_full_sync(conn, &root)?;
                    if let Ok(mut idx) = name_index.write() {
                        let _ = idx.rebuild_from_db(conn);
                    }
                    Ok(stats)
                });
                flag.store(false, Ordering::SeqCst);
            })
            .await;
        }
    } else if query.refresh
        && state
            .sync_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        let db = state.db.clone();
        let root = cfg.root_dir.clone();
        let flag = state.sync_running.clone();
        let name_index = state.name_index.clone();
        tokio::task::spawn_blocking(move || {
            let _ = db.with_conn(|conn| {
                let stats = run_full_sync(conn, &root)?;
                if let Ok(mut idx) = name_index.write() {
                    let _ = idx.rebuild_from_db(conn);
                }
                Ok(stats)
            });
            flag.store(false, Ordering::SeqCst);
        });
    }

    let now = now_secs();
    let media_type = query.media_type.trim().to_string();
    let hours = query.hours;

    let items = state
        .db
        .with_conn(|conn| {
            let mut sql = String::from(
                "SELECT rel_path, name, is_dir, media_type, size, mtime, exif_date, exif_month, exif_camera, exif_location FROM files WHERE is_dir = 0",
            );
            let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();
            if !media_type.is_empty() {
                sql.push_str(" AND media_type = ?");
                params_vec.push(rusqlite::types::Value::Text(media_type.clone()));
            }
            if hours > 0 {
                let cutoff = now - (hours as f64) * 3600.0;
                sql.push_str(" AND (mtime >= ? OR (added_at IS NOT NULL AND added_at >= ?))");
                params_vec.push(rusqlite::types::Value::Real(cutoff));
                params_vec.push(rusqlite::types::Value::Real(cutoff));
            }
            sql.push_str(" ORDER BY COALESCE(NULLIF(added_at, 0), mtime) DESC LIMIT ?");
            params_vec.push(rusqlite::types::Value::Integer(limit as i64));

            let mut stmt = conn.prepare(&sql)?;
            let mapped = stmt.query_map(rusqlite::params_from_iter(params_vec.iter()), |r| {
                Ok(DbFileRow {
                    rel_path: r.get(0)?,
                    name: r.get(1)?,
                    is_dir: r.get::<_, i64>(2)? != 0,
                    media_type: r.get::<_, Option<String>>(3)?.unwrap_or_else(|| "file".to_string()),
                    size: r.get::<_, Option<i64>>(4)?.unwrap_or(0).max(0) as u64,
                    mtime: r.get::<_, Option<f64>>(5)?.unwrap_or(0.0),
                    exif_date: r.get(6)?,
                    exif_month: r.get(7)?,
                    exif_camera: r.get(8)?,
                    exif_location: r.get(9)?,
                })
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            hydrate_db_file_rows(conn, rows, &cfg.root_dir, false)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let count = items.len();
    Ok(Json(json!({
        "items": items,
        "count": count,
    })))
}

fn scan_tree_recursive(
    parent_path: &Path,
    current_rel: &str,
    depth: usize,
    folders: &mut Vec<TreeNodeDto>,
) {
    if depth > 3 || folders.len() >= 300 {
        return;
    }
    let Ok(rd) = fs::read_dir(parent_path) else {
        return;
    };
    let mut subdirs: Vec<(String, String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.starts_with('$') {
            continue;
        }
        if IGNORE_SCAN_DIRS.contains(&name.to_ascii_lowercase().as_str()) {
            continue;
        }
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() && !ft.is_symlink() {
                subdirs.push((name.clone(), name, entry.path()));
            } else if !ft.is_dir() && eclipse_core::shortcut::is_lnk_name(&name) {
                if let Some(t_path) = eclipse_core::shortcut::parse_lnk_target(&entry.path()) {
                    if t_path.is_dir() {
                        let display = eclipse_core::shortcut::strip_lnk_ext(&name).to_string();
                        if !IGNORE_SCAN_DIRS.contains(&display.to_ascii_lowercase().as_str()) {
                            subdirs.push((display, name, t_path));
                        }
                    }
                }
            }
        }
    }
    subdirs.sort_by_key(|(display, _, _)| display.to_ascii_lowercase());
    for (display, rel_seg, next_path) in subdirs {
        if folders.len() >= 300 {
            break;
        }
        let child_rel = if current_rel.is_empty() {
            rel_seg
        } else {
            format!("{current_rel}/{rel_seg}")
        };
        folders.push(TreeNodeDto {
            rel_path: child_rel.clone(),
            name: display,
            depth,
        });
        scan_tree_recursive(&next_path, &child_rel, depth + 1, folders);
    }
}

pub async fn fs_tree(_auth: RequireAuth, State(state): State<AppState>) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let root = cfg.root_dir;
    let folders = tokio::task::spawn_blocking(move || {
        let mut folders = vec![TreeNodeDto {
            rel_path: String::new(),
            name: "Thư mục gốc (Root)".to_string(),
            depth: 0,
        }];
        scan_tree_recursive(&root, "", 1, &mut folders);
        folders
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Tree scan error: {e}")))?;

    Ok(Json(json!({ "folders": folders })))
}

pub async fn fs_mkdir(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<MkdirReq>,
) -> Result<Json<FileItem>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let clean_name = sanitize_filename(&req.folder_name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let parent_trimmed = req.parent_dir.trim().trim_matches('/');
    let rel = if parent_trimmed.is_empty() {
        clean_name
    } else {
        format!("{parent_trimmed}/{clean_name}")
    };
    let new_dir =
        safe_resolve(&cfg.root_dir, &rel).map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;

    if new_dir.exists() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "Thư mục đã tồn tại"));
    }

    fs::create_dir(&new_dir)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Không thể tạo thư mục: {e}")))?;

    let item = state
        .db
        .with_conn(|conn| sync_item_to_db(conn, &cfg.root_dir, &new_dir))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    state.index_upsert_item(&item);

    Ok(Json(item))
}

pub async fn fs_rename(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<RenameReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let canon_root = fs::canonicalize(&cfg.root_dir).unwrap_or_else(|_| cfg.root_dir.clone());
    let src = safe_resolve(&cfg.root_dir, &req.rel_path)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if !src.exists() || src == canon_root {
        return Err(err_resp(StatusCode::NOT_FOUND, "Không tìm thấy file/thư mục gốc"));
    }

    let clean_name = sanitize_filename(&req.new_name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let parent = src
        .parent()
        .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "Đường dẫn không hợp lệ"))?;
    let dst = parent.join(&clean_name);
    if dst.exists() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "Tên này đã tồn tại trong cùng thư mục",
        ));
    }

    let old_rel = to_rel_path(&cfg.root_dir, &src)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    fs::rename(&src, &dst)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Không thể đổi tên: {e}")))?;
    let new_rel = to_rel_path(&cfg.root_dir, &dst)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;

    state
        .db
        .with_conn(|conn| update_db_paths_on_move(conn, &old_rel, &new_rel, &clean_name))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    state.index_rename_prefix(&old_rel, &new_rel, &clean_name);

    Ok(Json(json!({
        "old_path": old_rel,
        "new_path": new_rel,
    })))
}

pub async fn fs_move(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<MoveReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let canon_root = fs::canonicalize(&cfg.root_dir).unwrap_or_else(|_| cfg.root_dir.clone());
    let dst_dir = safe_resolve(&cfg.root_dir, &req.dest_dir)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if !dst_dir.exists() || !dst_dir.is_dir() {
        return Err(err_resp(StatusCode::NOT_FOUND, "Thư mục đích không tồn tại"));
    }

    let mut moved: Vec<String> = Vec::new();
    for sp in &req.source_paths {
        let src = safe_resolve(&cfg.root_dir, sp)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
        if !src.exists() || src == canon_root {
            continue;
        }
        if src.parent() == Some(dst_dir.as_path()) {
            continue;
        }
        let Some(src_name) = src.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let dst = dst_dir.join(&src_name);
        if dst.exists() {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                format!("'{src_name}' đã tồn tại ở thư mục đích"),
            ));
        }
        if src.is_dir() && (dst_dir == src || dst_dir.starts_with(&src)) {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "Không thể di chuyển thư mục vào chính nó hoặc thư mục con của nó",
            ));
        }

        let old_rel = to_rel_path(&cfg.root_dir, &src)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
        move_path(&src, &dst)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Không thể di chuyển: {e}")))?;
        let new_rel = to_rel_path(&cfg.root_dir, &dst)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;

        state
            .db
            .with_conn(|conn| update_db_paths_on_move(conn, &old_rel, &new_rel, &src_name))
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        state.index_rename_prefix(&old_rel, &new_rel, &src_name);
        moved.push(new_rel);
    }

    Ok(Json(json!({ "moved": moved })))
}

fn unique_dest_path(dir: &Path, safe_name: &str) -> PathBuf {
    let dest = dir.join(safe_name);
    if !dest.exists() {
        return dest;
    }
    let ts = now_secs() as i64;
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "upload".to_string());
    let ext = dest
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let candidate = dir.join(format!("{stem}_{ts}{ext}"));
    if !candidate.exists() {
        candidate
    } else {
        let rand_sfx: u32 = rand::thread_rng().gen_range(1000..9999);
        dir.join(format!("{stem}_{ts}_{rand_sfx}{ext}"))
    }
}

pub async fn fs_upload(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<FsListQuery>,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let target_dir = safe_resolve(&cfg.root_dir, &query.path)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if !target_dir.exists() || !target_dir.is_dir() {
        return Err(err_resp(StatusCode::NOT_FOUND, "Thư mục đích không tồn tại"));
    }

    let mut uploaded: Vec<String> = Vec::new();
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("Multipart error: {e}")))?
    {
        let raw_name = field
            .file_name()
            .and_then(|s| Path::new(s).file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| format!("upload_{}", now_secs() as i64));
        let safe_name =
            sanitize_filename(&raw_name).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
        let dest = unique_dest_path(&target_dir, &safe_name);

        let mut file = tokio::fs::File::create(&dest)
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi tạo tệp: {e}")))?;

        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("Chunk read error: {e}")))?
        {
            for sub in chunk.chunks(64 * 1024) {
                file.write_all(sub)
                    .await
                    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi ghi tệp: {e}")))?;
            }
        }
        file.flush()
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi flush tệp: {e}")))?;

        let item = state
            .db
            .with_conn(|conn| sync_item_to_db(conn, &cfg.root_dir, &dest))
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        state.index_upsert_item(&item);

        if let Some(fname) = dest.file_name().map(|n| n.to_string_lossy().into_owned()) {
            uploaded.push(fname);
        }
    }

    Ok(Json(json!({ "uploaded": uploaded })))
}

fn sanitize_upload_id(raw_id: &str) -> String {
    let cleaned: String = raw_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
        .take(96)
        .collect();
    if cleaned.is_empty() {
        Uuid::new_v4().simple().to_string()
    } else {
        cleaned
    }
}

#[derive(Debug, Deserialize)]
pub struct UploadIdQuery {
    pub upload_id: String,
}

pub async fn fs_upload_status(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<UploadIdQuery>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let safe_id = sanitize_upload_id(&query.upload_id);
    let part_path = cfg.chunks_dir.join(format!("{safe_id}.part"));
    let uploaded_bytes = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    Ok(Json(json!({
        "upload_id": safe_id,
        "uploaded_bytes": uploaded_bytes,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ChunkUploadQuery {
    pub upload_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub rel_file_path: String,
    #[serde(default)]
    pub chunk_index: i64,
    #[serde(default = "default_one")]
    pub total_chunks: i64,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub total_size: u64,
}

fn default_one() -> i64 {
    1
}

pub async fn fs_upload_chunk(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<ChunkUploadQuery>,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    fs::create_dir_all(&cfg.chunks_dir)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi tạo chunks dir: {e}")))?;

    let safe_id = sanitize_upload_id(&query.upload_id);
    let part_path = cfg.chunks_dir.join(format!("{safe_id}.part"));

    let mut field_filename: Option<String> = None;
    let mut got_chunk = false;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("Multipart error: {e}")))?
    {
        if field.name() != Some("chunk") && field.file_name().is_none() {
            continue;
        }
        field_filename = field.file_name().map(str::to_string);

        let mut file = if part_path.exists() && query.offset > 0 {
            let mut f = tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(&part_path)
                .await
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi mở .part: {e}")))?;
            f.seek(SeekFrom::Start(query.offset))
                .await
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi seek .part: {e}")))?;
            f
        } else {
            tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&part_path)
                .await
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi tạo .part: {e}")))?
        };

        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("Chunk read error: {e}")))?
        {
            for sub in chunk.chunks(64 * 1024) {
                file.write_all(sub)
                    .await
                    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi ghi .part: {e}")))?;
            }
        }
        file.flush()
            .await
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi flush .part: {e}")))?;
        got_chunk = true;
        break;
    }

    if !got_chunk {
        return Err(err_resp(StatusCode::BAD_REQUEST, "Thiếu dữ liệu chunk"));
    }

    let current_size = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    let is_last_chunk = (query.chunk_index >= query.total_chunks - 1)
        || (query.total_size > 0 && current_size >= query.total_size);

    if !is_last_chunk {
        return Ok(Json(json!({
            "completed": false,
            "upload_id": safe_id,
            "chunk_index": query.chunk_index,
            "uploaded_bytes": current_size,
        })));
    }

    let base_dir = safe_resolve(&cfg.root_dir, &query.path)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if !base_dir.exists() || !base_dir.is_dir() {
        return Err(err_resp(StatusCode::NOT_FOUND, "Thư mục đích không tồn tại"));
    }

    let raw_rel = if !query.rel_file_path.trim().is_empty() {
        query.rel_file_path.replace('\\', "/")
    } else if let Some(fnm) = field_filename {
        fnm.replace('\\', "/")
    } else {
        format!("upload_{}", now_secs() as i64)
    };

    let mut segments: Vec<String> = Vec::new();
    for seg in raw_rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        let clean = sanitize_filename(seg).map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
        segments.push(clean);
    }
    if segments.is_empty() {
        segments.push(format!("upload_{}", now_secs() as i64));
    }

    let mut curr_dir = base_dir;
    for folder_seg in &segments[..segments.len() - 1] {
        curr_dir = curr_dir.join(folder_seg);
        if !curr_dir.exists() {
            fs::create_dir_all(&curr_dir)
                .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi tạo thư mục con: {e}")))?;
            if let Ok(dir_item) = state
                .db
                .with_conn(|conn| sync_item_to_db(conn, &cfg.root_dir, &curr_dir))
            {
                state.index_upsert_item(&dir_item);
            }
        }
    }

    let final_name = &segments[segments.len() - 1];
    let dest = unique_dest_path(&curr_dir, final_name);
    move_path(&part_path, &dest)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi hoàn tất upload: {e}")))?;

    let item = state
        .db
        .with_conn(|conn| sync_item_to_db(conn, &cfg.root_dir, &dest))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    state.index_upsert_item(&item);

    let rel_path = to_rel_path(&cfg.root_dir, &dest).unwrap_or_default();
    let final_size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    let filename = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    Ok(Json(json!({
        "completed": true,
        "upload_id": safe_id,
        "filename": filename,
        "rel_path": rel_path,
        "uploaded_bytes": final_size,
    })))
}

pub async fn fs_upload_chunk_cancel(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<UploadIdQuery>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let safe_id = sanitize_upload_id(&query.upload_id);
    let part_path = cfg.chunks_dir.join(format!("{safe_id}.part"));
    let _ = fs::remove_file(part_path);
    Ok(Json(json!({ "cancelled": safe_id })))
}

pub async fn fs_delete(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<DeleteReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;
    fs::create_dir_all(&cfg.trash_dir)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi tạo trash dir: {e}")))?;

    let canon_root = fs::canonicalize(&cfg.root_dir).unwrap_or_else(|_| cfg.root_dir.clone());
    let mut trashed: Vec<String> = Vec::new();
    let now = now_secs();

    for rp in &req.rel_paths {
        let src = safe_resolve(&cfg.root_dir, rp)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
        if !src.exists() || src == canon_root {
            continue;
        }
        let Some(src_name) = src.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let item_id = Uuid::new_v4().simple().to_string()[..12].to_string();
        let trash_name = format!("{item_id}_{src_name}");
        let dst = cfg.trash_dir.join(&trash_name);
        let is_dir = src.is_dir();
        let size = if is_dir {
            0
        } else {
            fs::metadata(&src).map(|m| m.len()).unwrap_or(0)
        };
        let rel = to_rel_path(&cfg.root_dir, &src)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;

        move_path(&src, &dst)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Không thể chuyển vào thùng rác: {e}")))?;

        let prefix = format!("{rel}/%");
        state
            .db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO trash (id, original_rel_path, trash_filename, name, is_dir, size, deleted_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        item_id,
                        rel,
                        trash_name,
                        src_name,
                        if is_dir { 1 } else { 0 },
                        size as i64,
                        now
                    ],
                )?;
                conn.execute(
                    "DELETE FROM files WHERE rel_path = ?1 OR rel_path LIKE ?2",
                    params![rel, prefix],
                )?;
                Ok(())
            })
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        state.index_remove_prefix(&rel);
        trashed.push(rel);
    }

    Ok(Json(json!({ "trashed": trashed })))
}

pub async fn list_trash(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Vec<TrashItemDto>>, ApiErr> {
    let now = now_secs();
    let cutoff = now - TRASH_RETENTION_DAYS * 86400.0;

    let items = state
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, original_rel_path, trash_filename, name, is_dir, size, deleted_at
                 FROM trash WHERE deleted_at >= ?1 ORDER BY deleted_at DESC",
            )?;
            let rows = stmt.query_map([cutoff], |r| {
                let deleted_at: f64 = r.get(6)?;
                let days_left =
                    (TRASH_RETENTION_DAYS - ((now - deleted_at) / 86400.0)).max(0.0) as i64;
                Ok(TrashItemDto {
                    id: r.get(0)?,
                    original_rel_path: r.get(1)?,
                    trash_filename: r.get(2)?,
                    name: r.get(3)?,
                    is_dir: r.get::<_, i64>(4)? != 0,
                    size: r.get::<_, i64>(5)?.max(0) as u64,
                    deleted_at,
                    days_left,
                })
            })?;
            rows.collect()
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(items))
}

pub async fn restore_trash_item(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(item_id): AxumPath<String>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let row_opt: Option<(String, String)> = state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT original_rel_path, trash_filename FROM trash WHERE id = ?1",
                params![item_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let Some((orig_rel_path, trash_filename)) = row_opt else {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "Không tìm thấy mục này trong thùng rác",
        ));
    };

    let trash_path = cfg.trash_dir.join(&trash_filename);
    if !trash_path.exists() {
        let _ = state.db.with_conn(|conn| {
            conn.execute("DELETE FROM trash WHERE id = ?1", params![item_id])?;
            Ok(())
        });
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "Tệp gốc trong thùng rác không còn tồn tại",
        ));
    }

    let mut orig_target = safe_resolve(&cfg.root_dir, &orig_rel_path)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if let Some(parent) = orig_target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi tạo thư mục: {e}")))?;
        if orig_target.exists() {
            let name = orig_target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "item".to_string());
            orig_target = parent.join(format!("restored_{}_{}", now_secs() as i64, name));
        }
    }

    move_path(&trash_path, &orig_target)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi khôi phục: {e}")))?;

    let restored_item = state
        .db
        .with_conn(|conn| {
            let item = sync_item_to_db(conn, &cfg.root_dir, &orig_target)?;
            conn.execute("DELETE FROM trash WHERE id = ?1", params![item_id])?;
            Ok(item)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    state.index_upsert_item(&restored_item);

    let restored_to = to_rel_path(&cfg.root_dir, &orig_target).unwrap_or_default();
    Ok(Json(json!({ "restored_to": restored_to })))
}

pub async fn delete_trash_permanently(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(item_id): AxumPath<String>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let trash_filename: Option<String> = state
        .db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT trash_filename FROM trash WHERE id = ?1",
                params![item_id],
                |r| r.get(0),
            )
            .optional()
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let Some(tfn) = trash_filename else {
        return Err(err_resp(StatusCode::NOT_FOUND, "Không tìm thấy trong thùng rác"));
    };

    let target = cfg.trash_dir.join(&tfn);
    if target.is_dir() {
        let _ = fs::remove_dir_all(&target);
    } else if target.exists() {
        let _ = fs::remove_file(&target);
    }

    state
        .db
        .with_conn(|conn| {
            conn.execute("DELETE FROM trash WHERE id = ?1", params![item_id])?;
            Ok(())
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(json!({ "deleted": item_id })))
}

pub async fn empty_all_trash(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let filenames: Vec<String> = state
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT trash_filename FROM trash")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            conn.execute("DELETE FROM trash", [])?;
            Ok(out)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let count = filenames.len();
    for tfn in filenames {
        let target = cfg.trash_dir.join(&tfn);
        if target.is_dir() {
            let _ = fs::remove_dir_all(&target);
        } else if target.exists() {
            let _ = fs::remove_file(&target);
        }
    }

    Ok(Json(json!({ "emptied": count })))
}

// =====================================================================
// TAGS & CONTRAST-SAFE COLOR PALETTE
// =====================================================================
const CONTRAST_SAFE_TAG_PALETTE: &[&str] = &[
    "#2563eb", "#7c3aed", "#db2777", "#dc2626", "#ea580c", "#d97706", "#059669", "#0d9488",
    "#0284c7", "#4f46e5", "#9333ea", "#c026d3", "#e11d48", "#16a34a", "#0f766e", "#1d4ed8",
    "#6d28d9", "#be185d", "#b91c1c", "#b45309", "#0891b2", "#4338ca", "#854d0e", "#15803d",
    "#9f1239", "#581c87", "#047857", "#c2410c", "#6b21a8", "#0369a1", "#374151", "#831843",
    "#14532d", "#701a75", "#1e3a8a", "#78350f",
];

fn srgb_channel_lum(c: u8) -> f64 {
    let v = (c as f64) / 255.0;
    if v <= 0.03928 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn ensure_white_text_contrast_hex(raw_hex: &str) -> String {
    let trimmed = raw_hex.trim().trim_start_matches('#');
    let expanded: String = if trimmed.len() == 3 {
        trimmed.chars().flat_map(|c| [c, c]).collect()
    } else {
        trimmed.to_string()
    };
    if expanded.len() != 6 {
        return "#2563eb".to_string();
    }
    let (Ok(mut r), Ok(mut g), Ok(mut b)) = (
        u8::from_str_radix(&expanded[0..2], 16),
        u8::from_str_radix(&expanded[2..4], 16),
        u8::from_str_radix(&expanded[4..6], 16),
    ) else {
        return "#2563eb".to_string();
    };

    let calc_lum = |rr: u8, gg: u8, bb: u8| {
        0.2126 * srgb_channel_lum(rr) + 0.7152 * srgb_channel_lum(gg) + 0.0722 * srgb_channel_lum(bb)
    };

    if calc_lum(r, g, b) <= 0.34 {
        return format!("#{r:02x}{g:02x}{b:02x}");
    }

    for _ in 0..16 {
        r = (r as f64 * 0.84).max(18.0) as u8;
        g = (g as f64 * 0.84).max(18.0) as u8;
        b = (b as f64 * 0.84).max(18.0) as u8;
        if calc_lum(r, g, b) <= 0.32 {
            break;
        }
    }
    format!("#{r:02x}{g:02x}{b:02x}")
}

fn hsv_to_rgb(h: f64, s: f64, v: f64) -> (u8, u8, u8) {
    let i = (h * 6.0).floor() as i32;
    let f = h * 6.0 - (i as f64);
    let p = v * (1.0 - s);
    let q = v * (1.0 - f * s);
    let t = v * (1.0 - (1.0 - f) * s);
    let (r, g, b) = match i.rem_euclid(6) {
        0 => (v, t, p),
        1 => (q, v, p),
        2 => (p, v, t),
        3 => (p, q, v),
        4 => (t, p, v),
        _ => (v, p, q),
    };
    ((r * 255.0) as u8, (g * 255.0) as u8, (b * 255.0) as u8)
}

fn pick_auto_tag_color(raw_color: &str, conn: &Connection, exclude_tag_id: Option<i64>) -> String {
    let clean = raw_color.trim().to_ascii_lowercase();
    if !clean.is_empty() && clean != "auto" {
        return ensure_white_text_contrast_hex(&clean);
    }

    let mut existing: Vec<String> = Vec::new();
    let sql = if exclude_tag_id.is_some() {
        "SELECT color FROM tags WHERE id != ?1"
    } else {
        "SELECT color FROM tags"
    };
    if let Ok(mut stmt) = conn.prepare(sql) {
        let mapper = |r: &rusqlite::Row<'_>| r.get::<_, Option<String>>(0);
        let rows = if let Some(eid) = exclude_tag_id {
            stmt.query_map([eid], mapper)
        } else {
            stmt.query_map([], mapper)
        };
        if let Ok(iter) = rows {
            for r in iter.flatten().flatten() {
                existing.push(r.trim().to_ascii_lowercase());
            }
        }
    }

    let used_set: HashSet<String> = existing.iter().cloned().collect();
    let unused: Vec<&str> = CONTRAST_SAFE_TAG_PALETTE
        .iter()
        .copied()
        .filter(|c| !used_set.contains(*c))
        .collect();
    if !unused.is_empty() {
        let idx = rand::thread_rng().gen_range(0..unused.len());
        return unused[idx].to_string();
    }

    let seed = existing.len() + 1;
    for i in 0..36 {
        let hue = ((seed + i) as f64 * 0.381966) % 1.0;
        let (r, g, b) = hsv_to_rgb(hue, 0.85, 0.70);
        let cand = ensure_white_text_contrast_hex(&format!("#{r:02x}{g:02x}{b:02x}"));
        if !used_set.contains(&cand) {
            return cand;
        }
    }

    CONTRAST_SAFE_TAG_PALETTE[existing.len() % CONTRAST_SAFE_TAG_PALETTE.len()].to_string()
}

fn fetch_all_tags_with_counts(conn: &Connection) -> Result<Vec<TagWithCountDto>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.name, COALESCE(t.color, '#2563eb') as color, COUNT(f.rel_path) as cnt
         FROM tags t
         LEFT JOIN file_tags ft ON t.id = ft.tag_id
         LEFT JOIN files f ON ft.rel_path = f.rel_path
         GROUP BY t.id
         ORDER BY t.name COLLATE NOCASE",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(TagWithCountDto {
            id: r.get(0)?,
            name: r.get(1)?,
            color: r.get(2)?,
            count: r.get(3)?,
        })
    })?;
    let mut out = Vec::new();
    let mut updates: Vec<(String, i64)> = Vec::new();
    for r in rows {
        let mut dto = r?;
        let safe_c = ensure_white_text_contrast_hex(&dto.color);
        if safe_c != dto.color {
            updates.push((safe_c.clone(), dto.id));
            dto.color = safe_c;
        }
        out.push(dto);
    }
    for (c, id) in updates {
        let _ = conn.execute("UPDATE tags SET color = ?1 WHERE id = ?2", params![c, id]);
    }
    Ok(out)
}

pub async fn get_tags(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Vec<TagWithCountDto>>, ApiErr> {
    let tags = state
        .db
        .with_conn(|conn| fetch_all_tags_with_counts(conn))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(tags))
}

pub async fn create_tag(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<TagCreateReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let clean_tag = req.name.trim().to_string();
    if clean_tag.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "Tên Tag không được để trống"));
    }

    let inserted = state
        .db
        .with_conn(|conn| {
            let safe_color = pick_auto_tag_color(&req.color, conn, None);
            match conn.execute(
                "INSERT INTO tags (name, color) VALUES (?1, ?2)",
                params![clean_tag, safe_color],
            ) {
                Ok(_) => Ok(Ok((conn.last_insert_rowid(), safe_color))),
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.extended_code == 2067 || err.extended_code == 1555 =>
                {
                    Ok(Err("Tên Tag này đã tồn tại"))
                }
                Err(e) => Err(e),
            }
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    match inserted {
        Ok((id, color)) => Ok(Json(json!({
            "id": id,
            "name": clean_tag,
            "color": color,
        }))),
        Err(msg) => Err(err_resp(StatusCode::BAD_REQUEST, msg)),
    }
}

pub async fn recover_tags(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let (recovered, tags) = state
        .db
        .with_conn(|conn| {
            let mut recovered: Vec<String> = Vec::new();
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Some(parent) = cfg.root_dir.parent() {
                candidates.push(parent.join(".eclipse_system").join("eclipse.db"));
                candidates.push(parent.join("eclipse.db"));
            }

            let active_canon = fs::canonicalize(&cfg.db_path).unwrap_or_else(|_| cfg.db_path.clone());
            for cand in candidates {
                if !cand.is_file() {
                    continue;
                }
                let cand_canon = fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone());
                if cand_canon == active_canon {
                    continue;
                }
                if let Ok(src) = Connection::open(&cand) {
                    if let Ok(mut stmt) = src.prepare("SELECT name, color FROM tags") {
                        if let Ok(rows) = stmt.query_map([], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                        }) {
                            for row in rows.flatten() {
                                let name = row.0.trim().to_string();
                                let color = ensure_white_text_contrast_hex(
                                    row.1.as_deref().unwrap_or("#2563eb"),
                                );
                                if !name.is_empty()
                                    && conn
                                        .execute(
                                            "INSERT OR IGNORE INTO tags (name, color) VALUES (?1, ?2)",
                                            params![name, color],
                                        )
                                        .is_ok()
                                {
                                    recovered.push(name);
                                }
                            }
                        }
                    }
                }
            }
            let tags = fetch_all_tags_with_counts(conn)?;
            Ok((recovered, tags))
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Lỗi khôi phục tag: {e}")))?;

    Ok(Json(json!({
        "recovered": recovered,
        "tags": tags,
    })))
}

pub async fn update_tag(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(tag_id): AxumPath<i64>,
    Json(req): Json<TagUpdateReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    let res = state
        .db
        .with_conn(|conn| {
            let existing: Option<(String, String)> = conn
                .query_row(
                    "SELECT name, COALESCE(color, '#2563eb') FROM tags WHERE id = ?1",
                    params![tag_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((cur_name, cur_color)) = existing else {
                return Ok(Err((StatusCode::NOT_FOUND, "Tag không tồn tại")));
            };

            let mut new_name = cur_name;
            if let Some(ref raw_name) = req.name {
                let clean = raw_name.trim().to_string();
                if clean.is_empty() {
                    return Ok(Err((StatusCode::BAD_REQUEST, "Tên Tag không được để trống")));
                }
                let dup: Option<i64> = conn
                    .query_row(
                        "SELECT id FROM tags WHERE name = ?1 AND id != ?2",
                        params![clean, tag_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if dup.is_some() {
                    return Ok(Err((StatusCode::BAD_REQUEST, "Tên Tag này đã tồn tại")));
                }
                new_name = clean;
            }

            let mut new_color = cur_color;
            if let Some(ref raw_color) = req.color {
                let clean = raw_color.trim();
                if !clean.is_empty() {
                    new_color = ensure_white_text_contrast_hex(clean);
                }
            }

            conn.execute(
                "UPDATE tags SET name = ?1, color = ?2 WHERE id = ?3",
                params![new_name, new_color, tag_id],
            )?;
            Ok(Ok((new_name, new_color)))
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    match res {
        Ok((name, color)) => Ok(Json(json!({
            "id": tag_id,
            "name": name,
            "color": color,
        }))),
        Err((status, msg)) => Err(err_resp(status, msg)),
    }
}

pub async fn delete_tag(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath(tag_id): AxumPath<i64>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    check_write_permission(&cfg)?;

    state
        .db
        .with_conn(|conn| {
            conn.execute("DELETE FROM tags WHERE id = ?1", params![tag_id])?;
            Ok(())
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(json!({ "deleted": tag_id })))
}

fn execute_batch_tag_action(
    state: &AppState,
    cfg: &AppConfig,
    rel_paths: &[String],
    tag_ids: &[i64],
    mode: &str,
) -> Result<HashMap<String, Vec<TagDto>>, ApiErr> {
    check_write_permission(cfg)?;
    let mode_norm = mode.trim().to_ascii_lowercase();
    let mode_norm = if mode_norm.is_empty() {
        "add".to_string()
    } else {
        mode_norm
    };

    let mut valid_paths: Vec<String> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut resolved_targets: Vec<PathBuf> = Vec::new();
    for rp in rel_paths {
        let target = safe_resolve(&cfg.root_dir, rp)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
        if target.exists() {
            if let Ok(norm_rel) = to_rel_path(&cfg.root_dir, &target) {
                if seen_paths.insert(norm_rel.clone()) {
                    valid_paths.push(norm_rel);
                    resolved_targets.push(target);
                }
            }
        }
    }

    if valid_paths.is_empty() {
        return Ok(HashMap::new());
    }

    let mut unique_tids: Vec<i64> = Vec::new();
    let mut seen_tids: HashSet<i64> = HashSet::new();
    for &tid in tag_ids {
        if seen_tids.insert(tid) {
            unique_tids.push(tid);
        }
    }

    let updated_tags = state
        .db
        .with_conn(|conn| {
            for target in &resolved_targets {
                let _ = sync_item_to_db(conn, &cfg.root_dir, target);
            }

            match mode_norm.as_str() {
                "set" => {
                    for chunk in valid_paths.chunks(500) {
                        let ph = std::iter::repeat("?")
                            .take(chunk.len())
                            .collect::<Vec<_>>()
                            .join(",");
                        let sql = format!("DELETE FROM file_tags WHERE rel_path IN ({ph})");
                        conn.execute(&sql, rusqlite::params_from_iter(chunk.iter()))?;
                    }
                    if !unique_tids.is_empty() {
                        let mut stmt = conn.prepare(
                            "INSERT OR IGNORE INTO file_tags (rel_path, tag_id) VALUES (?1, ?2)",
                        )?;
                        for rp in &valid_paths {
                            for &tid in &unique_tids {
                                stmt.execute(params![rp, tid])?;
                            }
                        }
                    }
                }
                "add" => {
                    if !unique_tids.is_empty() {
                        let mut stmt = conn.prepare(
                            "INSERT OR IGNORE INTO file_tags (rel_path, tag_id) VALUES (?1, ?2)",
                        )?;
                        for rp in &valid_paths {
                            for &tid in &unique_tids {
                                stmt.execute(params![rp, tid])?;
                            }
                        }
                    }
                }
                "remove" => {
                    if !unique_tids.is_empty() {
                        let mut stmt = conn.prepare(
                            "DELETE FROM file_tags WHERE rel_path = ?1 AND tag_id = ?2",
                        )?;
                        for rp in &valid_paths {
                            for &tid in &unique_tids {
                                stmt.execute(params![rp, tid])?;
                            }
                        }
                    }
                }
                "toggle" => {
                    if !unique_tids.is_empty() {
                        let mut existing: HashSet<(String, i64)> = HashSet::new();
                        let mut q_stmt = conn.prepare(
                            "SELECT 1 FROM file_tags WHERE rel_path = ?1 AND tag_id = ?2",
                        )?;
                        for rp in &valid_paths {
                            for &tid in &unique_tids {
                                if q_stmt.exists(params![rp, tid]).unwrap_or(false) {
                                    existing.insert((rp.clone(), tid));
                                }
                            }
                        }
                        let mut del_stmt = conn.prepare(
                            "DELETE FROM file_tags WHERE rel_path = ?1 AND tag_id = ?2",
                        )?;
                        let mut ins_stmt = conn.prepare(
                            "INSERT OR IGNORE INTO file_tags (rel_path, tag_id) VALUES (?1, ?2)",
                        )?;
                        for rp in &valid_paths {
                            for &tid in &unique_tids {
                                if existing.contains(&(rp.clone(), tid)) {
                                    del_stmt.execute(params![rp, tid])?;
                                } else {
                                    ins_stmt.execute(params![rp, tid])?;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }

            let mut out: HashMap<String, Vec<TagDto>> =
                valid_paths.iter().map(|rp| (rp.clone(), Vec::new())).collect();
            let fetched = fetch_tags_map(conn, &valid_paths)?;
            for (k, v) in fetched {
                out.insert(k, v);
            }
            Ok(out)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(updated_tags)
}

pub async fn set_tags_for_files(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<FileTagAssignReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let _ = execute_batch_tag_action(&state, &cfg, &req.rel_paths, &req.tag_ids, "set")?;
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn batch_tag_action_for_files(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<FileTagBatchActionReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let updated_tags =
        execute_batch_tag_action(&state, &cfg, &req.rel_paths, &req.tag_ids, &req.mode)?;
    Ok(Json(json!({
        "status": "ok",
        "updated_tags": updated_tags,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub tag_ids: String,
    #[serde(default = "default_and")]
    pub tag_mode: String,
    #[serde(default)]
    pub month: String,
    #[serde(default)]
    pub camera: String,
    #[serde(default)]
    pub media_type: String,
    #[serde(default, deserialize_with = "deserialize_flexible_bool")]
    pub only_files: bool,
    #[serde(default = "default_search_limit")]
    pub limit: usize,
}

fn default_and() -> String {
    "AND".to_string()
}

fn default_search_limit() -> usize {
    800
}

pub async fn advanced_search(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let limit = query.limit.clamp(1, 50_000);

    let total_rows: i64 = state
        .db
        .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0)))
        .unwrap_or(0);
    if total_rows == 0
        && state
            .sync_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        let db = state.db.clone();
        let root = cfg.root_dir.clone();
        let flag = state.sync_running.clone();
        let name_index = state.name_index.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = db.with_conn(|conn| {
                let stats = run_full_sync(conn, &root)?;
                if let Ok(mut idx) = name_index.write() {
                    let _ = idx.rebuild_from_db(conn);
                }
                Ok(stats)
            });
            flag.store(false, Ordering::SeqCst);
        })
        .await;
    }

    let parsed_tids: Vec<i64> = query
        .tag_ids
        .split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .collect();

    let items = state
        .db
        .with_conn(|conn| {
            let mut sql = String::from(
                "SELECT rel_path, name, is_dir, media_type, size, mtime, exif_date, exif_month, exif_camera, exif_location FROM files WHERE 1=1",
            );
            let mut params_vec: Vec<rusqlite::types::Value> = Vec::new();

            if query.only_files {
                sql.push_str(" AND is_dir = 0");
            }
            if !query.q.trim().is_empty() {
                let kw = format!("%{}%", query.q.trim());
                sql.push_str(
                    " AND (name LIKE ? OR rel_path LIKE ? OR rel_path IN (SELECT ft.rel_path FROM file_tags ft JOIN tags t ON ft.tag_id = t.id WHERE t.name LIKE ?))",
                );
                params_vec.push(rusqlite::types::Value::Text(kw.clone()));
                params_vec.push(rusqlite::types::Value::Text(kw.clone()));
                params_vec.push(rusqlite::types::Value::Text(kw));
            }
            if !query.month.trim().is_empty() {
                sql.push_str(" AND exif_month = ?");
                params_vec.push(rusqlite::types::Value::Text(query.month.trim().to_string()));
            }
            if !query.camera.trim().is_empty() {
                sql.push_str(" AND exif_camera = ?");
                params_vec.push(rusqlite::types::Value::Text(query.camera.trim().to_string()));
            }
            if !query.media_type.trim().is_empty() {
                let m = query.media_type.trim().to_ascii_lowercase();
                if matches!(m.as_str(), "dir" | "folder" | "folders") {
                    sql.push_str(" AND is_dir = 1");
                } else {
                    sql.push_str(" AND media_type = ? AND is_dir = 0");
                    params_vec.push(rusqlite::types::Value::Text(m));
                }
            }
            if !parsed_tids.is_empty() {
                let ph = std::iter::repeat("?")
                    .take(parsed_tids.len())
                    .collect::<Vec<_>>()
                    .join(",");
                if query.tag_mode.trim().eq_ignore_ascii_case("AND") {
                    sql.push_str(&format!(
                        " AND rel_path IN (SELECT rel_path FROM file_tags WHERE tag_id IN ({ph}) GROUP BY rel_path HAVING COUNT(DISTINCT tag_id) = ?)"
                    ));
                    for &tid in &parsed_tids {
                        params_vec.push(rusqlite::types::Value::Integer(tid));
                    }
                    params_vec.push(rusqlite::types::Value::Integer(parsed_tids.len() as i64));
                } else {
                    sql.push_str(&format!(
                        " AND rel_path IN (SELECT rel_path FROM file_tags WHERE tag_id IN ({ph}))"
                    ));
                    for &tid in &parsed_tids {
                        params_vec.push(rusqlite::types::Value::Integer(tid));
                    }
                }
            }

            sql.push_str(&format!(" ORDER BY is_dir DESC, mtime DESC LIMIT {limit}"));
            let mut stmt = conn.prepare(&sql)?;
            let mapped = stmt.query_map(rusqlite::params_from_iter(params_vec.iter()), |r| {
                Ok(DbFileRow {
                    rel_path: r.get(0)?,
                    name: r.get(1)?,
                    is_dir: r.get::<_, i64>(2)? != 0,
                    media_type: r.get::<_, Option<String>>(3)?.unwrap_or_else(|| "file".to_string()),
                    size: r.get::<_, Option<i64>>(4)?.unwrap_or(0).max(0) as u64,
                    mtime: r.get::<_, Option<f64>>(5)?.unwrap_or(0.0),
                    exif_date: r.get(6)?,
                    exif_month: r.get(7)?,
                    exif_camera: r.get(8)?,
                    exif_location: r.get(9)?,
                })
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }
            hydrate_db_file_rows(conn, rows, &cfg.root_dir, !query.only_files)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
pub struct InstantSearchQuery {
    #[serde(default)]
    pub q: String,
    #[serde(default = "default_instant_limit")]
    pub limit: usize,
}

fn default_instant_limit() -> usize {
    20
}

fn query_matching_tags(
    conn: &Connection,
    raw_query: &str,
    limit: usize,
) -> Result<Vec<TagWithCountDto>, rusqlite::Error> {
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let (pattern, row_limit) = if let Some(after_hash) = trimmed.strip_prefix('#') {
        let kw = after_hash.trim().to_ascii_lowercase();
        if kw.is_empty() {
            (None, limit.max(100))
        } else {
            (Some(format!("%{kw}%")), limit)
        }
    } else {
        (Some(format!("%{}%", trimmed.to_ascii_lowercase())), limit)
    };

    let mut out = Vec::new();
    if let Some(pat) = pattern {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.name, COALESCE(t.color, '#2563eb') as color, COUNT(f.rel_path) as cnt
             FROM tags t
             LEFT JOIN file_tags ft ON t.id = ft.tag_id
             LEFT JOIN files f ON ft.rel_path = f.rel_path
             WHERE LOWER(t.name) LIKE ?1
             GROUP BY t.id
             ORDER BY t.name COLLATE NOCASE
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![pat, row_limit as i64], |r| {
            Ok(TagWithCountDto {
                id: r.get(0)?,
                name: r.get(1)?,
                color: ensure_white_text_contrast_hex(&r.get::<_, String>(2)?),
                count: r.get(3)?,
            })
        })?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.name, COALESCE(t.color, '#2563eb') as color, COUNT(f.rel_path) as cnt
             FROM tags t
             LEFT JOIN file_tags ft ON t.id = ft.tag_id
             LEFT JOIN files f ON ft.rel_path = f.rel_path
             GROUP BY t.id
             ORDER BY t.name COLLATE NOCASE
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![row_limit as i64], |r| {
            Ok(TagWithCountDto {
                id: r.get(0)?,
                name: r.get(1)?,
                color: ensure_white_text_contrast_hex(&r.get::<_, String>(2)?),
                count: r.get(3)?,
            })
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

pub async fn instant_search(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<InstantSearchQuery>,
) -> Result<Json<Value>, ApiErr> {
    let started = Instant::now();
    let limit = query.limit.clamp(1, 200);

    let idx_empty = state
        .name_index
        .read()
        .map(|idx| idx.is_empty())
        .unwrap_or(true);
    if idx_empty {
        let _ = state.db.with_conn(|conn| {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?;
            if count > 0 {
                if let Ok(mut idx) = state.name_index.write() {
                    if idx.is_empty() {
                        let _ = idx.rebuild_from_db(conn);
                    }
                }
            }
            Ok(())
        });
    }

    let (folders, files, total_indexed) = {
        let idx = state
            .name_index
            .read()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "Index lock poisoned"))?;
        let (folders, files) = idx.search(&query.q, limit);
        (folders, files, idx.len())
    };

    let tags = state
        .db
        .with_conn(|conn| query_matching_tags(conn, &query.q, limit))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let elapsed_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

    Ok(Json(json!({
        "folders": folders,
        "files": files,
        "tags": tags,
        "total_indexed": total_indexed,
        "elapsed_ms": elapsed_ms,
    })))
}

#[derive(Debug, Deserialize)]
pub struct FolderPreviewsReq {
    pub paths: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct FolderPreviewDto {
    pub preview_thumbs: Vec<String>,
    pub item_count: usize,
}

pub async fn fs_folder_previews(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<FolderPreviewsReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let mut targets: Vec<(String, String, PathBuf)> = Vec::new();
    for raw_path in req.paths.into_iter().take(FOLDER_PREVIEWS_MAX_PATHS) {
        let resolved = safe_resolve_admin(&cfg.root_dir, &raw_path)
            .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
        let norm_rel = normalize_rel_path(&raw_path);
        targets.push((raw_path, norm_rel, resolved));
    }

    let previews = tokio::task::spawn_blocking(move || {
        let mut map: HashMap<String, FolderPreviewDto> = HashMap::new();
        for (raw_path, norm_rel, resolved) in targets {
            if resolved.exists() && resolved.is_dir() {
                let (preview_thumbs, item_count) =
                    get_folder_previews_with_rel(&norm_rel, &resolved, 4);
                map.insert(
                    raw_path,
                    FolderPreviewDto {
                        preview_thumbs,
                        item_count,
                    },
                );
            }
        }
        map
    })
    .await
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("Preview task error: {e}")))?;

    Ok(Json(json!({ "previews": previews })))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinnedFolderEntry {
    pub rel_path: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
struct PinnedFolderItemResp {
    pub rel_path: String,
    pub label: String,
    pub exists: bool,
}

#[derive(Debug, Deserialize)]
pub struct PinFolderReq {
    pub rel_path: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Deserialize)]
pub struct UnpinFolderQuery {
    #[serde(default)]
    pub path: String,
}

fn default_folder_label(norm_rel: &str) -> String {
    let seg = norm_rel.rsplit('/').next().unwrap_or(norm_rel);
    eclipse_core::shortcut::strip_lnk_ext(seg).to_string()
}

fn load_pinned_entries(conn: &Connection) -> Vec<PinnedFolderEntry> {
    let raw = get_setting(conn, PINNED_FOLDERS_SETTING_KEY, "[]");
    serde_json::from_str::<Vec<PinnedFolderEntry>>(&raw).unwrap_or_default()
}

fn save_pinned_entries(conn: &Connection, entries: &[PinnedFolderEntry]) -> Result<(), rusqlite::Error> {
    let json_str = serde_json::to_string(entries).unwrap_or_else(|_| "[]".to_string());
    set_setting(conn, PINNED_FOLDERS_SETTING_KEY, &json_str)
}

fn build_pinned_response_items(
    entries: &[PinnedFolderEntry],
    root_dir: &Path,
) -> Vec<PinnedFolderItemResp> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<PinnedFolderItemResp> = Vec::new();
    for entry in entries {
        let norm_rel = normalize_rel_path(&entry.rel_path);
        if norm_rel.is_empty() || !seen.insert(norm_rel.clone()) {
            continue;
        }
        let Ok(resolved) = safe_resolve_admin(root_dir, &norm_rel) else {
            continue;
        };
        let label = if entry.label.trim().is_empty() {
            default_folder_label(&norm_rel)
        } else {
            entry.label.trim().to_string()
        };
        out.push(PinnedFolderItemResp {
            rel_path: norm_rel,
            label,
            exists: resolved.exists() && resolved.is_dir(),
        });
    }
    out
}

pub async fn get_pinned_folders(
    _auth: RequireAuth,
    State(state): State<AppState>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let entries = state
        .db
        .with_conn(|conn| Ok(load_pinned_entries(conn)))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let items = build_pinned_response_items(&entries, &cfg.root_dir);
    Ok(Json(json!({ "items": items })))
}

pub async fn pin_folder(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Json(req): Json<PinFolderReq>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let norm_rel = normalize_rel_path(&req.rel_path);
    if norm_rel.is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "Đường dẫn thư mục không được để trống",
        ));
    }

    let resolved = safe_resolve_admin(&cfg.root_dir, &norm_rel)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if !resolved.exists() || !resolved.is_dir() {
        return Err(err_resp(StatusCode::NOT_FOUND, "Thư mục không tồn tại"));
    }

    let label = if req.label.trim().is_empty() {
        default_folder_label(&norm_rel)
    } else {
        req.label.trim().to_string()
    };

    let entries = state
        .db
        .with_conn(|conn| {
            let mut list = load_pinned_entries(conn);
            if let Some(existing) = list
                .iter_mut()
                .find(|e| normalize_rel_path(&e.rel_path) == norm_rel)
            {
                existing.rel_path = norm_rel.clone();
                existing.label = label.clone();
            } else {
                list.push(PinnedFolderEntry {
                    rel_path: norm_rel.clone(),
                    label: label.clone(),
                });
            }
            save_pinned_entries(conn, &list)?;
            Ok(list)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let items = build_pinned_response_items(&entries, &cfg.root_dir);
    Ok(Json(json!({ "items": items })))
}

pub async fn unpin_folder(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<UnpinFolderQuery>,
) -> Result<Json<Value>, ApiErr> {
    let cfg = read_cfg(&state)?;
    let norm_rel = normalize_rel_path(&query.path);

    let entries = state
        .db
        .with_conn(|conn| {
            let mut list = load_pinned_entries(conn);
            list.retain(|e| normalize_rel_path(&e.rel_path) != norm_rel);
            save_pinned_entries(conn, &list)?;
            Ok(list)
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let items = build_pinned_response_items(&entries, &cfg.root_dir);
    Ok(Json(json!({ "items": items })))
}
