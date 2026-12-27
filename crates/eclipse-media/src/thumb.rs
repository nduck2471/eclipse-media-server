use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eclipse_core::config::{get_media_type_by_name, IMAGE_EXTS, VIDEO_EXTS};
use eclipse_core::sandbox::to_rel_path;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, ImageReader};
use md5::{Digest, Md5};
use rusqlite::{params, Connection, OptionalExtension};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static FOLDER_PREVIEW_CACHE: OnceLock<Mutex<HashMap<String, (f64, Vec<String>, usize)>>> =
    OnceLock::new();

fn folder_preview_cache() -> &'static Mutex<HashMap<String, (f64, Vec<String>, usize)>> {
    FOLDER_PREVIEW_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn system_time_to_f64(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn md5_hex(bytes: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Resolves the `ffmpeg` executable path, checking exe dir, `system_dir`, Homebrew paths, and `PATH`.
pub fn find_ffmpeg_binary_in(system_dir: Option<&Path>) -> PathBuf {
    let bin_name = if cfg!(windows) { "ffmpeg.exe" } else { "ffmpeg" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let candidate = parent.join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Some(sys) = system_dir {
        let candidate = sys.join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"] {
            let candidate = PathBuf::from(p);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(bin_name)
}

pub(crate) fn find_ffmpeg_binary() -> PathBuf {
    find_ffmpeg_binary_in(None)
}

/// Checks whether a working `ffmpeg` binary is available.
pub fn is_ffmpeg_available(system_dir: Option<&Path>) -> bool {
    let bin = find_ffmpeg_binary_in(system_dir);
    let mut cmd = Command::new(&bin);
    cmd.arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

/// SQLite-backed BLOB store for generated media thumbnails (`{system_dir}/thumbnails.db`).
pub struct ThumbnailStore {
    conn: Mutex<Connection>,
}

impl ThumbnailStore {
    /// Opens or creates `{system_dir}/thumbnails.db` with WAL mode and initializes the schema.
    pub fn new(system_dir: &Path) -> Result<Self, String> {
        if !system_dir.exists() {
            fs::create_dir_all(system_dir).map_err(|e| format!("Failed to create system dir: {e}"))?;
        }
        let db_path = system_dir.join("thumbnails.db");
        let conn = Connection::open(&db_path).map_err(|e| format!("Failed to open thumbnails.db: {e}"))?;
        conn.busy_timeout(Duration::from_secs(30))
            .map_err(|e| format!("Failed to set busy_timeout: {e}"))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -2000;
             CREATE TABLE IF NOT EXISTS thumbnails (
                 key TEXT PRIMARY KEY,
                 data BLOB NOT NULL,
                 mtime REAL NOT NULL,
                 mime_type TEXT NOT NULL DEFAULT 'image/webp',
                 created_at REAL NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_thumbnails_mtime ON thumbnails(mtime);",
        )
        .map_err(|e| format!("Failed to initialize thumbnails schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Fetches a cached thumbnail `(data, mime_type, mtime)` by key.
    pub fn get_thumbnail(&self, key: &str) -> Option<(Vec<u8>, String, f64)> {
        let guard = self.conn.lock().ok()?;
        guard
            .query_row(
                "SELECT data, mime_type, mtime FROM thumbnails WHERE key = ?1",
                params![key],
                |row| {
                    let data: Vec<u8> = row.get(0)?;
                    let mime_type: String = row.get(1)?;
                    let mtime: f64 = row.get(2)?;
                    Ok((data, mime_type, mtime))
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Inserts or updates a thumbnail BLOB in SQLite.
    pub fn put_thumbnail(&self, key: &str, data: &[u8], mtime: f64, mime_type: &str) -> bool {
        let Ok(guard) = self.conn.lock() else {
            return false;
        };
        let created_at = now_unix_secs();
        guard
            .execute(
                "INSERT INTO thumbnails (key, data, mtime, mime_type, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(key) DO UPDATE SET
                     data = excluded.data,
                     mtime = excluded.mtime,
                     mime_type = excluded.mime_type,
                     created_at = excluded.created_at",
                params![key, data, mtime, mime_type, created_at],
            )
            .is_ok()
    }
}

fn encode_webp(img: &DynamicImage) -> Result<Vec<u8>, String> {
    let normalized = match img {
        DynamicImage::ImageRgb8(_) | DynamicImage::ImageRgba8(_) => img.clone(),
        _ => {
            if img.color().has_alpha() {
                DynamicImage::ImageRgba8(img.to_rgba8())
            } else {
                DynamicImage::ImageRgb8(img.to_rgb8())
            }
        }
    };
    let mut buf = Vec::new();
    normalized
        .write_to(&mut Cursor::new(&mut buf), ImageFormat::WebP)
        .map_err(|e| format!("WebP encode failed: {e}"))?;
    Ok(buf)
}

fn run_ffmpeg_webp_thumb(
    target: &Path,
    max_dim: u32,
    quality: u8,
    seek_second: bool,
    cache_key: &str,
) -> Result<Vec<u8>, String> {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = std::env::temp_dir().join(format!(
        "eclipse_thumb_{}_{}_{}.webp",
        std::process::id(),
        seq,
        cache_key
    ));

    let vf = format!("scale='min({max_dim},iw)':-2");
    let q_str = quality.to_string();

    let mut cmd = Command::new(find_ffmpeg_binary());
    cmd.arg("-y");
    if seek_second {
        cmd.args(["-ss", "00:00:01.00"]);
    }
    cmd.arg("-i").arg(target);
    cmd.args([
        "-frames:v",
        "1",
        "-vf",
        &vf,
        "-pix_fmt",
        "yuv420p",
        "-vcodec",
        "libwebp",
        "-lossless",
        "0",
        "-q:v",
        &q_str,
    ]);
    cmd.arg(&tmp_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let spawn_res = cmd.spawn();
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to spawn ffmpeg: {e}"));
        }
    };

    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("ffmpeg thumbnail timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => break Err(format!("ffmpeg wait error: {e}")),
        }
    };

    let result = match status {
        Ok(st) if st.success() => fs::read(&tmp_path)
            .map_err(|e| format!("Failed to read ffmpeg output: {e}"))
            .and_then(|bytes| {
                if bytes.is_empty() {
                    Err("ffmpeg produced empty thumbnail".to_string())
                } else {
                    Ok(bytes)
                }
            }),
        Ok(st) => Err(format!("ffmpeg exited with status {st}")),
        Err(msg) => Err(msg),
    };

    let _ = fs::remove_file(&tmp_path);
    result
}

/// Generates or retrieves a WebP/SVG thumbnail BLOB `(bytes, mime_type, cache_key)`.
pub fn ensure_thumbnail_blob(
    root_dir: &Path,
    system_dir: &Path,
    store: &ThumbnailStore,
    target: &Path,
    size_tier: &str,
) -> Result<Option<(Vec<u8>, String, String)>, String> {
    if !target.exists() || target.is_dir() {
        return Ok(None);
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext_lower = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    if ext_lower == ".svg" {
        let bytes = fs::read(target).map_err(|e| format!("Failed to read SVG: {e}"))?;
        let key = format!("svg_{}", md5_hex(file_name.as_bytes()));
        return Ok(Some((bytes, "image/svg+xml".to_string(), key)));
    }

    let tier = if size_tier.trim().eq_ignore_ascii_case("md") {
        "md"
    } else {
        "sm"
    };

    let meta = fs::metadata(target).map_err(|e| format!("Failed to stat target: {e}"))?;
    let mtime_f64 = meta.modified().map(system_time_to_f64).unwrap_or(0.0);
    let file_size = meta.len();

    let rel_key = to_rel_path(root_dir, target).unwrap_or_else(|_| file_name.clone());
    let base_hash = md5_hex(format!("{rel_key}:{mtime_f64}:{file_size}").as_bytes());
    let cache_key = if tier == "md" {
        format!("{base_hash}_md")
    } else {
        base_hash
    };

    // 1. Check SQLite ThumbnailStore first
    if let Some((data, mime, _)) = store.get_thumbnail(&cache_key) {
        return Ok(Some((data, mime, cache_key)));
    }

    // 2. Check legacy `{system_dir}/thumbs/{cache_key}.webp` on disk and migrate
    let legacy_file = system_dir.join("thumbs").join(format!("{cache_key}.webp"));
    if legacy_file.is_file() {
        if let Ok(data) = fs::read(&legacy_file) {
            if !data.is_empty() {
                store.put_thumbnail(&cache_key, &data, mtime_f64, "image/webp");
                let _ = fs::remove_file(&legacy_file);
                return Ok(Some((data, "image/webp".to_string(), cache_key)));
            }
        }
    }

    let (max_dim, quality) = if tier == "md" { (1280, 84) } else { (360, 78) };
    let media_type = get_media_type_by_name(&file_name, false);

    match media_type {
        "image" => {
            let decoded = ImageReader::open(target)
                .map_err(|e| e.to_string())
                .and_then(|r| r.with_guessed_format().map_err(|e| e.to_string()))
                .and_then(|r| r.decode().map_err(|e| e.to_string()));

            let blob = match decoded {
                Ok(img) => {
                    let resized = if img.width() > max_dim || img.height() > max_dim {
                        img.resize(max_dim, max_dim, FilterType::Lanczos3)
                    } else {
                        img
                    };
                    encode_webp(&resized)?
                }
                Err(_) => {
                    // Fallback to ffmpeg for formats unsupported by `image` crate (e.g., HEIC/AVIF)
                    run_ffmpeg_webp_thumb(target, max_dim, quality, false, &cache_key)?
                }
            };

            store.put_thumbnail(&cache_key, &blob, mtime_f64, "image/webp");
            Ok(Some((blob, "image/webp".to_string(), cache_key)))
        }
        "video" => {
            let blob = run_ffmpeg_webp_thumb(target, max_dim, quality, true, &cache_key)?;
            store.put_thumbnail(&cache_key, &blob, mtime_f64, "image/webp");
            Ok(Some((blob, "image/webp".to_string(), cache_key)))
        }
        _ => Ok(None),
    }
}

/// Re-encodes an image pixel buffer cleanly to strip all EXIF, GPS, and other metadata.
pub fn strip_image_metadata_bytes(target: &Path) -> Result<(Vec<u8>, &'static str), String> {
    let img = ImageReader::open(target)
        .map_err(|e| format!("Failed to open image: {e}"))?
        .with_guessed_format()
        .map_err(|e| format!("Failed to guess image format: {e}"))?
        .decode()
        .map_err(|e| format!("Failed to decode image: {e}"))?;

    let ext = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    let mut out = Vec::new();
    match ext.as_str() {
        ".png" | ".apng" => {
            img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
                .map_err(|e| format!("PNG encode failed: {e}"))?;
            Ok((out, "image/png"))
        }
        ".webp" => {
            let normalized = if img.color().has_alpha() {
                DynamicImage::ImageRgba8(img.to_rgba8())
            } else {
                DynamicImage::ImageRgb8(img.to_rgb8())
            };
            normalized
                .write_to(&mut Cursor::new(&mut out), ImageFormat::WebP)
                .map_err(|e| format!("WebP encode failed: {e}"))?;
            Ok((out, "image/webp"))
        }
        _ => {
            let rgb = DynamicImage::ImageRgb8(img.to_rgb8());
            rgb.write_to(&mut Cursor::new(&mut out), ImageFormat::Jpeg)
                .map_err(|e| format!("JPEG encode failed: {e}"))?;
            Ok((out, "image/jpeg"))
        }
    }
}

/// Scans a folder for non-dot entries using an explicit relative folder prefix,
/// returning `(preview_rel_paths, total_non_dot_items)`.
pub fn get_folder_previews_with_rel(
    rel_folder: &str,
    folder_path: &Path,
    max_thumbs: usize,
) -> (Vec<String>, usize) {
    let dir_mtime = fs::metadata(folder_path)
        .and_then(|m| m.modified())
        .map(system_time_to_f64)
        .unwrap_or(0.0);

    let cache_key = format!("{rel_folder}\0{}\0{max_thumbs}", folder_path.to_string_lossy());
    if let Ok(guard) = folder_preview_cache().lock() {
        if let Some((cached_mtime, cached_previews, cached_total)) = guard.get(&cache_key) {
            if (cached_mtime - dir_mtime).abs() < 0.01 {
                return (cached_previews.clone(), *cached_total);
            }
        }
    }

    let mut previews = Vec::new();
    let mut total_items = 0usize;

    if let Ok(entries) = fs::read_dir(folder_path) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            total_items += 1;
            if previews.len() < max_thumbs {
                if let Ok(ft) = entry.file_type() {
                    if !ft.is_dir() {
                        if let Some((_, ext)) = name.rsplit_once('.') {
                            let dotted = format!(".{}", ext.to_ascii_lowercase());
                            if IMAGE_EXTS.contains(&dotted.as_str())
                                || VIDEO_EXTS.contains(&dotted.as_str())
                            {
                                let rel = if rel_folder.is_empty() {
                                    name
                                } else {
                                    format!("{rel_folder}/{name}")
                                };
                                previews.push(rel);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok(mut guard) = folder_preview_cache().lock() {
        if guard.len() >= 5000 {
            let keys_to_remove: Vec<String> = guard.keys().take(1000).cloned().collect();
            for k in keys_to_remove {
                guard.remove(&k);
            }
        }
        guard.insert(cache_key, (dir_mtime, previews.clone(), total_items));
    }

    (previews, total_items)
}

/// Scans a folder for non-dot entries, returning `(preview_rel_paths, total_non_dot_items)`.
pub fn get_folder_previews(
    root_dir: &Path,
    folder_path: &Path,
    max_thumbs: usize,
) -> (Vec<String>, usize) {
    let rel_folder = to_rel_path(root_dir, folder_path)
        .unwrap_or_else(|_| folder_path.to_string_lossy().into_owned());
    get_folder_previews_with_rel(&rel_folder, folder_path, max_thumbs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};

    #[test]
    fn test_png_to_webp_thumbnail_and_sqlite_cache_hit() {
        let tmp = std::env::temp_dir().join(format!("eclipse_thumb_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sys_dir = tmp.join(".eclipse_system");
        fs::create_dir_all(&sys_dir).unwrap();

        let img_path = tmp.join("sample.png");
        let buf: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::from_fn(800, 600, |x, y| {
            Rgb([(x % 256) as u8, (y % 256) as u8, 128])
        });
        DynamicImage::ImageRgb8(buf)
            .save_with_format(&img_path, ImageFormat::Png)
            .unwrap();

        let store = ThumbnailStore::new(&sys_dir).unwrap();

        // First call generates WebP and caches it in SQLite
        let first = ensure_thumbnail_blob(&tmp, &sys_dir, &store, &img_path, "sm")
            .unwrap()
            .expect("thumbnail should be generated");
        assert_eq!(first.1, "image/webp");
        assert!(first.0.starts_with(b"RIFF"));

        let decoded = image::load_from_memory(&first.0).unwrap();
        assert!(decoded.width() <= 360);
        assert!(decoded.height() <= 360);

        // Verify SQLite direct cache hit
        let cached = store.get_thumbnail(&first.2).expect("cache hit expected");
        assert_eq!(cached.0, first.0);
        assert_eq!(cached.1, "image/webp");

        // Remove source file and verify ensure_thumbnail_blob still hits cache?
        // Note: ensure_thumbnail_blob checks target.exists() first; if target exists, it hits SQLite.
        let second = ensure_thumbnail_blob(&tmp, &sys_dir, &store, &img_path, "sm")
            .unwrap()
            .unwrap();
        assert_eq!(second.0, first.0);
        assert_eq!(second.2, first.2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_strip_image_metadata_bytes_removes_exif() {
        let tmp = std::env::temp_dir().join(format!("eclipse_exif_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let jpg_path = tmp.join("with_exif.jpg");
        let img = DynamicImage::ImageRgb8(ImageBuffer::from_fn(64, 64, |_, _| Rgb([200, 100, 50])));
        let mut raw_jpg = Vec::new();
        img.write_to(&mut Cursor::new(&mut raw_jpg), ImageFormat::Jpeg)
            .unwrap();

        // Inject a fake APP1 EXIF segment right after SOI (0xFF 0xD8)
        let exif_payload = b"Exif\0\0GPS_SECRET_COORDS_TEST";
        let seg_len = (exif_payload.len() + 2) as u16;
        let mut with_exif = Vec::new();
        with_exif.extend_from_slice(&raw_jpg[..2]); // SOI
        with_exif.extend_from_slice(&[0xFF, 0xE1]); // APP1 marker
        with_exif.extend_from_slice(&seg_len.to_be_bytes());
        with_exif.extend_from_slice(exif_payload);
        with_exif.extend_from_slice(&raw_jpg[2..]);
        fs::write(&jpg_path, &with_exif).unwrap();

        let (stripped, mime) = strip_image_metadata_bytes(&jpg_path).unwrap();
        assert_eq!(mime, "image/jpeg");
        assert!(
            !stripped
                .windows(b"GPS_SECRET_COORDS_TEST".len())
                .any(|w| w == b"GPS_SECRET_COORDS_TEST"),
            "EXIF payload should be completely stripped"
        );
        // Verify output is still a valid decodable JPEG
        let reloaded = image::load_from_memory(&stripped).unwrap();
        assert_eq!(reloaded.width(), 64);
        assert_eq!(reloaded.height(), 64);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_get_folder_previews_skips_hidden_and_counts() {
        let tmp = std::env::temp_dir().join(format!("eclipse_preview_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let sub = tmp.join("vacation");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join(".hidden.jpg"), b"x").unwrap();
        fs::write(sub.join("notes.txt"), b"hello").unwrap();
        fs::write(sub.join("photo1.jpg"), b"img1").unwrap();
        fs::write(sub.join("clip1.mp4"), b"vid1").unwrap();

        let (previews, total) = get_folder_previews(&tmp, &sub, 1);
        assert_eq!(total, 3);
        assert_eq!(previews.len(), 1);
        assert!(previews[0].starts_with("vacation/"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
