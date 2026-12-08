use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::time::UNIX_EPOCH;

use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    ETAG, IF_NONE_MATCH, RANGE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use image::{DynamicImage, ImageFormat, ImageReader};
use serde::Deserialize;
use serde_json::json;
use tokio_util::io::ReaderStream;

use eclipse_core::config::get_media_type_by_name;
use eclipse_core::sandbox::safe_resolve_admin;
use eclipse_media::{
    ensure_hls_stream, ensure_thumbnail_blob, get_clean_mime, open_range_file_stream,
    parse_byte_range, spawn_ffmpeg_transcode_in, subtitle_to_vtt,
};

use crate::middleware::RequireAuth;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ThumbQuery {
    pub path: String,
    #[serde(default = "default_sm")]
    pub size: String,
}

fn default_sm() -> String {
    "sm".to_string()
}

pub async fn get_thumbnail(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ThumbQuery>,
) -> Response {
    let cfg = match state.config.read() {
        Ok(c) => c.clone(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
                .into_response()
        }
    };

    let target = match safe_resolve_admin(&cfg.root_dir, &query.path) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };

    let store = state.thumb_store.clone();
    let size_tier = query.size.clone();
    let res = tokio::task::spawn_blocking(move || {
        ensure_thumbnail_blob(&cfg.root_dir, &cfg.system_dir, &store, &target, &size_tier)
    })
    .await;

    match res {
        Ok(Ok(Some((bytes, mime_type, cache_key)))) => {
            let etag = format!("\"{cache_key}\"");
            if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag.as_str()) {
                return (
                    StatusCode::NOT_MODIFIED,
                    [
                        (CACHE_CONTROL, "public, max-age=31536000, immutable"),
                        (ETAG, etag.as_str()),
                    ],
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, mime_type.as_str()),
                    (CACHE_CONTROL, "public, max-age=31536000, immutable"),
                    (ETAG, etag.as_str()),
                ],
                bytes,
            )
                .into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Không thể tạo thumbnail" })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    pub path: String,
    #[serde(default)]
    pub transcode: i32,
    #[serde(default)]
    pub download: i32,
    #[serde(default)]
    pub start: f64,
}

fn convert_image_to_jpeg(target: &Path) -> Result<Vec<u8>, String> {
    let img = ImageReader::open(target)
        .map_err(|e| e.to_string())?
        .with_guessed_format()
        .map_err(|e| e.to_string())?
        .decode()
        .map_err(|e| e.to_string())?;
    let rgb = DynamicImage::ImageRgb8(img.to_rgb8());
    let mut out = Vec::new();
    rgb.write_to(&mut Cursor::new(&mut out), ImageFormat::Jpeg)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

pub async fn build_range_file_response(
    target: &Path,
    headers: &HeaderMap,
    download_name: Option<&str>,
    is_attachment: bool,
) -> Response {
    let Ok(meta) = fs::metadata(target) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "File không tồn tại" })),
        )
            .into_response();
    };
    let file_size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = format!("\"{file_size}-{mtime_secs}\"");
    let mime = get_clean_mime(target);

    if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag.as_str()) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (ETAG, etag.as_str()),
                (ACCEPT_RANGES, "bytes"),
                (CACHE_CONTROL, "private, max-age=3600"),
            ],
        )
            .into_response();
    }

    let range_hdr = headers.get(RANGE).and_then(|v| v.to_str().ok());
    let parsed_range = match parse_byte_range(range_hdr, file_size) {
        Ok(r) => r,
        Err(()) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(CONTENT_RANGE, format!("bytes */{file_size}"))],
            )
                .into_response();
        }
    };

    let (status, start, len, content_range_hdr) = match parsed_range {
        Some((s, e)) => (
            StatusCode::PARTIAL_CONTENT,
            s,
            e - s + 1,
            Some(format!("bytes {s}-{e}/{file_size}")),
        ),
        None => (StatusCode::OK, 0, file_size, None),
    };

    let Ok(stream) = open_range_file_stream(target, start, len).await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": "Không thể đọc tệp" })),
        )
            .into_response();
    };

    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = status;
    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(mime) {
        hdrs.insert(CONTENT_TYPE, v);
    }
    hdrs.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        hdrs.insert(CONTENT_LENGTH, v);
    }
    if let Ok(v) = HeaderValue::from_str(&etag) {
        hdrs.insert(ETAG, v);
    }
    if let Some(cr) = content_range_hdr {
        if let Ok(v) = HeaderValue::from_str(&cr) {
            hdrs.insert(CONTENT_RANGE, v);
        }
    }
    if let Some(dl_name) = download_name {
        let disp_kind = if is_attachment { "attachment" } else { "inline" };
        let encoded = urlencoding::encode(dl_name);
        if let Ok(v) = HeaderValue::from_str(&format!("{disp_kind}; filename*=UTF-8''{encoded}")) {
            hdrs.insert(CONTENT_DISPOSITION, v);
        }
    }
    resp
}

pub async fn stream_media(
    _auth: RequireAuth,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Response {
    let cfg = match state.config.read() {
        Ok(c) => c.clone(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
                .into_response()
        }
    };

    let target = match safe_resolve_admin(&cfg.root_dir, &query.path) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };

    if !target.exists() || target.is_dir() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "File không tồn tại" })),
        )
            .into_response();
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dl_name = if query.download == 1 {
        Some(file_name.as_str())
    } else {
        None
    };

    let ext_lower = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    if query.download != 1
        && matches!(
            ext_lower.as_str(),
            ".tif" | ".tiff" | ".heic" | ".heif" | ".avif" | ".bmp"
        )
    {
        let t_clone = target.clone();
        if let Ok(Ok(jpeg_bytes)) =
            tokio::task::spawn_blocking(move || convert_image_to_jpeg(&t_clone)).await
        {
            return ([(CONTENT_TYPE, "image/jpeg")], jpeg_bytes).into_response();
        }
    }

    if query.transcode == 1 && get_media_type_by_name(&file_name, false) == "video" {
        if let Ok(mut child) = spawn_ffmpeg_transcode_in(&target, query.start, Some(&cfg.system_dir)).await {
            if let Some(stdout) = child.stdout.take() {
                tokio::spawn(async move {
                    let _ = child.wait().await;
                });
                let stream = ReaderStream::with_capacity(stdout, 64 * 1024);
                let mut resp = Response::new(Body::from_stream(stream));
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
                resp.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return resp;
            }
        }
    }

    build_range_file_response(&target, &headers, dl_name, query.download == 1).await
}

#[derive(Debug, Deserialize)]
pub struct SubtitleQuery {
    pub path: String,
}

pub async fn get_subtitle(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<SubtitleQuery>,
) -> Response {
    let cfg = match state.config.read() {
        Ok(c) => c.clone(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
                .into_response()
        }
    };

    let target = match safe_resolve_admin(&cfg.root_dir, &query.path) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };

    if !target.exists() || target.is_dir() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "File không tồn tại" })),
        )
            .into_response();
    }

    let ext_lower = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    if ext_lower != ".vtt" && ext_lower != ".srt" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "Chỉ hỗ trợ phụ đề .vtt / .srt" })),
        )
            .into_response();
    }

    if let Ok(meta) = fs::metadata(&target) {
        if meta.len() > 10 * 1024 * 1024 {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "detail": "Tệp phụ đề quá lớn" })),
            )
                .into_response();
        }
    }

    match subtitle_to_vtt(&target) {
        Ok(vtt) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "text/vtt; charset=utf-8"),
                (CACHE_CONTROL, "private, max-age=300"),
            ],
            vtt,
        )
            .into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": msg })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct HlsPlaylistQuery {
    pub path: String,
    #[serde(default)]
    pub token: String,
}

/// Serves an on-demand HLS playlist (`index.m3u8`) for iOS/iPadOS Safari and compatible players.
pub async fn hls_playlist(
    _auth: RequireAuth,
    State(state): State<AppState>,
    Query(query): Query<HlsPlaylistQuery>,
) -> Response {
    let cfg = match state.config.read() {
        Ok(c) => c.clone(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "detail": "Config lock poisoned" })),
            )
                .into_response()
        }
    };

    let target = match safe_resolve_admin(&cfg.root_dir, &query.path) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::FORBIDDEN, Json(json!({ "detail": e.to_string() }))).into_response()
        }
    };

    if !target.is_file() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "Video không tồn tại" })),
        )
            .into_response();
    }

    let (session_id, playlist_path) = match ensure_hls_stream(&target, &cfg.system_dir).await {
        Ok(res) => res,
        Err(msg) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "detail": msg })),
            )
                .into_response()
        }
    };

    let Ok(raw_m3u8) = tokio::fs::read_to_string(&playlist_path).await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": "Không đọc được playlist HLS" })),
        )
            .into_response();
    };

    let token_suffix = if query.token.trim().is_empty() {
        String::new()
    } else {
        format!("?token={}", urlencoding::encode(query.token.trim()))
    };

    let rewritten: String = raw_m3u8
        .lines()
        .map(|line| {
            let trimmed = line.trim();
            if trimmed.ends_with(".ts") && !trimmed.starts_with('#') {
                format!("/api/media/hls/{session_id}/{trimmed}{token_suffix}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/vnd.apple.mpegurl"),
            (CACHE_CONTROL, "no-store"),
        ],
        rewritten,
    )
        .into_response()
}

/// Serves an individual HLS `.ts` segment from `{system_dir}/hls_cache/{session_id}/{segment}`.
pub async fn hls_segment(
    _auth: RequireAuth,
    State(state): State<AppState>,
    AxumPath((session_id, segment)): AxumPath<(String, String)>,
) -> Response {
    let valid_session = session_id.len() == 16 && session_id.bytes().all(|b| b.is_ascii_hexdigit());
    let valid_segment = segment.starts_with("seg_")
        && segment.ends_with(".ts")
        && segment.len() <= 24
        && !segment.contains("..")
        && !segment.contains('/')
        && !segment.contains('\\');
    if !valid_session || !valid_segment {
        return (StatusCode::BAD_REQUEST, "Invalid HLS segment").into_response();
    }

    let cfg = match state.config.read() {
        Ok(c) => c.clone(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let seg_path = cfg
        .system_dir
        .join("hls_cache")
        .join(&session_id)
        .join(&segment);
    let Ok(bytes) = tokio::fs::read(&seg_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };

    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "video/mp2t"),
            (CACHE_CONTROL, "private, max-age=300"),
        ],
        bytes,
    )
        .into_response()
}
