use std::fs;
use std::io::{Error, SeekFrom};
use std::path::Path;
use std::process::Stdio;

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, Take};
use tokio::process::{Child, Command};
use tokio_util::io::ReaderStream;

use crate::thumb::find_ffmpeg_binary;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MAX_SUBTITLE_BYTES: u64 = 10 * 1024 * 1024;

/// Returns a clean browser-friendly MIME type for the given file path.
pub fn get_clean_mime(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    match ext.as_str() {
        ".jpg" | ".jpeg" | ".jfif" | ".jpe" | ".pjpeg" | ".pjp" => "image/jpeg",
        ".png" | ".apng" => "image/png",
        ".webp" => "image/webp",
        ".gif" => "image/gif",
        ".bmp" => "image/bmp",
        ".svg" => "image/svg+xml",
        ".ico" => "image/x-icon",
        ".avif" => "image/avif",
        ".heic" | ".heif" => "image/heic",
        ".tif" | ".tiff" => "image/tiff",
        ".mp4" | ".m4v" | ".mov" | ".mkv" => "video/mp4",
        ".webm" => "video/webm",
        ".avi" => "video/x-msvideo",
        ".ts" => "video/mp2t",
        ".flv" => "video/x-flv",
        ".wmv" => "video/x-ms-wmv",
        ".3gp" => "video/3gpp",
        ".mp3" => "audio/mpeg",
        ".m4a" | ".aac" => "audio/mp4",
        ".wav" => "audio/wav",
        ".ogg" => "audio/ogg",
        ".flac" => "audio/flac",
        ".opus" => "audio/opus",
        ".wma" => "audio/x-ms-wma",
        ".pdf" => "application/pdf",
        ".txt" | ".log" | ".md" | ".ini" | ".cfg" | ".env" | ".py" | ".sh" | ".bat" | ".yaml"
        | ".yml" | ".sql" => "text/plain; charset=utf-8",
        ".json" => "application/json; charset=utf-8",
        ".csv" => "text/csv; charset=utf-8",
        ".html" | ".htm" => "text/html; charset=utf-8",
        ".xml" => "application/xml; charset=utf-8",
        ".vtt" => "text/vtt; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Parses an HTTP `Range: bytes=start-end` header against `file_size`.
///
/// - `Ok(None)` when no `bytes=` range header is provided.
/// - `Ok(Some((start, end)))` (inclusive) when valid.
/// - `Err(())` when the range is malformed or unsatisfiable (HTTP 416).
pub fn parse_byte_range(range_header: Option<&str>, file_size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(raw) = range_header else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some(prefix) = trimmed.get(..6) else {
        return Ok(None);
    };
    if !prefix.eq_ignore_ascii_case("bytes=") {
        return Ok(None);
    }

    if file_size == 0 {
        return Err(());
    }

    let spec = trimmed[6..].split(',').next().unwrap_or("").trim();
    let (start_str, end_str) = spec.split_once('-').ok_or(())?;
    let start_part = start_str.trim();
    let end_part = end_str.trim();

    if start_part.is_empty() && end_part.is_empty() {
        return Err(());
    }

    if start_part.is_empty() {
        // Suffix byte range: bytes=-N
        let suffix: u64 = end_part.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = file_size.saturating_sub(suffix);
        return Ok(Some((start, file_size - 1)));
    }

    let start: u64 = start_part.parse().map_err(|_| ())?;
    if start >= file_size {
        return Err(());
    }

    let end = if end_part.is_empty() {
        file_size - 1
    } else {
        let parsed_end: u64 = end_part.parse().map_err(|_| ())?;
        if parsed_end < start {
            return Err(());
        }
        parsed_end.min(file_size - 1)
    };

    Ok(Some((start, end)))
}

/// Opens a file, seeks to `start`, and returns a bounded async stream of `len` bytes.
pub async fn open_range_file_stream(
    path: &Path,
    start: u64,
    len: u64,
) -> Result<ReaderStream<Take<File>>, Error> {
    let mut file = File::open(path).await?;
    file.seek(SeekFrom::Start(start)).await?;
    let limited = file.take(len);
    Ok(ReaderStream::with_capacity(limited, 64 * 1024))
}

/// Spawns `ffmpeg` to transcode a video into fragmented MP4 on `stdout` (`pipe:1`).
pub async fn spawn_ffmpeg_transcode(target: &Path, start_secs: f64) -> Result<Child, Error> {
    let mut cmd = Command::new(find_ffmpeg_binary());
    if start_secs > 0.0 && start_secs.is_finite() {
        cmd.arg("-ss").arg(format!("{start_secs:.3}"));
    }
    cmd.arg("-i").arg(target);
    cmd.args([
        "-map",
        "0:v:0",
        "-map",
        "0:a:0?",
        "-vf",
        "scale='min(1280,iw)':-2,format=yuv420p",
        "-c:v",
        "libx264",
        "-preset",
        "ultrafast",
        "-tune",
        "zerolatency",
        "-profile:v",
        "main",
        "-level",
        "4.0",
        "-crf",
        "24",
        "-c:a",
        "aac",
        "-ac",
        "2",
        "-ar",
        "44100",
        "-b:a",
        "128k",
        "-movflags",
        "frag_keyframe+empty_moov+default_base_moof",
        "-f",
        "mp4",
        "pipe:1",
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
}

fn convert_srt_timestamp_line(line: &str) -> String {
    let Some((lhs, rhs)) = line.split_once("-->") else {
        return line.to_string();
    };
    let lhs_fixed = lhs.replace(',', ".");
    let rhs_trimmed = rhs.trim_start();
    let leading_ws = &rhs[..rhs.len() - rhs_trimmed.len()];
    let rhs_fixed = match rhs_trimmed.split_once(char::is_whitespace) {
        Some((ts, _)) => format!("{}{}", ts.replace(',', "."), &rhs_trimmed[ts.len()..]),
        None => rhs_trimmed.replace(',', "."),
    };
    format!("{lhs_fixed}-->{leading_ws}{rhs_fixed}")
}

/// Converts `.vtt` or `.srt` subtitle files (up to 10 MB) into WebVTT text.
pub fn subtitle_to_vtt(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("Failed to stat subtitle: {e}"))?;
    if meta.len() > MAX_SUBTITLE_BYTES {
        return Err("Subtitle file exceeds 10 MB limit".to_string());
    }

    let bytes = fs::read(path).map_err(|e| format!("Failed to read subtitle: {e}"))?;
    let raw = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    let clean = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");

    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "vtt" => Ok(clean),
        "srt" => {
            let mut out = String::from("WEBVTT\n\n");
            for (idx, line) in clean.lines().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                if line.contains("-->") {
                    out.push_str(&convert_srt_timestamp_line(line));
                } else {
                    out.push_str(line);
                }
            }
            Ok(out)
        }
        _ => Err("Unsupported subtitle format".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::io::StreamReader;

    #[test]
    fn test_parse_byte_range_cases() {
        assert_eq!(parse_byte_range(None, 1000), Ok(None));
        assert_eq!(parse_byte_range(Some("bytes=0-99"), 1000), Ok(Some((0, 99))));
        assert_eq!(parse_byte_range(Some("bytes=500-"), 1000), Ok(Some((500, 999))));
        assert_eq!(
            parse_byte_range(Some("bytes=900-2000"), 1000),
            Ok(Some((900, 999)))
        );
        assert_eq!(parse_byte_range(Some("bytes=-100"), 1000), Ok(Some((900, 999))));

        // Invalid / unsatisfiable ranges -> Err(())
        assert_eq!(parse_byte_range(Some("bytes=1000-"), 1000), Err(()));
        assert_eq!(parse_byte_range(Some("bytes=1500-2000"), 1000), Err(()));
        assert_eq!(parse_byte_range(Some("bytes=300-100"), 1000), Err(()));
        assert_eq!(parse_byte_range(Some("bytes=abc-def"), 1000), Err(()));
        assert_eq!(parse_byte_range(Some("bytes=-"), 1000), Err(()));
        assert_eq!(parse_byte_range(Some("bytes=0-10"), 0), Err(()));
    }

    #[tokio::test]
    async fn test_open_range_file_stream_exact_slice() {
        let tmp = std::env::temp_dir().join(format!("eclipse_stream_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let file_path = tmp.join("payload.bin");
        let data: Vec<u8> = (0u8..=255).collect();
        fs::write(&file_path, &data).unwrap();

        let stream = open_range_file_stream(&file_path, 42, 37).await.unwrap();
        let mut reader = StreamReader::new(stream);
        let mut out = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut out)
            .await
            .unwrap();
        assert_eq!(out, &data[42..79]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_srt_to_vtt_conversion() {
        let tmp = std::env::temp_dir().join(format!("eclipse_srt_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let srt_path = tmp.join("movie.srt");
        fs::write(
            &srt_path,
            "1\r\n00:00:01,500 --> 00:00:03,200\r\nHello, world!\r\n\r\n2\r\n00:01:02,000 --> 00:01:05,750\r\nSecond, line\r\n",
        )
        .unwrap();

        let vtt = subtitle_to_vtt(&srt_path).unwrap();
        assert!(vtt.starts_with("WEBVTT\n\n"));
        assert!(vtt.contains("00:00:01.500 --> 00:00:03.200"));
        assert!(vtt.contains("Hello, world!"));
        assert!(vtt.contains("00:01:02.000 --> 00:01:05.750"));
        assert!(vtt.contains("Second, line"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
