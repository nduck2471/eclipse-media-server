# Phase 0 Research: Rust Architecture & Crate Selection

## 1. Web Framework & Async Runtime
- **Decision**: `tokio` (multi-threaded runtime) + `axum` 0.7+ + `tower-http` + `rust-embed`
- **Rationale**: `axum` provides ergonomic typed extractors, streaming `Body` for HTTP Range 206 & 10MB chunked uploads, zero-copy static asset serving via `rust-embed` (replacing PyInstaller `_MEIPASS` data bundling), and native `tower` middleware for WAF, rate limiting, and security headers.
- **Alternatives considered**: `actix-web` (fast, but `tower` ecosystem & `axum` ergonomics are cleaner); `rocket` (slower ecosystem momentum).

## 2. Database Layer (Drop-In `eclipse.db` Compatibility)
- **Decision**: `rusqlite` (with `bundled` feature + `r2d2` / `deadpool-sqlite` or `tokio-rusqlite`)
- **Rationale**: `bundled` compiles SQLite 3 directly into the binary with zero system DLL dependencies, supports WAL mode, `PRAGMA foreign_keys = ON`, and matches 100% of existing Python `sqlite3` schemas (`files`, `tags`, `file_tags`, `trash`, `shares`, `share_access_logs`, `ip_bans`, `trusted_devices`, `settings`).
- **Alternatives considered**: `sqlx` (compile-time checked queries are nice, but `rusqlite` is leaner and avoids async SQLite pool overhead for batch 800-row queries).

## 3. Image Processing, WebP Thumbnails & iPhone HEIC/HEIF
- **Decision**: `image` + `webp` (lossy/lossless WebP encoding) + `kamadak-exif` (EXIF/GPS parsing) + **Platform-Native / Fallback HEIC strategy**:
  - Primary: `libheif-rs` (if cleanly cross-compiled in CI) **OR** OS-native decoder (`ImageIO` on macOS, Windows Imaging Component `WIC` on Windows) + `ffmpeg` fallback.
- **Rationale**: Pure-Rust WebP & JPEG/PNG thumbnailing with `rayon` parallel workers is 5–10x faster than Python `Pillow`. Handling HEIC via OS-native APIs (`WIC` / `ImageIO`) or `ffmpeg` avoids fragile C++ `libheif` cross-compilation failures on Windows MSVC and older macOS runners.
- **Alternatives considered**: Bundling `libheif` everywhere (high CI build complexity).

## 4. Video Streaming & Transcoding
- **Decision**: Native `tokio::fs::File` + `tokio_util::io::ReaderStream` for HTTP `206 Partial Content` Range streaming; `tokio::process::Command` spawning `ffmpeg` for on-demand transcoding and video frame thumbnailing.
- **Rationale**: Matches `app/services/media_service.py` behavior (`CREATE_NO_WINDOW` / `0x08000000` on Windows) with zero GIL contention across concurrent 4K streams.

## 5. Cryptography, Auth, 2FA & E2EE
- **Decision**: `ring` / `aes-gcm` + `sha2` + `hmac` + `totp-rs` + `argon2` / `pbkdf2` (maintaining backward compatibility with existing `.env` password & HMAC session tokens).
- **Rationale**: Constant-time verification (`subtle`), zero-cost AES-256-GCM encryption for E2EE shares (`_strip_and_encrypt_image_bytes`), and SHA-256 verification for `version.json` auto-updates.

## 6. Desktop Shell, System Tray & Memory Discipline
- **Decision**: **Tauri v2** (with `tray-icon` + on-demand Control Center window that **destroys WebView on close** rather than hiding it!) + optional `--headless` / `--tray-only` flag.
- **Rationale**: In the Python version, hiding `pywebview` keeps 6 `msedgewebview2.exe` processes (~118 MB) resident in RAM forever. Destroying the WebView window on close (`CloseRequested -> destroy()`) while keeping the Rust tray + Axum server alive drops idle RAM to **~15–25 MB** while still opening a crisp native Control Center window on click.
- **Alternatives considered**: Pure `tray-icon` + opening browser only (even lighter, kept as `--tray-only` / fallback mode if WebView2 is absent).

## 7. Older macOS Compatibility (MacBook Pro 2016+)
- **Decision**: Set `MACOSX_DEPLOYMENT_TARGET=11.0` (or `10.15` for headless/CLI server binary) and build `x86_64-apple-darwin` + `aarch64-apple-darwin` via `cargo` on GitHub Actions.
- **Rationale**: Rust binaries have minimal dynamic library dependencies compared to Python 3.12 + PyInstaller frameworks, making Intel Mac 2016 compatibility much easier to achieve.
