# Eclipse Media Server — Standalone Rust Workspace

Phiên bản viết lại hoàn chỉnh bằng Rust hoạt động độc lập tại `f:\EclipseMediaServer-Rust\`, sở hữu đầy đủ giao diện `static/`, `templates/`, cấu hình `.env`, `cloudflared.exe` và cơ sở dữ liệu `EclipseData\.eclipse_system\eclipse.db` / `thumbnails.db` riêng biệt (tách hoàn toàn khỏi bản Python).

## Kiến trúc Workspace (4 Crates)
- [`crates/eclipse-core`](crates/eclipse-core): Nạp `.env` (`ECLIPSE_*` / `LUMINA_*`), SQLite WAL (9 bảng tương thích `eclipse.db`), Path Sandboxing, PBKDF2-HMAC-SHA256 (150.000 vòng), HMAC-SHA256, TOTP RFC 6238, AES-256-GCM + XOR-64K E2EE, `PinRateLimiter`, `TrustedDevice`, bản quyền HWID (`ECLPRO-*`), và `check_for_updates` (`version.json` + SHA-256).
- [`crates/eclipse-media`](crates/eclipse-media): Engine `thumbnails.db` SQLite WAL BLOB store, sinh thumbnail WebP `sm` (360px) / `md` (1280px) bằng crate `image` + fallback `ffmpeg`, xóa EXIF/GPS khi share, streaming HTTP `206 Partial Content` theo chunk 512KB (`ReaderStream`), transcode MP4 qua `ffmpeg`, chuyển đổi `.srt` -> WebVTT, và đóng gói ZIP thư mục.
- [`crates/eclipse-server`](crates/eclipse-server): Máy chủ HTTP `Axum + Tokio` với đầy đủ 63+ routes (`auth_system`, `files`, `media`, `shares`, `/control-center`), Dual-Domain Zero-Trust WAF middleware, quét đồng bộ file nền và dọn dẹp thùng rác/link hết hạn mỗi giờ.
- [`crates/eclipse-desktop`](crates/eclipse-desktop): Bộ điều khiển Desktop Native thay thế `pywebview` bằng System Tray (`tray-icon` + `muda`), khóa đơn tiến trình (`Local\EclipseMediaServerTraySingleton` / `flock`), quản lý đường hầm `cloudflared` / `ngrok`, autostart Registry / LaunchAgent, mở Firewall LAN, và chế độ `--headless`.

## Lệnh kiểm thử & chạy độc lập

```powershell
Set-Location f:\EclipseMediaServer-Rust

# 1. Chạy toàn bộ unit & integration tests (45 tests, -D warnings)
$env:RUSTFLAGS="-D warnings"; cargo test --workspace

# 2. Build bản Release tối ưu dung lượng (LTO + opt-level="z" + strip)
cargo build --release --workspace

# 3. Chạy máy chủ HTTP độc lập (tự dùng ./.env, ./static, ./templates, ./EclipseData)
.\target\release\eclipse-server.exe

# 4. Chạy Desktop Tray App (hoặc --headless / --minimized)
.\target\release\eclipse-desktop.exe
```

## Tùy chọn CLI (`eclipse-desktop` / `eclipse-server`)
- `--port <PORT>`: Cổng HTTP lắng nghe (mặc định đọc từ `SERVER_PORT` trong `.env` hoặc `8000`).
- `--root <PATH>`: Thư mục lưu trữ Media gốc (`ECLIPSE_ROOT`).
- `--env <PATH>`: Đường dẫn tới file cấu hình `.env`.
- `--static-dir <PATH>`: Đường dẫn tới thư mục tĩnh (`static/`).
- `--minimized` (`eclipse-desktop`): Chạy thu nhỏ dưới System Tray, không tự mở Control Center.
- `--headless` (`eclipse-desktop`): Chạy chế độ không giao diện khay hệ thống (dùng cho server/CI).
- `--open-control-center` (`eclipse-desktop`): Tự mở `/control-center` khi khởi động.
- `--no-tunnel` (`eclipse-desktop`): Không tự khởi chạy tiến trình `cloudflared` / `ngrok`.

## CI / CD Đa nền tảng
Workflow [`.github/workflows/rust-release.yml`](.github/workflows/rust-release.yml) tự động test toàn workspace, build release cho `win32-x64`, `darwin-arm64`, và `darwin-amd64` (`MACOSX_DEPLOYMENT_TARGET=11.0`), đóng gói kèm `static/` + `templates/` và xuất file `version.json` kèm mã băm SHA-256 cho cơ chế Auto-Update.
