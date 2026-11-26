<div align="center">
  <img src="static/logo.png" width="96" height="96" alt="Eclipse Media Server Logo" />
  <h1>Eclipse Media Server v1.0.0 — Rust Edition</h1>
  <p><strong>Máy chủ đám mây cá nhân &amp; streaming Zero-Trust viết hoàn toàn bằng Rust — siêu nhẹ (~4.4–13 MB RAM ở chế độ nghỉ), khởi động tức thì, bảo mật đa lớp.</strong></p>
  <p><em>High-performance, private, zero-trust media server powered by pure Rust (~4.4–13 MB idle RAM across tray &amp; HTTP server), featuring native desktop integration, WebP thumbnail acceleration, and automated Cloudflare tunneling.</em></p>

  <p>
    <a href="https://github.com/nduck2471/eclipse-media-server-releases/releases/latest"><img src="https://img.shields.io/badge/release-v1.0.0-blue.svg?style=flat-square" alt="Latest Release" /></a>
    <img src="https://img.shields.io/badge/rust-workspace%20(4%20crates)-orange.svg?style=flat-square" alt="Rust Workspace" />
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS-3b82f6.svg?style=flat-square" alt="Supported Platforms" />
    <img src="https://img.shields.io/badge/architecture-x64%20%7C%20Apple%20Silicon-f59e0b.svg?style=flat-square" alt="Architecture" />
    <img src="https://img.shields.io/badge/license-MIT-10b981.svg?style=flat-square" alt="License" />
  </p>
</div>

---

## Tải bản cài đặt chính thức / Pre-built Downloads

Tải trực tiếp bộ cài **Windows (`Setup.exe`)** và **macOS (`.dmg` cho Apple Silicon `arm64` & Intel `x86_64`)** tại trang Releases chính thức:

- [**Eclipse Media Server Releases (Latest)**](https://github.com/nduck2471/eclipse-media-server-releases/releases/latest)

Ứng dụng hỗ trợ **In-App Auto-Update** tự động kiểm tra `version.json`, xác thực checksum **SHA-256** và nâng cấp ngầm mượt mà (tự dọn các file runtime cũ nếu nâng cấp từ bản đóng gói trước đó, giữ nguyên `.env` và thư viện `EclipseData/`).

---

## Điểm nổi bật / Key Highlights

- **Siêu nhẹ & Native (`~4.4–13 MB` Idle RAM)**: Viết bằng Rust (`Axum + Tokio + rusqlite + tao/tray-icon/wry`), biên dịch mã máy tối ưu dung lượng (`opt-level = "z"`, LTO, strip).
- **Kiến trúc 4 Crates, 63+ HTTP Routes**: Đầy đủ API xác thực (`auth_system`), quản lý file (`files`), xử lý đa phương tiện (`media`), chia sẻ công khai (`shares`), và bảng điều khiển `/control-center`.
- **Dual-Domain Zero-Trust WAF**: Tách biệt hoàn toàn miền quản trị (LAN / Private Tunnel) và miền chia sẻ ẩn danh (`PUBLIC_SHARE_DOMAIN` / Anonymous Quick Tunnel); tích hợp giới hạn tốc độ, chặn IP brute-force tự động, Geo-fencing, PBKDF2-HMAC-SHA256, TOTP 2FA và AES-256-GCM E2EE.
- **Cổng Share Cố Định Firebase (1-Click Zero-CLI)**: Tùy chọn gắn 1 Project Firebase miễn phí (nên tạo bằng Gmail phụ) qua file Service Account `.json` ngay trong Cài đặt Desktop Control Center — app tự động xuất bản trang chuyển hướng ẩn danh `https://<project_id>.web.app/s/<token>` và đồng bộ liên tục mỗi khi `trycloudflare.com` đổi URL khi khởi động lại.
- **Engine Media tốc độ cao**: Streaming `HTTP 206 Partial Content` theo chunk 512 KB, sinh thumbnail WebP 2 tầng (`sm` 360px / `md` 1280px) lưu trong `thumbnails.db`, xóa metadata EXIF/GPS khi chia sẻ, chuyển đổi `.srt` → WebVTT, transcode MP4 qua `ffmpeg` và tải thư mục dạng ZIP.
- **Desktop Tray Native**: Khay hệ thống Win32 / macOS (`EclipseMediaServer`), khóa đơn tiến trình, điều khiển `cloudflared` / `ngrok`, autostart hệ thống, mở Firewall LAN và chế độ `--headless`.

---

## Kiến trúc Workspace / Workspace Layout

```text
EclipseMediaServer-Rust/
├── crates/
│   ├── eclipse-core/      # Cấu hình .env, SQLite WAL (eclipse.db), Path Sandboxing, PBKDF2/HMAC/TOTP/E2EE, Updater
│   ├── eclipse-media/     # Engine thumbnails.db (WebP sm/md), EXIF strip, HTTP 206 stream, ffmpeg, SRT->VTT, ZIP
│   ├── eclipse-server/    # Axum + Tokio HTTP server (63+ routes), Dual-Domain Zero-Trust WAF, background tasks
│   └── eclipse-desktop/   # Native System Tray, Control Center, Tunnel manager (cloudflared/ngrok), --headless
├── static/                # Web Control Center, Media SPA, PWA manifest/sw.js, offline CSS/fonts/icons
├── templates/             # control_center.html, share_studio.html & firebase_gateway/ (s.html, 404.html)
├── installer.iss          # Inno Setup 6 script cho Windows Setup .exe (auto-relaunch & nâng cấp sạch)
├── .github/workflows/
│   └── release.yml        # CI/CD build & release Windows x64 + macOS arm64/amd64 + version.json SHA-256
├── Cargo.toml             # Workspace manifest (4 crates)
└── .env.example           # Mẫu cấu hình môi trường
```

---

## Build từ mã nguồn / Build from Source

### Yêu cầu / Prerequisites
- [Rust toolchain](https://rustup.rs/) (`stable`)
- `ffmpeg` (tùy chọn tại runtime để transcode video / fallback thumbnail video)
- `cloudflared` (tùy chọn để mở Cloudflare Quick Tunnel)
- [Inno Setup 6](https://jrsoftware.org/isinfo.php) (chỉ cần trên Windows nếu muốn đóng gói file `Setup.exe`)

### Chạy kiểm thử & biên dịch / Test & Build

```bash
# 1. Clone repository
git clone https://github.com/nduck2471/eclipse-media-server.git
cd eclipse-media-server

# 2. Chạy toàn bộ unit & integration tests
cargo test --workspace

# 3. Build bản Release tối ưu dung lượng (LTO + opt-level="z" + strip)
cargo build --release --workspace
```

> [!TIP]
> Trên PowerShell (Windows), có thể bật kiểm tra nghiêm ngặt cảnh báo biên dịch:
> ```powershell
> $env:RUSTFLAGS="-D warnings"
> cargo test --workspace
> cargo build --release --workspace
> ```

### Chạy trực tiếp / Run Locally

```powershell
# Chạy máy chủ HTTP độc lập (sử dụng ./.env, ./static, ./templates, ./EclipseData)
.\target\release\eclipse-server.exe

# Hoặc chạy ứng dụng Desktop System Tray (hỗ trợ --minimized, --headless, --no-tunnel, --open-control-center)
.\target\release\eclipse-desktop.exe
```

**Tùy chọn CLI phổ biến (`eclipse-desktop` / `eclipse-server`):**
- `--port <PORT>`: Cổng HTTP lắng nghe (mặc định theo `SERVER_PORT` trong `.env` hoặc `8000`).
- `--root <PATH>`: Thư mục lưu trữ Media gốc (`ECLIPSE_ROOT`).
- `--env <PATH>`: Đường dẫn tới file cấu hình `.env`.
- `--static-dir <PATH>`: Đường dẫn tới thư mục tĩnh (`static/`).
- `--minimized` / `--headless` / `--open-control-center` / `--no-tunnel` (trên `eclipse-desktop`).

---

## Giấy phép / License

Phân phối theo giấy phép [MIT License](LICENSE).
