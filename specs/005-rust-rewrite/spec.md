# Feature Specification: Eclipse Media Server — Full Rust Rewrite

**Feature Branch**: `005-rust-rewrite`
**Created**: 2026-11-25
**Status**: Planned
**Input**: `/speckit-plan lên lộ trình viết lại toàn bộ phần mềm bằng rust`

## Overview & Goals
Rewrite the entire backend and desktop host of **Eclipse Media Server** from Python (`FastAPI + Uvicorn + PyInstaller + PyWebView`) to **Rust** (`Axum + Tokio + SQLite + Tauri v2 / Native Tray`) while preserving **100% API, database, security, and UI parity** with the current `v1.0.0` release.

### Measurable Success Criteria
- **SC-001 (Idle RAM)**: Background server + tunnel + tray consumes **<= 35 MB RAM** when Control Center window is closed/hidden (down from ~225 MB), and **< 150 MB** when Control Center WebView is open.
- **SC-002 (Cold Start & Binary Size)**: Cold startup to HTTP ready in **< 100 ms**; single installer/binary size **<= 15 MB** (excluding optional external `cloudflared` / `ffmpeg`).
- **SC-003 (100% Compatibility)**: Existing `eclipse.db` SQLite databases, `.env` configs, `ECLIPSE_ROOT` data, `.eclipse_system` thumbnail caches, and all 63 HTTP routes work drop-in with zero data migration loss.
- **SC-004 (Cross-Platform)**: Native builds on Windows (`x86_64`), macOS Apple Silicon (`arm64`), and macOS Intel (`amd64`, targeting macOS 11+ / 10.15+ compatibility).
- **SC-005 (Frontend Preservation)**: `static/index.html`, `templates/share_studio.html`, and `templates/control_center.html` run unchanged (zero CDN, offline-first, 8-language i18n, Solar Studio Pro design).
