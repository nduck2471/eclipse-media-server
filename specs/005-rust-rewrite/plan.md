# Implementation Plan: Eclipse Media Server — Full Rust Rewrite

**Branch**: `005-rust-rewrite` | **Date**: 2026-11-25 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/005-rust-rewrite/spec.md`

## Summary

Rewrite the entire **Eclipse Media Server** backend (`FastAPI + Uvicorn + SQLite + PyInstaller`) and desktop controller (`eclipse_tray.pyw`) into a native **Rust** workspace (`Axum + Tokio + rusqlite + Tauri v2 / Native Tray`) while reusing 100% of the existing offline-first frontend (`static/index.html`, `templates/share_studio.html`, `templates/control_center.html`) and preserving drop-in compatibility with existing `eclipse.db`, `.env`, and all 63 HTTP endpoints.

## Technical Context

**Language/Version**: Rust 1.80+ (2021 edition)  
**Primary Dependencies**: `tokio`, `axum`, `tower-http`, `rusqlite` (`bundled`), `rust-embed`, `serde`/`serde_json`, `image`, `webp`, `kamadak-exif`, `rayon`, `aes-gcm`, `sha2`, `totp-rs`, `tauri` v2 / `tray-icon`  
**Storage**: SQLite 3 (WAL mode, `PRAGMA foreign_keys = ON`) + local filesystem (`ECLIPSE_ROOT` & `.eclipse_system`)  
**Testing**: `cargo test --workspace` (unit + `axum::test` / `tower::ServiceExt` integration tests)  
**Target Platform**: Windows 10/11 (`x86_64-pc-windows-msvc`), macOS 11+ (`aarch64-apple-darwin` & `x86_64-apple-darwin`, with headless binary targeting macOS 10.15+)  
**Project Type**: Multi-crate Rust Workspace (Web Server + Desktop App + Optional Headless CLI)  
**Performance Goals**: Cold start `< 100 ms`; idle background RAM `<= 35 MB` (tray + server, WebView destroyed on hide); multi-core parallel WebP thumbnailing via `rayon`; zero-GIL HTTP Range 206 streaming  
**Constraints**: 100% offline-first (zero CDN), zero data-loss compatibility with Python `v1.0.0` `eclipse.db` and `.env`, strict `ECLIPSE_ROOT` path sandboxing  
**Scale/Scope**: 9 SQLite tables, 63 HTTP routes across 4 router modules, 22 Desktop Control Center bridge commands, 8-language UI

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design.*

- **I. Offline-First & Zero-CDN Architecture**: PASS — Frontend assets (`static/`, `templates/`, `vendor/`, `fonts/`) are embedded directly into the Rust binary via `rust-embed`.
- **II. Mandatory Bilingual Internationalization (i18n)**: PASS — Existing `static/i18n.js` and 8-language Control Center strings preserved; Rust tray menus localize dynamically from `APP_LANG`.
- **III. Strict Path Sandboxing & Access Boundaries**: PASS — Canonical path validator in `eclipse-core` rejects `..`, symlink escapes, and direct `.eclipse_system` access with `403 Forbidden`.
- **IV. Non-Blocking Server Concurrency & Media Performance**: PASS — `Tokio` async I/O + `spawn_blocking` / `rayon` for CPU-bound thumbnailing; Desktop Tray runs on OS event loop without blocking HTTP server.
- **V–IX. UI, Typography, Smart Liquid Glass & Design Governance**: PASS — Existing Solar Studio Pro frontend (`static/index.html`, `templates/share_studio.html`, `templates/control_center.html`) reused unchanged.
- **Technology Stack Standards (Amendment Required)**: VIOLATION FLAGGED & JUSTIFIED BELOW — Constitution v1.3.0 lists Python 3.10+/FastAPI/tkinter. Transitioning to Rust/Axum/Tauri requires a MINOR/MAJOR Constitution amendment (`2.0.0`) upon implementation kickoff.

## Project Structure

### Documentation (this feature)

```text
specs/005-rust-rewrite/
├── spec.md              # Feature scope & success criteria
├── plan.md              # This file (/speckit-plan output)
├── research.md          # Phase 0: Crate choices, HEIC & WebView2 memory strategy
├── data-model.md        # Phase 1: 9 SQLite tables & Rust domain structs
├── quickstart.md        # Phase 1: Build & parity validation guide
└── contracts/           # Phase 1: API & Desktop IPC contracts
    ├── http-api.md      # All 63 HTTP routes
    └── desktop-bridge.md # Control Center IPC commands & events
```

### Source Code (proposed parallel Rust workspace — keeps Python v1.0.0 intact until parity complete)

```text
Cargo.toml                       # Workspace root
crates/
├── eclipse-core/                # Shared config (.env), SQLite (rusqlite), path sandbox, crypto/E2EE, license
│   └── src/
│       ├── config.rs
│       ├── db.rs
│       ├── security.rs          # WAF, rate-limiter, IP bans, TOTP 2FA, E2EE, EXIF strip
│       └── models/
├── eclipse-media/               # Thumbnails (WebP sm/md + rayon), EXIF, HEIC bridge, FFmpeg transcode/Range 206
│   └── src/
│       ├── thumb.rs
│       ├── heic.rs
│       └── stream.rs
├── eclipse-server/              # Axum HTTP server + rust-embed static/templates (63 routes)
│   └── src/
│       ├── main.rs              # Optional --headless / CLI server binary
│       └── routes/
│           ├── auth_system.rs
│           ├── files.rs         # FS ops, 10MB resumable chunk upload, trash, tags, search
│           ├── media.rs
│           └── shares.rs        # Share Studio + public tags + E2EE raw + zip
└── eclipse-desktop/             # Tauri v2 + native tray + tunnel manager + auto-updater
    └── src/
        ├── main.rs              # Single-instance lock, tray (Solar/Lunar icons), destroy-on-hide WebView
        ├── tunnel.rs            # cloudflared / ngrok / custom DDNS
        ├── updater.rs           # version.json + SHA-256 verification + self-replace
        └── os_win_mac.rs        # Firewall, autostart, desktop shortcut, High-DPI
```

**Structure Decision**: Multi-crate Cargo workspace (`eclipse-core`, `eclipse-media`, `eclipse-server`, `eclipse-desktop`) cleanly eliminates the monolithic coupling of `eclipse_tray.pyw` while allowing `eclipse-server` to compile standalone as a ultra-lightweight `--headless` binary (even for older macOS 10.15+ / Linux / NAS).

## Phased Execution Roadmap

1. **Stage 1 — Foundation & Auth Parity (`eclipse-core` + `eclipse-server` skeleton)**:
   - `.env` + `eclipse.db` (9 tables WAL), path sandbox, WAF/IP-ban, login/2FA/trusted devices, embedded `static/` & `templates/`, `cargo test` suite.
2. **Stage 2 — File Engine & Tag System**:
   - `fs/list`, `recent`, `tree`, `mkdir`, `rename`, `move`, `delete`, Trash + Restore, 10MB resumable chunk upload, Tags CRUD + batch 800-chunk queries + Search.
3. **Stage 3 — Media Pipeline & Public Share Studio**:
   - Parallel WebP (`sm`/`md`) thumbnails, HEIC (`WIC`/`ImageIO`/`ffmpeg`), HTTP Range 206 + FFmpeg transcode, all 9 Share Studio routes (including `#Tag` display/filter, PIN rate-limit, E2EE AES-256-GCM & EXIF strip, streaming ZIP).
4. **Stage 4 — Desktop Shell, Tray & Auto-Updater (`eclipse-desktop`)**:
   - Single-instance mutex, Solar/Lunar system tray, Tauri Control Center (`destroy()` on close to keep idle RAM `<= 35 MB`), `cloudflared`/`ngrok` orchestration, `version.json` SHA-256 auto-updater.
5. **Stage 5 — Parity QA, Dual-OS CI & Cutover**:
   - Run full `cargo test` + Playwright/browser E2E against `static/index.html` & `share_studio.html`, benchmark RAM/startup, configure GitHub Actions (`win32-x64`, `darwin-arm64`, `darwin-amd64`), and cut over release tag.

## Complexity Tracking

| Violation | Why Needed | Simpler Alternative Rejected Because |
| :--- | :--- | :--- |
| Amending Constitution Stack (Python/FastAPI/tkinter → Rust/Axum/Tauri) | Achieve `<= 35 MB` idle RAM, `< 100 ms` cold start, `<= 15 MB` binary, zero-GIL streaming, and clean old-macOS support | Keeping Python + PyInstaller + PyWebView hits ~108–225 MB baseline RAM and ~41 MB bundle size; partial Cython/PyO3 leaves Python runtime + `.NET CLR` overhead intact |
