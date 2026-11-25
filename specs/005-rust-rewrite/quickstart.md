# Quickstart & Parity Validation Guide: Eclipse Rust Rewrite

## Prerequisites
- Rust toolchain (`rustup`, `cargo` 1.80+)
- Windows: MSVC Build Tools + WebView2 Runtime + Inno Setup 6 (`ISCC.exe`)
- macOS: Xcode Command Line Tools (`aarch64-apple-darwin` & `x86_64-apple-darwin` targets)
- Optional external binaries: `cloudflared`, `ffmpeg`

## Validation Scenarios (End-to-End Parity)
1. **Build & Unit Tests**:
   ```bash
   cargo test --workspace
   ```
   Expected: All unit & integration tests (path sandbox, WAF, chunk upload, SQLite `file_tags`, Range 206, E2EE, updater SHA-256) pass.
2. **Drop-In Data Compatibility**:
   - Point `ECLIPSE_ROOT` and `eclipse.db` to an existing Python `v1.0.0` data directory.
   - Start Rust server (`cargo run -p eclipse-server` or Tauri desktop app).
   - Verify existing admin login, 2FA, tags, shares, and thumbnails load identically.
3. **Share Tags Parity**:
   - Open `/s/{token}` in browser → verify `#Tag` pills render on grid cards, list rows, lightbox `#lbTags`, and tag filter bar works.
4. **Memory & Startup Benchmark**:
   - Close Control Center window to System Tray while server + `cloudflared` are running.
   - Measure RSS / Private Working Set → verify total background RAM `<= 35 MB` (excluding OS-shared WebView2 which is destroyed on hide).
5. **Dual-OS Packaging**:
   - Build Windows `Setup.exe` (`cargo tauri build` / Inno Setup) and macOS `.dmg` (`arm64` + `amd64`).
