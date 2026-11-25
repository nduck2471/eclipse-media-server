# Desktop Control Center Bridge Contract (Tauri IPC / Native Tray)

Replaces `ControlCenterBridge` in `eclipse_tray.pyw` with Tauri `#[tauri::command]` handlers (and `templates/control_center.html` bridge adapter supporting both `window.__TAURI__` and fallback HTTP/SSE).

## Commands
- `get_state() -> FullStateDto` (server status, URLs, disk usage, version, update state, env_config, 8-lang, theme, pro license)
- `start_server()`, `stop_server()`, `restart_server()`
- `open_local_web()`, `open_public_web()`, `copy_public_url(url)`
- `open_data_folder()`, `browse_folder() -> String`
- `open_firewall()`, `create_desktop_shortcut()`
- `toggle_readonly(val)`, `toggle_autostart(val)`
- `set_language(lang)`, `set_theme(theme)`
- `save_settings(payload)`, `activate_license(key)`, `clear_logs()`
- `minimize_window()`, `hide_to_tray()` (destroys WebView window to free ~118 MB RAM while keeping Rust tray + Axum alive), `quit_app()`
- `check_update()`, `install_update()` (verifies `version.json` + SHA-256 and replaces binary / launches installer)

## Events (Rust → Control Center UI)
- `state` (full state snapshot)
- `logs` (batched telemetry lines array)
- `toast` (`message`, `level`)
- `open_settings` (`first_run`)
- `update_progress` (`progress`, `text`)
