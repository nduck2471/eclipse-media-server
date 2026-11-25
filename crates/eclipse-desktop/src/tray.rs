use std::path::{Path, PathBuf};

use eclipse_core::config::{APP_NAME, APP_VERSION};
use eclipse_core::updater::check_for_updates;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tracing::{info, warn};
use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::os_integration::{
    is_autostart_enabled, open_folder_in_explorer, open_url_in_browser, set_autostart_enabled,
};

#[derive(Clone)]
pub struct TrayConfig {
    pub port: u16,
    pub root_dir: PathBuf,
    pub static_dir: PathBuf,
    pub exe_path: PathBuf,
}

/// Generates a deterministic dark-obsidian + warm-gold Eclipse RGBA icon buffer (`size x size x 4`).
pub fn generate_fallback_eclipse_rgba(size: u32) -> Vec<u8> {
    let s = size.max(16);
    let mut rgba = vec![0u8; (s * s * 4) as usize];
    let center = (s as f32 - 1.0) * 0.5;
    let r_outer = s as f32 * 0.45;
    let r_corona = s as f32 * 0.36;
    let r_moon = s as f32 * 0.28;
    let flare_cx = center + s as f32 * 0.20;
    let flare_cy = center - s as f32 * 0.20;
    let flare_r = s as f32 * 0.085;

    for y in 0..s {
        for x in 0..s {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = ((y * s + x) * 4) as usize;

            if dist <= r_outer {
                // Dark obsidian background (#09090b)
                let mut px = [9u8, 9u8, 11u8, 255u8];

                if dist <= r_corona && dist > r_moon {
                    // Warm gold corona ring (#d4a359)
                    px = [212, 163, 89, 255];
                } else if dist > r_corona && dist <= r_corona + s as f32 * 0.06 {
                    // Soft amber outer glow (#c25e1a)
                    px = [194, 94, 26, 200];
                }

                let fdx = x as f32 - flare_cx;
                let fdy = y as f32 - flare_cy;
                if (fdx * fdx + fdy * fdy).sqrt() <= flare_r {
                    // Diamond-ring flare (#f5ede0)
                    px = [245, 237, 224, 255];
                }

                rgba[idx..idx + 4].copy_from_slice(&px);
            }
        }
    }

    rgba
}

/// Loads raw RGBA pixels `(rgba_bytes, width, height)` from icon candidates or falls back to procedural icon.
pub fn load_icon_rgba(static_dir: &Path, prefer_app_icon: bool) -> (Vec<u8>, u32, u32) {
    let icon_dir = static_dir.join("icons");
    let candidates = if prefer_app_icon {
        [
            icon_dir.join("eclipse_app.ico"),
            icon_dir.join("eclipse_logo.png"),
            icon_dir.join("eclipse_running.ico"),
        ]
    } else {
        [
            icon_dir.join("eclipse_logo.png"),
            icon_dir.join("eclipse_running.ico"),
            icon_dir.join("eclipse_app.ico"),
        ]
    };

    for path in &candidates {
        if path.is_file() {
            if let Ok(img) = image::open(path) {
                let rgba_img = img.to_rgba8();
                let (w, h) = rgba_img.dimensions();
                if w > 0 && h > 0 {
                    return (rgba_img.into_raw(), w, h);
                }
            }
        }
    }

    let size = 64u32;
    (generate_fallback_eclipse_rgba(size), size, size)
}

/// Loads the tray icon from `eclipse_logo.png` or `eclipse_running.ico`, falling back to generated RGBA.
pub fn load_tray_icon(static_dir: &Path) -> Result<Icon, String> {
    let (rgba, w, h) = load_icon_rgba(static_dir, false);
    Icon::from_rgba(rgba, w, h)
        .map_err(|e| format!("Failed to construct tray icon: {e}"))
}

pub struct TrayMenuHandles {
    pub menu: Menu,
    pub open_web_item: MenuItem,
    pub open_cc_item: MenuItem,
    pub open_root_item: MenuItem,
    pub autostart_item: CheckMenuItem,
    pub check_update_item: MenuItem,
    pub quit_item: MenuItem,
}

pub fn build_tray_menu() -> Result<TrayMenuHandles, String> {
    let menu = Menu::new();
    let header_label = format!("{APP_NAME} v{APP_VERSION}");
    let header_item = MenuItem::new(header_label, false, None);
    let open_web_item = MenuItem::new("Open Web UI (Admin)", true, None);
    let open_cc_item = MenuItem::new("Open Control Center", true, None);
    let open_root_item = MenuItem::new("Open Root Data Folder", true, None);
    let autostart_item =
        CheckMenuItem::new("Auto-start on Login", true, is_autostart_enabled(), None);
    let check_update_item = MenuItem::new("Check for Updates", true, None);
    let quit_item = MenuItem::new("Quit Eclipse", true, None);

    menu.append_items(&[
        &header_item,
        &PredefinedMenuItem::separator(),
        &open_web_item,
        &open_cc_item,
        &open_root_item,
        &PredefinedMenuItem::separator(),
        &autostart_item,
        &check_update_item,
        &PredefinedMenuItem::separator(),
        &quit_item,
    ])
    .map_err(|e| format!("Failed to populate tray menu: {e}"))?;

    Ok(TrayMenuHandles {
        menu,
        open_web_item,
        open_cc_item,
        open_root_item,
        autostart_item,
        check_update_item,
        quit_item,
    })
}

pub fn build_tray_icon(cfg: &TrayConfig, handles: &TrayMenuHandles) -> Result<TrayIcon, String> {
    let icon = load_tray_icon(&cfg.static_dir)?;
    TrayIconBuilder::new()
        .with_menu(Box::new(handles.menu.clone()))
        .with_tooltip(format!("{APP_NAME} v{APP_VERSION} (:{})", cfg.port))
        .with_icon(icon)
        .build()
        .map_err(|e| format!("Unable to initialize native tray icon: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayMenuAction {
    None,
    ShowControlCenter,
    CheckUpdates,
    Quit,
}

pub fn handle_tray_menu_event(
    event_id: &MenuId,
    handles: &TrayMenuHandles,
    port: u16,
    root_dir: &Path,
    exe_path: &Path,
) -> TrayMenuAction {
    if *event_id == *handles.open_web_item.id() {
        let url = format!("http://127.0.0.1:{port}/");
        if let Err(e) = open_url_in_browser(&url) {
            warn!("Failed to open Web UI: {e}");
        }
    } else if *event_id == *handles.open_cc_item.id() {
        return TrayMenuAction::ShowControlCenter;
    } else if *event_id == *handles.open_root_item.id() {
        if let Err(e) = open_folder_in_explorer(root_dir) {
            warn!("Failed to open root folder: {e}");
        }
    } else if *event_id == *handles.autostart_item.id() {
        let checked = handles.autostart_item.is_checked();
        if let Err(e) = set_autostart_enabled(checked, exe_path) {
            warn!("Failed to update auto-start setting: {e}");
            handles.autostart_item.set_checked(!checked);
        } else {
            info!("Auto-start on login set to {checked}");
        }
    } else if *event_id == *handles.check_update_item.id() {
        return TrayMenuAction::CheckUpdates;
    } else if *event_id == *handles.quit_item.id() {
        info!("Quit requested from system tray menu");
        return TrayMenuAction::Quit;
    }
    TrayMenuAction::None
}

/// Triggers a standalone background update check (used if needed outside the controller).
pub fn spawn_standalone_update_check(rt_handle: &Handle) {
    rt_handle.spawn(async {
        let info = check_for_updates(None, None).await;
        if !info.error.is_empty() {
            warn!("Update check error: {}", info.error);
        } else if info.update_available {
            info!(
                "New Eclipse update available: v{} (current v{}) -> {}",
                info.latest_version, info.current_version, info.html_url
            );
            let _ = open_url_in_browser(&info.html_url);
        } else {
            info!("Eclipse Media Server is up to date (v{})", info.current_version);
        }
    });
}

/// Runs a headless lifecycle wait loop listening for `Ctrl+C` or shutdown watch signals.
pub async fn run_headless_loop(
    mut shutdown_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
) {
    if *shutdown_rx.borrow() {
        return;
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Ctrl+C received, shutting down Eclipse Media Server...");
            let _ = shutdown_tx.send(true);
        }
        _ = shutdown_rx.changed() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_fallback_eclipse_rgba() {
        let size = 64u32;
        let rgba = generate_fallback_eclipse_rgba(size);
        assert_eq!(rgba.len(), (size * size * 4) as usize);

        let has_opaque_dark = rgba
            .chunks_exact(4)
            .any(|p| p == [9, 9, 11, 255]);
        let has_gold_corona = rgba
            .chunks_exact(4)
            .any(|p| p == [212, 163, 89, 255]);
        let has_flare = rgba
            .chunks_exact(4)
            .any(|p| p == [245, 237, 224, 255]);

        assert!(has_opaque_dark, "fallback icon should include obsidian core");
        assert!(has_gold_corona, "fallback icon should include gold corona");
        assert!(has_flare, "fallback icon should include diamond-ring flare");

        Icon::from_rgba(rgba, size, size).expect("fallback RGBA must build valid tray Icon");
    }

    #[test]
    fn test_load_tray_icon_missing_dir_uses_fallback() {
        let missing = std::env::temp_dir().join("eclipse_nonexistent_static_dir_xyz");
        let icon = load_tray_icon(&missing);
        assert!(icon.is_ok());
    }
}
