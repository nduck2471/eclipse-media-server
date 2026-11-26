#![cfg_attr(
    all(target_os = "windows", not(debug_assertions), not(test)),
    windows_subsystem = "windows"
)]

pub mod os_integration;
pub mod singleton;
pub mod tray;
pub mod tunnel;
pub mod webview_app;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use eclipse_core::config::{AppConfig, APP_NAME, APP_VERSION};
use eclipse_server::{build_router, AppState};
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::singleton::{acquire_singleton, bring_existing_to_front, SingletonError};
use crate::tray::run_headless_loop;
use crate::tunnel::TunnelSupervisor;
use crate::webview_app::run_desktop_app;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PickKind {
    #[default]
    Folder,
    JsonFile,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PickHelperArgs {
    pub kind: PickKind,
    pub enabled: bool,
    pub init_dir: Option<PathBuf>,
    pub out_file: Option<PathBuf>,
}

pub type PickFolderArgs = PickHelperArgs;

impl PickHelperArgs {
    pub fn parse_from<I, S>(iter: I) -> Option<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut parsed = Self::default();
        let mut args = iter.into_iter().map(Into::into);
        while let Some(arg) = args.next() {
            if let Some(val) = arg
                .strip_prefix("--pick-folder-init=")
                .or_else(|| arg.strip_prefix("--pick-file-init="))
            {
                if !val.is_empty() {
                    parsed.init_dir = Some(PathBuf::from(val));
                }
                continue;
            }
            if let Some(val) = arg
                .strip_prefix("--pick-folder-out=")
                .or_else(|| arg.strip_prefix("--pick-file-out="))
            {
                if !val.is_empty() {
                    parsed.out_file = Some(PathBuf::from(val));
                }
                continue;
            }
            match arg.as_str() {
                "--pick-folder" => {
                    parsed.kind = PickKind::Folder;
                    parsed.enabled = true;
                }
                "--pick-file" => {
                    parsed.kind = PickKind::JsonFile;
                    parsed.enabled = true;
                }
                "--pick-folder-init" | "--pick-file-init" => {
                    if let Some(val) = args.next() {
                        if !val.is_empty() {
                            parsed.init_dir = Some(PathBuf::from(val));
                        }
                    }
                }
                "--pick-folder-out" | "--pick-file-out" => {
                    if let Some(val) = args.next() {
                        if !val.is_empty() {
                            parsed.out_file = Some(PathBuf::from(val));
                        }
                    }
                }
                _ => {}
            }
        }

        if parsed.enabled {
            Some(parsed)
        } else {
            None
        }
    }
}

fn try_handle_pick_folder_helper_mode() {
    let Some(pick_args) = PickHelperArgs::parse_from(std::env::args().skip(1)) else {
        return;
    };

    let mut dialog = rfd::FileDialog::new();
    if let Some(dir) = pick_args.init_dir.as_deref().filter(|d| d.exists()) {
        dialog = dialog.set_directory(dir);
    }

    let picked = match pick_args.kind {
        PickKind::Folder => dialog
            .set_title("Chọn thư mục lưu trữ Media (Eclipse Media Server)")
            .pick_folder(),
        PickKind::JsonFile => dialog
            .set_title("Chọn file Firebase Service Account (.json)")
            .add_filter("Firebase Service Account JSON", &["json"])
            .pick_file(),
    };

    let chosen = picked
        .map(|p| {
            eclipse_core::config::clean_windows_path(p)
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_default();

    if let Some(out_file) = pick_args.out_file {
        let _ = std::fs::write(out_file, chosen.as_bytes());
    } else if !chosen.is_empty() {
        println!("{chosen}");
    }

    std::process::exit(0);
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopArgs {
    pub port: Option<u16>,
    pub root: Option<PathBuf>,
    pub env: Option<PathBuf>,
    pub static_dir: Option<PathBuf>,
    pub minimized: bool,
    pub headless: bool,
    pub open_control_center: bool,
    pub no_tunnel: bool,
    pub warnings: Vec<String>,
}

impl DesktopArgs {
    pub fn from_env() -> Result<Self, String> {
        Self::parse_from(std::env::args().skip(1))
    }

    pub fn parse_from<I, S>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut parsed = Self::default();
        let mut args = iter.into_iter().map(Into::into);

        while let Some(arg) = args.next() {
            if let Some(val) = arg.strip_prefix("--port=") {
                parsed.port = Some(
                    val.parse::<u16>()
                        .map_err(|_| format!("Invalid --port value: {val}"))?,
                );
                continue;
            }
            if let Some(val) = arg.strip_prefix("--root=") {
                parsed.root = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = arg.strip_prefix("--env=") {
                parsed.env = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = arg.strip_prefix("--static-dir=") {
                parsed.static_dir = Some(PathBuf::from(val));
                continue;
            }

            match arg.as_str() {
                "--port" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "Missing value for --port".to_string())?;
                    parsed.port = Some(
                        val.parse::<u16>()
                            .map_err(|_| format!("Invalid --port value: {val}"))?,
                    );
                }
                "--root" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "Missing value for --root".to_string())?;
                    parsed.root = Some(PathBuf::from(val));
                }
                "--env" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "Missing value for --env".to_string())?;
                    parsed.env = Some(PathBuf::from(val));
                }
                "--static-dir" => {
                    let val = args
                        .next()
                        .ok_or_else(|| "Missing value for --static-dir".to_string())?;
                    parsed.static_dir = Some(PathBuf::from(val));
                }
                "--minimized" => parsed.minimized = true,
                "--headless" => parsed.headless = true,
                "--open-control-center" => parsed.open_control_center = true,
                "--no-tunnel" => parsed.no_tunnel = true,
                other => {
                    parsed
                        .warnings
                        .push(format!("Ignoring unknown CLI argument: {other}"));
                }
            }
        }

        Ok(parsed)
    }
}

#[cfg(target_os = "windows")]
fn enable_dpi_awareness() {
    #[link(name = "user32")]
    extern "system" {
        fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    }
    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize);
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    enable_dpi_awareness();

    try_handle_pick_folder_helper_mode();

    let args = match DesktopArgs::from_env() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let _singleton_guard = match acquire_singleton() {
        Ok(guard) => Some(guard),
        Err(SingletonError::AlreadyRunning) => {
            bring_existing_to_front();
            return;
        }
        Err(e) => {
            eprintln!("Warning: could not acquire singleton lock ({e}), continuing");
            None
        }
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    for warning in &args.warnings {
        tracing::warn!("{warning}");
    }

    let cfg = match AppConfig::load(args.env, args.root, args.port, args.static_dir) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to load Eclipse configuration: {e}");
            std::process::exit(1);
        }
    };

    let port = cfg.server_port;
    let root_dir = cfg.root_dir.clone();
    let env_file = cfg.env_file.clone();
    let app_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("eclipse-desktop"));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to initialize Tokio runtime");

    let state = match AppState::from_config(cfg) {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to initialize Eclipse SQLite DB: {e}");
            std::process::exit(1);
        }
    };
    let db_pool = state.db.clone();

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match rt.block_on(tokio::net::TcpListener::bind(bind_addr)) {
        Ok(l) => l,
        Err(e) => {
            error!("Failed to bind server on {bind_addr}: {e}");
            std::process::exit(1);
        }
    };

    info!(
        "{APP_NAME} v{APP_VERSION} listening on http://127.0.0.1:{port} (root: {})",
        root_dir.display()
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if args.headless {
        let router = build_router(state);
        let mut server_shutdown_rx = shutdown_rx.clone();
        let server_handle = rt.spawn(async move {
            let result = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*server_shutdown_rx.borrow() {
                    if server_shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;

            if let Err(e) = result {
                error!("Axum server stopped with error: {e}");
            }
        });

        let mut tunnel = TunnelSupervisor::new();
        if !args.no_tunnel {
            let db_arc: Arc<_> = db_pool;
            rt.block_on(tunnel.start(&app_dir, &env_file, port, db_arc));
        }

        rt.block_on(run_headless_loop(shutdown_rx, shutdown_tx.clone()));

        let _ = shutdown_tx.send(true);
        rt.block_on(async {
            tunnel.stop().await;
            let _ = tokio::time::timeout(Duration::from_secs(3), server_handle).await;
        });
    } else {
        let open_window_on_start = !args.minimized || args.open_control_center;
        if let Err(e) = run_desktop_app(
            state,
            listener,
            app_dir,
            exe_path,
            args.no_tunnel,
            open_window_on_start,
            shutdown_tx.clone(),
            shutdown_rx,
            rt.handle().clone(),
        ) {
            error!("Desktop app loop exited with error: {e}");
        }
    }

    info!("Eclipse Media Server shut down cleanly.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_desktop_args_defaults_and_flags() {
        let empty = DesktopArgs::parse_from::<[&str; 0], &str>([]).unwrap();
        assert_eq!(empty, DesktopArgs::default());

        let args = DesktopArgs::parse_from([
            "--port",
            "8443",
            "--root",
            "/tmp/media",
            "--env",
            "/tmp/.env",
            "--static-dir",
            "/tmp/static",
            "--minimized",
            "--headless",
            "--open-control-center",
            "--no-tunnel",
        ])
        .unwrap();

        assert_eq!(args.port, Some(8443));
        assert_eq!(args.root, Some(PathBuf::from("/tmp/media")));
        assert_eq!(args.env, Some(PathBuf::from("/tmp/.env")));
        assert_eq!(args.static_dir, Some(PathBuf::from("/tmp/static")));
        assert!(args.minimized);
        assert!(args.headless);
        assert!(args.open_control_center);
        assert!(args.no_tunnel);
    }

    #[test]
    fn test_desktop_args_equals_syntax_and_errors() {
        let args = DesktopArgs::parse_from(["--port=9090", "--root=/data"]).unwrap();
        assert_eq!(args.port, Some(9090));
        assert_eq!(args.root, Some(PathBuf::from("/data")));
        assert!(args.warnings.is_empty());

        let unknown = DesktopArgs::parse_from(["--unknown-flag", "--port=9090"]).unwrap();
        assert_eq!(unknown.port, Some(9090));
        assert_eq!(unknown.warnings.len(), 1);
        assert!(unknown.warnings[0].contains("--unknown-flag"));

        assert!(DesktopArgs::parse_from(["--port"]).is_err());
        assert!(DesktopArgs::parse_from(["--port", "notanumber"]).is_err());
    }

    #[test]
    fn test_pick_folder_args_parser() {
        assert!(PickFolderArgs::parse_from::<[&str; 0], &str>([]).is_none());
        assert!(PickFolderArgs::parse_from(["--minimized", "--port", "8080"]).is_none());

        let parsed = PickFolderArgs::parse_from([
            "--pick-folder",
            "--pick-folder-init",
            r"D:\Media",
            "--pick-folder-out",
            r"C:\Temp\out.txt",
        ])
        .expect("should parse --pick-folder mode");
        assert!(parsed.enabled);
        assert_eq!(parsed.init_dir, Some(PathBuf::from(r"D:\Media")));
        assert_eq!(parsed.out_file, Some(PathBuf::from(r"C:\Temp\out.txt")));

        let parsed_eq = PickFolderArgs::parse_from([
            "--pick-folder",
            "--pick-folder-init=/data",
            "--pick-folder-out=/tmp/pick.txt",
        ])
        .expect("should parse --pick-folder equals syntax");
        assert_eq!(parsed_eq.kind, PickKind::Folder);
        assert!(parsed_eq.enabled);
        assert_eq!(parsed_eq.init_dir, Some(PathBuf::from("/data")));
        assert_eq!(parsed_eq.out_file, Some(PathBuf::from("/tmp/pick.txt")));

        let parsed_file = PickHelperArgs::parse_from([
            "--pick-file",
            "--pick-file-init=C:\\Users\\Downloads",
            "--pick-file-out=C:\\Temp\\sa.txt",
        ])
        .expect("should parse --pick-file mode");
        assert_eq!(parsed_file.kind, PickKind::JsonFile);
        assert!(parsed_file.enabled);
        assert_eq!(
            parsed_file.init_dir,
            Some(PathBuf::from("C:\\Users\\Downloads"))
        );
        assert_eq!(parsed_file.out_file, Some(PathBuf::from("C:\\Temp\\sa.txt")));
    }
}
