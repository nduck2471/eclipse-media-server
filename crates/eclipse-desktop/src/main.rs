#![cfg_attr(
    all(target_os = "windows", not(debug_assertions), not(test)),
    windows_subsystem = "windows"
)]

pub mod os_integration;
pub mod singleton;
pub mod tray;
pub mod tunnel;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use eclipse_core::config::{AppConfig, APP_NAME, APP_VERSION};
use eclipse_server::{build_router, AppState};
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::os_integration::open_url_in_browser;
use crate::singleton::{acquire_singleton, bring_existing_to_front, SingletonError};
use crate::tray::{run_headless_loop, run_tray_loop, TrayConfig};
use crate::tunnel::TunnelSupervisor;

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
                other => return Err(format!("Unknown CLI argument: {other}")),
            }
        }

        Ok(parsed)
    }
}

fn main() {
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

    let cfg = match AppConfig::load(args.env, args.root, args.port, args.static_dir) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to load Eclipse configuration: {e}");
            std::process::exit(1);
        }
    };

    let port = cfg.server_port;
    let root_dir = cfg.root_dir.clone();
    let static_dir = cfg.static_dir.clone();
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
    let router = build_router(state);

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

    if !args.headless && (!args.minimized || args.open_control_center) {
        let cc_url = format!("http://127.0.0.1:{port}/control-center");
        if let Err(e) = open_url_in_browser(&cc_url) {
            warn!("Could not auto-open Control Center URL ({cc_url}): {e}");
        }
    }

    if args.headless {
        rt.block_on(run_headless_loop(shutdown_rx, shutdown_tx.clone()));
    } else {
        let ctrlc_tx = shutdown_tx.clone();
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = ctrlc_tx.send(true);
            }
        });

        let tray_cfg = TrayConfig {
            port,
            root_dir,
            static_dir,
            exe_path,
        };
        if let Err(e) = run_tray_loop(tray_cfg, shutdown_tx.clone(), shutdown_rx, rt.handle().clone()) {
            error!("Tray loop exited with error: {e}");
        }
    }

    let _ = shutdown_tx.send(true);
    rt.block_on(async {
        tunnel.stop().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), server_handle).await;
    });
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

        assert!(DesktopArgs::parse_from(["--port"]).is_err());
        assert!(DesktopArgs::parse_from(["--port", "notanumber"]).is_err());
        assert!(DesktopArgs::parse_from(["--unknown-flag"]).is_err());
    }
}
