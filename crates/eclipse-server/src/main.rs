use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use eclipse_core::config::{AppConfig, APP_NAME, APP_VERSION};
use eclipse_core::db::{cleanup_expired_trash, run_full_sync};
use eclipse_server::{build_router, AppState};
use tracing_subscriber::EnvFilter;

fn parse_cli_args() -> (Option<u16>, Option<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
    let mut port = None;
    let mut root = None;
    let mut env_path = None;
    let mut static_dir = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                if let Some(v) = args.next() {
                    port = v.parse::<u16>().ok();
                }
            }
            "--root" => {
                if let Some(v) = args.next() {
                    root = Some(PathBuf::from(v));
                }
            }
            "--env" => {
                if let Some(v) = args.next() {
                    env_path = Some(PathBuf::from(v));
                }
            }
            "--static-dir" => {
                if let Some(v) = args.next() {
                    static_dir = Some(PathBuf::from(v));
                }
            }
            _ => {}
        }
    }
    (port, root, env_path, static_dir)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let (port_ov, root_ov, env_ov, static_ov) = parse_cli_args();
    let cfg = AppConfig::load(env_ov, root_ov, port_ov, static_ov)
        .expect("Failed to load Eclipse configuration");

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], cfg.server_port));
    println!(
        "{} v{} (Rust/Axum)\n  Root   : {}\n  DB     : {}\n  Static : {}\n  Listen : http://{}",
        APP_NAME,
        APP_VERSION,
        cfg.root_dir.display(),
        cfg.db_path.display(),
        cfg.static_dir.display(),
        bind_addr
    );

    let state = AppState::from_config(cfg).expect("Failed to initialize Eclipse SQLite DB");
    state.push_log(&format!("🚀 Khởi động {APP_NAME} v{APP_VERSION} (Rust/Axum)"));

    // Startup background full sync
    {
        let sync_state = state.clone();
        tokio::spawn(async move {
            if sync_state
                .sync_running
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                let root = sync_state
                    .config
                    .read()
                    .map(|c| c.root_dir.clone())
                    .unwrap_or_default();
                let db = sync_state.db.clone();
                let flag = sync_state.sync_running.clone();
                let idx_state = sync_state.name_index.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let r = db.with_conn(|conn| {
                        let stats = run_full_sync(conn, &root)?;
                        if let Ok(mut idx) = idx_state.write() {
                            let _ = idx.rebuild_from_db(conn);
                        }
                        Ok(stats)
                    });
                    flag.store(false, Ordering::SeqCst);
                    r
                })
                .await;
                if let Ok(Ok(stats)) = res {
                    sync_state.push_log(&format!(
                        "🔄 Đồng bộ khởi động: +{} / -{} mục",
                        stats.upserted, stats.deleted
                    ));
                }
            }
        });
    }

    // Hourly maintenance task (expired trash, shares, IP bans, stale chunk parts)
    {
        let maint_state = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(3600));
            loop {
                ticker.tick().await;
                let (trash_dir, chunks_dir) = maint_state
                    .config
                    .read()
                    .map(|c| (c.trash_dir.clone(), c.chunks_dir.clone()))
                    .unwrap_or_default();
                let db = maint_state.db.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = db.with_conn(|conn| cleanup_expired_trash(conn, &trash_dir, &chunks_dir));
                })
                .await;
            }
        });
    }

    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("Failed to bind server port");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .expect("Axum server exited with error");
}
