pub mod auth;
pub mod desktop;
pub mod files;
pub mod media;
pub mod shares;

use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{delete, get, post, put};
use axum::Router;
use tower_http::services::ServeDir;

use crate::middleware::waf_middleware;
use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    let static_dir = state
        .config
        .read()
        .map(|c| c.static_dir.clone())
        .unwrap_or_else(|_| std::path::PathBuf::from("static"));

    let api_routes = Router::new()
        // Auth & System (27 routes)
        .route("/api/health", get(auth::health))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/password", post(auth::change_password))
        .route("/api/system/info", get(auth::system_info))
        .route("/api/system/settings", post(auth::update_system_settings))
        .route("/api/system/read-only", post(auth::toggle_read_only_mode))
        .route("/api/system/devices", get(auth::get_connected_devices))
        .route(
            "/api/system/devices/:device_id",
            delete(auth::revoke_device_access),
        )
        .route(
            "/api/system/trust-link",
            post(auth::generate_trust_device_link),
        )
        .route("/api/system/trust-revoke", post(auth::revoke_trusted_devices))
        .route("/api/auth/trust-device", get(auth::activate_trusted_device))
        .route("/api/system/2fa/setup", post(auth::setup_totp_2fa))
        .route("/api/system/2fa/enable", post(auth::enable_totp_2fa))
        .route("/api/system/2fa/disable", post(auth::disable_totp_2fa))
        .route(
            "/api/system/tunnel-domain",
            post(auth::update_runtime_tunnel_domain),
        )
        .route(
            "/api/system/rotate-share-domain",
            post(auth::rotate_anonymous_share_domain),
        )
        .route("/api/system/features", get(auth::get_system_features).post(auth::update_system_features))
        .route("/api/system/firewall", post(auth::update_firewall_mode))
        .route("/api/system/bans/:ip_str", delete(auth::unban_ip))
        .route("/api/system/scan", post(auth::full_index_scan))
        .route("/api/system/pwa-icon/:size_file", get(auth::get_pwa_icon))
        .route("/apple-touch-icon.png", get(auth::get_apple_touch_icon))
        .route("/api/system/logo.png", get(auth::logo_png))
        .route("/logo.png", get(auth::logo_png))
        .route("/api/system/logo.svg", get(auth::logo_svg))
        .route("/logo.svg", get(auth::logo_svg))
        .route("/api/qr", get(auth::generate_qr_svg))
        .route("/api/system/ffmpeg/status", get(auth::ffmpeg_status))
        .route("/api/system/ffmpeg/install", post(auth::install_ffmpeg_route))
        // Files, Trash, Tags & Search (24 routes)
        .route("/api/fs/list", get(files::fs_list))
        .route("/api/fs/folder-previews", post(files::fs_folder_previews))
        .route(
            "/api/fs/pinned",
            get(files::get_pinned_folders)
                .post(files::pin_folder)
                .delete(files::unpin_folder),
        )
        .route("/api/fs/recent", get(files::fs_recent))
        .route("/api/fs/tree", get(files::fs_tree))
        .route("/api/fs/mkdir", post(files::fs_mkdir))
        .route("/api/fs/rename", post(files::fs_rename))
        .route("/api/fs/move", post(files::fs_move))
        .route("/api/fs/upload", post(files::fs_upload))
        .route("/api/fs/upload/status", get(files::fs_upload_status))
        .route(
            "/api/fs/upload/chunk",
            post(files::fs_upload_chunk).delete(files::fs_upload_chunk_cancel),
        )
        .route("/api/fs/delete", post(files::fs_delete))
        .route("/api/trash", get(files::list_trash).delete(files::empty_all_trash))
        .route("/api/trash/:item_id/restore", post(files::restore_trash_item))
        .route("/api/trash/:item_id", delete(files::delete_trash_permanently))
        .route("/api/tags", get(files::get_tags).post(files::create_tag))
        .route("/api/tags/recover", post(files::recover_tags))
        .route(
            "/api/tags/:tag_id",
            put(files::update_tag)
                .patch(files::update_tag)
                .delete(files::delete_tag),
        )
        .route("/api/files/tags", post(files::set_tags_for_files))
        .route(
            "/api/files/tags/batch-action",
            post(files::batch_tag_action_for_files),
        )
        .route("/api/search", get(files::advanced_search))
        .route("/api/search/instant", get(files::instant_search))
        // Media Thumbnail, Streaming & Subtitle (3 routes)
        .route("/api/media/thumb", get(media::get_thumbnail))
        .route("/api/media/stream", get(media::stream_media))
        .route("/api/media/hls/:session_id/index.m3u8", get(media::hls_playlist))
        .route("/api/media/hls/:session_id/:segment", get(media::hls_segment))
        .route("/api/media/subtitle", get(media::get_subtitle))
        // Shares & Public Share Studio (9 routes)
        .route("/api/share", post(shares::create_share_link))
        .route("/api/shares", get(shares::list_active_shares))
        .route("/api/shares/:token/logs", get(shares::get_share_access_logs))
        .route("/api/shares/:token", delete(shares::revoke_share_link))
        .route("/s/:token", get(shares::public_share_page))
        .route("/api/public/s/:token/list", get(shares::list_shared_items_api))
        .route("/api/public/s/:token/thumb", get(shares::get_shared_thumbnail))
        .route("/api/public/s/:token/raw", get(shares::access_shared_raw))
        .route("/api/public/s/:token/zip", get(shares::download_shared_folder_zip))
        // Desktop Control Center (3 routes)
        .route("/control-center", get(desktop::control_center_page))
        .route("/api/desktop/state", get(desktop::desktop_state))
        .route("/api/desktop/check-update", post(desktop::desktop_check_update));

    api_routes
        .nest_service("/static", ServeDir::new(static_dir.clone()))
        .fallback_service(ServeDir::new(static_dir).append_index_html_on_directories(true))
        .layer(DefaultBodyLimit::disable())
        .layer(from_fn_with_state(state.clone(), waf_middleware))
        .with_state(state)
}
