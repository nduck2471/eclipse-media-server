use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::Local;
use eclipse_core::config::AppConfig;
use eclipse_core::db::DbPool;
use eclipse_core::security::{now_secs, SecurityState};
use eclipse_media::ThumbnailStore;

const MAX_LOG_ENTRIES: usize = 500;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<RwLock<AppConfig>>,
    pub db: Arc<DbPool>,
    pub security: Arc<SecurityState>,
    pub thumb_store: Arc<ThumbnailStore>,
    pub logs: Arc<Mutex<VecDeque<String>>>,
    pub sync_running: Arc<AtomicBool>,
    pub geo_vn_cache: Arc<Mutex<HashMap<String, bool>>>,
    pub geo_loc_cache: Arc<Mutex<HashMap<String, String>>>,
    pub http_client: reqwest::Client,
}

impl AppState {
    pub fn from_config(cfg: AppConfig) -> Result<Self, rusqlite::Error> {
        let db = DbPool::open_and_init(&cfg.db_path)?;
        let thumb_store = ThumbnailStore::new(&cfg.system_dir).map_err(|msg| {
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(1), Some(msg))
        })?;
        let security = SecurityState::default();

        // Hydrate active IP bans from SQLite on boot
        let active_bans: Vec<(String, f64)> = db
            .with_conn(|conn| {
                let mut stmt = conn
                    .prepare("SELECT ip, banned_until FROM ip_bans WHERE banned_until > ?1")?;
                let rows = stmt.query_map([now_secs()], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let mut out = Vec::new();
                for r in rows {
                    if let Ok(item) = r {
                        out.push(item);
                    }
                }
                Ok(out)
            })
            .unwrap_or_default();
        security.load_bans_from_list(active_bans);

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(1800))
            .user_agent("EclipseMediaServer/1.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Ok(Self {
            config: Arc::new(RwLock::new(cfg)),
            db: Arc::new(db),
            security: Arc::new(security),
            thumb_store: Arc::new(thumb_store),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            sync_running: Arc::new(AtomicBool::new(false)),
            geo_vn_cache: Arc::new(Mutex::new(HashMap::new())),
            geo_loc_cache: Arc::new(Mutex::new(HashMap::new())),
            http_client,
        })
    }

    pub fn push_log(&self, msg: &str) {
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            return;
        }
        let line = if trimmed.starts_with('[') {
            trimmed.to_string()
        } else {
            let ts = Local::now().format("%H:%M:%S");
            format!("[{ts}] {trimmed}")
        };
        let mut guard = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        while guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(line);
    }
}
