use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Local;
use eclipse_core::config::AppConfig;
use eclipse_core::db::DbPool;
use eclipse_core::index::{IndexedEntry, NameIndex};
use eclipse_core::models::FileItem;
use eclipse_core::security::{now_secs, SecurityState};
use eclipse_media::ThumbnailStore;

use crate::watcher::FsWatcherManager;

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
    pub geo_block_cache: Arc<RwLock<Option<(bool, Instant)>>>,
    pub trusted_token_cache: Arc<RwLock<HashMap<String, Instant>>>,
    pub http_client: reqwest::Client,
    pub name_index: Arc<RwLock<NameIndex>>,
    pub watcher: Arc<FsWatcherManager>,
}

impl AppState {
    pub fn from_config(cfg: AppConfig) -> Result<Self, rusqlite::Error> {
        let db = Arc::new(DbPool::open_and_init(&cfg.db_path)?);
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

        let name_index = Arc::new(RwLock::new(NameIndex::new()));
        let _ = db.with_conn(|conn| {
            if let Ok(mut idx) = name_index.write() {
                let _ = idx.rebuild_from_db(conn);
            }
            Ok(())
        });

        let watcher = Arc::new(FsWatcherManager::new(db.clone(), name_index.clone()));
        if cfg.root_dir.is_dir() {
            watcher.watch_root(cfg.root_dir.clone());
        }

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(1800))
            .user_agent("EclipseMediaServer/1.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Ok(Self {
            config: Arc::new(RwLock::new(cfg)),
            db,
            security: Arc::new(security),
            thumb_store: Arc::new(thumb_store),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            sync_running: Arc::new(AtomicBool::new(false)),
            geo_vn_cache: Arc::new(Mutex::new(HashMap::new())),
            geo_loc_cache: Arc::new(Mutex::new(HashMap::new())),
            geo_block_cache: Arc::new(RwLock::new(None)),
            trusted_token_cache: Arc::new(RwLock::new(HashMap::new())),
            http_client,
            name_index,
            watcher,
        })
    }

    pub fn index_upsert_item(&self, item: &FileItem) {
        if let Ok(mut idx) = self.name_index.write() {
            idx.upsert(IndexedEntry::from_file_item(item));
        }
    }

    pub fn index_rename_prefix(&self, old_rel: &str, new_rel: &str, new_name: &str) {
        if let Ok(mut idx) = self.name_index.write() {
            idx.rename_prefix(old_rel, new_rel, new_name);
        }
    }

    pub fn index_remove_prefix(&self, rel_path: &str) {
        if let Ok(mut idx) = self.name_index.write() {
            idx.remove_prefix(rel_path);
        }
    }

    pub fn index_rebuild_from_conn(&self, conn: &rusqlite::Connection) {
        if let Ok(mut idx) = self.name_index.write() {
            let _ = idx.rebuild_from_db(conn);
        }
    }

    pub fn invalidate_geo_block_cache(&self) {
        if let Ok(mut guard) = self.geo_block_cache.write() {
            *guard = None;
        }
    }

    pub fn clear_trusted_token_cache(&self) {
        if let Ok(mut guard) = self.trusted_token_cache.write() {
            guard.clear();
        }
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
