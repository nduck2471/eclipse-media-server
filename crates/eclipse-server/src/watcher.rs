use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eclipse_core::config::{clean_windows_path, IGNORE_SCAN_DIRS};
use eclipse_core::db::{sync_item_to_db, DbPool};
use eclipse_core::index::{IndexedEntry, NameIndex};
use eclipse_core::sandbox::to_rel_path;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use rusqlite::params;
use tracing::{debug, warn};

const WATCHER_DEBOUNCE_MS: u64 = 400;

enum WatcherMsg {
    Paths(Vec<PathBuf>),
    SetRoot(PathBuf),
    Shutdown,
}

pub struct FsWatcherManager {
    watcher: Mutex<Option<RecommendedWatcher>>,
    watched_root: Arc<RwLock<PathBuf>>,
    tx: Mutex<Option<Sender<WatcherMsg>>>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
    db: Arc<DbPool>,
    name_index: Arc<RwLock<NameIndex>>,
}

impl FsWatcherManager {
    pub fn new(db: Arc<DbPool>, name_index: Arc<RwLock<NameIndex>>) -> Self {
        let watched_root = Arc::new(RwLock::new(PathBuf::new()));
        let (tx, rx) = mpsc::channel::<WatcherMsg>();

        let worker_db = db.clone();
        let worker_idx = name_index.clone();
        let handle = thread::Builder::new()
            .name("eclipse-fs-watcher".to_string())
            .spawn(move || {
                run_debounce_loop(rx, worker_db, worker_idx);
            })
            .ok();

        Self {
            watcher: Mutex::new(None),
            watched_root,
            tx: Mutex::new(Some(tx)),
            worker_handle: Mutex::new(handle),
            db,
            name_index,
        }
    }

    pub fn watched_root(&self) -> PathBuf {
        self.watched_root
            .read()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub fn watch_root(&self, root_dir: PathBuf) {
        let norm_root = clean_windows_path(
            std::fs::canonicalize(&root_dir).unwrap_or_else(|_| root_dir.clone()),
        );

        if let Ok(mut guard) = self.watched_root.write() {
            *guard = norm_root.clone();
        }

        if let Ok(mut w_guard) = self.watcher.lock() {
            // Drop any previous watcher first so OS directory handles are released cleanly.
            *w_guard = None;

            if norm_root.is_dir() {
                let tx_opt = self.tx.lock().ok().and_then(|g| g.clone());
                if let Some(tx_ev) = tx_opt {
                    let watcher_res =
                        notify::recommended_watcher(move |res: notify::Result<Event>| {
                            if let Ok(ev) = res {
                                if !ev.paths.is_empty() {
                                    let _ = tx_ev.send(WatcherMsg::Paths(ev.paths));
                                }
                            }
                        });
                    match watcher_res {
                        Ok(mut w) => {
                            if let Err(e) = w.watch(&norm_root, RecursiveMode::Recursive) {
                                warn!("Failed to watch root '{}': {e}", norm_root.display());
                            } else {
                                *w_guard = Some(w);
                            }
                        }
                        Err(e) => {
                            warn!("Failed to create filesystem watcher: {e}");
                        }
                    }
                }
            }
        }

        if let Ok(tx_guard) = self.tx.lock() {
            if let Some(ref tx) = *tx_guard {
                let _ = tx.send(WatcherMsg::SetRoot(norm_root));
            }
        }
    }

    pub fn switch_root(&self, new_root: PathBuf) {
        self.watch_root(new_root);
        let _ = self.db.with_conn(|conn| {
            if let Ok(mut idx) = self.name_index.write() {
                let _ = idx.rebuild_from_db(conn);
            }
            Ok(())
        });
    }
}

impl Drop for FsWatcherManager {
    fn drop(&mut self) {
        if let Ok(mut w_guard) = self.watcher.lock() {
            *w_guard = None;
        }
        if let Ok(mut tx_guard) = self.tx.lock() {
            if let Some(tx) = tx_guard.take() {
                let _ = tx.send(WatcherMsg::Shutdown);
            }
        }
        if let Ok(mut h_guard) = self.worker_handle.lock() {
            if let Some(handle) = h_guard.take() {
                let _ = handle.join();
            }
        }
    }
}

/// Returns the normalized relative path if `abs_path` is inside `root_dir` and not ignored.
pub fn resolve_watched_rel_path(root_dir: &Path, abs_path: &Path) -> Option<String> {
    if root_dir.as_os_str().is_empty() {
        return None;
    }
    let cleaned = clean_windows_path(abs_path.to_path_buf());
    let rel = to_rel_path(root_dir, &cleaned).ok()?;
    if rel.is_empty() {
        return None;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg.starts_with('.') || seg.starts_with('$') {
            return None;
        }
        let low = seg.to_ascii_lowercase();
        if IGNORE_SCAN_DIRS.contains(&low.as_str()) {
            return None;
        }
    }
    Some(rel)
}

enum PendingFsOp {
    Upsert(PathBuf),
    Delete(String),
}

enum IndexUpdate {
    Upsert(IndexedEntry),
    RemovePrefix(String),
}

fn process_changed_paths(
    root_dir: &Path,
    paths: impl IntoIterator<Item = PathBuf>,
    db: &DbPool,
    name_index: &RwLock<NameIndex>,
) {
    let mut ops = Vec::new();
    for abs_path in paths {
        let Some(rel) = resolve_watched_rel_path(root_dir, &abs_path) else {
            continue;
        };

        match std::fs::symlink_metadata(&abs_path) {
            Ok(meta) => {
                if !meta.file_type().is_symlink() {
                    ops.push(PendingFsOp::Upsert(abs_path));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ops.push(PendingFsOp::Delete(rel));
            }
            Err(_) => {}
        }
    }

    if ops.is_empty() {
        return;
    }

    let index_updates = db
        .with_conn(|conn| {
            let mut updates = Vec::with_capacity(ops.len());
            let tx = conn.transaction()?;
            for op in ops {
                match op {
                    PendingFsOp::Upsert(abs_path) => {
                        match sync_item_to_db(&tx, root_dir, &abs_path) {
                            Ok(item) => {
                                updates.push(IndexUpdate::Upsert(IndexedEntry::from_file_item(&item)));
                            }
                            Err(e) => {
                                debug!("Watcher failed to sync '{}': {e}", abs_path.display());
                            }
                        }
                    }
                    PendingFsOp::Delete(rel) => {
                        let prefix = format!("{rel}/");
                        let prefix_len = prefix.chars().count() as i64;
                        if let Err(e) = tx.execute(
                            "DELETE FROM files WHERE rel_path = ?1 OR SUBSTR(rel_path, 1, ?2) = ?3",
                            params![rel, prefix_len, prefix],
                        ) {
                            debug!("Watcher failed to delete '{rel}': {e}");
                        } else {
                            updates.push(IndexUpdate::RemovePrefix(rel));
                        }
                    }
                }
            }
            tx.commit()?;
            Ok(updates)
        })
        .unwrap_or_default();

    if !index_updates.is_empty() {
        if let Ok(mut idx) = name_index.write() {
            for update in index_updates {
                match update {
                    IndexUpdate::Upsert(entry) => idx.upsert(entry),
                    IndexUpdate::RemovePrefix(rel) => idx.remove_prefix(&rel),
                }
            }
        }
    }
}

fn run_debounce_loop(
    rx: mpsc::Receiver<WatcherMsg>,
    db: Arc<DbPool>,
    name_index: Arc<RwLock<NameIndex>>,
) {
    let mut current_root = PathBuf::new();
    let mut pending: HashSet<PathBuf> = HashSet::new();

    loop {
        let first = match rx.recv() {
            Ok(msg) => msg,
            Err(_) => break,
        };

        match first {
            WatcherMsg::Shutdown => break,
            WatcherMsg::SetRoot(new_root) => {
                current_root = new_root;
                pending.clear();
                continue;
            }
            WatcherMsg::Paths(paths) => {
                pending.extend(paths);
            }
        }

        let deadline = Instant::now() + Duration::from_millis(WATCHER_DEBOUNCE_MS);
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            match rx.recv_timeout(deadline - now) {
                Ok(WatcherMsg::Paths(paths)) => {
                    pending.extend(paths);
                }
                Ok(WatcherMsg::SetRoot(new_root)) => {
                    current_root = new_root;
                    pending.clear();
                    break;
                }
                Ok(WatcherMsg::Shutdown) => return,
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }

        if !pending.is_empty() && !current_root.as_os_str().is_empty() {
            let batch: Vec<PathBuf> = pending.drain().collect();
            process_changed_paths(&current_root, batch, &db, &name_index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eclipse_core::db::init_db;

    #[test]
    fn test_resolve_watched_rel_path_ignores_system_hidden_and_scan_dirs() {
        let tmp = std::env::temp_dir().join(format!("eclipse_watch_rel_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("photos/2025")).unwrap();
        std::fs::create_dir_all(tmp.join(".eclipse_system")).unwrap();
        std::fs::create_dir_all(tmp.join("node_modules/pkg")).unwrap();

        let root = clean_windows_path(std::fs::canonicalize(&tmp).unwrap());

        assert_eq!(resolve_watched_rel_path(&root, &root), None);
        assert_eq!(
            resolve_watched_rel_path(&root, &root.join(".eclipse_system/eclipse.db")),
            None
        );
        assert_eq!(
            resolve_watched_rel_path(&root, &root.join(".hidden/secret.jpg")),
            None
        );
        assert_eq!(
            resolve_watched_rel_path(&root, &root.join("$RECYCLE.BIN/x")),
            None
        );
        assert_eq!(
            resolve_watched_rel_path(&root, &root.join("node_modules/pkg/index.js")),
            None
        );
        assert_eq!(
            resolve_watched_rel_path(&root, &root.join("photos/2025/img.jpg")).as_deref(),
            Some("photos/2025/img.jpg")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_process_changed_paths_syncs_and_removes() {
        let tmp = std::env::temp_dir().join(format!("eclipse_watch_proc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let root_raw = tmp.join("media");
        std::fs::create_dir_all(root_raw.join("trip")).unwrap();
        let root = clean_windows_path(std::fs::canonicalize(&root_raw).unwrap());

        let db_path = root.join(".eclipse_system/eclipse.db");
        init_db(&db_path).unwrap();
        let db = DbPool::open_and_init(&db_path).unwrap();
        let name_index = RwLock::new(NameIndex::new());

        let pic = root.join("trip/beach.png");
        std::fs::write(&pic, b"pngdata").unwrap();

        process_changed_paths(&root, vec![pic.clone()], &db, &name_index);
        {
            let idx = name_index.read().unwrap();
            assert!(idx.entries.contains_key("trip/beach.png"));
        }

        std::fs::remove_file(&pic).unwrap();
        process_changed_paths(&root, vec![pic], &db, &name_index);
        {
            let idx = name_index.read().unwrap();
            assert!(!idx.entries.contains_key("trip/beach.png"));
        }
        let db_cnt: i64 = db
            .with_conn(|c| c.query_row("SELECT COUNT(*) FROM files WHERE rel_path='trip/beach.png'", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(db_cnt, 0);

        drop(db);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
