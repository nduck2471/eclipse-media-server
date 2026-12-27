use std::cmp::Ordering;
use std::collections::HashMap;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::models::FileItem;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IndexedEntry {
    pub rel_path: String,
    #[serde(skip)]
    pub rel_path_lower: String,
    pub name: String,
    pub name_lower: String,
    pub is_dir: bool,
    pub media_type: String,
    pub size: u64,
    pub mtime: f64,
}

impl IndexedEntry {
    pub fn from_file_item(item: &FileItem) -> Self {
        Self {
            rel_path: item.rel_path.clone(),
            rel_path_lower: item.rel_path.to_ascii_lowercase(),
            name: item.name.clone(),
            name_lower: item.name.to_ascii_lowercase(),
            is_dir: item.is_dir,
            media_type: item.media_type.clone(),
            size: item.size,
            mtime: item.mtime,
        }
    }
}

#[derive(Debug, Default)]
pub struct NameIndex {
    pub entries: HashMap<String, IndexedEntry>,
}

impl NameIndex {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn rebuild_from_db(&mut self, conn: &Connection) -> Result<usize, rusqlite::Error> {
        self.entries.clear();
        let mut stmt =
            conn.prepare("SELECT rel_path, name, is_dir, media_type, size, mtime FROM files")?;
        let rows = stmt.query_map([], |row| {
            let rel_path: String = row.get(0)?;
            let name: String = row.get(1)?;
            let is_dir = row.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0;
            let media_type = row
                .get::<_, Option<String>>(3)?
                .unwrap_or_else(|| if is_dir { "dir".to_string() } else { "file".to_string() });
            let size = row.get::<_, Option<i64>>(4)?.unwrap_or(0).max(0) as u64;
            let mtime = row.get::<_, Option<f64>>(5)?.unwrap_or(0.0);
            let name_lower = name.to_ascii_lowercase();
            let rel_path_lower = rel_path.to_ascii_lowercase();
            Ok(IndexedEntry {
                rel_path,
                rel_path_lower,
                name,
                name_lower,
                is_dir,
                media_type,
                size,
                mtime,
            })
        })?;

        for row in rows {
            let entry = row?;
            self.entries.insert(entry.rel_path.clone(), entry);
        }
        Ok(self.entries.len())
    }

    pub fn upsert(&mut self, mut entry: IndexedEntry) {
        if entry.name_lower.is_empty() && !entry.name.is_empty() {
            entry.name_lower = entry.name.to_ascii_lowercase();
        }
        if entry.rel_path_lower.is_empty() && !entry.rel_path.is_empty() {
            entry.rel_path_lower = entry.rel_path.to_ascii_lowercase();
        }
        self.entries.insert(entry.rel_path.clone(), entry);
    }

    pub fn remove_prefix(&mut self, rel_path: &str) {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return;
        }
        let child_prefix = format!("{trimmed}/");
        self.entries
            .retain(|k, _| k != trimmed && !k.starts_with(&child_prefix));
    }

    pub fn rename_prefix(&mut self, old_rel: &str, new_rel: &str, new_name: &str) {
        let old_trimmed = old_rel.trim_matches('/');
        let new_trimmed = new_rel.trim_matches('/');
        if old_trimmed.is_empty() || new_trimmed.is_empty() {
            return;
        }
        let old_prefix = format!("{old_trimmed}/");
        let new_prefix = format!("{new_trimmed}/");

        let affected_keys: Vec<String> = self
            .entries
            .keys()
            .filter(|k| k.as_str() == old_trimmed || k.starts_with(&old_prefix))
            .cloned()
            .collect();

        for key in affected_keys {
            if let Some(mut entry) = self.entries.remove(&key) {
                if key == old_trimmed {
                    entry.rel_path = new_trimmed.to_string();
                    entry.rel_path_lower = entry.rel_path.to_ascii_lowercase();
                    entry.name = new_name.to_string();
                    entry.name_lower = new_name.to_ascii_lowercase();
                } else if let Some(rest) = key.strip_prefix(&old_prefix) {
                    entry.rel_path = format!("{new_prefix}{rest}");
                    entry.rel_path_lower = entry.rel_path.to_ascii_lowercase();
                }
                self.entries.insert(entry.rel_path.clone(), entry);
            }
        }
    }

    pub fn search(&self, query: &str, limit: usize) -> (Vec<IndexedEntry>, Vec<IndexedEntry>) {
        if limit == 0 {
            return (Vec::new(), Vec::new());
        }
        let q_lower = query.trim().to_ascii_lowercase();
        let tokens: Vec<&str> = q_lower.split_whitespace().collect();
        if tokens.is_empty() {
            return (Vec::new(), Vec::new());
        }

        struct Ranked<'a> {
            tier: u8,
            entry: &'a IndexedEntry,
        }

        let mut folder_hits: Vec<Ranked<'_>> = Vec::new();
        let mut file_hits: Vec<Ranked<'_>> = Vec::new();

        for entry in self.entries.values() {
            let all_match = tokens
                .iter()
                .all(|tok| entry.name_lower.contains(tok) || entry.rel_path_lower.contains(tok));
            if !all_match {
                continue;
            }

            let all_in_name = tokens.iter().all(|tok| entry.name_lower.contains(tok));
            let tier = if entry.name_lower == q_lower {
                0
            } else if entry.name_lower.starts_with(&q_lower)
                || (all_in_name && entry.name_lower.starts_with(tokens[0]))
            {
                1
            } else if all_in_name {
                2
            } else {
                3
            };

            let ranked = Ranked { tier, entry };
            if entry.is_dir {
                folder_hits.push(ranked);
            } else {
                file_hits.push(ranked);
            }
        }

        let cmp_ranked = |a: &Ranked<'_>, b: &Ranked<'_>| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| {
                    b.entry
                        .mtime
                        .partial_cmp(&a.entry.mtime)
                        .unwrap_or(Ordering::Equal)
                })
                .then_with(|| a.entry.name_lower.cmp(&b.entry.name_lower))
        };

        folder_hits.sort_by(cmp_ranked);
        file_hits.sort_by(cmp_ranked);

        let folders = folder_hits
            .into_iter()
            .take(limit)
            .map(|r| r.entry.clone())
            .collect();
        let files = file_hits
            .into_iter()
            .take(limit)
            .map(|r| r.entry.clone())
            .collect();

        (folders, files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_db;

    fn make_entry(rel_path: &str, name: &str, is_dir: bool, mtime: f64) -> IndexedEntry {
        IndexedEntry {
            rel_path: rel_path.to_string(),
            rel_path_lower: rel_path.to_ascii_lowercase(),
            name: name.to_string(),
            name_lower: name.to_ascii_lowercase(),
            is_dir,
            media_type: if is_dir {
                "dir".to_string()
            } else {
                "image".to_string()
            },
            size: if is_dir { 0 } else { 1024 },
            mtime,
        }
    }

    #[test]
    fn test_upsert_remove_prefix_and_rename_prefix() {
        let mut idx = NameIndex::new();
        assert!(idx.is_empty());

        idx.upsert(make_entry("albums", "albums", true, 100.0));
        idx.upsert(make_entry("albums/trip", "trip", true, 200.0));
        idx.upsert(make_entry("albums/trip/a.jpg", "a.jpg", false, 300.0));
        idx.upsert(make_entry("albums_extra/b.jpg", "b.jpg", false, 400.0));
        assert_eq!(idx.len(), 4);

        idx.rename_prefix("albums", "photos", "photos");
        assert!(idx.entries.contains_key("photos"));
        assert!(idx.entries.contains_key("photos/trip"));
        assert!(idx.entries.contains_key("photos/trip/a.jpg"));
        assert!(!idx.entries.contains_key("albums"));
        assert!(idx.entries.contains_key("albums_extra/b.jpg"));

        idx.remove_prefix("photos");
        assert_eq!(idx.len(), 1);
        assert!(idx.entries.contains_key("albums_extra/b.jpg"));
    }

    #[test]
    fn test_rebuild_from_db() {
        let tmp = std::env::temp_dir().join(format!("eclipse_idx_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let db_path = tmp.join("eclipse.db");
        init_db(&db_path).unwrap();
        let conn = Connection::open(&db_path).unwrap();

        conn.execute(
            "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime) VALUES ('Trips', 'Trips', 1, 'dir', 0, 1000.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO files (rel_path, name, is_dir, media_type, size, mtime) VALUES ('Trips/Sunset.JPG', 'Sunset.JPG', 0, 'image', 4096, 2000.0)",
            [],
        )
        .unwrap();

        let mut idx = NameIndex::new();
        idx.upsert(make_entry("stale/old.txt", "old.txt", false, 1.0));
        let count = idx.rebuild_from_db(&conn).unwrap();
        assert_eq!(count, 2);
        assert!(!idx.entries.contains_key("stale/old.txt"));
        assert_eq!(idx.entries.get("Trips/Sunset.JPG").unwrap().name_lower, "sunset.jpg");

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_multi_token_search_ranking_and_limit() {
        let mut idx = NameIndex::new();
        // Exact / prefix name matches
        idx.upsert(make_entry("dir1/vacation.jpg", "vacation.jpg", false, 100.0));
        idx.upsert(make_entry("dir2/vacation", "vacation", false, 50.0));
        // Substring name match with higher mtime
        idx.upsert(make_entry("dir3/my_vacation_2025.jpg", "my_vacation_2025.jpg", false, 999.0));
        // Path-only match (token "japan" in path, "vacation" in name)
        idx.upsert(make_entry("japan/summer_vacation.jpg", "summer_vacation.jpg", false, 500.0));
        // Folder entries
        idx.upsert(make_entry("japan/vacation", "vacation", true, 300.0));
        idx.upsert(make_entry("japan/2025_vacation_pics", "2025_vacation_pics", true, 600.0));

        // Single-token ranking: exact ("vacation") > prefix ("vacation.jpg") > substring ("my_vacation_2025.jpg")
        let (folders, files) = idx.search("vacation", 10);
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].name, "vacation");
        assert_eq!(folders[1].name, "2025_vacation_pics");

        assert_eq!(files.len(), 4);
        assert_eq!(files[0].name, "vacation");
        assert_eq!(files[1].name, "vacation.jpg");
        assert_eq!(files[2].name, "my_vacation_2025.jpg");
        assert_eq!(files[3].name, "summer_vacation.jpg");

        // Multi-token search across rel_path + name_lower
        let (f2, files2) = idx.search("japan vacation", 10);
        assert_eq!(f2.len(), 2);
        assert_eq!(files2.len(), 1);
        assert_eq!(files2[0].rel_path, "japan/summer_vacation.jpg");

        // Limit caps folders and files separately
        let (f_lim, files_lim) = idx.search("vacation", 1);
        assert_eq!(f_lim.len(), 1);
        assert_eq!(files_lim.len(), 1);
    }

    #[test]
    fn test_indexed_entry_serde_skips_rel_path_lower() {
        let entry = make_entry("Trips/2025/Sunset.JPG", "Sunset.JPG", false, 123.0);
        let json_str = serde_json::to_string(&entry).unwrap();
        assert!(!json_str.contains("rel_path_lower"));

        let deserialized: IndexedEntry = serde_json::from_str(&json_str).unwrap();
        assert_eq!(deserialized.rel_path, "Trips/2025/Sunset.JPG");
        assert!(deserialized.rel_path_lower.is_empty());

        let mut idx = NameIndex::new();
        idx.upsert(deserialized);
        let (_, hits) = idx.search("trips sunset", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rel_path, "Trips/2025/Sunset.JPG");
    }
}
