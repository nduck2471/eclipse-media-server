# Phase 1 Data Model: SQLite Schema & Domain Entities (100% Parity)

The Rust backend (`eclipse-core`) MUST read and write the exact existing SQLite database (`eclipse.db` inside `.eclipse_system` / `APP_DATA_DIR`) in **WAL mode** with `PRAGMA foreign_keys = ON` so existing users upgrading from Python `v1.0.0` keep 100% of their tags, shares, trash, trusted devices, and settings.

## Core Tables (9 Tables)

| Table | Purpose | Key Columns & Relationships |
| :--- | :--- | :--- |
| **`files`** | Cached metadata for indexed media files & folders | `rel_path` (PK), `mtime`, `media_type`, `size`, `exif_date`, `exif_month`, `exif_camera`, `exif_location`, `added_at` |
| **`tags`** | User-defined media labels | `id` (PK), `name` (UNIQUE COLLATE NOCASE), `color` (contrast-safe hex) |
| **`file_tags`** | Many-to-many join between `files` and `tags` | `rel_path`, `tag_id` (FK → `tags.id` ON DELETE CASCADE) |
| **`trash`** | Soft-deleted files metadata for restore/purge | `id` (PK), `orig_rel_path`, `trash_rel_path`, `deleted_at`, `size`, `media_type` |
| **`shares`** | Public/PIN/E2EE share links | `token` (PK), `rel_path`, `pin_code`, `hide_filename`, `strip_metadata`, `e2ee`, `e2ee_key`, `expires_at`, `view_count`, `max_views` |
| **`share_access_logs`** | Audit telemetry per share visit/download | `id` (PK), `token`, `ip`, `isp_location`, `user_agent`, `action`, `accessed_at` |
| **`ip_bans`** | WAF & brute-force IP ban records | `ip` (PK), `reason`, `banned_until`, `attempts` |
| **`trusted_devices`** | Authorized 2FA/session bypass devices | `device_id` (PK), `name`, `token_hash`, `created_at`, `last_seen` |
| **`settings`** | Key-value persistent app configuration | `key` (PK), `value` |

## Rust Domain Structs (`src-core/src/models/`)
- `FileItem` (`rel_path`, `name`, `is_dir`, `media_type`, `size`, `mtime`, `exif_*`, `preview_thumbs`, `item_count`, `tags: Vec<TagDto>`)
- `TagDto` (`id: i64`, `name: String`, `color: String`)
- `ShareRecord` & `SharedListingResponse` (`is_single_file`, `root_title`, `breadcrumbs`, `e2ee`, `items` including `tags`)
- `AppConfig` (loaded from `.env` + `settings` table, supporting both `ECLIPSE_*` and legacy `LUMINA_*` keys)

## Validation & Security Rules
- **Path Sandboxing (Constitution III)**: Every `rel_path` / `sub_path` MUST pass canonicalization (`std::fs::canonicalize` or lexical + symlink check) verifying it remains strictly inside `ECLIPSE_ROOT` and blocks `.eclipse_system` direct access (`403 Forbidden`).
- **Batch Queries**: Tag and metadata lookups MUST chunk `IN (...)` queries at `800` items to prevent SQLite variable limits and N+1 queries.
