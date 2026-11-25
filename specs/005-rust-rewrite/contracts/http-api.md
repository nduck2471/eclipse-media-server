# HTTP API Contract (63 Routes — 100% Parity with Python FastAPI)

All routes preserve exact paths, HTTP methods, query/body schemas, status codes, and response JSON shapes so `static/index.html` and `templates/share_studio.html` operate without modification.

## 1. Auth & System (`auth_system` — 27 Routes)
- `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/password`, `GET /api/auth/trust-device`
- `GET /api/system/info`, `POST /api/system/settings`, `POST /api/system/read-only`
- `GET /api/system/devices`, `DELETE /api/system/devices/{device_id}`, `POST /api/system/trust-link`, `POST /api/system/trust-revoke`
- `POST /api/system/2fa/setup`, `POST /api/system/2fa/enable`, `POST /api/system/2fa/disable`
- `POST /api/system/tunnel-domain`, `POST /api/system/rotate-share-domain`
- `GET /api/system/license`, `POST /api/system/license/activate`
- `POST /api/system/firewall`, `DELETE /api/system/bans/{ip_str}`, `POST /api/system/scan`
- `GET /api/system/pwa-icon/{size}.png`, `GET /apple-touch-icon.png`, `GET /api/system/logo.png`, `GET /logo.png`, `GET /api/system/logo.svg`, `GET /logo.svg`

## 2. Files, Trash, Tags & Search (`files` — 24 Routes)
- `GET /api/fs/list`, `GET /api/fs/recent`, `GET /api/fs/tree`, `GET /api/search`
- `POST /api/fs/mkdir`, `POST /api/fs/rename`, `POST /api/fs/move`, `POST /api/fs/delete`
- `POST /api/fs/upload`, `GET /api/fs/upload/status`, `POST /api/fs/upload/chunk`, `DELETE /api/fs/upload/chunk`
- `GET /api/trash`, `POST /api/trash/{item_id}/restore`, `DELETE /api/trash/{item_id}`, `DELETE /api/trash`
- `GET /api/tags`, `POST /api/tags`, `POST /api/tags/recover`, `PUT /api/tags/{tag_id}`, `PATCH /api/tags/{tag_id}`, `DELETE /api/tags/{tag_id}`
- `POST /api/files/tags`, `POST /api/files/tags/batch-action`

## 3. Media Streaming & Thumbnails (`media` — 3 Routes)
- `GET /api/media/thumb` (`sm` 360px / `md` 1280px WebP cache + ETag)
- `GET /api/media/stream` (HTTP `206 Partial Content` Range streaming + optional `transcode=1` via `ffmpeg`)
- `GET /api/media/subtitle`

## 4. Public Share Studio (`shares` — 9 Routes)
- `POST /api/share`, `GET /api/shares`, `GET /api/shares/{share_token}/logs`, `DELETE /api/shares/{share_token}`
- `GET /s/{token}` (HTML Share Studio with injected `__INITIAL_DATA_JSON__` including `tags`)
- `GET /api/public/s/{token}/list` (includes `tags` per file/folder)
- `GET /api/public/s/{token}/thumb`, `GET /api/public/s/{token}/raw` (supports E2EE `AES-256-GCM` & `XOR-64K` + EXIF strip), `GET /api/public/s/{token}/zip`
