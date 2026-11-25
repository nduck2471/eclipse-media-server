const CACHE_NAME = "eclipse-pwa-v9";
const STATIC_ASSETS = [
  "/vendor/eclipse-offline.css?v=20261118_v24",
  "/vendor/eclipse-base.css?v=20261118_v24",
  "/vendor/lucide-offline.js?v=20261118_v24",
  "/vendor/eclipse-shared.js?v=20261118_v24",
  "/i18n.js?v=20261118_v24",
  "/icons/eclipse_logo.png",
  "/fonts/inter-latin-var.woff2",
  "/fonts/inter-vietnamese-var.woff2",
  "/fonts/jetbrainsmono-latin-var.woff2",
  "/fonts/jetbrainsmono-vietnamese-var.woff2",
  "/manifest.json",
  "/api/system/pwa-icon/192.png",
  "/api/system/pwa-icon/512.png"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys.map((key) => {
          if (key !== CACHE_NAME) {
            return caches.delete(key);
          }
        })
      )
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  // Không can thiệp vào luồng stream video/nhạc, tải ZIP hoặc API dữ liệu động
  if (
    url.pathname.startsWith("/api/media/stream") ||
    url.pathname.startsWith("/api/public/") ||
    url.pathname.startsWith("/api/fs/") ||
    url.pathname.startsWith("/api/auth/") ||
    url.pathname.startsWith("/api/system/info") ||
    url.pathname.startsWith("/api/shares") ||
    url.pathname.startsWith("/api/tags")
  ) {
    return;
  }

  // Ưu tiên Cache cho bộ thư viện tĩnh & icon PWA để mở cực nhanh kể cả khi mạng chập chờn
  if (
    url.pathname.startsWith("/vendor/") ||
    url.pathname.startsWith("/fonts/") ||
    url.pathname === "/i18n.js" ||
    url.pathname === "/icons/eclipse_logo.png" ||
    url.pathname === "/manifest.json" ||
    url.pathname.startsWith("/api/system/pwa-icon/")
  ) {
    event.respondWith(
      caches.match(req).then((cached) => {
        const netFetch = fetch(req)
          .then((resp) => {
            if (resp && resp.status === 200) {
              const clone = resp.clone();
              caches.open(CACHE_NAME).then((c) => c.put(req, clone));
            }
            return resp;
          })
          .catch(() => cached);
        return cached || netFetch;
      })
    );
  }
});

