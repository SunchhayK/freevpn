// FreeVPN app-shell service worker.
//
// A worker only controls URLs at or below its own path, so this file must be
// served at /sw.js (scope "/") to cache the app shell. Served from
// /static/sw.js it can only control /static/, which is useless here.
//
// Strategy: network first, cache as the offline fallback. The gateway sends
// every asset with Cache-Control: no-store, so a fresh copy wins whenever the
// gateway is reachable. API calls, the tunnel WebSocket and /healthz are
// never cached.
const CACHE = "freevpn-shell-v3.6.0";
const SHELL = [
  "/",
  "/style.css",
  "/app.js",
  "/manifest.json",
  "/icon.svg",
  "/static/theme.js",
  "/static/i18n.js",
  "/static/verify.js",
  "/static/places.js",
  "/static/sheets.js",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) =>
      // Cache what we can; one missing file must not block installation.
      Promise.all(SHELL.map((url) => cache.add(url).catch(() => undefined)))
    ).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

function isShellRequest(url) {
  if (url.origin !== self.location.origin) return false;
  const path = url.pathname;
  if (path.startsWith("/api/") || path === "/ws" || path === "/healthz" || path === "/sw.js") {
    return false;
  }
  // /setup is the same app shell (index.html) opened into Phone Setup.
  return path === "/" || path === "/index.html" || path === "/setup" ||
    path.startsWith("/static/") || SHELL.includes(path);
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (!isShellRequest(url)) return;

  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res && res.ok && res.type === "basic") {
          const copy = res.clone();
          const key = url.pathname === "/index.html" || url.pathname === "/setup" ? "/" : url.pathname;
          caches.open(CACHE).then((cache) => cache.put(key, copy)).catch(() => undefined);
        }
        return res;
      })
      .catch(() =>
        caches.match(req, { ignoreSearch: true }).then((hit) => {
          if (hit) return hit;
          if (req.mode === "navigate") return caches.match("/");
          return Response.error();
        })
      )
  );
});
