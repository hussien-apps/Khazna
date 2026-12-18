/* KHAZNA service worker — v13 (UI files only)
   Intercepts ONLY the app shell (index/app/boot/theme/manifest/icons).
   khazna.apk and app-version.json are never intercepted, cached, or
   answered with index.html — update checks/downloads always hit network.
   Network-first with a hard timeout so a slow network can never leave
   the app stuck; cached shell serves instead and refreshes in the
   background via waitUntil. Encrypted vault data is never touched. */
const CACHE = "khazna-v18";
const ASSETS = ["./", "./index.html", "./app.js", "./boot.js", "./theme.js",
  "./manifest.webmanifest", "./icon.svg", "./icon-192.png", "./icon-512.png"];
const UI_PATHS = new Set(["/", "/index.html", "/app.js", "/boot.js", "/theme.js",
  "/manifest.webmanifest", "/icon.svg", "/icon-192.png", "/icon-512.png"]);
const NET_TIMEOUT_MS = 4000;

function isUiRequest(url, request) {
  if (request.mode === "navigate") return true;
  const base = new URL("./", location.href).pathname; /* e.g. /Khazna/ */
  const rel = url.pathname.startsWith(base) ? "/" + url.pathname.slice(base.length) : url.pathname;
  return UI_PATHS.has(rel);
}

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE)
    .then((c) => Promise.allSettled(ASSETS.map((u) => c.add(new Request(u, {cache:"reload"})))))
    .then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  const url = new URL(e.request.url);
  if (url.origin !== location.origin) return;
  if (!isUiRequest(url, e.request)) return; /* apk/app-version.json/sw.js/etc: straight to network */
  const network = fetch(e.request, {cache:"no-cache"}).then(async (res) => {
    if (res && res.ok) {
      const cache = await caches.open(CACHE);
      await cache.put(e.request, res.clone()).catch(()=>{});
    }
    return res;
  });
  e.waitUntil(network.catch(()=>{})); /* background refresh always completes */
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const cached = await cache.match(e.request, {ignoreSearch:true}) ||
      (e.request.mode === "navigate"
        ? await cache.match("./index.html") || await cache.match("./")
        : null);
    if (!cached) return network; /* first ever load */
    const timeout = new Promise((resolve) => setTimeout(() => resolve(cached), NET_TIMEOUT_MS));
    try {
      return await Promise.race([network, timeout]);
    } catch (err) {
      return cached;
    }
  })());
});
