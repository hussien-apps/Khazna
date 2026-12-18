/* KHAZNA service worker — v1
   Network-first app shell, cache only as offline fallback.
   No forced reloads. Encrypted vault data (localStorage) untouched. */
const CACHE = "khazna-v1";
const ASSETS = ["./", "./index.html", "./manifest.webmanifest", "./icon.svg", "./icon-192.png", "./icon-512.png"];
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
  if (url.origin !== location.origin || url.pathname.endsWith("/sw.js")) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const res = await fetch(e.request, {cache:"no-cache"});
      if (res && res.ok) cache.put(e.request, res.clone()).catch(()=>{});
      return res;
    } catch (err) {
      const hit = await cache.match(e.request, {ignoreSearch:true}) ||
                  await cache.match("./index.html") || await cache.match("./");
      if (hit) return hit;
      throw err;
    }
  })());
});
