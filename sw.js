/* KHAZNA service worker — v4 (anti-hang)
   Network-first with a hard timeout: a slow network can never leave the
   app stuck on a blank/loading screen — cached shell serves instead and
   updates in the background. No forced reloads, no reload loop.
   Encrypted vault data (localStorage) is never touched. */
const CACHE = "khazna-v12";
const ASSETS = ["./", "./index.html", "./manifest.webmanifest", "./icon.svg", "./icon-192.png", "./icon-512.png"];
const NET_TIMEOUT_MS = 4000;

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
    const cached = await cache.match(e.request, {ignoreSearch:true}) ||
                   await cache.match("./index.html") || await cache.match("./");
    const network = fetch(e.request, {cache:"no-cache"}).then((res) => {
      if (res && res.ok) cache.put(e.request, res.clone()).catch(()=>{});
      return res;
    });
    if (!cached) return network; /* first ever load: nothing cached yet */
    /* Race: fresh network wins if fast; otherwise serve cache at once
       (background fetch above still refreshes the cache for next open). */
    const timeout = new Promise((resolve) => setTimeout(() => resolve(cached), NET_TIMEOUT_MS));
    try {
      return await Promise.race([network, timeout]);
    } catch (err) {
      return cached;
    }
  })());
});
