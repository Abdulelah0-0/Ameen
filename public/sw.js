const CACHE_PREFIX = "ameen-shell-v";
const CACHE_NAME = CACHE_PREFIX + "8";
const APP_SHELL = ["/", "/manifest.webmanifest", "/favicon.svg"];
const STATIC_DESTINATIONS = new Set(["script", "style", "image", "font", "manifest", "worker"]);

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys
      .filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
      .map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) return;
  const navigation = request.mode === "navigate";
  if (!navigation && !STATIC_DESTINATIONS.has(request.destination)) return;

  const cached = async () => {
    const cache = await caches.open(CACHE_NAME);
    return await cache.match(request) ?? (navigation ? await cache.match("/") : undefined);
  };

  event.respondWith(
    (async () => {
      let response;
      try {
        response = await fetch(request);
      } catch {
        return await cached().catch(() => undefined) ?? Response.error();
      }
      if (response.ok && response.status !== 206 && !response.redirected && !/\bno-store\b/i.test(response.headers.get("Cache-Control") ?? "")) {
        const copy = response.clone();
        try {
          const cache = await caches.open(CACHE_NAME);
          await cache.put(request, copy);
        } catch {
          // The network response is still usable if the cache is unavailable.
        }
      }
      return response;
    })(),
  );
});
