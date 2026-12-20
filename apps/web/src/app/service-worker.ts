/// <reference lib="webworker" />

/**
 * Service Worker for times.2-38.com.
 *
 * Security invariants:
 * - Caches ONLY immutable static shell assets (styles, icon, manifest, hashed JS).
 * - NEVER caches `/api/*`, ciphertext responses, HTML shell, or decrypted plaintext.
 * - Handles PWA `POST /share-target` strictly in memory and hands off shared
 *   text/URL/files once to the open client via MessageChannel (immediately evicted).
 */

const sw = self as unknown as ServiceWorkerGlobalScope;

const STATIC_CACHE = "times-static-v1";
const SHELL_STATIC_URLS = ["/styles.css", "/icon.svg", "/manifest.webmanifest"];

interface PendingShare {
  text: string;
  files: Array<{ name: string; type: string; buffer: ArrayBuffer }>;
  createdAt: number;
}

const pendingShares = new Map<string, PendingShare>();

function pruneExpiredShares(): void {
  const cutoff = Date.now() - 5 * 60 * 1000;
  for (const [key, value] of pendingShares.entries()) {
    if (value.createdAt < cutoff) pendingShares.delete(key);
  }
}

sw.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(STATIC_CACHE)
      .then((cache) => cache.addAll(SHELL_STATIC_URLS))
      .then(() => sw.skipWaiting()),
  );
});

sw.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== STATIC_CACHE).map((k) => caches.delete(k))),
      )
      .then(() => sw.clients.claim()),
  );
});

sw.addEventListener("message", (event) => {
  const data = event.data as { type?: string; token?: string } | null;
  if (data?.type === "TAKE_SHARE" && typeof data.token === "string") {
    pruneExpiredShares();
    const item = pendingShares.get(data.token) ?? null;
    if (item) pendingShares.delete(data.token);
    event.ports[0]?.postMessage(item);
  }
});

sw.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== sw.location.origin) return;

  // Handle PWA Web Share Target strictly in memory; never forward to server
  if (event.request.method === "POST" && url.pathname === "/share-target") {
    event.respondWith(
      (async () => {
        pruneExpiredShares();
        const form = await event.request.formData();
        const parts: string[] = [];
        const title = form.get("title");
        const text = form.get("text");
        const sharedUrl = form.get("url");
        if (typeof title === "string" && title.trim()) parts.push(title.trim());
        if (typeof text === "string" && text.trim()) parts.push(text.trim());
        if (typeof sharedUrl === "string" && sharedUrl.trim()) {
          if (!parts.some((p) => p.includes(sharedUrl.trim()))) {
            parts.push(sharedUrl.trim());
          }
        }

        const files: Array<{ name: string; type: string; buffer: ArrayBuffer }> = [];
        for (const entry of form.getAll("files")) {
          if (entry instanceof File && entry.size > 0) {
            files.push({
              name: entry.name || "shared-file",
              type: entry.type || "application/octet-stream",
              buffer: await entry.arrayBuffer(),
            });
          }
        }

        const token = crypto.randomUUID();
        pendingShares.set(token, {
          text: parts.join("\n"),
          files,
          createdAt: Date.now(),
        });

        return Response.redirect(`/?share=${encodeURIComponent(token)}`, 303);
      })(),
    );
    return;
  }

  // Never intercept or cache API calls, HTML shell, or non-GET requests
  if (
    event.request.method !== "GET" ||
    url.pathname.startsWith("/api/") ||
    url.pathname === "/" ||
    url.pathname === "/index.html" ||
    url.pathname.startsWith("/.well-known/")
  ) {
    return;
  }

  // Cache-first ONLY for immutable hashed JS bundles and static shell assets
  const isHashedAsset = /^\/assets\/[^/]+\.[A-Za-z0-9_-]{6,}\.js$/.test(url.pathname);
  const isStaticShell = SHELL_STATIC_URLS.includes(url.pathname);
  if (!isHashedAsset && !isStaticShell) return;

  event.respondWith(
    (async () => {
      const cache = await caches.open(STATIC_CACHE);
      const cached = await cache.match(event.request);
      if (cached && isHashedAsset) return cached;
      try {
        const fresh = await fetch(event.request);
        if (fresh.ok && fresh.status === 200) {
          await cache.put(event.request, fresh.clone());
        }
        return fresh;
      } catch {
        if (cached) return cached;
        throw new Error("offline");
      }
    })(),
  );
});
