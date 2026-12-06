/**
 * AIOS v5.0 — Progressive Web App Service Worker
 *
 * Caching policy:
 *  - Precache static app shell (/ui/, /ui/index.html, /ui/styles.css, /ui/app.js, /manifest.json).
 *  - Network-first with cache fallback for static app shell & UI assets.
 *  - NEVER cache /v1/*, /mcp, WebSocket upgrades, non-GET requests, or authenticated API calls.
 */

const CACHE_NAME = 'aios-shell-v5.0.0';
const SHELL_ASSETS = [
  '/ui/',
  '/ui/styles.css',
  '/ui/app.js',
  '/manifest.json',
];

function isNeverCacheRequest(request, url) {
  if (request.method !== 'GET') return true;
  if (url.origin !== self.location.origin) return true;
  if (url.pathname.startsWith('/v1/') || url.pathname === '/v1') return true;
  if (url.pathname.startsWith('/mcp')) return true;
  if (url.pathname === '/sw.js') return true;
  if (request.headers.has('authorization') || request.headers.has('x-aios-token')) return true;
  return false;
}

function isStaticShellAsset(pathname) {
  return (
    pathname === '/' ||
    pathname === '/ui' ||
    pathname === '/ui/' ||
    pathname === '/manifest.json' ||
    pathname.startsWith('/ui/') ||
    pathname.startsWith('/static/')
  );
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        Promise.allSettled(
          SHELL_ASSETS.map((asset) =>
            cache.add(new Request(asset, { cache: 'reload' })).catch(() => undefined)
          )
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith('aios-shell-') && k !== CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);

  // Strict bypass for all API, MCP, auth, and non-GET requests
  if (isNeverCacheRequest(request, url)) {
    return;
  }

  if (!isStaticShellAsset(url.pathname)) {
    return;
  }

  // Normalize cache key by stripping query string on static shell assets
  const normalizedUrl = new URL(url.pathname, self.location.origin);
  const cacheKey = new Request(normalizedUrl.href, { method: 'GET' });

  // Network-first with cache fallback for all static shell assets
  event.respondWith(
    fetch(request)
      .then((response) => {
        const cacheControl = (response && response.headers.get('cache-control')) || '';
        const noStore = /\bno-store\b/i.test(cacheControl);
        if (response && response.ok && response.type === 'basic' && !noStore) {
          const copy = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(cacheKey, copy)).catch(() => undefined);
        }
        return response;
      })
      .catch(() => caches.match(cacheKey))
  );
});
