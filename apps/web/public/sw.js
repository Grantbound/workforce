// Grantbound Workforce Service Worker (Desktop + Mobile Installable PWA)
// Security invariant: NEVER cache /api/*, /scim/*, or SSE streams so authorization,
// HMAC approvals, and audit logs are always served live from the Control Plane.

const CACHE_VERSION = 'gb-workforce-shell-v4';
const PRECACHE_URLS = [
  '/',
  '/manifest.webmanifest',
  '/offline.html',
  '/icons/icon.svg',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_VERSION)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_VERSION).map((k) => caches.delete(k))),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Fail-closed: API, SCIM, and SSE streams are always live network-only
  if (
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/scim/') ||
    req.headers.get('accept')?.includes('text/event-stream')
  ) {
    return;
  }

  // Navigation requests: Network-first with cached app shell -> offline.html fallback
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE_VERSION).then((c) => c.put('/', copy)).catch(() => {});
          }
          return res;
        })
        .catch(async () => {
          const cachedShell = await caches.match('/');
          if (cachedShell) return cachedShell;
          return (await caches.match('/offline.html')) || Response.error();
        }),
    );
    return;
  }

  // Static app assets (/assets/*, /icons/*, manifest): Stale-While-Revalidate
  event.respondWith(
    caches.match(req).then((cached) => {
      const networkFetch = fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE_VERSION).then((c) => c.put(req, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => cached);

      return cached || networkFetch;
    }),
  );
});

function safeSameOriginUrl(raw) {
  try {
    const parsed = new URL(typeof raw === 'string' && raw ? raw : '/?tab=mobile', self.location.origin);
    if (parsed.origin === self.location.origin) {
      return parsed.pathname + parsed.search + parsed.hash;
    }
  } catch {
    // fall through to default
  }
  return '/?tab=mobile';
}

self.addEventListener('push', (event) => {
  const data = event.data
    ? event.data.json()
    : { title: 'Grantbound Approval Required', body: 'Open Workforce to review HMAC diff.' };
  const targetUrl = safeSameOriginUrl(data.url);
  event.waitUntil(
    self.registration.showNotification(data.title || 'Grantbound Approval Required', {
      body: data.body || 'Tap to approve, deny, or trigger Kill Switch.',
      icon: '/icons/icon-192.png',
      badge: '/icons/icon-192.png',
      tag: data.requestId || 'grantbound-approval',
      requireInteraction: true,
      data: { url: targetUrl },
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const targetUrl = safeSameOriginUrl(event.notification.data && event.notification.data.url);
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ('focus' in client) {
          client.navigate(targetUrl).catch(() => {});
          return client.focus();
        }
      }
      return self.clients.openWindow(targetUrl);
    }),
  );
});
