/* PassVolt service worker.
 * Caches only the app's own files so it opens fast and installs as an app.
 * Vault data never goes through here: calls to Apps Script are on another
 * origin and are left alone, so nothing secret is ever cached.
 */
// BUILD must match <meta name="pv-build"> in index.html and BUILD in app.js.
const BUILD = '3.6.0';
const CACHE = 'passvolt-shell-' + BUILD;
const SHELL = [
  './',
  'index.html',
  'styles.css?v=' + BUILD,
  'app.js?v=' + BUILD,
  'manifest.webmanifest',
  'icons/icon.svg',
  'icons/icon-192.png',
  'icons/icon-512.png',
  'icons/icon-maskable-512.png',
  'icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Network first, so a new deployment shows up right away; the cache is the offline fallback.
// cache: 'no-cache' makes the browser check with GitHub Pages (a cheap 304 when nothing changed)
// instead of reusing its own copy for up to 10 minutes.
self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  event.respondWith(
    fetch(req, { cache: 'no-cache' })
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: true }).then((hit) => hit || caches.match('index.html')))
  );
});
