/* sw.js - Service Worker بازار هوشمند */
const CACHE = 'hb-v2';
const CORE = [
  './',
  './index.html',
  './admin.html',
  './staff.html',
  './translate.html',
  './tracking.html',
  './security.js',
  './manifest-customer.json',
  './manifest-admin.json',
  './icon-192.png',
  './icon-512.png',
  './icon-512-maskable.png',
  './icon-admin-192.png',
  './icon-admin-512.png'
];

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(CORE)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  e.respondWith(
    caches.match(req).then((cached) => {
      const net = fetch(req).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy)).catch(()=>{});
        return res;
      }).catch(() => cached);
      return cached || net;
    })
  );
});
