/* AI-RDR console service worker.
 *
 * Security rules (this is a security-monitoring application):
 *  - Only static frontend files are cached: the offline page, icons, manifest and the hashed /assets/* build files.
 *  - Nothing under /api/ is ever cached or even touched by this worker. Alerts, threat intelligence, honey-file data and
 *    response actions always go straight to the network. Cross-origin requests and non-GET requests are ignored too.
 *  - Page navigations are network-first and are never stored. Only when the network is unavailable is the offline page shown.
 *  - A new worker waits until the analyst chooses to refresh, so an update never interrupts an investigation.
 * The build id on the next line is filled in by scripts/stamp-sw.mjs after each build, so every release gets a new worker and cache name.
 */
const BUILD = '__BUILD_ID__'
const STATIC_CACHE = `ai-rdr-static-${BUILD}`
const PRECACHE = ['/offline.html', '/manifest.webmanifest', '/favicon.svg', '/icons/icon-192.png', '/icons/icon-512.png', '/icons/apple-touch-icon.png']
const STATIC_PATH = /^\/(assets\/|icons\/|favicon\.svg$|manifest\.webmanifest$)/

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(STATIC_CACHE).then((c) => c.addAll(PRECACHE)))
})

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys()
    await Promise.all(names.filter((n) => n.startsWith('ai-rdr-') && n !== STATIC_CACHE).map((n) => caches.delete(n)))
    await self.clients.claim()
  })())
})

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') self.skipWaiting()
})

self.addEventListener('fetch', (event) => {
  const req = event.request
  if (req.method !== 'GET') return
  const url = new URL(req.url)
  if (url.origin !== self.location.origin) return
  if (url.pathname.startsWith('/api/')) return // never intercept API traffic

  if (req.mode === 'navigate') {
    event.respondWith(fetch(req).catch(async () => (await caches.match('/offline.html')) || Response.error()))
    return
  }
  if (STATIC_PATH.test(url.pathname)) {
    event.respondWith((async () => {
      const cache = await caches.open(STATIC_CACHE)
      const hit = await cache.match(req)
      if (hit) return hit
      const res = await fetch(req)
      if (res.ok && res.type === 'basic') cache.put(req, res.clone())
      return res
    })())
  }
})
