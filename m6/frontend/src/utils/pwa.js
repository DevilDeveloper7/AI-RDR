import { useEffect, useState, useSyncExternalStore } from 'react'

// Progressive Web App helpers: install prompt, service worker registration/update, and online status.
// Nothing here touches the API. The service worker itself (public/sw.js) caches static frontend files only.

const standalone = () =>
  typeof window !== 'undefined' &&
  ((window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true)

let deferredPrompt = null
let state = { canPrompt: false, installed: standalone(), updateReady: false }
const listeners = new Set()
const set = (patch) => { state = { ...state, ...patch }; listeners.forEach((l) => l()) }

if (typeof window !== 'undefined') {
  // Chromium browsers fire this once, early. It is captured here, at import time, so the Install button can use it later.
  window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); deferredPrompt = e; set({ canPrompt: true }) })
  window.addEventListener('appinstalled', () => { deferredPrompt = null; set({ canPrompt: false, installed: true }) })
  if (window.matchMedia) window.matchMedia('(display-mode: standalone)').addEventListener?.('change', () => set({ installed: standalone() }))
}

const subscribe = (l) => { listeners.add(l); return () => listeners.delete(l) }
export const usePwa = () => useSyncExternalStore(subscribe, () => state)

// Opens the browser's own install dialog. Resolves to true if the analyst accepted it.
export async function promptInstall() {
  if (!deferredPrompt) return false
  const evt = deferredPrompt
  deferredPrompt = null
  set({ canPrompt: false })
  evt.prompt()
  const choice = await evt.userChoice.catch(() => null)
  return choice?.outcome === 'accepted'
}

// Install instructions for browsers that have no install prompt (Safari, Firefox) or when the prompt is unavailable.
export function installGuide() {
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent
  const ios = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)
  const android = /Android/.test(ua)
  const firefox = /Firefox\//.test(ua) && !/Seamonkey/.test(ua)
  const edge = /Edg\//.test(ua)
  const safari = /Safari\//.test(ua) && !/Chrome\/|Chromium\/|Edg\/|CriOS|FxiOS/.test(ua)
  if (ios) return { name: 'iPhone or iPad', steps: ['Open this page in Safari.', 'Tap the Share button.', 'Choose “Add to Home Screen”, then tap Add.'], note: 'Other iOS browsers cannot install web apps; use Safari.' }
  if (android && firefox) return { name: 'Firefox on Android', steps: ['Open the browser menu.', 'Tap “Install”.'], note: 'If you do not see Install, open the console in Chrome instead.' }
  if (android) return { name: 'Android', steps: ['Open the browser menu (three dots).', 'Tap “Install app” or “Add to Home screen”.'] }
  if (firefox) return { name: 'Firefox on desktop', steps: ['Firefox on desktop does not install web apps.', 'Use the console in a browser tab, or open it in Chrome, Edge or Safari to install it.'] }
  if (safari) return { name: 'Safari on Mac', steps: ['Open the File menu.', 'Choose “Add to Dock…”, then click Add.'], note: 'Requires macOS Sonoma or later.' }
  if (edge) return { name: 'Microsoft Edge', steps: ['Click the install icon at the right of the address bar, or open the menu (…).', 'Choose Apps → “Install this site as an app”.'] }
  return { name: 'Chrome and other Chromium browsers', steps: ['Click the install icon at the right of the address bar, or open the browser menu.', 'Choose “Install AI-RDR…” (or Cast, save and share → Install page as app).'] }
}

// Registers the service worker in production builds only. A new version waits until the analyst chooses to refresh.
export function registerServiceWorker() {
  if (!import.meta.env.PROD || typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return
  window.addEventListener('load', async () => {
    try {
      const reg = await navigator.serviceWorker.register('/sw.js')
      const watch = (worker) => worker.addEventListener('statechange', () => {
        if (worker.state === 'installed' && navigator.serviceWorker.controller) { waiting = worker; set({ updateReady: true }) }
      })
      if (reg.waiting && navigator.serviceWorker.controller) { waiting = reg.waiting; set({ updateReady: true }) }
      reg.addEventListener('updatefound', () => reg.installing && watch(reg.installing))
      setInterval(() => reg.update().catch(() => {}), 60 * 60 * 1000)
    } catch { /* service worker unavailable: the console still works as a normal website */ }
  })
  // Reload only after the analyst chose "Refresh to update". A first-time install also changes the controller, and must not reload the page.
  let reloading = false
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (updateRequested && !reloading) { reloading = true; window.location.reload() }
  })
}
let waiting = null
let updateRequested = false
export const applyUpdate = () => { updateRequested = true; waiting?.postMessage({ type: 'SKIP_WAITING' }) }

export function useOnline() {
  const [online, setOnline] = useState(typeof navigator === 'undefined' ? true : navigator.onLine)
  useEffect(() => {
    const on = () => setOnline(true)
    const off = () => setOnline(false)
    window.addEventListener('online', on); window.addEventListener('offline', off)
    return () => { window.removeEventListener('online', on); window.removeEventListener('offline', off) }
  }, [])
  return online
}
