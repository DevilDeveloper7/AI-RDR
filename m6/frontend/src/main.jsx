import React from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import '@fontsource-variable/inter'
import './styles/tokens.css'
import './styles/app.css'
import App from './App.jsx'
import { applyPrefs } from './utils/prefs.js'
import { registerServiceWorker } from './utils/pwa.js'

applyPrefs() // saved theme and table density, applied before the first paint
registerServiceWorker() // production builds only

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <App />
    </BrowserRouter>
  </React.StrictMode>
)

// Dismiss the splash screen once it has been visible long enough to read as a deliberate moment.
// The app underneath loads and fetches real data meanwhile; nothing is held back for the splash.
const splash = document.getElementById('splash')
if (splash) {
  const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  const wait = Math.max(0, (reduce ? 300 : 900) - performance.now())
  setTimeout(() => {
    splash.classList.add('out')
    document.body.classList.remove('splash-on')
    window.dispatchEvent(new Event('ai-rdr:splash-done'))
    setTimeout(() => splash.remove(), 400)
  }, wait)
}
