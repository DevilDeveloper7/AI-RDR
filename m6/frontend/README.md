# AI-RDR M6 Analyst Console (frontend)

React 18 + Vite + react-router. Installable as a PWA. Talks to the existing Flask API at `/api/v1`.

## Run

```bash
npm install
npm run dev        # http://localhost:5173, /api is forwarded to Flask on 127.0.0.1:5001
npm test           # needs the Flask backend running on :5001 (tests use the live API)
npm run build      # production build in dist/, also stamps the service worker with a build id
npm run preview    # serve dist/ on http://localhost:4173 (service worker and install work here)
```

The service worker is registered in production builds only (`npm run build` then `npm run preview`). It does not run under `npm run dev`.

## Pages

| Route | Purpose |
| --- | --- |
| `/` | Dashboard |
| `/alerts`, `/alerts/:id`, `/alerts/:id/action`, `/alerts/:id/shap` | Alerts, detail, response actions, SHAP |
| `/honey-files`, `/threat-intelligence`, `/integrations` | Context and status |
| `/help` | Help (product, screens, integration states, troubleshooting) |
| `/profile` | Profile, appearance, notifications, experience level, replay tour |
| `/welcome` | Small public entry page: introduction with Launch console / Install app |

## Visual system

- **Layout:** three connected zones on a warm grey frame: an icon-only navigation strip (`Sidebar.jsx`), a header with search, Help and Install (`AppHeader.jsx`), and the content area. Pages scroll inside the content area. On phones the strip becomes a bottom bar.
- **Navigation indicator:** one selection surface glides between items (plain ease, no bounce). Names appear as tooltips.
- **Shapes:** radii are tokens in `tokens.css`. Where the browser supports `corner-shape`, surfaces, controls and tags use `--corner: superellipse(1.7)` (about 60% smoothing); other browsers get ordinary rounded corners of the same size.
- **Status tags:** filled pills, one tone per status, defined once in `Badge.jsx` (`StatusTag`) with `--tg-*` tokens for light and dark.
- **Severity:** a 3px coloured line on the left of alert rows (Critical red, High orange, Medium amber). Screen readers get "Severity: X" in the row; a legend sits in the table header.
- **Dashboard summary:** `MetricTile.jsx`; one connected band. Meters are computed from the real values.
- **Splash and entrance:** the splash is plain HTML/CSS in `index.html`, shown once per browser session (every cold start of the installed app). The dashboard entrance (`useEntrance.js`, `CountUp.jsx`) plays once per launch, waits for the splash, and never delays data. Both respect reduced motion.

## Onboarding

First launch asks for Beginner, Intermediate or Experienced (stored in the saved preferences as `experience`).
Beginner runs a 10-step spotlight tour, Intermediate a 4-step tour, Experienced goes straight to the dashboard.
The tour points at elements marked with `data-tour="..."`; steps are defined in `src/onboarding/tourSteps.js`.
The level can be changed and the tour replayed from Help and from the profile page.

## PWA and security

- `public/manifest.webmanifest`, icons in `public/icons/` (192, 512, maskable 192/512, Apple touch 180, favicon), `public/offline.html`, `public/sw.js`.
- The service worker caches static frontend files only (offline page, icons, manifest, hashed `/assets/*`).
- It never intercepts `/api/`, non-GET or cross-origin requests, and never stores HTML pages. Alerts, threat intelligence, honey-file data and response actions always go to the network.
- Navigations are network-first. Offline, the analyst sees `offline.html`; inside an open console an offline banner states that live monitoring and response actions are unavailable.
- A new version waits until the analyst selects "Refresh to update"; it never reloads on its own.
- No authentication or token handling was added or changed. Browser storage holds only UI preferences (name, theme, density, notification choices, experience level).

## Deployment notes (not needed for local development)

- **Same origin** (recommended): serve `dist/` and proxy `/api` to Flask from the same host (nginx, Caddy, or Flask serving `dist/`). No CORS configuration is needed and the PWA works as is.
- **Different origins**: the frontend calls `/api/v1` relative to its own origin by default. Either proxy `/api` as above, or build with `VITE_API_BASE_URL=https://api.example.com/api/v1` and enable CORS in Flask for the frontend origin (for example `flask-cors` with `origins=["https://console.example.com"]`, methods GET/POST/OPTIONS, header `Content-Type`). The service worker deliberately ignores cross-origin API requests, so nothing from that API is cached.
- PWA install requires HTTPS (or `localhost`).
- Serve `sw.js` and `index.html` with `Cache-Control: no-cache` so updates are detected promptly.

## Known placeholders carried over from the original project

The Profile page values (name, role, two-factor "Enabled", 30-minute session timeout, "alerts handled") are static design placeholders; there is no sign-in or profile API yet. Notification choices are saved in the browser only and no notification delivery exists.
