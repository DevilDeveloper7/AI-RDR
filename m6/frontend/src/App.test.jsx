// Read-only UI checks against the live Flask API (mock data). Start the backend first: python backend/run.py
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App.jsx'
import { endTour } from './onboarding/tourStore.js'
import { DEFAULT_PREFS, setPrefs } from './utils/prefs.js'

// The first-launch picker is covered by its own tests; everywhere else the analyst has already chosen a level.
beforeEach(() => { endTour(); localStorage.clear(); setPrefs({ ...DEFAULT_PREFS, experience: 'experienced' }) })
afterEach(() => { cleanup(); vi.restoreAllMocks() })
const open = (path) => render(<MemoryRouter initialEntries={[path]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}><App /></MemoryRouter>)
const see = (text) => waitFor(() => expect(screen.getAllByText(text).length).toBeGreaterThan(0), { timeout: 4000 })

describe('M6 screens render from the Flask API', () => {
  it('Dashboard: stats, live feed, honey files, threat intel, activity', async () => {
    open('/')
    await see('Live Alert Feed'); await see('A-2041'); await see('Monitored honey files'); await see('D3'); await see('TRIGGERED')
    await waitFor(() => expect(screen.getByText('Critical Alerts').nextSibling.textContent).toBe('2'))
    expect(screen.getByText('Recent Response Activity')).toBeTruthy()
    await see('Analyst override')
    expect(screen.getAllByRole('row').length).toBeGreaterThan(8)
  })
  it('Dashboard row opens Alert Detail; SHAP and Action are reachable from it', async () => {
    open('/')
    await see('Live Alert Feed')
    const row = (await screen.findAllByText('A-2041'))[0].closest('tr')
    fireEvent.click(row)
    await see('Alert A-2041'); await see('Detection explanation'); await see('Timeline')
    fireEvent.click(screen.getByText('View SHAP explanation'))
    await see('Detection Explanation'); await see('94%'); await see('write_rate')
    fireEvent.click(screen.getByText('Alert A-2041'))
    await see('Detection explanation')
    fireEvent.click(screen.getByText('Override response…'))
    await see('Override automatic response'); await see('Process frozen')
  })
  it('Alerts: full feed, filter, slide-over, open detail', async () => {
    open('/alerts')
    await see('Showing 1–20 of 80')
    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'Critical' } })
    await waitFor(() => expect(screen.queryByText('Showing 1–20 of 80')).toBeNull())
    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: '' } })
    await see('Showing 1–20 of 80')
    fireEvent.click((await screen.findAllByText('A-2041'))[0].closest('tr'))
    await see('Open Alert Detail')
    fireEvent.click(screen.getByText('Open Alert Detail'))
    await see('Detection explanation')
  })
  it('Honey Files, Threat Intelligence and Integration Status are not blank', async () => {
    open('/honey-files'); await see('budget_report.docx'); await see('TRIGGERED'); cleanup()
    open('/threat-intelligence'); await see('185.220.101.47'); await see('Indicator detail'); cleanup()
    open('/integrations'); await see('Telemetry contract'); await see('Run all checks')
    expect(screen.getAllByText('Stubbed').length).toBe(5)
    expect(screen.getAllByText('Mock · provisional').length).toBe(5)
  })
  it('SHAP shows a calm message when no explanation exists', async () => {
    open('/alerts/A-2042/shap'); await see('SHAP applies to ML detections only. Honey-file alerts bypass the ML stage.')
  })
})

describe('Loading, empty and error states', () => {
  it('shows an understandable message when Flask is unavailable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('Failed to fetch'))
    open('/integrations')
    await see('API unreachable')
    expect(screen.getByText('Retry')).toBeTruthy()
  })
  it('shows the server error message for a 500 without technical details', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: false, status: 500, json: async () => ({ error: { code: 'INTERNAL_ERROR', message: 'An internal error occurred.' } }),
    })
    open('/honey-files')
    await see('An internal error occurred.')
  })
  it('treats a non-JSON reply as a malformed response', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, status: 200, json: async () => { throw new Error('bad json') } })
    open('/threat-intelligence')
    await see('Malformed response from server')
  })
  it('shows a not-found message without a pointless Retry button', async () => {
    open('/alerts/A-9999')
    await see('Alert A-9999 was not found.')
    expect(screen.queryByText('Retry')).toBeNull()
  })
  it('rejects an invalid alert id with the API message', async () => {
    open('/alerts/not-an-id')
    await see('Alert ID must look like A-1234.')
  })
  it('shows the empty state when no alerts match the filters', async () => {
    open('/alerts')
    await see('Showing 1–20 of 80')
    fireEvent.change(screen.getByLabelText('Search alerts'), { target: { value: 'zzz-no-match' } })
    await see('No alerts match the current filters.')
    await see('0 results')
  })
  it('renders every screen without React console errors', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    for (const [path, text] of [['/', 'Live Alert Feed'], ['/alerts', 'All alerts'], ['/alerts/A-2041', 'Detection explanation'],
      ['/alerts/A-2041/shap', 'Feature contributions'], ['/alerts/A-2041/action', 'Acknowledge'], ['/honey-files', 'Monitored honey files'],
      ['/threat-intelligence', 'Indicators'], ['/integrations', 'Components'], ['/help', 'Response workflow'], ['/profile', 'Analyst Profile and Settings']]) {
      open(path); await see(text); cleanup()
    }
    expect(errors.mock.calls.map((c) => String(c[0]).slice(0, 120))).toEqual([])
  })
})

describe('Top bar, summary cards, status column and branding', () => {
  const textbox = () => screen.getByLabelText('Search all alerts')

  it('has no notification button; the analyst name is on the Profile page, opened from the nav avatar', async () => {
    open('/')
    await see('Live Alert Feed')
    expect(screen.queryByLabelText('Notifications')).toBeNull()
    expect(screen.queryByText('A. Khan')).toBeNull()
    expect(screen.getByLabelText('Profile and settings').getAttribute('href')).toBe('/profile')
    fireEvent.click(screen.getByLabelText('Profile and settings'))
    await see('Analyst Profile and Settings'); await see('Muhammad Alam')
  })

  it('top search runs against the alert API on Enter, can be cleared, and shares the Alerts filter', async () => {
    open('/')
    await see('Live Alert Feed')
    fireEvent.change(textbox(), { target: { value: 'enc_worker' } })
    fireEvent.keyDown(textbox(), { key: 'Enter' })
    await see('Showing 1–8 of 8')                      // enc_worker alerts only
    expect(screen.queryByText('A-2040')).toBeNull()
    expect(screen.getAllByText('A-2041').length).toBeGreaterThan(0)
    expect(screen.getByLabelText('Search alerts', { selector: '.filters input' }).value).toBe('enc_worker')
    fireEvent.click(screen.getByLabelText('Clear search'))
    await see('Showing 1–20 of 80')
    expect(textbox().value).toBe('')
  })

  it('top search keeps filters that are already applied and Escape clears it', async () => {
    open('/alerts?severity=Critical')
    await waitFor(() => expect(screen.getByText(/Showing 1–\d+ of \d+/)).toBeTruthy())
    fireEvent.change(textbox(), { target: { value: 'HOST-03' } })
    fireEvent.keyDown(textbox(), { key: 'Enter' })
    await waitFor(() => expect(screen.getByLabelText('Severity').value).toBe('Critical'))
    await see('Showing 1–8 of 8')                      // Critical AND HOST-03
    fireEvent.keyDown(textbox(), { key: 'Escape' })
    await waitFor(() => expect(textbox().value).toBe(''))
  })

  it('summary cards are links that open the matching filtered Alerts view', async () => {
    open('/')
    await see('Live Alert Feed')
    const card = (name) => screen.getByText(name).closest('a')
    expect(card('Active Alerts').getAttribute('href')).toBe('/alerts?response_state=Frozen')
    fireEvent.click(card('Critical Alerts'))
    await see('Showing 1–2 of 2')
    expect(screen.getByLabelText('Severity').value).toBe('Critical')
    expect(screen.getByLabelText('Response state').value).toBe('Frozen')
    cleanup()

    open('/')
    await see('Live Alert Feed')
    fireEvent.click(card('Active Alerts'))
    await see('Showing 1–3 of 3')
    expect(screen.getByLabelText('Response state').value).toBe('Frozen')
    cleanup()

    open('/')
    await see('Live Alert Feed')
    fireEvent.click(card('Systems Monitored'))
    await see('Monitored honey files')
  })

  it('status and action are separate table columns so rows line up', async () => {
    open('/alerts')
    await see('Showing 1–20 of 80')
    const row = screen.getAllByText('A-2041')[0].closest('tr')
    const cells = row.querySelectorAll('td')
    expect(cells.length).toBe(8) // severity is the row's left-edge line, not a column
    expect(cells[6].textContent).toBe('Open')
    expect(cells[7].textContent).toBe('Investigate')
  })

  it('shows the logo and a nav entry for every screen', async () => {
    open('/')
    await see('Live Alert Feed')
    const logo = document.querySelector('.logo svg')
    expect(logo.getAttribute('aria-label')).toBe('AI-RDR')
    const nav = screen.getByRole('navigation', { name: 'Primary' })
    expect(within(nav).getAllByRole('link').map((a) => a.getAttribute('aria-label'))).toEqual(
      ['Dashboard', 'Alerts', 'Honey Files', 'Threat Intelligence', 'Integrations', 'Profile and settings'])
    expect(within(nav).getByLabelText('Dashboard').getAttribute('aria-current')).toBe('page')
  })
})


describe('Redesign additions', () => {
  const textbox = () => screen.getByLabelText('Search all alerts')

  it('Alert Detail shows only supporting signals the API provides, and the model confidence', async () => {
    open('/alerts/A-2041')
    await see('Risk Fusion Detection'); await see('ML probability 0.94'); await see('Matching malicious file hash'); await see('Matching suspicious IP address')
    await see('Honey-file interaction on this host (budget_report.docx)')
    expect(screen.getByLabelText('ML confidence').textContent).toContain('94%')
  })

  it('Alert Detail for a honey-file alert has no ML confidence panel', async () => {
    open('/alerts/A-2042')
    await see('Risk Fusion Detection'); await see('Honey-file interaction')
    expect(screen.queryByLabelText('ML confidence')).toBeNull()
  })

  it('top search opens a threat-intelligence indicator when the text identifies one', async () => {
    open('/')
    await see('Live Alert Feed')
    fireEvent.change(textbox(), { target: { value: '185.220' } })
    fireEvent.keyDown(textbox(), { key: 'Enter' })
    await see('Indicator detail')
    await waitFor(() => expect(screen.getByText('Open alert A-2041')).toBeTruthy())
    expect(screen.getAllByText('185.220.101.47').length).toBeGreaterThan(0)
  })

  it('long hashes are shown shortened, like 9f2c…e41a', async () => {
    open('/threat-intelligence')
    await see('Indicator detail')
    expect(screen.getAllByText('9f2c…e41a').length).toBeGreaterThan(0)
  })

  it('Honey Files: decoy ids, alert buttons and row selection', async () => {
    open('/honey-files')
    await see('Decoy ID'); await see('D6')
    expect(screen.getAllByText('Alert created').length).toBe(2)
    fireEvent.click(screen.getByText('hr_records.docx').closest('tr'))
    await waitFor(() => expect(screen.getByText(/Selected:/)).toBeTruthy())
    expect(screen.getByText(/Selected:/).textContent).toContain('hr_records.docx on HOST-06')
  })

  it('Integrations: Check is offered for M1-M5 only, because the API rejects M6', async () => {
    open('/integrations')
    await see('Telemetry contract')
    expect(screen.getAllByText('Check').length).toBe(5)
  })

  it('Profile: appearance switches apply to the page and are remembered; profile edits are validated and saved', async () => {
    localStorage.clear()
    setPrefs({ ...DEFAULT_PREFS, experience: 'experienced' }) // start from the defaults; main.jsx applies saved preferences the same way at start-up
    open('/profile')
    await see('Analyst Profile and Settings')
    expect(screen.getByLabelText('Compact tables').getAttribute('aria-checked')).toBe('true')
    expect(document.documentElement.dataset.density).toBe('compact')
    fireEvent.click(screen.getByLabelText('Compact tables'))
    expect(document.documentElement.dataset.density).toBe('comfortable')
    fireEvent.click(screen.getByLabelText('Dark appearance'))
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(JSON.parse(localStorage.getItem('ai-rdr-m6.prefs')).dark).toBe(true)
    fireEvent.click(screen.getByLabelText('Dark appearance'))
    fireEvent.click(screen.getByLabelText('Compact tables'))

    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'not-an-email' } })
    fireEvent.click(screen.getByText('Save changes'))
    await see('Enter a valid email address')
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'analyst@example.com' } })
    fireEvent.change(screen.getByLabelText('Full name'), { target: { value: 'Priya Nair Shah' } })
    fireEvent.click(screen.getByText('Save changes'))
    await see('Profile saved in this browser')
    expect(screen.getAllByText('Priya Nair').length).toBeGreaterThan(0)
    expect(screen.getByLabelText('Profile and settings').textContent).toContain('P')
  })

  it('Profile: Log Out is disabled because there is no session to end', async () => {
    open('/profile')
    await see('Account')
    expect(screen.getByText('Log Out').closest('button').disabled).toBe(true)
  })
})


describe('Onboarding, Help and PWA', () => {
  it('first launch asks for an experience level, remembers it, and does not ask again', async () => {
    setPrefs({ ...DEFAULT_PREFS, experience: null })
    open('/')
    await see('Welcome to AI-RDR')
    expect(screen.getByLabelText(/Beginner/)).toBeTruthy(); expect(screen.getByLabelText(/Intermediate/)).toBeTruthy(); expect(screen.getByLabelText(/Experienced/)).toBeTruthy()
    fireEvent.click(screen.getByLabelText(/Experienced/))
    fireEvent.click(screen.getByText('Open dashboard'))
    await waitFor(() => expect(screen.queryByText('Welcome to AI-RDR')).toBeNull())
    expect(JSON.parse(localStorage.getItem('ai-rdr-m6.prefs')).experience).toBe('experienced')
    cleanup(); open('/')
    await see('Live Alert Feed')
    expect(screen.queryByText('Welcome to AI-RDR')).toBeNull()
  })

  it('Skip on first launch is remembered', async () => {
    setPrefs({ ...DEFAULT_PREFS, experience: null })
    open('/')
    await see('Welcome to AI-RDR')
    fireEvent.click(screen.getByText('Skip'))
    await waitFor(() => expect(screen.queryByText('Welcome to AI-RDR')).toBeNull())
    expect(JSON.parse(localStorage.getItem('ai-rdr-m6.prefs')).experience).toBe('experienced')
  })

  it('the beginner tour starts, steps through, and can be skipped with Escape', async () => {
    setPrefs({ ...DEFAULT_PREFS, experience: null })
    open('/')
    await see('Welcome to AI-RDR')
    fireEvent.click(screen.getByText('Continue'))
    await see('Step 1 of 10'); await see('Navigation')
    fireEvent.click(screen.getByText('Next'))
    await see('Step 2 of 10'); await see('Search')
    fireEvent.keyDown(document, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByText(/Step 2 of 10/)).toBeNull())
  })

  it('the experience level can be changed and the tour replayed from the profile', async () => {
    open('/profile')
    await see('Guidance')
    fireEvent.click(screen.getByLabelText(/Intermediate/))
    expect(JSON.parse(localStorage.getItem('ai-rdr-m6.prefs')).experience).toBe('intermediate')
    fireEvent.click(screen.getByText('Replay tour'))
    await see('Step 1 of 4')
  })

  it('every tour target exists in the source as a data-tour anchor', async () => {
    const { TOURS } = await import('./onboarding/tourSteps.js')
    const { readFileSync, readdirSync } = await import('node:fs')
    const files = ['components', 'pages'].flatMap((d) => readdirSync(`src/${d}`).map((f) => readFileSync(`src/${d}/${f}`, 'utf8'))).join('\n')
    for (const step of [...TOURS.beginner, ...TOURS.intermediate]) {
      if (!step.target) continue
      const name = step.target.match(/data-tour="([^"]+)"/)[1]
      expect(files.includes(`data-tour="${name}"`) || files.includes(`'data-tour': '${name}'`)).toBe(true)
    }
  })

  it('Help covers the required topics and the integration states', async () => {
    open('/help')
    for (const t of ['What AI-RDR is', 'The M6 analyst console', 'Dashboard', 'Alerts and alert details', 'Honey Files', 'Threat Intelligence', 'Integrations', 'SHAP explanations', 'Response workflow', 'Troubleshooting']) await see(t)
    for (const s of ['Connected', 'Stubbed', 'Warning', 'Failed']) await see(s)
  })

  it('shows a clear offline notice and does not claim live monitoring works offline', async () => {
    open('/')
    await see('Live Alert Feed')
    Object.defineProperty(navigator, 'onLine', { value: false, configurable: true })
    window.dispatchEvent(new Event('offline'))
    await see('You are offline.')
    Object.defineProperty(navigator, 'onLine', { value: true, configurable: true })
    window.dispatchEvent(new Event('online'))
    await waitFor(() => expect(screen.queryByText('You are offline.')).toBeNull())
  })

  it('Install opens platform instructions when the browser offers no install prompt', async () => {
    open('/')
    await see('Live Alert Feed')
    fireEvent.click(screen.getByText('Install app'))
    await see('Install AI-RDR')
  })

  it('/welcome is a separate entry page with a Launch console link', async () => {
    open('/welcome')
    await see('Launch console')
    expect(screen.getByText('Launch console').getAttribute('href')).toBe('/')
    expect(screen.queryByRole('navigation', { name: 'Primary' })).toBeNull()
  })
})

describe('PWA files', () => {
  it('manifest is standalone, named AI-RDR and lists 192, 512 and maskable icons that exist', async () => {
    const { readFileSync, existsSync } = await import('node:fs')
    const m = JSON.parse(readFileSync('public/manifest.webmanifest', 'utf8'))
    expect(m.name).toBe('AI-RDR'); expect(m.display).toBe('standalone'); expect(m.start_url).toBe('/')
    const sizes = m.icons.map((i) => `${i.sizes}:${i.purpose}`)
    for (const s of ['192x192:any', '512x512:any', '192x192:maskable', '512x512:maskable']) expect(sizes).toContain(s)
    for (const i of m.icons) expect(existsSync(`public${i.src}`)).toBe(true)
    expect(existsSync('public/icons/apple-touch-icon.png')).toBe(true)
    expect(existsSync('public/offline.html')).toBe(true)
  })

  it('service worker never touches /api/, never caches non-GET or cross-origin requests, and caches only static paths', async () => {
    const { readFileSync } = await import('node:fs')
    const sw = readFileSync('public/sw.js', 'utf8')
    expect(sw).toContain("url.pathname.startsWith('/api/')) return")
    expect(sw).toContain("req.method !== 'GET'")
    expect(sw).toContain('url.origin !== self.location.origin')
    expect(sw).toMatch(/STATIC_PATH = \/\^\\\/\(assets\\\/\|icons/)
    expect(sw).not.toMatch(/api\/v1.*cache\.put/s)
    expect(sw).toContain('SKIP_WAITING')
  })
})

describe('Layout, severity and tags', () => {
  it('navigation is an icon-only strip; Help and Install live in the header', async () => {
    open('/')
    await see('Live Alert Feed')
    const strip = document.querySelector('aside.side')
    expect(strip.textContent).toMatch(/^[A-Z]$/) // only the profile initial, no text labels
    expect(screen.getByRole('navigation', { name: 'Primary' }).querySelectorAll('a').length).toBe(6)
    const header = document.querySelector('header.topbar')
    expect(header.querySelector('a[aria-label="Help"]').getAttribute('href')).toBe('/help')
    expect(header.querySelector('[role="search"]')).toBeTruthy()
    expect(header.textContent).toContain('Install')
    expect(document.querySelector('.nav-ind')).toBeTruthy()
  })

  it('alert rows show severity as a left-edge line with an accessible label, not as a pill', async () => {
    open('/')
    await see('Live Alert Feed'); await see('A-2041')
    const row = screen.getAllByText('A-2041')[0].closest('tr')
    expect(row.getAttribute('data-sev')).toBe('Critical')
    expect(row.querySelector('td').getAttribute('title')).toBe('Severity: Critical')
    expect(row.querySelector('td .sr').textContent).toContain('Severity: Critical')
    expect(row.querySelector('.tag.crit')).toBeNull()
    expect(document.querySelector('.legend').textContent).toBe('CriticalHighMedium')
  })

  it('status tags come from one component: Frozen, Verifying and Open are separate filled tags', async () => {
    open('/')
    await see('Live Alert Feed'); await see('A-2041')
    const row = screen.getAllByText('A-2041')[0].closest('tr')
    const tags = [...row.querySelectorAll('.tag')].map((n) => [n.textContent, n.className])
    expect(tags).toEqual([['Frozen', 'tag cool'], ['Verifying', 'tag info'], ['Open', 'tag gr']])
  })

  it('integration states keep distinct tones', async () => {
    open('/integrations')
    await see('Components')
    const stubbed = screen.getAllByText('Stubbed')[0]
    expect(stubbed.className).toBe('tag stub')
    expect(screen.getByText('Connected').className).toBe('tag ok')
  })

  it('profile separates editable details from read-only account information', async () => {
    open('/profile')
    await see('Profile details')
    expect(screen.getByText('Editable · saved in this browser')).toBeTruthy()
    expect(screen.getByText('Read only')).toBeTruthy()
    expect(screen.getByLabelText('Full name').tagName).toBe('INPUT')
  })
})
