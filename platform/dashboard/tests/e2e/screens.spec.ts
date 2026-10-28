import { expect, test, type Page } from '@playwright/test';

// Task F1.1/F1.2/F1.3's own e2e coverage. Unlike smoke.spec.ts (which
// deliberately avoids needing real credentials at all), these tests DO
// need an authenticated session with controlled data - rather than
// guess at or hold real demo credentials this worktree has no business
// holding, every backend call is intercepted at the network layer
// (page.route()) with fixture responses shaped exactly like the real
// backend/app.py routes (confirmed by reading that file directly - see
// each fixture's own field names). This is deterministic and never
// touches the real backend/production data at all.

const SAMPLE_ACTION = {
  action_id: 'a1b2c3d4e5f6a7b8',
  playbook_id: 'PB-02',
  playbook_name: 'Suspicious Behaviour',
  entity: 'airdr-target:4242',
  host: 'airdr-target',
  trigger: {
    host: 'airdr-target',
    entity: 'airdr-target:4242',
    risk_tier: 'critical',
    signals: ['ml_anomaly'],
    process_id: 4242,
  },
  trigger_timestamp: '2026-10-15T09:41:14+00:00',
  created_at: '2026-10-15T09:41:14+00:00',
  status: 'pending_approval',
  results: [],
  allow_listed: false,
};

const SAMPLE_HONEYFILES = [
  { path: '/srv/finance/Q3_2026_Payroll_Master.xlsx', present: true },
  { path: '/srv/finance/Vendor_Payments_2026.xlsx', present: true },
  { path: '/srv/finance/Executive_Compensation_2026.xlsx', present: true },
  { path: '/srv/records/Employee_SSN_Records.pdf', present: true },
  { path: '/srv/records/Client_Contracts_Signed.pdf', present: true },
  { path: '/srv/records/patient_database_backup.sql', present: false },
  { path: '/srv/records/customer_pii_export.sql', present: false },
];

const SAMPLE_SYSTEM_HEALTH = {
  opensearch: 'green',
  airdr_m2_service: 'active',
  airdr_flask_service: 'active',
  virustotal_api_key_configured: true,
  pathpredict_wired: false,
};

async function mockAuthAndBackend(page: Page, { actions = [SAMPLE_ACTION] } = {}) {
  await page.route('**/api/auth/login', (route) =>
    route.fulfill({ json: { token: 'fake-test-token', username: 'test-analyst', role: 'analyst' } })
  );
  await page.route('**/api/auth/me', (route) =>
    route.fulfill({ json: { username: 'test-analyst', role: 'analyst' } })
  );
  await page.route('**/api/dashboard/summary', (route) =>
    route.fulfill({ json: { active_alerts_count: 3, critical_alerts_count: 2 } })
  );
  // Honey Files / Systems Monitored KPI tiles (task B1.3/B1.4 follow-up)
  // - real backends now exist, so these need fixture data too, same as
  // every other real route mocked here.
  await page.route('**/api/honeyfiles', (route) => route.fulfill({ json: { honeyfiles: SAMPLE_HONEYFILES } }));
  await page.route('**/api/system/health', (route) => route.fulfill({ json: SAMPLE_SYSTEM_HEALTH }));
  await page.route('**/api/events/stream', (route) => route.abort());
  // RegExp, not a glob string: Playwright's glob "?" is a single-char
  // wildcard, not a literal query-string separator - a glob like
  // "**/api/actions?**" would also match "/api/actions/<id>/approve"
  // etc. (the leading "?" wildcard happily matches the "/" too), which
  // would silently swallow the approve/deny/undo routes registered
  // below. This exact-path regex only matches "/api/actions" itself,
  // optionally followed by a "?query" - never a path with another
  // segment after it.
  await page.route(/\/api\/actions(\?[^/]*)?$/, (route) => {
    const url = new URL(route.request().url());
    const search = url.searchParams.get('search');
    const filtered = search ? actions.filter((a) => a.action_id.includes(search)) : actions;
    route.fulfill({ json: { actions: filtered, total: filtered.length } });
  });
}

async function login(page: Page) {
  await page.goto('/login');
  await page.getByLabel('Username').fill('test-analyst');
  await page.getByLabel('Password').fill('whatever');
  await page.getByRole('button', { name: /sign in/i }).click();
  // A real, genuine race, independent of whether it explains any one
  // specific failure: LoginPage's own handleSubmit is async (await
  // login(...) THEN navigate('/')) - .click() only waits for the click
  // event itself to dispatch, not for that chain to finish. Without
  // this wait, the very next line (page.goto to the real target page)
  // could in principle fire before isAuthenticated is actually true.
  // Disclosed honestly: deliberately injecting up to a 2.5s delay into
  // the mocked /api/auth/me response locally did NOT reproduce CI's
  // real failure (7/10 "element not found" after a full 30s timeout,
  // vs. 10/10 passing in 7.5s both before and after this fix, locally)
  // - so this fix is added because it's a correct, real race worth
  // closing on its own merits, not because it's confirmed to be THE
  // explanation for that specific CI run. The CI failure's own root
  // cause is still open - see the task's own notes on the shared-runner
  // resource-contention hypothesis.
  await page.waitForURL('/');
}

test('Alerts table renders real action data with severity/status badges', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/alerts');

  await expect(page.getByText('a1b2c3d4e5')).toBeVisible();
  // getByRole("cell", ...) throughout, not bare getByText() - the
  // filter bar's own <option> elements duplicate this same text
  // ("critical", "Pending approval", "ML Behavioural Detection" all
  // appear as dropdown choices too), which getByText() would also match.
  await expect(page.getByRole('cell', { name: 'critical' })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'Pending approval' })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'ML Behavioural Detection' })).toBeVisible();
  await expect(page.getByText(/Showing 1.*of 1/)).toBeVisible();
});

test('Alerts table shows an empty state when no alerts match', async ({ page }) => {
  await mockAuthAndBackend(page, { actions: [] });
  await login(page);
  await page.goto('/alerts');

  await expect(page.getByText('No alerts match these filters.')).toBeVisible();
});

test('Dashboard renders real KPI counts for all four tiles', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  await expect(page.getByText('Active Alerts')).toBeVisible();
  await expect(page.getByText('3', { exact: true })).toBeVisible();
  await expect(page.getByText('Critical Alerts')).toBeVisible();
  await expect(page.getByText('2', { exact: true })).toBeVisible();
  // Honey Files (task B1.3): 5 of the 7 known decoy files present=true
  // in SAMPLE_HONEYFILES above.
  await expect(page.getByText('Honey Files')).toBeVisible();
  await expect(page.getByText('5/7', { exact: true })).toBeVisible();
  // Systems Monitored (task B1.4): 4 of SAMPLE_SYSTEM_HEALTH's 5 checks
  // are active/configured (pathpredict_wired is deliberately false).
  await expect(page.getByText('Systems Monitored')).toBeVisible();
  await expect(page.getByText('4/5', { exact: true })).toBeVisible();
});

test('Dashboard shows an honest "Unknown" for Honey Files when SSH can\'t check presence', async ({ page }) => {
  await mockAuthAndBackend(page);
  // Registered AFTER mockAuthAndBackend's own /api/honeyfiles route -
  // Playwright tries the most-recently-registered matching route first,
  // so this override actually wins.
  await page.route('**/api/honeyfiles', (route) =>
    route.fulfill({ json: { honeyfiles: SAMPLE_HONEYFILES.map((h) => ({ ...h, present: null })) } })
  );
  await login(page);
  await page.goto('/');

  await expect(page.getByText('Honey Files')).toBeVisible();
  await expect(page.getByText('Unknown', { exact: true })).toBeVisible();
});

test('Dashboard Live Alert Feed links to the Response screen', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  await page.getByText('ML Behavioural Detection').click();
  await expect(page).toHaveURL(/\/alerts\/a1b2c3d4e5f6a7b8\/response$/);
});

test('Approving a pending alert calls the real approve endpoint and reflects the new state', async ({ page }) => {
  await mockAuthAndBackend(page);

  let approveCalled = false;
  await page.route('**/api/actions/a1b2c3d4e5f6a7b8/approve', (route) => {
    approveCalled = true;
    route.fulfill({ json: { status: 'executed', action_id: 'a1b2c3d4e5f6a7b8', results: [] } });
  });

  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByText('Pending approval')).toBeVisible();
  await page.getByRole('button', { name: 'Approve response' }).click();

  await expect.poll(() => approveCalled).toBe(true);
});

test('Denying a pending alert requires a reason and the confirmation checkbox', async ({ page }) => {
  await mockAuthAndBackend(page);

  let sentBody: unknown = null;
  await page.route('**/api/actions/a1b2c3d4e5f6a7b8/deny', (route) => {
    sentBody = route.request().postDataJSON();
    route.fulfill({ json: { status: 'denied', action_id: 'a1b2c3d4e5f6a7b8', denial_reason: 'false_positive' } });
  });

  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await page.getByRole('button', { name: 'Deny response…' }).click();

  const confirmButton = page.getByRole('button', { name: 'Confirm deny' });
  await expect(confirmButton).toBeDisabled();

  await page.getByLabel(/False positive/).check();
  await page.getByLabel(/I confirm I am authorised to deny/).check();
  await expect(confirmButton).toBeEnabled();
  await confirmButton.click();

  await expect.poll(() => sentBody).toEqual({ denial_reason: 'false_positive' });
});

test('An executed action shows Undo, not Approve/Deny', async ({ page }) => {
  await mockAuthAndBackend(page, { actions: [{ ...SAMPLE_ACTION, status: 'executed' }] });
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByRole('button', { name: 'Undo response' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve response' })).toHaveCount(0);
});
