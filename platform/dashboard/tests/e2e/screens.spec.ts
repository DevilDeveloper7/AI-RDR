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
  { path: '/srv/finance/Q3_2026_Payroll_Master.xlsx', present: true, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
  { path: '/srv/finance/Vendor_Payments_2026.xlsx', present: true, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
  { path: '/srv/finance/Executive_Compensation_2026.xlsx', present: true, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
  { path: '/srv/records/Employee_SSN_Records.pdf', present: true, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
  { path: '/srv/records/Client_Contracts_Signed.pdf', present: true, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
  { path: '/srv/records/patient_database_backup.sql', present: false, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
  { path: '/srv/records/customer_pii_export.sql', present: false, deployed_at: '2026-09-21T13:19:40+00:00', source: 'static' },
];

const SAMPLE_SYSTEM_HEALTH = {
  opensearch: 'green',
  airdr_m2_service: 'active',
  airdr_flask_service: 'active',
  virustotal_api_key_configured: true,
  pathpredict_wired: false,
};

async function mockAuthAndBackend(
  page: Page,
  {
    actions = [SAMPLE_ACTION],
    role = 'analyst',
  }: { actions?: Array<Record<string, unknown> & { action_id: string }>; role?: 'analyst' | 'administrator' } = {}
) {
  await page.route('**/api/auth/login', (route) =>
    route.fulfill({ json: { token: 'fake-test-token', username: 'test-analyst', role } })
  );
  await page.route('**/api/auth/me', (route) =>
    route.fulfill({ json: { username: 'test-analyst', role } })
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
  // Systems Monitored: 3 of SAMPLE_SYSTEM_HEALTH's 4 checks are healthy
  // (pathpredict_wired is deliberately false). The retired VirusTotal key
  // is no longer counted, even though the fixture still sets it.
  await expect(page.getByText('Systems Monitored')).toBeVisible();
  await expect(page.getByText('3/4', { exact: true })).toBeVisible();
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

test('Denying can be reasoned as our own confirmed authorized activity', async ({ page }) => {
  // Added 2026-10-29: for denying a real detection tripped by our OWN
  // activity (e.g. testing honey-file create/edit/delete) - distinct
  // from "false positive" (the detection itself was wrong - it wasn't,
  // here) and "wrong playbook" (the response was also correct).
  await mockAuthAndBackend(page);

  let sentBody: unknown = null;
  await page.route('**/api/actions/a1b2c3d4e5f6a7b8/deny', (route) => {
    sentBody = route.request().postDataJSON();
    route.fulfill({
      json: { status: 'denied', action_id: 'a1b2c3d4e5f6a7b8', denial_reason: 'confirmed_authorized_activity' },
    });
  });

  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await page.getByRole('button', { name: 'Deny response…' }).click();
  await page.getByLabel(/This action has been confirmed/).check();
  await page.getByLabel(/I confirm I am authorised to deny/).check();
  await page.getByRole('button', { name: 'Confirm deny' }).click();

  await expect.poll(() => sentBody).toEqual({ denial_reason: 'confirmed_authorized_activity' });
});

test('An executed action shows Undo, not Approve/Deny', async ({ page }) => {
  await mockAuthAndBackend(page, { actions: [{ ...SAMPLE_ACTION, status: 'executed' }] });
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByRole('button', { name: 'Undo response' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve response' })).toHaveCount(0);
});

// Real dashboard gap, found live 2026-10-29: this screen used to show
// action.entity (host[:pid], never a real process name) unlabeled under
// "Process" - action_id 9fdda1f7f651b482 showed "Process: airdr-target"
// with no further detail, even though the underlying pipeline sometimes
// captures a real process_name/user_id (backend/ml_scoring.py's
// build_live_windows()).
test('Process/User show the real captured attribution when present', async ({ page }) => {
  // ml_detection present below enables useAlertExplanation's fetch -
  // mock it here (not in the shared helper) since most other tests in
  // this file never set ml_detection and never trigger it.
  await page.route('**/api/alerts/*/explanation', (route) =>
    route.fulfill({ json: { action_id: 'a1b2c3d4e5f6a7b8', available: false } })
  );
  await mockAuthAndBackend(page, {
    actions: [
      {
        ...SAMPLE_ACTION,
        trigger: {
          ...SAMPLE_ACTION.trigger,
          ml_detection: {
            model_version: 'v4',
            feature_window_seconds: 30,
            encryption_rate: null,
            anomaly_score: 0.91,
            predicted_label: 'ransomware',
            confidence_level: 'critical',
            host_id: 'airdr-target',
            process_id: 4242,
            window_index: 0,
            file_mod_rate: 12.0,
            n_events: 40,
            write_read_ratio: 2.0,
            rename_rate: 1.0,
            unique_extensions_touched: 3,
            event_mask: 2,
            entropy_score: null,
            process_name: 'python3',
            user_id: '1001',
          },
        },
      },
    ],
  });
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByText('python3 (PID 4242)')).toBeVisible();
  await expect(page.getByText('1001', { exact: true })).toBeVisible();
  await expect(page.getByText('Not captured for this alert')).toHaveCount(0);
});

test('Process/User show an honest fallback when not captured', async ({ page }) => {
  // SAMPLE_ACTION's own trigger has no ml_detection at all - the real,
  // common case for a non-ML-sourced (e.g. honey-file) trigger.
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  // Appears twice (Process row + User row) - never silently falls back
  // to printing the raw host/entity string as if it were a process name.
  await expect(page.getByText('Not captured for this alert')).toHaveCount(2);
});

// Same root cause as the two tests above, found while investigating a
// user report that the "Process" field looked inconsistent between
// screens (2026-10-29) - the Dashboard's live feed and the Alerts list
// both still rendered action.entity under a "Process / activity" header,
// the exact same host[:pid]-as-process mislabeling ResponsePage's own
// "Process" field was already fixed for. Host is its own separate
// column on both tables - this only ever concerns the Process column.
test('Dashboard live feed shows the real process name, not the raw host:pid entity', async ({ page }) => {
  await mockAuthAndBackend(page, {
    actions: [
      {
        ...SAMPLE_ACTION,
        trigger: {
          ...SAMPLE_ACTION.trigger,
          ml_detection: {
            model_version: 'v4',
            feature_window_seconds: 30,
            encryption_rate: null,
            anomaly_score: 0.91,
            predicted_label: 'ransomware',
            confidence_level: 'critical',
            host_id: 'airdr-target',
            process_id: 4242,
            window_index: 0,
            file_mod_rate: 12.0,
            n_events: 40,
            write_read_ratio: 2.0,
            rename_rate: 1.0,
            unique_extensions_touched: 3,
            event_mask: 2,
            entropy_score: null,
            process_name: '/usr/bin/chmod',
            user_id: '0',
          },
        },
      },
    ],
  });
  await login(page);
  await page.goto('/');

  await expect(page.getByRole('cell', { name: '/usr/bin/chmod (PID 4242)' })).toBeVisible();
  await expect(page.getByText('airdr-target:4242')).toHaveCount(0);
});

test('Alerts table shows an honest "Not captured" instead of the raw host:pid entity', async ({ page }) => {
  // SAMPLE_ACTION's own trigger has no ml_detection - the real, common
  // case for a non-ML-sourced trigger (e.g. honey-file).
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/alerts');

  await expect(page.getByRole('cell', { name: 'Not captured (PID 4242)' })).toBeVisible();
  await expect(page.getByText('airdr-target:4242')).toHaveCount(0);
});

// Real gap, two independent users: the Response screen used to show only
// "Suspicious Behaviour / Executed" with zero explanation of what that
// playbook actually does - fixed by weaving a human-readable description
// (keyed off playbook_id, backend/playbooks.py's own step sequence) into
// both the Alert summary ("What it does") and the Approve-confirmation
// box, so "what am I approving" is answered before the click.
test('Playbook description explains what the playbook does, in the summary and the Approve box', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByText('What it does')).toBeVisible();
  // SAMPLE_ACTION is PB-02 (Suspicious Behaviour) - its real build_steps()
  // sequence is snapshot_target -> update_policy (throttle) ->
  // notify_and_open_case. The same description text is deliberately woven
  // into both the summary dd and the Approve box below, so scope this
  // first assertion to the dd specifically to avoid a strict-mode
  // "multiple elements" match.
  await expect(page.getByRole('definition').filter({ hasText: 'throttles (but does not kill) the suspicious process' })).toBeVisible();
  // Same description also woven into the Approve box, not just the summary.
  await expect(page.getByText(/Confirms the automatic response.*should proceed/)).toBeVisible();
  await expect(page.getByText(/This Suspicious Behaviour playbook backs up the targeted files/)).toBeVisible();
});

// Real gap: action.results (ARM's real per-step execution outcomes) was
// captured by the backend but never rendered anywhere on this screen.
test('Executed action renders its real per-step results as "What this playbook did"', async ({ page }) => {
  await mockAuthAndBackend(page, {
    actions: [
      {
        ...SAMPLE_ACTION,
        status: 'executed',
        results: [
          { action: 'snapshot_target', status: 'success', reversible: true, detail: { snapshot_id: 'snap-001' }, timestamp: '2026-10-15T09:41:15+00:00' },
          { action: 'update_policy', status: 'success', reversible: true, detail: { rule: 'throttle_process:4242' }, timestamp: '2026-10-15T09:41:16+00:00' },
          { action: 'notify_and_open_case', status: 'failed', reversible: false, detail: { error: 'case service unreachable' }, timestamp: '2026-10-15T09:41:17+00:00' },
        ],
      },
    ],
  });
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByText('What this playbook did')).toBeVisible();
  await expect(page.getByText('Snapshot created')).toBeVisible();
  await expect(page.getByText('Policy updated')).toBeVisible();
  await expect(page.getByText('Case opened, analyst notified')).toBeVisible();
  await expect(page.getByText(/Snapshot Id: snap-001/)).toBeVisible();
  await expect(page.getByText(/Rule: throttle_process:4242/)).toBeVisible();
  await expect(page.getByText(/Error: case service unreachable/)).toBeVisible();
  await expect(page.getByText('failed', { exact: true })).toBeVisible();
});

test('A pending action with no results yet shows an honest "nothing has run" message', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByText('What this playbook did')).toBeVisible();
  await expect(page.getByText('Nothing has run yet - awaiting approval.')).toBeVisible();
});

// Real gap: the SHAP breakdown used to require a click-through to a
// separate page even though most of the Response screen was empty space.
// It should now render inline by default.
test('SHAP explanation renders inline on the Response screen, no click-through required', async ({ page }) => {
  await page.route('**/api/alerts/*/explanation', (route) =>
    route.fulfill({
      json: {
        action_id: 'a1b2c3d4e5f6a7b8',
        available: true,
        model: 'RF+XGBoost ensemble',
        ransomware_probability: 0.91,
        threshold: 0.7,
        base_value: 0.1,
        explanation_line: 'File modification rate drove this prediction toward ransomware.',
        contributions: [
          { feature: 'file_mod_rate', label: 'File modification rate', value: 12.0, shap_value: 0.42, direction: 'toward_ransomware' },
        ],
      },
    })
  );
  await mockAuthAndBackend(page, {
    actions: [
      {
        ...SAMPLE_ACTION,
        trigger: {
          ...SAMPLE_ACTION.trigger,
          ml_detection: {
            model_version: 'v4',
            feature_window_seconds: 30,
            encryption_rate: null,
            anomaly_score: 0.91,
            predicted_label: 'ransomware',
            confidence_level: 'critical',
            host_id: 'airdr-target',
            process_id: 4242,
            window_index: 0,
            file_mod_rate: 12.0,
            n_events: 40,
            write_read_ratio: 2.0,
            rename_rate: 1.0,
            unique_extensions_touched: 3,
            event_mask: 2,
            entropy_score: null,
          },
        },
      },
    ],
  });
  await login(page);
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');

  await expect(page.getByText('Full per-feature model attribution')).toBeVisible();
  // "Feature contributions" (the panel's own card title), "Detection
  // threshold"/"70%" (its stat tile) and the formatted SHAP value
  // ("+0.420") only ever render inside the embedded panel - unlike
  // ransomware_probability/model/explanation_line, which the Evidence
  // section above already shows its own copy of, so asserting on those
  // here would hit Playwright's strict-mode "multiple elements" error.
  await expect(page.getByText('Feature contributions')).toBeVisible();
  await expect(page.getByText('Detection threshold')).toBeVisible();
  await expect(page.getByText('70%', { exact: true })).toBeVisible();
  await expect(page.getByText('+0.420')).toBeVisible();
  // The old click-through button is gone now that the content is inline.
  await expect(page.getByRole('button', { name: 'full per-feature attribution' })).toHaveCount(0);
});

// ---------------------------------------------------------------------------
// Dashboard KPI tiles -> deep-linked, pre-filtered Alerts/Honey Files/
// Integrations screens (real user request: "click active alerts... click
// critical alerts counter - same redirect but with already applied filter").
// ---------------------------------------------------------------------------

test('Clicking Active Alerts goes to Alerts, pre-filtered to Pending approval', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  await page.getByText('Active Alerts').click();
  await page.waitForURL('**/alerts?status=pending_approval');
  // Matches backend/app.py's own active_alerts_count definition exactly -
  // status=="pending_approval" - confirmed by the dropdown reflecting it,
  // not just the URL.
  await expect(page.getByRole('combobox', { name: 'Response state' })).toHaveValue('pending_approval');
});

test('Clicking Critical Alerts goes to Alerts, pre-filtered to critical severity', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  await page.getByText('Critical Alerts').click();
  await page.waitForURL('**/alerts?risk_tier=critical');
  // Matches critical_alerts_count exactly - risk_tier=="critical".
  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('critical');
});

test('An /alerts URL with an unrecognized filter value is ignored, not applied blindly', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/alerts?risk_tier=not-a-real-tier&status=also-not-real');

  await expect(page.getByRole('combobox', { name: 'Severity' })).toHaveValue('');
  await expect(page.getByRole('combobox', { name: 'Response state' })).toHaveValue('');
});

test('Clicking Honey Files goes to the Honey Files screen', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  await page.getByText('Honey Files').click();
  await page.waitForURL('**/honey-files');
  await expect(page.getByRole('heading', { name: 'Honey Files' })).toBeVisible();
});

test('Clicking Systems Monitored goes to the Integrations screen', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  await page.getByText('Systems Monitored').click();
  await page.waitForURL('**/integrations');
});

test('Honey Files recent triggers show the full date, not just the time', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/honey-files');

  // SAMPLE_ACTION's created_at is 2026-10-15T09:41:14+00:00 - the list
  // used to render toLocaleTimeString() alone (time only, no date, no
  // way to tell "today" from "last week" apart). Asserting on the real
  // locale-formatted date substring rather than hardcoding one locale's
  // exact string.
  const expectedDate = new Date('2026-10-15T09:41:14+00:00').toLocaleDateString();
  await expect(page.getByText(expectedDate)).toBeVisible();
});

// ---------------------------------------------------------------------------
// Remote honeyfile creation (task "remote honeyfile creation", 2026-10-29).
// ---------------------------------------------------------------------------

test('Decoy files table shows a real Deployed date for every row', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/honey-files');

  const expectedDate = new Date('2026-09-21T13:19:40+00:00').toLocaleDateString();
  await expect(page.getByRole('cell', { name: expectedDate }).first()).toBeVisible();
});

test('The create-decoy form is hidden from an analyst session', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'analyst' });
  await login(page);
  await page.goto('/honey-files');

  await expect(page.getByRole('heading', { name: 'Decoy files' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Add a decoy file' })).not.toBeVisible();
});

test('An administrator can create a new decoy file over the real endpoint', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'administrator' });

  let sentBody: unknown = null;
  await page.route('**/api/honeyfiles', (route) => {
    if (route.request().method() !== 'POST') {
      return route.fallback();
    }
    sentBody = route.request().postDataJSON();
    route.fulfill({
      status: 201,
      json: { path: '/srv/finance/Annual_Audit_2027.xlsx', present: true, deployed_at: '2026-10-29T12:00:00+00:00' },
    });
  });

  await login(page);
  await page.goto('/honey-files');

  await page.getByLabel(/Path \(under/).fill('/srv/finance/Annual_Audit_2027.xlsx');
  await page.getByRole('button', { name: 'Create decoy file' }).click();

  await expect.poll(() => sentBody).toEqual({ path: '/srv/finance/Annual_Audit_2027.xlsx' });
  await expect(page.getByText('Created /srv/finance/Annual_Audit_2027.xlsx on airdr-target.')).toBeVisible();
});

test('A rejected decoy creation shows the real backend error, not a generic one', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'administrator' });

  await page.route('**/api/honeyfiles', (route) => {
    if (route.request().method() !== 'POST') {
      return route.fallback();
    }
    route.fulfill({ status: 400, json: { error: 'path must be an absolute path with no \'..\' segments' } });
  });

  await login(page);
  await page.goto('/honey-files');

  await page.getByLabel(/Path \(under/).fill('relative/path.xlsx');
  await page.getByRole('button', { name: 'Create decoy file' }).click();

  await expect(page.getByText("path must be an absolute path with no '..' segments")).toBeVisible();
});

test('The decoy path input is styled, not a bare unstyled browser input', async ({ page }) => {
  // Regression test: the "ta" CSS class used to be scoped to `textarea.ta`
  // only, so this <input className="ta"> silently fell back to default
  // browser styling - too narrow to comfortably read a real file path.
  // Only width is asserted, not a color: --surface is #fff in light mode
  // (tokens.css), identical to a totally unstyled input's own default
  // background, so color can't reliably distinguish "styled" from "not"
  // across both themes - width is the one theme-independent signal that
  // directly verifies the actual complaint (too short to read).
  await mockAuthAndBackend(page, { role: 'administrator' });
  await login(page);
  await page.goto('/honey-files');

  const pathInput = page.getByLabel(/Path \(under/);
  const box = await pathInput.boundingBox();
  expect(box?.width ?? 0).toBeGreaterThan(300); // a bare default <input> is ~170-250px
});

test('An administrator can edit an existing decoy\'s content over the real endpoint', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'administrator' });

  let sentBody: unknown = null;
  let method: string | null = null;
  await page.route('**/api/honeyfiles', (route) => {
    if (route.request().method() !== 'PUT') {
      return route.fallback();
    }
    method = route.request().method();
    sentBody = route.request().postDataJSON();
    route.fulfill({
      json: {
        path: '/srv/finance/Q3_2026_Payroll_Master.xlsx',
        present: true,
        deployed_at: '2026-09-21T13:19:40+00:00',
        source: 'static',
      },
    });
  });

  await login(page);
  await page.goto('/honey-files');

  await page.getByRole('row', { name: /Q3_2026_Payroll_Master/ }).getByRole('button', { name: 'Edit' }).click();
  await page.getByLabel(/New content/).fill('replacement content');
  await page.getByRole('button', { name: 'Save' }).click();

  await expect.poll(() => method).toBe('PUT');
  await expect.poll(() => sentBody).toEqual({
    path: '/srv/finance/Q3_2026_Payroll_Master.xlsx',
    content: 'replacement content',
  });
  // The inline editor closes back to the normal row on success.
  await expect(page.getByLabel(/New content/)).not.toBeVisible();
});

test('Deleting a static decoy is disabled with an explanation, not offered', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'administrator' });
  await login(page);
  await page.goto('/honey-files');

  const deleteButton = page
    .getByRole('row', { name: /Q3_2026_Payroll_Master/ })
    .getByRole('button', { name: 'Delete' });
  await expect(deleteButton).toBeDisabled();
  await expect(deleteButton).toHaveAttribute('title', /Ansible-declared/);
});

test('An administrator can delete a custom decoy through a two-step confirm', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'administrator' });
  await page.route('**/api/honeyfiles', (route) => {
    if (route.request().method() !== 'GET') {
      return route.fallback();
    }
    route.fulfill({
      json: {
        honeyfiles: [
          ...SAMPLE_HONEYFILES,
          {
            path: '/srv/finance/Annual_Audit_2027.xlsx',
            present: true,
            deployed_at: '2026-10-29T12:00:00+00:00',
            source: 'custom',
          },
        ],
      },
    });
  });

  let deleteCalled = false;
  await page.route('**/api/honeyfiles', (route) => {
    if (route.request().method() !== 'DELETE') {
      return route.fallback();
    }
    deleteCalled = true;
    route.fulfill({ json: { path: '/srv/finance/Annual_Audit_2027.xlsx', deleted: true } });
  });

  await login(page);
  await page.goto('/honey-files');

  const row = page.getByRole('row', { name: /Annual_Audit_2027/ });
  await row.getByRole('button', { name: 'Delete' }).click();
  // Armed, not yet deleted.
  await expect.poll(() => deleteCalled).toBe(false);
  await row.getByRole('button', { name: 'Confirm delete' }).click();

  await expect.poll(() => deleteCalled).toBe(true);
});

test('The honeyfile-write-triggers-a-real-alert note is shown to administrators only', async ({ page }) => {
  await mockAuthAndBackend(page, { role: 'administrator' });
  await login(page);
  await page.goto('/honey-files');
  await expect(page.getByText(/Honey-File Trigger.*alert in the Alerts feed/)).toBeVisible();
});

// ---------------------------------------------------------------------------
// Dark theme toggle (design-review follow-up, 2026-10-29).
// ---------------------------------------------------------------------------

test('The theme toggle flips the real resolved theme and persists it across a reload', async ({ page }) => {
  await mockAuthAndBackend(page);
  await login(page);
  await page.goto('/');

  const html = page.locator('html');
  // Whatever the system/default resolved to, the toggle's own aria-label
  // names the state it'll switch TO - asserting on that rather than a
  // hardcoded starting theme, since CI's own OS-level color-scheme
  // default isn't this test's concern.
  const toggle = page.getByRole('button', { name: /Switch to (dark|light) theme/ });
  const goingTo = (await toggle.getAttribute('aria-label'))!.includes('dark') ? 'dark' : 'light';

  await toggle.click();
  await expect(html).toHaveAttribute('data-theme', goingTo);

  // Persisted - a reload must not lose the explicit choice (index.html's
  // own inline script applies it before React mounts).
  await page.reload();
  await expect(html).toHaveAttribute('data-theme', goingTo);

  // The real visual effect, not just the attribute: body's computed
  // background actually changes between the two themes.
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  if (goingTo === 'dark') {
    expect(bg).toBe('rgb(11, 12, 15)');
  } else {
    expect(bg).toBe('rgb(247, 247, 248)');
  }

  // Toggling again returns to the other theme and label.
  await toggle.click();
  const backTo = goingTo === 'dark' ? 'light' : 'dark';
  await expect(html).toHaveAttribute('data-theme', backTo);
  await expect(page.getByRole('button', { name: new RegExp(`Switch to ${goingTo} theme`) })).toBeVisible();
});

// 2026-12-04: run 11 shape - a PB-01 alert (ML + TI) still pending approval
// for its own playbook, while the PB-FAST-FREEZE case already froze and
// killed the same PID. The alert must say so instead of "nothing has run".
const RUN11_ALERT = {
  ...SAMPLE_ACTION,
  action_id: '140d0032c132d7ef',
  playbook_id: 'PB-01',
  playbook_name: 'Ransomware Containment',
  entity: 'airdr-target:4011',
  trigger: { ...SAMPLE_ACTION.trigger, entity: 'airdr-target:4011', process_id: 4011, signals: ['ml_anomaly', 'threat_intel', 'host_burst'] },
  related_containment: [
    {
      action_id: '3e6495d60c88bb0f',
      playbook_id: 'PB-FAST-FREEZE',
      playbook_name: 'Raw-Signal Fast Freeze (Pending Corroboration)',
      state: 'terminated',
      status: 'executed',
      corroboration_status: 'confirmed',
      created_at: '2026-12-03T12:00:10.809122+00:00',
      confirmed_at: '2026-12-03T12:01:21.166300+00:00',
      results: [
        { action: 'freeze_process', status: 'success', timestamp: '2026-12-03T12:00:10.809108+00:00', origin: 'local_watcher' },
        { action: 'terminate_process', status: 'success', timestamp: '2026-12-03T12:01:21.166279+00:00', origin: null },
      ],
    },
  ],
};

test('An ML alert shows the containment case that already killed its process', async ({ page }) => {
  await mockAuthAndBackend(page, { actions: [RUN11_ALERT] });
  await login(page);

  await page.goto('/alerts');
  await expect(page.getByText('Process terminated')).toBeVisible();
  await expect(page.getByRole('cell', { name: /Pending approval/ })).toBeVisible();

  await page.goto('/alerts/140d0032c132d7ef/response');
  await expect(page.getByRole('heading', { name: 'What happened to the process' })).toBeVisible();
  await expect(page.getByText(/already handled by the containment case below/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Case 3e6495d60c' })).toBeVisible();
  await expect(page.getByText('Nothing has run yet - awaiting approval.')).toHaveCount(0);
  await page.screenshot({ path: 'test-results/run11-alert-linked-containment.png', fullPage: true });
});

test('The live event stream response row says the process was already terminated', async ({ page }) => {
  await mockAuthAndBackend(page, { actions: [RUN11_ALERT] });
  await page.route(/\/api\/detections(\?[^/]*)?$/, (route) => route.fulfill({ json: { detections: [] } }));
  await page.route(/\/api\/pathpredict(\?[^/]*)?$/, (route) => route.fulfill({ json: { predictions: [] } }));
  await login(page);
  await page.goto('/event-stream');
  await expect(page.getByText(/awaiting approval · process terminated by PB-FAST-FREEZE case 3e6495d60c/)).toBeVisible();
});

test('An alert whose fast kill was withheld says so', async ({ page }) => {
  await mockAuthAndBackend(page, {
    actions: [{ ...SAMPLE_ACTION, playbook_id: 'PB-03', fast_containment: { withheld: true, reason: 'no_quorum', groups: ['ti'] } }],
  });
  await login(page);
  await page.goto('/alerts');
  await expect(page.getByText('Fast kill withheld · no quorum')).toBeVisible();
  await page.goto('/alerts/a1b2c3d4e5f6a7b8/response');
  await expect(page.getByText(/Withheld - no quorum/)).toBeVisible();
});

// 2026-12-04: Threat Intelligence matches, Integrations and Hosts reflect
// the post-redesign lab (no Wazuh / VirusTotal in the live list).
const LOCKBIT_SHA = '4dc06ecee904b9165fa699b026045c1b6408cc7061df3d2a7bc2b7b4f0879f4d';

const TI_MATCHES = {
  total: 2,
  matches: [
    {
      alert_id: 'aaaabbbbccccdddd',
      playbook_id: 'PB-01',
      playbook_name: 'Ransomware Containment',
      status: 'pending_approval',
      created_at: '2026-12-05T10:01:20+00:00',
      host: 'airdr-target',
      process_id: 5120,
      process_name: 'sh',
      risk_tier: 'critical',
      signals: ['ml_anomaly', 'threat_intel'],
      detection_id: '9f1e2d3c4b5a69788796a5b4c3d2e1f0',
      indicator: LOCKBIT_SHA,
      indicator_type: 'hash',
      source: 'm4',
      details_recorded: true,
      mock: false,
      verdict: 'malicious',
      score: 100,
      sources: ['abusech'],
      tags: ['LockBit', 'elf'],
      enriched_at: '2026-12-05T10:01:19+00:00',
      providers: [
        {
          provider: 'abusech',
          status: 'hit',
          score: 100,
          tags: ['LockBit', 'elf'],
          services: {
            malwarebazaar: { status: 'hit', signature: 'LockBit', file_type: 'elf', first_seen: '2022-07-13 10:31:42' },
            threatfox: { status: 'miss' },
          },
        },
      ],
      links: [
        { label: 'MalwareBazaar sample', url: `https://bazaar.abuse.ch/sample/${LOCKBIT_SHA}/` },
        { label: 'ThreatFox search', url: `https://threatfox.abuse.ch/browse.php?search=ioc%3A${LOCKBIT_SHA}` },
      ],
    },
    {
      alert_id: '140d0032c132d7ef',
      playbook_id: 'PB-01',
      playbook_name: 'Ransomware Containment',
      status: 'pending_approval',
      created_at: '2026-12-03T12:01:20+00:00',
      host: 'airdr-target',
      process_id: 4011,
      process_name: null,
      risk_tier: 'critical',
      signals: ['ml_anomaly', 'threat_intel', 'host_burst'],
      detection_id: '5fe474acc69c415bab3c9a328f4e6fb9',
      indicator: LOCKBIT_SHA,
      indicator_type: 'hash',
      source: 'faust_stream',
      details_recorded: false,
      mock: null,
      verdict: null,
      score: null,
      sources: [],
      tags: [],
      providers: [],
      links: [{ label: 'MalwareBazaar sample', url: `https://bazaar.abuse.ch/sample/${LOCKBIT_SHA}/` }],
    },
  ],
};

test('Threat Intelligence lists matches with alert, detection, hash, source and abuse.ch links', async ({ page }) => {
  await mockAuthAndBackend(page);
  await page.route(/\/api\/threat-intel\/matches(\?[^/]*)?$/, (route) => route.fulfill({ json: TI_MATCHES }));
  await page.route(/\/api\/threat-intel(\?[^/]*)?$/, (route) => route.fulfill({ json: { items: [], total: 0 } }));
  await login(page);
  await page.goto('/threat-intelligence');

  await expect(page.getByRole('button', { name: '140d0032c1' })).toBeVisible();
  await expect(page.getByText('5fe474acc69c…')).toBeVisible();
  await expect(page.getByText(LOCKBIT_SHA).first()).toBeVisible();
  await expect(page.getByText(/Provider answer not recorded/)).toBeVisible();
  await expect(page.getByText(/MalwareBazaar: hit - signature LockBit · file type elf · first seen 2022-07-13/)).toBeVisible();
  await expect(page.getByRole('link', { name: /MalwareBazaar sample/ }).first()).toHaveAttribute(
    'href',
    `https://bazaar.abuse.ch/sample/${LOCKBIT_SHA}/`
  );
  await page.screenshot({ path: 'test-results/ti-matches.png', fullPage: true });
});

test('A mock-mode threat-intel match is labelled as mock data', async ({ page }) => {
  await mockAuthAndBackend(page);
  const mockMatch = { ...TI_MATCHES.matches[0], mock: true, sources: ['mock_abusech'] };
  await page.route(/\/api\/threat-intel\/matches(\?[^/]*)?$/, (route) => route.fulfill({ json: { total: 1, matches: [mockMatch] } }));
  await page.route(/\/api\/threat-intel(\?[^/]*)?$/, (route) => route.fulfill({ json: { items: [], total: 0 } }));
  await login(page);
  await page.goto('/threat-intelligence');
  await expect(page.getByText('Mock data (M4 MOCK mode)')).toBeVisible();
});

test('Integrations shows the live pipeline and lists Wazuh and VirusTotal as retired', async ({ page }) => {
  await mockAuthAndBackend(page);
  await page.route('**/api/system/health', (route) =>
    route.fulfill({
      json: {
        ...SAMPLE_SYSTEM_HEALTH,
        components: [
          { id: 'detection_pipeline', name: 'Detection pipeline (Falco -> Kafka -> Faust -> ML v5)', runs_on: 'airdr-target -> airdr-kafka -> airdr-ml', status: 'active', detail: 'Newest ML detection 2 min ago (v5).' },
          { id: 'kafka', name: 'Kafka broker', runs_on: 'airdr-kafka', status: 'reachable', detail: 'TCP 10.20.0.67:9092 (reachability only).' },
          { id: 'm4_threat_intel', name: 'M4 threat intel (abuse.ch + OTX)', runs_on: 'airdr-ml', status: 'active', mode: 'MOCK', detail: "Mode MOCK; abuse.ch key missing; OTX key missing. Matches come from M4's canned mock IOC list, not from the live abuse.ch API." },
          { id: 'fast_local_watcher', name: 'Fast local watcher (cgroup quarantine + BPF)', runs_on: 'airdr-target', status: 'enabled', detail: 'ARM accepts watcher freeze reports and holds them as cases.' },
        ],
        retired: [
          { name: 'Wazuh manager, agent and dashboard', retired: '2026-11-18', note: 'Replaced by Falco on airdr-target.' },
          { name: 'VirusTotal lookups', retired: '2026-11-21', note: 'Never configured. Threat intel now comes from M4.' },
        ],
      },
    })
  );
  await login(page);
  await page.goto('/integrations');

  await expect(page.getByRole('cell', { name: 'Kafka broker' })).toBeVisible();
  await expect(page.getByText('active · MOCK')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Retired' })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'Wazuh manager, agent and dashboard' })).toBeVisible();
  await expect(page.getByText('VirusTotal threat-intel lookups')).toHaveCount(0);
  await page.screenshot({ path: 'test-results/integrations.png', fullPage: true });
});

test('Hosts lists the current AI-RDR lab hosts', async ({ page }) => {
  await mockAuthAndBackend(page);
  const host = (id: string, ip: string, role: string, status = 'reachable') => ({
    id, label: id, kind: id === 'pve-node-1' ? 'proxmox-node' : 'vm', ip, role, checked_via: 'TCP', latency_ms: 1.2, status,
    arm_isolation_action_id: null,
  });
  await page.route('**/api/system/hosts', (route) =>
    route.fulfill({
      json: {
        hosts: [
          host('airdr-target', '10.20.0.64', 'Monitored host: Falco (eBPF) + forwarder, fast local watcher (cgroup quarantine + BPF), honeyfiles, Zeek'),
          host('airdr-kafka', '10.20.0.67', 'Kafka broker (KRaft): falco-events, detections'),
          host('airdr-ml', '10.20.0.66', 'Faust stream windows + ML v5 scoring, M4 threat intel (abuse.ch / OTX)'),
          host('airdr-detect', '10.20.0.63', 'ARM + risk fusion API, fast-freeze cases, this dashboard'),
          host('airdr-siem', '10.20.0.62', 'OpenSearch store (Wazuh indexer): ARM actions, ML detections, audit. Wazuh manager/dashboard stopped'),
          host('pve-node-1', '10.20.0.4', 'hosts every airdr-* VM'),
        ],
      },
    })
  );
  await login(page);
  await page.goto('/hosts');
  await expect(page.getByRole('cell', { name: /Kafka broker \(KRaft\)/ })).toBeVisible();
  await expect(page.getByRole('cell', { name: /M4 threat intel/ })).toBeVisible();
  await page.screenshot({ path: 'test-results/hosts.png', fullPage: true });
});

test('Systems Monitored counts the live pipeline components, not VirusTotal', async ({ page }) => {
  await mockAuthAndBackend(page);
  await page.route('**/api/system/health', (route) =>
    route.fulfill({
      json: {
        ...SAMPLE_SYSTEM_HEALTH,
        virustotal_api_key_configured: false,
        pathpredict_wired: true,
        components: [
          { id: 'detection_pipeline', name: 'Detection pipeline', runs_on: 'x', status: 'active', detail: '' },
          { id: 'kafka', name: 'Kafka broker', runs_on: 'airdr-kafka', status: 'active', detail: '' },
          { id: 'm4_threat_intel', name: 'M4', runs_on: 'airdr-ml', status: 'active', detail: '', mode: 'MOCK' },
          { id: 'fast_local_watcher', name: 'Watcher', runs_on: 'airdr-target', status: 'enabled', detail: '' },
        ],
        retired: [],
      },
    })
  );
  await login(page);
  await page.goto('/');
  await expect(page.getByText('Systems Monitored')).toBeVisible();
  await expect(page.getByText('8/8', { exact: true })).toBeVisible();
});

