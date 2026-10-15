import { defineConfig } from '@playwright/test';

// Deliberately thin scope (task F0's own instruction: "don't try to
// e2e-test screens that don't have real content yet"): this only
// confirms the app boots and the login gate works - it does NOT attempt
// a real login round trip, since that would need real demo credentials
// this worktree has no business holding or guessing at.
export default defineConfig({
  testDir: './tests/e2e',
  webServer: {
    command: 'npm run build && npm run preview -- --port 4173',
    url: 'http://localhost:4173',
    reuseExistingServer: false,
    timeout: 60_000,
  },
  use: {
    baseURL: 'http://localhost:4173',
  },
});
