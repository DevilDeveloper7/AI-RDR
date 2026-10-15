import { expect, test } from '@playwright/test';

// Deliberately thin scope - see playwright.config.ts's own comment.
// No real backend, no real credentials: this only confirms the static
// shell boots correctly and the auth gate redirects an unauthenticated
// visitor to /login with a working form. F1.x's own real screens get
// their own, real e2e coverage once they exist.

test('unauthenticated visitor is redirected to /login', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveURL(/\/login$/);
});

test('login page renders a username/password form', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByLabel('Username')).toBeVisible();
  await expect(page.getByLabel('Password')).toBeVisible();
  await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
});

test('submitting the login form with bad credentials shows an error, not a crash', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Username').fill('definitely-not-a-real-user');
  await page.getByLabel('Password').fill('definitely-not-a-real-password');
  await page.getByRole('button', { name: /sign in/i }).click();

  // Whatever the real backend reachable from this environment says
  // (invalid credentials, or a network error if it's unreachable from
  // the test runner) - either way the page must show SOME error text,
  // not hang forever or throw an unhandled exception.
  await expect(page.getByText(/invalid|failed|error/i)).toBeVisible({ timeout: 10_000 });
});
