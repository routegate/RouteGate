// Real installed Settings UI. No API interception or fake privileged response.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { chromium } from 'playwright';

const work = process.argv[2] ?? '';
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted' ||
    process.env.ROUTEGATE_E2E_ISOLATED !== '1' || process.getuid() !== 0 ||
    !/^\/home\/runner\/work\/_temp\/routegate-hybrid\.[A-Za-z0-9]+$/.test(work)) {
  throw new Error('Requires the disposable Hybrid runner');
}
const origin = 'https://routegate-hybrid-ci.invalid';
const token = (await readFile(work + '/admin.token', 'utf8')).trim();
const mark = phase => writeFile(work + '/panel-phase', phase, { mode: 0o600 });
await mark('browser_launch');
const browser = await chromium.launch({ headless: true });
try {
  // The actual HTTPS endpoint was already validated against the disposable
  // CA by the installer harness. Chromium need not import that private CA.
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  await page.addInitScript(value => {
    localStorage.setItem('routegate.locale', 'en');
    localStorage.setItem('routegate.auth.token', value);
  }, token);
  const writes = [];
  page.on('request', request => {
    const url = new URL(request.url());
    if (url.origin === origin && request.method() === 'POST' &&
        url.pathname.startsWith('/api/v1/system/update-jobs/')) {
      writes.push(url.pathname.split('/').at(-1));
    }
  });
  const button = name => page.getByRole('button', { name, exact: true });
  await mark('settings');
  await page.goto(origin + '/settings');
  await mark('discovery');
  await button('Check for updates').click({ timeout: 30_000 });
  await mark('stage');
  await button('Verify and prepare').click({ timeout: 30_000 });
  await button('Install verified update').click({ timeout: 180_000 });
  await mark('confirmation');
  await button('Confirm and install').waitFor();
  assert.deepEqual(writes, ['preflight', 'discovery', 'stage']);
  // Cancel once to prove that opening confirmation did not dispatch apply.
  await button('Cancel').click();
  assert.deepEqual(writes, ['preflight', 'discovery', 'stage']);
  await button('Install verified update').click();
  await mark('apply');
  await button('Confirm and install').click();
  const running = page.getByText('Manager is running the verified version: v0.2.0', { exact: true });
  const completed = page.getByText('Update transaction completed', { exact: true });
  await running.or(completed).waitFor({ timeout: 300_000 });
  assert.deepEqual(writes, ['preflight', 'discovery', 'stage', 'apply']);
  // Do not automatically retry any write or claim a lost response was success.
  await mark('reconnected');
  console.log('[panel-rehearsal] Settings discovered, staged and confirmed exactly one update.');
} finally {
  await browser.close();
}
