// Controlled API fixtures: network/server failures must not destroy a valid
// session; only an actual HTTP 401 may require signing in again.
import assert from 'node:assert/strict';
import { before, after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { createServer } from 'vite';

let vite, browser;
const origin = 'http://127.0.0.1:15180';
before(async () => {
  vite = await createServer({ root: fileURLToPath(new URL('../', import.meta.url)), logLevel: 'error',
    server: { host: '127.0.0.1', port: 15180, strictPort: true } });
  await vite.listen();
  browser = await chromium.launch({ headless: true,
    ...(process.env.ROUTEGATE_CHROMIUM ? { executablePath: process.env.ROUTEGATE_CHROMIUM } : {}) });
});
after(async () => { await browser?.close(); await vite?.close(); });

async function fixture(initialResponse) {
  const page = await browser.newPage();
  const state = { response: initialResponse, requests: 0, headers: [], writes: [], updateResult: null };
  await page.addInitScript(() => {
    localStorage.setItem('routegate.locale', 'en');
    localStorage.setItem('routegate.auth.token', 'fixture-session');
  });
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const request = route.request(), path = new URL(request.url()).pathname;
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (request.method() !== 'GET') state.writes.push(path);
    if (path === '/api/admin/me') {
      state.requests++;
      state.headers.push(request.headers().authorization);
      if (state.response === 'network') return route.abort('internetdisconnected');
      if (state.response !== 200) return json({ status: 'fixture_failure', message: 'Fixture failure' }, state.response);
      return json({ user: { id: 'admin', displayName: 'Fixture admin', roles: ['super_admin'] } });
    }
    if (path === '/api/admin/health') return json({ status: 'ok' });
    if (state.updateResult) {
      if (path === '/api/v1/system/maintenance') return json({ categories: [] });
      if (path === '/api/v1/system/version') return json({
        manager: { version: 'ci-test', gitCommit: 'fixture', buildDate: '' },
        webUi: { version: 'ci-test' },
        database: { expectedSchemaVersion: 170, appliedSchemaVersion: '000170' },
        agentCompatibility: { protocolVersion: 1, minimumProtocolVersion: 1, recommendedAgentVersion: 'dev' },
        update: { status: 'manual', channel: 'development', automaticUpdatesSupported: false },
      });
      if (path === '/api/v1/system/update-jobs/preflight') {
        return json({ job: { status: 'succeeded', resultPayload: { decision: 'proceed' } } });
      }
      if (path === '/api/v1/system/update-jobs/discovery') {
        return json({ job: { status: 'succeeded', resultPayload: state.updateResult } });
      }
    }
    return json({ items: [], total: 0 });
  });
  return { page, state };
}
const token = page => page.evaluate(() => localStorage.getItem('routegate.auth.token'));

test('update check distinguishes missing releases, incomplete releases and unversioned builds', async () => {
  const { page, state } = await fixture(200);
  const cases = [
    [{ currentVersion: 'ci-test', availability: 'no_release', source: 'github:routegate/RouteGate/releases/latest' },
      'The configured update source returned no release'],
    [{ currentVersion: 'ci-test', availability: 'incomplete_release', candidateVersion: 'v0.1.0',
      missingAssets: ['release-manifest.json'] }, 'The published release is missing required files'],
    [{ currentVersion: 'ci-test', availability: 'unknown_current_version', candidateVersion: 'v0.2.0' },
      'The installed build cannot be compared with a stable release'],
  ];
  try {
    state.updateResult = cases[0][0];
    await page.goto(`${origin}/settings`);
    const updateCheck = page.getByRole('button', { name: 'Check for updates', exact: true });
    const report = page.locator('.settings-update-workflow .settings-update-result-warning');
    for (const [result, message] of cases) {
      state.updateResult = result;
      await updateCheck.click();
      await report.getByText(message, { exact: true }).waitFor();
      await report.getByText('Current version: ci-test').waitFor();
      if (result.source) await report.getByText(`Release source: ${result.source}`).waitFor();
      if (result.candidateVersion) await report.getByText(`Discovered release: ${result.candidateVersion}`).waitFor();
      if (result.missingAssets) await report.getByText('Missing files: release-manifest.json').waitFor();
      assert.equal(await page.locator('.settings-update-workflow .settings-update-result-success').count(), 0);
    }
    assert.deepEqual(state.writes, cases.flatMap(() => [
      '/api/v1/system/update-jobs/preflight', '/api/v1/system/update-jobs/discovery',
    ]));
  } finally {
    await page.close();
  }
});

for (const width of [390, 1440]) {
  test(`dark-only UI ignores legacy light preference and OS theme at ${width}px`, async () => {
    const { page, state } = await fixture(200);
    try {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme: 'light' });
      await page.addInitScript(() => localStorage.setItem('routegate.admin.theme', 'light'));
      const checkDark = async () => {
        await page.locator('#root > *').first().waitFor();
        assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
        assert.equal(await page.locator('html').evaluate(el => getComputedStyle(el).colorScheme), 'dark');
        assert.equal(await page.locator('.sidebar-theme-control').count(), 0);
        assert.equal(await page.getByRole('button', { name: /dark theme|light theme/i }).count(), 0);
      };
      await page.goto(`${origin}/servers`);
      // Mobile navigation is intentionally hidden until the menu is opened.
      await page.locator('.routegate-sidebar').waitFor({ state: 'attached' });
      await checkDark();
      await page.reload();
      await page.locator('.routegate-sidebar').waitFor({ state: 'attached' });
      await checkDark();
      await page.goto(`${origin}/portal`);
      await checkDark();
      state.response = 401;
      await page.goto(`${origin}/servers`);
      await page.waitForURL(`${origin}/login`);
      await page.locator('input[type="password"]').waitFor();
      await checkDark();
      assert.deepEqual(state.writes, [], 'Theme handling must not write to the API');
    } finally {
      await page.close();
    }
  });
}

async function refocus(page) {
  // Drive the real Query focus listener through a hidden -> visible transition.
  for (const visibility of ['hidden', 'visible']) {
    await page.evaluate(value => {
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => value });
      document.dispatchEvent(new Event('visibilitychange', { bubbles: true }));
    }, visibility);
  }
}

for (const response of ['network', 500, 503, 403]) {
  test(`initial session ${response} preserves sign-in and retries the current route`, async () => {
    const { page, state } = await fixture(response);
    try {
      await page.goto(`${origin}/servers`);
      await page.getByRole('button', { name: 'Retry session check', exact: true }).waitFor();
      assert.equal(await token(page), 'fixture-session');
      assert.equal(new URL(page.url()).pathname, '/servers');
      assert.ok(await page.getByRole('alert').isVisible());
      assert.equal(await page.locator('input[type="password"]').count(), 0);
      if (response === 'network' && process.env.ROUTEGATE_SESSION_SCREENSHOT_DIR) {
        for (const width of [390, 1440]) {
          await page.setViewportSize({ width, height: 900 });
          await page.screenshot({ path: `${process.env.ROUTEGATE_SESSION_SCREENSHOT_DIR}/session-${width}.png`, fullPage: true });
          assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2));
        }
      }
      state.response = 200;
      await page.getByRole('button', { name: 'Retry session check', exact: true }).click();
      await page.locator('.admin-statusbar').waitFor();
      assert.equal(new URL(page.url()).pathname, '/servers');
      assert.equal(await token(page), 'fixture-session');
      assert.ok(state.requests >= 2);
      assert.ok(state.headers.every(header => header === 'Bearer fixture-session'));
      assert.deepEqual(state.writes, []);
    } finally { await page.close(); }
  });
}

test('a background session refetch failure preserves sign-in and recovers', async () => {
  const { page, state } = await fixture(200);
  try {
    await page.goto(`${origin}/servers`);
    await page.locator('.admin-statusbar').waitFor();
    const shell = await page.locator('.admin-statusbar').elementHandle();
    state.response = 'network';
    await refocus(page);
    await page.getByRole('button', { name: 'Retry session check', exact: true }).waitFor();
    assert.equal(await token(page), 'fixture-session');
    assert.equal(new URL(page.url()).pathname, '/servers');
    assert.ok(await shell.evaluate(element => element.isConnected));
    state.response = 200;
    await page.getByRole('button', { name: 'Retry session check', exact: true }).click();
    await page.locator('.admin-statusbar').waitFor();
    await page.getByRole('button', { name: 'Retry session check', exact: true }).waitFor({ state: 'detached' });
    assert.equal(await token(page), 'fixture-session');
    assert.deepEqual(state.writes, []);
  } finally { await page.close(); }
});

for (const background of [false, true]) {
  test(`HTTP 401 ${background ? 'on refetch' : 'on initial check'} clears the session`, async () => {
    const { page, state } = await fixture(background ? 200 : 401);
    try {
      await page.goto(`${origin}/servers`);
      if (background) {
        await page.locator('.admin-statusbar').waitFor();
        state.response = 401;
        await refocus(page);
      }
      await page.waitForURL(`${origin}/login`);
      await page.locator('input[type="password"]').waitFor();
      assert.equal(await token(page), null);
      assert.equal(await page.getByRole('button', { name: 'Retry session check', exact: true }).count(), 0);
    } finally { await page.close(); }
  });
}

test('502 after apply reconciles only the exact target and never retries installation', async () => {
  const { page, state } = await fixture(200);
  const target = { verifiedVersion: 'v0.2.0', verifiedCommit: 'a'.repeat(40), expectedMigration: '000171_server_client_hostname' };
  state.updateResult = { availability: 'update_available', candidateVersion: target.verifiedVersion };
  let applies = 0, reads = 0;
  try {
    await page.route('**/api/v1/system/**', async route => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith('/stage')) {
        return route.fulfill({ json: { job: { id: 'stage', status: 'succeeded', resultPayload: target } } });
      }
      if (path.endsWith('/apply')) {
        applies++;
        return route.fulfill({ status: 502, body: 'Bad Gateway' });
      }
      if (!applies || !path.endsWith('/version')) return route.fallback();
      reads++;
      if (reads === 1) return route.fulfill({ status: 502 });
      return route.fulfill({ json: {
        manager: {
          version: reads === 2 ? 'v0.2.0-rc.4' : target.verifiedVersion,
          gitCommit: reads === 3 ? 'b'.repeat(40) : target.verifiedCommit,
          buildDate: '',
        },
        database: { expectedSchemaVersion: 171, appliedSchemaVersion: reads === 4 ? '000170_old' : target.expectedMigration },
        webUi: { version: target.verifiedVersion },
        agentCompatibility: { protocolVersion: 1, minimumProtocolVersion: 1, recommendedAgentVersion: target.verifiedVersion },
        update: { status: 'manual', channel: 'stable', automaticUpdatesSupported: false },
      } });
    });
    await page.goto(origin + '/settings');
    for (const name of ['Check for updates', 'Verify and prepare', 'Install verified update', 'Confirm and install']) {
      await page.getByRole('button', { name, exact: true }).click();
    }
    await page.getByText('Manager is running the verified version: v0.2.0', { exact: true }).waitFor();
    assert.equal(reads, 5);
    assert.equal(applies, 1);
    assert.equal(await page.getByRole('button', { name: 'Reload page', exact: true }).count(), 1);
  } finally {
    await page.close();
  }
});

test('unresolved earlier apply rejects a new candidate without reporting installation', async () => {
  const { page, state } = await fixture(200);
  const target = { verifiedVersion: 'v0.2.0', verifiedCommit: 'a'.repeat(40), expectedMigration: '000171_server_client_hostname' };
  const message = 'A previous update is still running or its recovery is unresolved. Verify the host outcome before attempting another update.';
  state.updateResult = { availability: 'update_available', candidateVersion: target.verifiedVersion };
  let applies = 0;
  try {
    await page.route('**/api/v1/system/**', async route => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith('/stage')) {
        return route.fulfill({ json: { job: { id: 'stage', status: 'succeeded', resultPayload: target } } });
      }
      if (path.endsWith('/apply')) {
        applies++;
        return route.fulfill({ status: 409, json: { status: 'apply_previous_outcome_unresolved', message } });
      }
      return route.fallback();
    });
    await page.goto(origin + '/settings');
    for (const name of ['Check for updates', 'Verify and prepare', 'Install verified update', 'Confirm and install']) {
      await page.getByRole('button', { name, exact: true }).click();
    }
    await page.locator('.settings-update-result-error').getByText(message, { exact: true }).waitFor();
    assert.equal(applies, 1);
    assert.equal(await page.getByRole('button', { name: 'Reload page', exact: true }).count(), 0);
    assert.equal(await page.getByRole('button', { name: 'Confirm and install', exact: true }).count(), 0);
  } finally {
    await page.close();
  }
});
