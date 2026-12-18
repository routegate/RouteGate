import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { createServer } from 'vite';

let vite, browser;
const origin = 'http://127.0.0.1:15347';
const api = '/api/v1/credential-revocations';

before(async () => {
  vite = await createServer({
    root: fileURLToPath(new URL('../', import.meta.url)),
    logLevel: 'error',
    server: { host: '127.0.0.1', port: 15347, strictPort: true },
  });
  await vite.listen();
  browser = await chromium.launch({ executablePath: process.env.ROUTEGATE_CHROMIUM });
});
after(async () => {
  await browser?.close();
  await vite?.close();
});

test('credential revocation gates consent and only reports success after independent confirmation', async () => {
  const page = await browser.newPage({ viewport: { width: 390, height: 960 }, acceptDownloads: true });
  const writes = [];
  const stamp = new Date().toISOString();
  const account = { id: 'account', displayName: 'Canary', status: 'active', serverId: 'node', createdAt: stamp, updatedAt: stamp };
  const target = { serverId: 'node', serverName: 'Hybrid node' };
  const baselineHash = '1'.repeat(64), candidateHash = '2'.repeat(64);
  let status = { ...target, state: 'ready', baselineVersionId: 'applied-version', baselineHash };
  const decision = { operationId: 'removal', expiresAtUnixMicros: (Date.now() + 120000) * 1000, approvalNonce: 'fixture', audience: '' };
  await page.addInitScript(() => {
    localStorage.setItem('routegate.locale', 'en');
    localStorage.setItem('routegate.auth.token', 'fixture');
  });
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const { pathname: path } = new URL(route.request().url());
    const method = route.request().method();
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (method !== 'GET') writes.push({ path, body: route.request().postDataJSON() });
    if (path === '/api/admin/health') return json({ status: 'ok' });
    if (path === '/api/admin/me') return json({ user: { id: 'admin', roles: ['super_admin'] } });
    if (path === '/api/v1/vpn-accounts') return json({ items: [account], total: 1, page: 1, pageSize: 50, totalPages: 1 });
    if (path === '/api/v1/vpn-accounts/account') return json(account);
    if (path.endsWith('/notes')) return json({ notes: '', updatedAt: stamp });
    if (path.endsWith('/transfer')) return json({ transfer: null });
    if (path === `${api}/accounts/account/status`) return json(status);
    if (path === api && method === 'POST') {
      status = { ...target, state: 'prepared', operationId: 'removal' };
      return json({ id: 'removal', state: 'prepared' });
    }
    if (path === `${api}/removal/preview`) return json({
      operationId: 'removal', accountId: 'account', serverId: 'node',
      baselineVersionId: 'applied-version', baselineHash, candidateHash,
    });
    if (path === `${api}/removal/stage` && method === 'POST') {
      status.approvalExpiresAt = new Date(decision.expiresAtUnixMicros / 1000).toISOString();
      return json(decision);
    }
    if (path === `${api}/removal/cancel` && method === 'POST') {
      status = { ...target, state: 'ready', baselineVersionId: 'applied-version', baselineHash };
      return json({ id: 'removal', state: 'cancelled' });
    }
    return json({}, 404);
  });

  try {
    await page.goto(`${origin}/vpn-accounts/account/settings`);
    const panel = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Revoke VPN credentials', exact: true }) });
    const prepare = panel.getByRole('button', { name: 'Prepare revocation', exact: true });
    await prepare.waitFor();
    assert.equal(await prepare.isDisabled(), true);
    await panel.getByRole('checkbox', { name: 'I understand the impact of restarting sing-box' }).check();
    await prepare.click();
    await panel.getByRole('button', { name: 'Cancel preparation' }).click();
    await panel.getByText('Preparation cancelled.', { exact: true }).waitFor();
    await panel.getByRole('checkbox', { name: 'I understand the impact of restarting sing-box' }).check();
    await prepare.click();
    await panel.getByText(candidateHash, { exact: true }).waitFor();

    await page.reload();
    const stage = panel.getByRole('button', { name: 'Prepare signing decision' });
    await stage.waitFor();
    assert.equal(await stage.isDisabled(), true);
    await panel.getByRole('checkbox', { name: 'I approve this candidate and the shared restart' }).check();
    await stage.click();
    const download = panel.getByRole('button', { name: 'Download unsigned decision' });
    await download.waitFor();
    assert.equal(await panel.getByText(/Independent verification confirmed/).count(), 0);
    const downloadEvent = page.waitForEvent('download');
    await download.click();
    assert.deepEqual(JSON.parse(await readFile(await (await downloadEvent).path(), 'utf8')), decision);

    status.state = 'awaiting_confirmation';
    await panel.getByText(/Waiting for independent confirmation/).waitFor();
    assert.equal(await panel.getByRole('button', { name: 'Cancel preparation' }).count(), 0);
    assert.equal(await panel.getByText(/Independent verification confirmed/).count(), 0);
    status.state = 'confirmed';
    account.status = 'revoked';
    await panel.getByText(/Independent verification confirmed/).waitFor();

    const prepareBody = {
      accountId: 'account', serverId: 'node', baselineVersionId: 'applied-version', baselineHash,
      sharedProcessRestartAcknowledged: true,
    };
    assert.deepEqual(writes, [
      { path: api, body: prepareBody }, { path: `${api}/removal/cancel`, body: null },
      { path: api, body: prepareBody },
      { path: `${api}/removal/stage`, body: { candidateHash, confirmSharedProcessRestart: true } },
    ]);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 2));
  } finally {
    await page.close();
  }
});
