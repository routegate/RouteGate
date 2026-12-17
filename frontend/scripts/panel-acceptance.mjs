import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const browser = await chromium.launch({executablePath: process.argv[2]});
try {
  const page = await browser.newPage({ignoreHTTPSErrors: true});
  await page.addInitScript(token => {
    if (location.hostname === 'routegate-hybrid-ci.invalid') {
      localStorage.setItem('routegate.locale', 'en');
      localStorage.setItem('routegate.auth.token', token);
    }
  }, readFileSync(0,'utf8').trim());
  page.on('response', async res => {
    if (!res.url().includes('/system/update-jobs/') || res.request().method() !== 'POST') return;
    const body = await res.json().catch(() => ({}));
    console.log(res.url().split('/').pop(), res.status(), body.job?.status, body.job?.errorCode, body.code, body.error?.code, body.job?.resultPayload?.availability);
  });
  await page.goto('https://routegate-hybrid-ci.invalid/settings');
  console.log('Settings loaded', new URL(page.url()).pathname);
  const panel = page.locator('.settings-update-workflow');
  const click = async name => {
    console.log("Waiting for", name);
    await panel.getByRole('button',{name,exact:true}).click({timeout:60000});
  };
  await page.getByText('Release candidate',{exact:true}).first().waitFor();
  await click('Check for updates');
  await click('Verify and prepare');
  await click('Install verified update');
  assert.match(await panel.innerText(), /d510daaaf42d/);
  const request = page.waitForRequest(req => req.url().endsWith('/update-jobs/apply') && req.method() === 'POST');
  await click('Confirm and install');
  await request;
  await panel.getByText('Manager is running the verified version: v0.2.0',{exact:true}).waitFor({timeout:75000});
  console.log('Manager matched after restart without manual refresh.');
  await click('Reload page');
  await page.getByText('v0.2.0',{exact:true}).first().waitFor();
  await page.getByText('Stable',{exact:true}).first().waitFor();
  console.log('Panel confirms v0.2.0 and Stable');
} finally {
  await browser.close();
}
