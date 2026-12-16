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
  await click('Check for updates');
  await click('Verify and prepare');
  await click('Install verified update');
  assert.match(await panel.innerText(), /4a99d7bb7925/);
  const request = page.waitForRequest(req => req.url().endsWith('/update-jobs/apply') && req.method() === 'POST');
  await click('Confirm and install');
  await request;
  for (let i=0; i<40; i++) {
    await new Promise(resolve => setTimeout(resolve,2000));
    const version = await page.request.get('https://routegate-hybrid-ci.invalid/api/v1/system/version', {
      headers: {Authorization:'Bearer '+await page.evaluate(()=>localStorage.getItem('routegate.auth.token'))},
      timeout:3000, maxRedirects:0
    }).then(res=>res.json()).catch(()=>null);
    if (version?.manager?.version === 'v0.2.0') {
      await page.reload();
      await page.getByText('v0.2.0',{exact:true}).first().waitFor();
      console.log('Panel confirms v0.2.0 after restart');
      break;
    }
    assert.ok(i<39,'Manager did not reach v0.2.0');
  }
} finally {
  await browser.close();
}
