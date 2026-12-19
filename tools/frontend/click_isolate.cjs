// Click-through: from Respond > Grouped queue, open a campaign, tap a device, isolate it (with step-up), then release.
// Also checks the isolate panel appears in the cyber alert, grid alert and "what to fix first" details.
// Run from frontend/: node ../tools/frontend/click_isolate.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const OUT = '../store/run/click_';
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  const bad = [];
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400 && !r.url().includes('step-up')) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 70)}`); });
  const cards = await (await fetch('http://localhost:8000/api/identity/auth/demo-accounts')).json();
  const pw = cards.find((c) => c.username === 'nldc.analyst').password;
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 120000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 60000 });
  const result = {};
  // 1 grouped queue -> device -> isolate
  await p.goto('http://localhost:8081/respond', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="campaign-queue"]', { timeout: 60000 });
  await p.waitForTimeout(4000);
  const groups = p.locator('[aria-expanded="false"]');
  const n = await groups.count();
  let done = false;
  for (let i = 0; i < Math.min(n, 12) && !done; i++) {
    await groups.nth(0).click();
    await p.waitForTimeout(800);
    const devs = p.locator('[data-testid^="dev-DEV-"]');
    if (await devs.count()) {
      await devs.first().click();
      await p.waitForSelector('[data-testid="isolate-panel"]', { timeout: 20000 });
      await p.waitForTimeout(1500);
      if (await p.locator('[data-testid="isolate-reason"]').count()) {
        await p.fill('[data-testid="isolate-reason"]', 'click-through test');
        await p.click('[data-testid="isolate-btn"]');
        await p.waitForSelector('[data-testid="stepup-input"]', { timeout: 15000 });
        await p.fill('[data-testid="stepup-input"]', pw);
        await p.click('[data-testid="stepup-confirm"]');
        await p.waitForTimeout(4000);
      }
      await p.screenshot({ path: `${OUT}queue_isolate.png` });
      result.queue = await p.locator('[data-testid="isolate-panel"]').innerText();
      done = true;
    }
  }
  // 2 cyber alert detail
  await p.goto('http://localhost:8081/respond', { waitUntil: 'load' });
  await p.waitForTimeout(3000);
  await p.click('[data-testid="tab-1"]');
  await p.waitForTimeout(5000);
  await p.locator('[data-testid^="cx-"]').first().click();
  await p.waitForSelector('[data-testid="isolate-panel"]', { timeout: 20000 }).catch(() => {});
  await p.screenshot({ path: `${OUT}cyber_detail.png` });
  result.cyber = (await p.locator('[data-testid="isolate-panel"]').count()) > 0;
  // 3 grid alert detail
  await p.click('[data-testid="tab-2"]');
  await p.waitForTimeout(5000);
  await p.locator('[data-testid^="al-"]').first().click();
  await p.waitForTimeout(3000);
  result.grid = (await p.locator('[data-testid="isolate-panel"]').count()) > 0;
  // 4 what to fix first
  await p.goto('http://localhost:8081/register', { waitUntil: 'load' });
  await p.waitForTimeout(3000);
  await p.click('[data-testid="tab-1"]');
  await p.waitForTimeout(5000);
  await p.getByText('EMS / SCADA server', { exact: false }).first().click();
  await p.waitForTimeout(5000);
  result.risk = (await p.locator('[data-testid="isolate-panel"]').count()) > 0;
  console.log(JSON.stringify(result, null, 1));
  console.log('api errors', [...new Set(bad)].slice(0, 8));
  await b.close();
})();
