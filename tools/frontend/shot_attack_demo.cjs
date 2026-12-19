// Screenshot a running demo on Real attacks: node ../tools/frontend/shot_attack_demo.cjs <attack-id> <seconds...>
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const ID = process.argv[2] || 'US-JEEP-2015';
const WAITS = process.argv.slice(3).map(Number);
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1500, height: 1000 } });
  const errs = [], bad = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 70)}`); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('nldc.admin', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  const f = await p.waitForSelector('[data-testid="mfa-form"], [data-testid="wall"]', { timeout: 120000 });
  if ((await f.getAttribute('data-testid')) === 'mfa-form') { await p.getByText('Use this code').first().click(); await p.getByRole('button', { name: /verify code/i }).first().click(); }
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  await p.goto('http://localhost:8081/attacks', { waitUntil: 'load' });
  await p.waitForSelector(`[data-testid="atk-${ID}"]`, { timeout: 60000 });
  await p.locator(`[data-testid="atk-${ID}"]`).click();
  await p.waitForSelector('[data-testid="replay-theatre"]', { timeout: 60000 });
  let i = 0;
  for (const w of WAITS) {
    await p.waitForTimeout(w * 1000);
    await p.locator('[data-testid="replay-theatre"]').scrollIntoViewIfNeeded();
    await p.screenshot({ path: `../store/run/demo_${ID}_${++i}.png` });
    const steps = await p.locator('[data-testid^="replay-step-"]').evaluateAll((els) => els.map((e) => e.getAttribute('data-testid').replace('replay-step-', '')));
    console.log(`t+${WAITS.slice(0, i).reduce((a, b) => a + b, 0)}s steps: ${steps.join(', ')}`);
  }
  console.log(JSON.stringify({ api_errors: [...new Set(bad)], console_errors: errs.slice(0, 5) }));
  await b.close();
})();
