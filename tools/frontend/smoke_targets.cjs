// Live UI check of the 4-target filter: sign in, then for each target chip screenshot the wall map, the Targets
// screen and the Cyber centre. Run from frontend/: node ../tools/frontend/smoke_targets.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const OUT = '../store/run/';
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  const errors = [];
  const bad = [];
  p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text().slice(0, 200)); });
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 80)}`); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 120000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 60000 });
  for (const t of ['all', 'its', 'water', 'ami', 'muni', 'grid']) {
    const chip = p.locator(`[data-testid="target-chip-${t}"]`);
    if (await chip.count()) await chip.first().click();
    else console.log('missing chip', t);
    await p.goto('http://localhost:8081/', { waitUntil: 'load', timeout: 60000 }).catch(() => {});
    await p.waitForTimeout(7000);
    await p.screenshot({ path: `${OUT}t_wall_${t}.png` });
    if (t === 'all' || t === 'its') {
      await p.goto('http://localhost:8081/targets', { waitUntil: 'load', timeout: 90000 }).catch(() => {});
      await p.waitForTimeout(8000);
      await p.screenshot({ path: `${OUT}t_targets_${t}.png`, fullPage: true });
      const cards = await p.locator('[data-testid^="target-"]').count();
      console.log(t, 'target cards', cards);
    }
  }
  // S31 asset register: all targets, open a device, isolation panel present
  await p.locator('[data-testid="target-chip-all"]').first().click().catch(() => {});
  await p.goto('http://localhost:8081/register', { waitUntil: 'load', timeout: 90000 }).catch(() => {});
  await p.waitForSelector('[data-testid^="reg-DEV-"]', { timeout: 90000 });
  await p.waitForTimeout(3000);
  await p.screenshot({ path: `${OUT}t_register_all.png` });
  await p.locator('[data-testid^="reg-DEV-"]').first().click();
  await p.waitForSelector('[data-testid="isolate-panel"]', { timeout: 60000 });
  await p.waitForTimeout(1500);
  await p.screenshot({ path: `${OUT}t_register_detail.png` });
  console.log('register rows', await p.locator('[data-testid^="reg-DEV-"]').count());
  // Red/Blue/Judge screen
  await p.goto('http://localhost:8081/judge', { waitUntil: 'load', timeout: 90000 }).catch(() => {});
  await p.waitForSelector('[data-testid="judge"]', { timeout: 90000 });
  await p.waitForTimeout(6000);
  await p.screenshot({ path: `${OUT}t_judge.png`, fullPage: true });
  console.log('api errors:', bad.length, [...new Set(bad)].slice(0, 10));
  console.log('console errors:', errors.length, [...new Set(errors)].slice(0, 6));
  await b.close();
})();
