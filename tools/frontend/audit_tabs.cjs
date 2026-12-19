// Screenshot every tab of the merged screens + sign-in. Run from frontend/: node ../tools/frontend/audit_tabs.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const OUT = '../store/run/tab_';
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 120000 });
  await p.waitForTimeout(5000);
  await p.screenshot({ path: `${OUT}signin.png` });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 60000 });
  const only = process.argv[2] ? process.argv[2].split(',') : null;
  for (const [route, tabs] of [['respond', [1, 2]], ['register', [1]], ['judge', [0, 1]], ['forecast', [1]]]) {
    for (const k of tabs) {
      const name = `${route}_${k}`;
      if (only && !only.includes(name)) continue;
      await p.goto(`http://localhost:8081/${route}`, { waitUntil: 'load', timeout: 90000 }).catch(() => {});
      await p.waitForTimeout(3000);
      await p.locator(`[data-testid="tab-${k}"]`).first().click().catch(() => {});
      await p.waitForTimeout(8000);
      if (route === 'respond' || route === 'register') {   // open the first row so the detail pane is in the shot
        const row = p.locator('[data-testid^="alert-"], [data-testid^="cx-"], [data-testid^="risk-row-"]').first();
        if (await row.count()) { await row.click().catch(() => {}); await p.waitForTimeout(3000); }
      }
      await p.screenshot({ path: `${OUT}${name}.png` });
      console.log('shot', name);
    }
  }
  await b.close();
})();
