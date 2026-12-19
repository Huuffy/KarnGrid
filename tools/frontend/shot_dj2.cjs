// Screenshot the dj_2 (Karñ simulation) UI running on real data: node ../tools/frontend/shot_dj2.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  const errs = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  await p.goto('http://localhost:5174/', { waitUntil: 'load', timeout: 120000 });
  await p.waitForTimeout(2000);
  const user = p.locator('input').first();
  if (await user.count()) {
    await user.fill('analyst');
    await p.locator('input[type="password"]').fill('analyst123');
    await p.keyboard.press('Enter');
  }
  await p.waitForTimeout(9000);
  await p.screenshot({ path: '../store/run/dj2_overview.png' });
  const links = await p.locator('nav a, aside a').allInnerTexts().catch(() => []);
  console.log('nav', links.slice(0, 20));
  console.log('console errors', errs.slice(0, 5));
  await b.close();
})();
