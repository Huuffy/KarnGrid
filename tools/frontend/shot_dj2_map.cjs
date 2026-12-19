// dj_2 national + state map with the four targets and connection layers: node ../tools/frontend/shot_dj2_map.cjs [zone_id]
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1100 } });
  const errs = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  await p.goto('http://localhost:5174/', { waitUntil: 'load', timeout: 120000 });
  await p.waitForTimeout(1500);
  if (await p.locator('input[type="password"]').count()) {
    await p.locator('input').first().fill('analyst');
    await p.locator('input[type="password"]').fill('analyst123');
    await p.keyboard.press('Enter');
  }
  await p.waitForTimeout(12000);
  await p.screenshot({ path: '../store/run/dj2_map_national.png' });
  const zid = process.argv[2];
  if (zid) {
    await p.goto(`http://localhost:5174/zones/${zid}`, { waitUntil: 'load' });
    await p.waitForTimeout(12000);
    await p.evaluate(() => window.scrollTo(0, 600));
    await p.waitForTimeout(1500);
    await p.screenshot({ path: '../store/run/dj2_map_zone.png' });
  }
  console.log('console errors', errs.slice(0, 5));
  await b.close();
})();
