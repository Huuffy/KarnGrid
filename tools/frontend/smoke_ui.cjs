// Live UI smoke: sign in through the real backend (dev gateway) and screenshot the main screens.
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  const errors = [];
  p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text().slice(0, 200)); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'networkidle', timeout: 120000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 60000 });
  await p.waitForTimeout(8000);
  await p.screenshot({ path: '../store/run/ui_wall.png' });
  for (const r of ['cyber', 'risk', 'alerts']) {
    await p.goto(`http://localhost:8081/${r}`, { waitUntil: 'networkidle', timeout: 60000 }).catch(() => {});
    await p.waitForTimeout(6000);
    await p.screenshot({ path: `../store/run/ui_${r}.png` });
  }
  console.log('console errors:', errors.length, errors.slice(0, 5));
  await b.close();
})();
