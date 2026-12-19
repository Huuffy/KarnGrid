// Screenshot every web screen (full page) for a UI audit. Run from frontend/: node ../tools/frontend/audit_screens.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const OUT = '../store/run/audit_';
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 120000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 60000 });
  for (const r of ['', 'respond', 'register', 'judge', 'forecast']) {
    await p.goto(`http://localhost:8081/${r}`, { waitUntil: 'load', timeout: 90000 }).catch(() => {});
    await p.waitForTimeout(9000);
    await p.screenshot({ path: `${OUT}${r || 'wall'}.png`, fullPage: true });
    console.log('shot', r || 'wall');
  }
  await p.setViewportSize({ width: 390, height: 844 });
  await p.goto('http://localhost:8081/', { waitUntil: 'load', timeout: 90000 }).catch(() => {});
  await p.waitForTimeout(9000);
  await p.screenshot({ path: `${OUT}phone_command.png`, fullPage: false });
  console.log('shot phone');
  await b.close();
})();
