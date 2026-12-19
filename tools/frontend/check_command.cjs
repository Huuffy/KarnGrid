// Command page: no console errors, posture next-step buttons, CERT-In row opens its report.
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1440, height: 860 } });
  const errs = [], bad = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 70)}`); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  await p.waitForSelector('[data-testid="certin-row"]', { timeout: 60000 });
  const rail = await p.locator('[data-testid="certin-rail"]').innerText();
  const nexts = await p.locator('[data-testid^="posture-next-"]').allInnerTexts();
  const first = await p.locator('[data-testid="certin-row"] >> text=/INC-/').first().innerText();
  await p.locator('[data-testid="certin-row"]').first().click();
  await p.waitForSelector('[data-testid="certin-reports"]', { timeout: 60000 });
  await p.waitForTimeout(3000);
  const url = p.url();
  const opened = (await p.locator('body').innerText()).includes(first.trim());
  await p.screenshot({ path: '../store/run/certin_from_rail.png' });
  console.log(JSON.stringify({ rail_head: rail.split('\n').slice(0, 3), nexts, opened_url: url, report_shows_incident: opened, api_errors: bad, console_errors: errs }, null, 1));
  await b.close();
})();
