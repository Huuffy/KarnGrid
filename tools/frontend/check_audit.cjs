// Audit trail page as the auditor: list loads, filter by action, open an object's history.
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1500, height: 1000 } });
  const errs = [], bad = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 70)}`); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('auditor', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  const f = await p.waitForSelector('[data-testid="mfa-form"], [data-testid="wall"]', { timeout: 120000 });
  if ((await f.getAttribute('data-testid')) === 'mfa-form') { await p.getByText('Use this code').first().click(); await p.getByRole('button', { name: /verify code/i }).first().click(); }
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  await p.goto('http://localhost:8081/audit', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="audit-row"]', { timeout: 60000 });
  const rows = await p.locator('[data-testid="audit-row"]').count();
  await p.fill('[data-testid="audit-search"]', 'isolation');
  await p.waitForTimeout(2500);
  await p.screenshot({ path: '../store/run/audit_list.png' });
  const link = p.locator('[data-testid="audit-row"] >> text=/DEV-[A-Za-z0-9_-]+/').first();
  let trail = 'no ISO link';
  if (await link.count()) { await link.click(); await p.waitForSelector('[data-testid="audit-trail"]', { timeout: 30000 }); await p.waitForTimeout(1500); trail = (await p.locator('[data-testid="audit-trail"]').innerText()).split('\n').slice(0, 4).join(' | '); }
  await p.screenshot({ path: '../store/run/audit_trail.png' });
  console.log(JSON.stringify({ rows, trail, api_errors: [...new Set(bad)], console_errors: errs.slice(0, 5) }, null, 1));
  await b.close();
})();
