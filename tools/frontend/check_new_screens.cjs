// Browser check of the screens added on 1 Nov: Maintenance, Attack paths,
// Vulnerabilities, Compliance, Security. Loads each, waits for real content, screenshots, and reports API (>=400)
// and console errors. Run from frontend/: node ../tools/frontend/check_new_screens.cjs [width] [account]
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const W = Number(process.argv[2] || 1600);
const ACCOUNT = process.argv[3] || 'nldc.analyst';
const SCREENS = [
  ['maintenance', 'maintenance', '[data-testid="gantt"], [data-testid="wo-row"]'],
  ['paths', 'paths', '[data-testid="path-target"]'],
  ['vulns', 'vulns', '[data-testid="vuln-row"]'],
  ['compliance', 'compliance', '[data-testid="control-row"]'],
  ['security', 'security', '[data-testid="sec-events"], [data-testid="sec-ledger"]'],
];
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: W, height: W < 600 ? 900 : 1100 } });
  const bad = [];
  const errs = [];
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 80)}`); });
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 200)); });
  p.on('pageerror', (e) => errs.push('pageerror: ' + String(e).slice(0, 200)));
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText(ACCOUNT, { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  // MFA accounts (auditor, admin): the demo page shows the live TOTP code with "Use this code"
  const mfa = await p.waitForSelector('[data-testid="mfa-form"], [data-testid="wall"]', { timeout: 120000 });
  if ((await mfa.getAttribute('data-testid')) === 'mfa-form') {
    await p.getByText('Use this code').first().click();
    await p.getByRole('button', { name: /verify code/i }).first().click();
  }
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  const out = [];
  for (const [route, tid, ready] of SCREENS) {
    await p.goto(`http://localhost:8081/${route}`, { waitUntil: 'load' });
    let ok = 'loaded';
    try {
      await p.waitForSelector(`[data-testid="${tid}"]`, { timeout: 60000 });
      await p.waitForSelector(ready, { timeout: 90000 });
    } catch { ok = 'no content'; }
    await p.waitForTimeout(2500);
    await p.screenshot({ path: `../store/run/new_${W}_${route}.png` });
    out.push([route, ok]);
  }
  // one interaction per screen family: open a CVE, a control's evidence, a path target
  await p.goto('http://localhost:8081/vulns', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="vuln-row"]', { timeout: 90000 });
  await p.locator('[data-testid="vuln-row"]').first().click();
  out.push(['vuln detail', (await p.waitForSelector('[data-testid="vuln-detail"]', { timeout: 60000 }).then(() => 'ok').catch(() => 'missing'))]);
  await p.goto('http://localhost:8081/compliance', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="control-row"]', { timeout: 60000 });
  await p.locator('[data-testid="control-row"]').first().click();
  out.push(['control evidence', (await p.waitForSelector('[data-testid="evidence"]', { timeout: 60000 }).then(() => 'ok').catch(() => 'missing'))]);
  await p.goto('http://localhost:8081/paths', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="path-target"]', { timeout: 90000 });
  out.push(['path chain', (await p.waitForSelector('[data-testid="path-chain"]', { timeout: 60000 }).then(() => 'ok').catch(() => 'missing'))]);
  console.log(JSON.stringify({ width: W, account: ACCOUNT, screens: out, api_errors: [...new Set(bad)], console_errors: [...new Set(errs)].slice(0, 12) }, null, 1));
  await b.close();
})();
