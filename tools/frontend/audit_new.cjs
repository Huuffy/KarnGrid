// Browser check of the Real attacks, CERT-In and Grid event memory pages. Run from frontend/:
//   node ../tools/frontend/audit_new.cjs
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const OUT = '../store/run_';
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  const bad = [];
  const errs = [];
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 80)}`); });
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 90000 });
  const out = {};
  // Real attacks: water entry
  await p.goto('http://localhost:8081/attacks', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="attack-detail"]', { timeout: 90000 });
  await p.click('[data-testid="atk-US-ALIQUIPPA-2023"]');
  await p.waitForTimeout(1500);
  await p.screenshot({ path: `${OUT}attacks.png`, fullPage: true });
  out.attacks = (await p.locator('[data-testid^="atk-"]').count());
  // CERT-In: reports, open the first incident, section 3, edit IP, save
  await p.goto('http://localhost:8081/certin', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid^="inc-"]', { timeout: 90000 });
  await p.locator('[data-testid^="inc-"]').first().click();
  await p.waitForSelector('[data-testid="certin-editor"]', { timeout: 60000 });
  await p.click('[data-testid="sec-2"]');
  await p.waitForTimeout(800);
  await p.fill('[data-testid="field-ip_address"]', '10.20.30.40');
  await p.click('[data-testid="save-section"]');
  await p.waitForTimeout(2500);
  await p.screenshot({ path: `${OUT}certin_form.png`, fullPage: true });
  out.certinSaved = (await p.getByText('entered by nldc.analyst').count()) > 0;
  await p.click('[data-testid="tab-1"]');
  await p.waitForSelector('[data-testid="certin-standards"]', { timeout: 30000 });
  await p.waitForTimeout(1000);
  await p.screenshot({ path: `${OUT}certin_rules.png`, fullPage: true });
  // Grid event memory
  await p.goto('http://localhost:8081/memory', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid="memory"]', { timeout: 60000 });
  await p.waitForTimeout(6000);
  await p.getByText('220kV line tripped on earth fault', { exact: false }).first().click();
  await p.waitForTimeout(12000);
  await p.screenshot({ path: `${OUT}memory.png`, fullPage: true });
  out.precedents = await p.getByText('similarity', { exact: false }).count();
  console.log(JSON.stringify(out));
  console.log('api errors', [...new Set(bad)].slice(0, 10));
  console.log('console errors', [...new Set(errs)].slice(0, 5));
  await b.close();
})();
