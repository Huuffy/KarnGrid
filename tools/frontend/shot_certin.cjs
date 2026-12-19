// Open the CERT-In form for the first reportable incident and screenshot it (read-only: nothing is filled or generated).
// usage: node ../tools/frontend/shot_certin.cjs <out.png> [account]
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
(async () => {
  const out = process.argv[2] || 'certin.png';
  const who = process.argv[3] || 'nldc.analyst';
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await (await b.newContext({ viewport: { width: 1600, height: 1000 } })).newPage();
  const errs = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText(who, { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  await p.goto('http://localhost:8081/certin', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid^="inc-"]', { timeout: 60000 });
  await p.locator('[data-testid^="inc-"]').first().click();
  await p.waitForSelector('[data-testid="fill-summary"]', { timeout: 60000 });
  await p.getByTestId('sec-2').click();
  await p.waitForTimeout(800);
  console.log((await p.getByTestId('fill-summary').innerText()).replace(/\s+/g, ' '));
  for (let i = 0; i < 5; i++) console.log('tab', (await p.getByTestId(`sec-${i}`).innerText()).replace(/\s+/g, ' '));
  await p.screenshot({ path: out, fullPage: false });
  console.log('console errors:', errs.length ? errs.join(' | ') : 'none');
  await b.close();
})();
