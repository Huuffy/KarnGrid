// Browser check: connection links on the Command map, and the isolation impact view in the device panel.
//   cd frontend && node ../tools/frontend/check_links_impact.cjs <out_dir>
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const OUT = process.argv[2] || '../store/run_';
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: 1600, height: 1100 } });
  const bad = [];
  const errs = [];
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 80)}`); });
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 90000 });
  await p.waitForSelector('[data-testid^="link-"]', { timeout: 90000 });
  await p.waitForTimeout(6000);
  const out = { chips: await p.locator('[data-testid^="link-"]').allInnerTexts() };
  await p.locator('[data-testid="map-links"]').scrollIntoViewIfNeeded();
  await p.screenshot({ path: `${OUT}links_map.png`, fullPage: false });
  const panel = p.locator('[data-testid="panel-map"]');
  await panel.screenshot({ path: `${OUT}links_panel.png` });
  // Register: open a device and look at the isolation impact
  await p.goto('http://localhost:8081/register', { waitUntil: 'load' });
  await p.waitForSelector('[data-testid^="reg-DEV-"]', { timeout: 90000 });
  const want = process.argv[3];   // optional device id to open
  if (want) {
    await p.getByPlaceholder('Search id, name, vendor, model, site').fill(want);
    await p.getByPlaceholder('Search id, name, vendor, model, site').press('Enter');
    await p.waitForSelector(`[data-testid="reg-${want}"]`, { timeout: 60000 });
    await p.locator(`[data-testid="reg-${want}"]`).click();
  } else {
    await p.locator('[data-testid^="reg-DEV-"]').first().click();
  }
  await p.waitForSelector('[data-testid="isolation-impact"]', { timeout: 90000 });
  await p.waitForTimeout(5000);
  const imp = p.locator('[data-testid="isolation-impact"]');
  await imp.scrollIntoViewIfNeeded();
  await imp.screenshot({ path: `${OUT}impact.png` });
  out.route = await p.locator('[data-testid="impact-route"]').innerText();
  out.downstream = (await p.locator('[data-testid="impact-downstream"]').innerText()).slice(0, 200);
  out.subs = (await p.locator('[data-testid="impact-substitutes"]').innerText()).slice(0, 160);
  out.costRows = (await p.locator('[data-testid="impact-cost"]').innerText()).split('\n').length;
  out.cost = (await p.locator('[data-testid="impact-cost"]').innerText()).replace(/\n/g, ' | ');
  out.links = await p.getByText(/^Links \(/).first().innerText();
  out.bad = bad;
  out.errs = errs;
  console.log(JSON.stringify(out, null, 1));
  await b.close();
})();
