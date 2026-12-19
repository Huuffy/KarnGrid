// Browser check of the Grid hierarchy (docs/DASHBOARD_PLAN.md step 2-4): NLDC -> region -> state -> owner -> units ->
// site -> device, by clicking rows and crumbs; every tab at a state node and a device; screenshots; no API/console errors.
// Run from frontend/: node ../tools/frontend/check_grid.cjs [width]
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const W = Number(process.argv[2] || 1600);
const OUT = `../store/run/grid_${W}_`;
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: W, height: W < 600 ? 900 : 1100 } });
  const bad = [];
  const errs = [];
  p.on('response', (r) => { if (r.url().includes('/api/') && r.status() >= 400 && !r.url().includes('step-up')) bad.push(`${r.status()} ${r.url().split('/api/')[1].slice(0, 90)}`); });
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 200)); });
  p.on('pageerror', (e) => errs.push('pageerror: ' + String(e).slice(0, 200)));
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 120000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 90000 });
  const steps = [];
  const level = async () => (await p.locator('[data-testid^="node-rag-"]').first().getAttribute('data-testid'));
  const title = async () => (await p.locator('h1, [role="heading"][aria-level="1"]').first().innerText()).trim();
  const settle = async (ms = 2500) => { await p.waitForSelector('[data-testid="grid-screen"]', { timeout: 60000 }); await p.waitForTimeout(ms); };

  await p.goto('http://localhost:8081/grid', { waitUntil: 'load' });
  await settle(5000);
  steps.push(['national', await title(), await level()]);
  await p.screenshot({ path: OUT + '1_national.png' });
  // drill by rows: region -> state -> owner -> unit(s) -> site -> device
  const drill = async (name) => {
    const rows = p.locator('[data-testid^="child-"]');
    await rows.first().waitFor({ timeout: 30000 });
    await rows.first().click();
    await settle();
    steps.push([name, await title(), await level(), p.url().split('?')[1]]);
  };
  await drill('region');
  await p.screenshot({ path: OUT + '2_region.png' });
  await drill('state');
  await p.screenshot({ path: OUT + '3_state.png' });
  for (const k of ['alerts', 'attacks', 'teams', 'maintenance', 'risk']) {
    const t = p.locator(`[data-testid="node-tab-${k}"]`);
    if (await t.count()) { await t.click(); await p.waitForTimeout(3500); steps.push(['state tab ' + k, (await p.locator(`[data-testid="tab-${k}-body"]`).count()) ? 'ok' : 'missing']); }
  }
  await p.screenshot({ path: OUT + '4_state_tab.png', fullPage: false });
  await drill('owner');
  for (let i = 0; i < 4; i++) {
    const kids = await p.locator('[data-testid^="child-"]').first().getAttribute('data-testid');
    if (kids === 'child-site' || kids === 'child-device') break;
    await drill('unit');
  }
  await p.screenshot({ path: OUT + '5_unit.png' });
  await drill('site');
  await drill('device');
  await p.waitForTimeout(4000);
  await p.screenshot({ path: OUT + '6_device.png' });
  for (const k of ['exposure', 'history', 'alerts', 'teams', 'maintenance', 'isolate']) {
    const t = p.locator(`[data-testid="node-tab-${k}"]`);
    if (await t.count()) { await t.click(); await p.waitForTimeout(3500); steps.push(['device tab ' + k, (await p.locator(`[data-testid="tab-${k}-body"]`).count()) ? 'ok' : 'missing']); }
  }
  await p.screenshot({ path: OUT + '7_device_tab.png', fullPage: true });
  // breadcrumb back up to the state
  await p.locator('[data-testid="crumb-sldc"]').click();
  await settle();
  steps.push(['crumb to state', await title()]);
  // live socket status
  steps.push(['live', await p.locator('[data-testid^="live-"]').first().getAttribute('data-testid')]);
  console.log(JSON.stringify({ width: W, steps, api_errors: bad, console_errors: [...new Set(errs)].slice(0, 15) }, null, 1));
  await b.close();
})();
