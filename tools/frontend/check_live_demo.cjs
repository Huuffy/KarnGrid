// Walk the Live attack demo story end to end (grid scenario D13 by default):
// healthy readings -> launch -> detected -> isolate (one officer) -> decoy twin + attacker profile -> sealed ->
// trip averted -> recover. It really launches the scenario, isolates and deploys a decoy (demo flag only); the last
// step releases the device and removes the decoy.
// usage (frontend dir): node ../tools/frontend/check_live_demo.cjs <outdir> [scenario] [account]
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const path = require('path');
(async () => {
  const out = process.argv[2] || '.';
  const sc = process.argv[3] || 'D13';
  const who = process.argv[4] || 'nldc.analyst';
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await (await b.newContext({ viewport: { width: 1700, height: 1150 } })).newPage();
  const errs = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 200)); });
  const has = (id, re) => p.waitForFunction(([i, r]) => new RegExp(r).test(document.querySelector(`[data-testid="${i}"]`)?.textContent || ''), [id, re], { timeout: 240000 });
  const step = async (name, fn) => {
    const t = Date.now();
    try { await fn(); console.log(`ok   ${name} (${Math.round((Date.now() - t) / 1000)} s)`); }
    catch (e) { console.log(`FAIL ${name}: ${String(e).split('\n')[0]}`); await p.screenshot({ path: path.join(out, `story_fail_${name.replace(/\W+/g, '_')}.png`) }); throw e; }
  };
  try {
    await step('sign in', async () => {
      await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
      await p.getByText(who, { exact: false }).first().click();
      await p.getByRole('button', { name: /sign in/i }).first().click();
      await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
    });
    await step('healthy: target and live readings', async () => {
      await p.goto('http://localhost:8081/live', { waitUntil: 'load' });
      await p.waitForSelector(`[data-testid="card-${sc}"]`, { timeout: 60000 });
      const stop = p.getByTestId('stop-attack');
      if (await stop.count()) { await stop.click(); await p.waitForTimeout(3000); }
      await p.getByTestId(`card-${sc}`).click();
      await has('reading-chart', 'healthy');
      for (let i = 0; i < 3; i++) {   // leftovers from an earlier run
        const rel = p.getByTestId('site-report-release');
        if (!(await rel.count())) break;
        await rel.click();
        await p.waitForTimeout(4000);
      }
    });
    await p.waitForTimeout(2000);
    await p.screenshot({ path: path.join(out, 'story_0_healthy.png') });
    await step('launch', async () => {
      await p.getByTestId('launch-attack').click();
      await has('attack-terminal', '\\[>\\]');
    });
    await step('detected and flagged', async () => {
      await p.waitForSelector('[data-testid="alert-banner"]', { timeout: 240000 });
    });
    await p.waitForTimeout(3000);
    await p.screenshot({ path: path.join(out, 'story_1_detected.png') });
    await step('isolate (one officer)', async () => {
      await p.getByTestId('isolate').click();
      await has('respond-panel', 'Isolated at');
    });
    await step('deploy decoy, attacker captured', async () => {
      await p.getByTestId('deploy-decoy').click();
      await p.waitForSelector('[data-testid="attacker-profile"]', { timeout: 240000 });
    });
    await step('sealed on the blockchain', async () => {
      const seal = p.getByTestId('seal-now');
      if (await seal.count()) await seal.click();
      await has('proof-panel', 'block #');
    });
    await step('trip averted', async () => { await has('attack-terminal', 'TRIP AVERTED'); });
    await p.waitForTimeout(3000);
    await p.screenshot({ path: path.join(out, 'story_2_contained.png') });
    await p.screenshot({ path: path.join(out, 'story_3_full.png'), fullPage: true });
    await step('recover', async () => {
      await p.getByTestId('site-report-release').click();
      await p.waitForTimeout(4000);
    });
  } catch { /* screenshot saved */ }
  const stages = await p.evaluate(() => document.querySelector('[data-testid="story-stages"]')?.textContent || '');
  console.log('stages:', stages);
  console.log('console errors:', errs.length ? errs.slice(0, 5).join(' | ') : 'none');
  await b.close();
})();
