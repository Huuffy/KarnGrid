// Screenshot the Command page at a laptop size: node ../tools/frontend/shot_command.cjs [w] [h]
const { chromium } = require(require.resolve('@playwright/test', { paths: [process.cwd()] }));
const W = Number(process.argv[2] || 1440), H = Number(process.argv[3] || 860);
(async () => {
  const b = await chromium.launch({ channel: 'msedge' });
  const p = await b.newPage({ viewport: { width: W, height: H } });
  const errs = [];
  p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 160)); });
  await p.goto('http://localhost:8081/sign-in', { waitUntil: 'load', timeout: 180000 });
  await p.getByText('nldc.analyst', { exact: false }).first().click();
  await p.getByRole('button', { name: /sign in/i }).first().click();
  await p.waitForSelector('[data-testid="wall"]', { timeout: 120000 });
  await p.waitForTimeout(6000);
  await p.screenshot({ path: `../store/run/command_${W}x${H}.png` });
  console.log(JSON.stringify({ errs }));
  await b.close();
})();
